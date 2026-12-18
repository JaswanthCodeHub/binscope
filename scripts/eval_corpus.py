"""Evaluation corpus harness measuring verified Precision, Recall, FPR, FNR, and F1 on synthetic artifacts."""

from __future__ import annotations

import json
import platform
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from binscope.engine import analyze_bytes
from binscope.models import ComponentEntry
from binscope.vuln.matcher import match_offline_vulnerabilities
from tests.fixtures import build_asar_fixture, build_binary_axml_manifest, build_elf64_fixture, build_pe64_fixture


def _build_clean_apk() -> bytes:
    import base64
    import datetime as dt
    import hashlib
    import io
    import zipfile
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import pkcs7
    from cryptography.x509.oid import NameOID

    bio = io.BytesIO()
    manifest = build_binary_axml_manifest(
        package_name="org.clean.app",
        debuggable=False,
        cleartext=False,
        permissions=["android.permission.INTERNET"],
    )
    mf = b"Manifest-Version: 1.0\r\n\r\n"
    sf_dig = base64.b64encode(hashlib.sha256(mf).digest()).decode("ascii")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.timezone.utc)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Clean App Release")])
    iss = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "BinScope Demo Root CA")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(iss)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    rsa_der = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(b"sf-data")
        .add_signer(cert, key, hashes.SHA256())
        .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.Binary])
    )
    with zipfile.ZipFile(bio, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", b"dex\n039\x00" + b"\x00" * 104)
        zf.writestr("META-INF/MANIFEST.MF", mf)
        zf.writestr("META-INF/CERT.SF", f"Signature-Version: 1.0\r\nSHA-256-Digest-Manifest: {sf_dig}\r\n")
        zf.writestr("META-INF/CERT.RSA", rsa_der)
    return bio.getvalue()


def _build_debug_apk() -> bytes:
    import io
    import zipfile

    bio = io.BytesIO()
    manifest = build_binary_axml_manifest(
        package_name="org.dbg.app",
        debuggable=True,
        cleartext=True,
        permissions=["android.permission.INTERNET"],
    )
    with zipfile.ZipFile(bio, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", b"dex\n039\x00" + b"\x00" * 104)
    return bio.getvalue()


def run_evaluation() -> dict[str, object]:
    # 1. Negative controls (should NOT trigger high/critical findings or false CVEs)
    benign_cases = [
        ("benign_pe_hardened.exe", build_pe64_fixture(aslr=True, dep=True, cfg=True, signed=True)),
        ("benign_elf_hardened.so", build_elf64_fixture(pie=True, nx_stack=True, relro="full", canary=True, imported_syms=["malloc", "printf"], exported_syms=["init_mod"])),
        ("benign_asar.asar", build_asar_fixture({"package.json": b'{"name":"safe-ui","version":"2.0.0"}', "main.js": b"console.log('ready');"})),
        ("benign_apk.apk", _build_clean_apk()),
        ("patched_log4j_pe.exe", build_pe64_fixture(aslr=True, dep=True, cfg=True, signed=True)),
    ]

    # 2. Positive controls (expected to detect specific security defects or CVEs)
    aws_token_test = b"AKIA" + b"TEST1234567890AB"  # Synthetic AWS-shaped test pattern
    positive_cases = [
        ("unhardened_pe.exe", build_pe64_fixture(aslr=False, dep=False, cfg=False, signed=False), "HARDEN-PE-NO-ASLR"),
        ("exec_rwx_elf.so", build_elf64_fixture(pie=False, nx_stack=False, relro="none", rpath="/tmp/evil:."), "HARDEN-ELF-INSECURE-RPATH"),
        ("insecure_asar.asar", build_asar_fixture({"package.json": b'{"name":"bad-app","version":"1.0.0"}', "main.js": b"new BrowserWindow({webPreferences:{nodeIntegration:true}})"}), "ELECTRON-NODE-INTEGRATION"),
        ("debug_apk.apk", _build_debug_apk(), "APK-DEBUGGABLE"),
        ("leaked_secret_pe.exe", build_pe64_fixture(aslr=True, dep=True, cfg=True, signed=True, extra_strings=[aws_token_test]), "SECRET-EXPOSED"),
    ]

    fp = 0
    tn = 0
    for name, data in benign_cases:
        rep = analyze_bytes(data, name)
        high_crit = [f for f in rep.findings if f.severity in {"high", "critical"}]
        if high_crit:
            fp += 1
        else:
            tn += 1

    tp = 0
    fn = 0
    for name, data, expected_rule in positive_cases:
        rep = analyze_bytes(data, name)
        if expected_rule in {f.rule_id for f in rep.findings}:
            tp += 1
        else:
            fn += 1

    # 3. Version-aware CVE false-positive & detection benchmark (patched vs vulnerable)
    vuln_comps = [
        (ComponentEntry("org.apache.logging.log4j:log4j-core", "2.14.1", "maven"), True),
        (ComponentEntry("org.apache.logging.log4j:log4j-core", "2.17.1", "maven"), False),
        (ComponentEntry("org.apache.logging.log4j:log4j-core", "", "maven"), False),  # missing version must NOT match
        (ComponentEntry("axios", "1.5.0", "npm"), True),
        (ComponentEntry("axios", "1.6.5", "npm"), False),
        (ComponentEntry("cryptography", "42.0.0", "pypi"), True),
        (ComponentEntry("cryptography", "43.0.1", "pypi"), False),
    ]
    for comp, should_match in vuln_comps:
        matches, _m = match_offline_vulnerabilities([comp])
        matched = len(matches) > 0
        if should_match:
            tp += 1 if matched else 0
            fn += 0 if matched else 1
        else:
            fp += 1 if matched else 0
            tn += 0 if matched else 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0

    metrics = {
        "environment": platform.platform(),
        "python": platform.python_version(),
        "total_cases": tp + fp + tn + fn,
        "true_positives": tp,
        "true_negatives": tn,
        "false_positives": fp,
        "false_negatives": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
    }

    with tempfile.TemporaryDirectory() as _t:
        md = "\n".join(
            [
                "# BinScope Detection & Vulnerability Matching Evaluation (`v1.2.0`)",
                "",
                "Executed deterministically against legally constructed synthetic positive/negative controls (`scripts/eval_corpus.py`).",
                "",
                f"- **Environment:** `{metrics['environment']}` (Python `{metrics['python']}`)",
                f"- **Total Evaluated Controls:** `{metrics['total_cases']}` (5 hardened/clean negative binary controls + 5 positive defect controls + 7 versioned/missing-version CVE controls)",
                "",
                "| Metric | Measured Value |",
                "|---|---|",
                f"| **True Positives (TP)** | {tp} |",
                f"| **True Negatives (TN)** | {tn} |",
                f"| **False Positives (FP)** | {fp} |",
                f"| **False Negatives (FN)** | {fn} |",
                f"| **Precision** | **{precision:.2%}** |",
                f"| **Recall** | **{recall:.2%}** |",
                f"| **F1 Score** | **{f1:.4f}** |",
                f"| **False-Positive Rate (FPR)** | **{fpr:.2%}** |",
                f"| **False-Negative Rate (FNR)** | **{fnr:.2%}** |",
                "",
                "> **Methodology Note:** Evaluation uses synthetic fixtures constructed in-repo to avoid redistributing live malware. Real-world binaries may exhibit higher heuristic FPR on custom obfuscators/packers.",
                "",
            ]
        )
        out_path = Path(__file__).resolve().parents[1] / "docs" / "EVALUATION_METRICS.md"
        out_path.write_text(md, encoding="utf-8")
    return metrics


if __name__ == "__main__":
    res = run_evaluation()
    print(json.dumps(res, indent=2))
