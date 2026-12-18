"""Phase 1 tests: JAR, WASM, mismatch, archive bombs, fuzzing, YARA, CVEs, and signature verification."""

from __future__ import annotations

import base64
import datetime
import hashlib
import io
import json
import random
import stat
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from binscope.cli import main as cli_main
from binscope.engine import analyze_bytes, analyze_file
from binscope.integrations.yara_engine import validate_yara_rules
from binscope.safety import ArchiveBudget
from binscope.verify import (
    verify_artifact_signature,
    verify_checksums_file,
    verify_macho_signature,
    verify_sigstore_bundle,
)
from tests.fixtures import build_pe64_fixture


def _uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _wasm_section(sec_id: int, payload: bytes) -> bytes:
    return bytes([sec_id]) + _uleb128(len(payload)) + payload


def _build_wasm_fixture() -> bytes:
    def wname(s: str) -> bytes:
        b = s.encode("utf-8")
        return _uleb128(len(b)) + b

    # Type section: 1 func () -> ()
    sec_type = _wasm_section(1, b"\x01\x60\x00\x00")
    # Import section: 2 imports (env!emscripten_run_script, wasi_snapshot_preview1!fd_write)
    imp_payload = (
        b"\x02"
        + wname("env")
        + wname("emscripten_run_script")
        + b"\x00\x00"
        + wname("wasi_snapshot_preview1")
        + wname("fd_write")
        + b"\x00\x00"
    )
    sec_import = _wasm_section(2, imp_payload)
    # Memory section: min=1, max=4
    sec_mem = _wasm_section(5, b"\x01\x01\x01\x04")
    # Export section: _start -> func 0
    sec_exp = _wasm_section(7, b"\x01" + wname("_start") + b"\x00\x00")
    # Data section: passive data containing URL
    sec_data = _wasm_section(11, b"\x01\x01" + wname("https://wasm-endpoint.example/api"))
    # Custom section "name"
    sec_custom = _wasm_section(0, wname("name") + b"\x01\x04demo")
    return b"\x00asm\x01\x00\x00\x00" + sec_type + sec_import + sec_mem + sec_exp + sec_data + sec_custom


def _build_jar_fixture(log4j_version: str, *, signed_tampered: bool = False) -> bytes:
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w") as zf:
        mf_bytes = b"Manifest-Version: 1.0\r\nMain-Class: com.example.App\r\n\r\n"
        zf.writestr("META-INF/MANIFEST.MF", mf_bytes)
        zf.writestr(
            "META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties",
            f"groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion={log4j_version}\n",
        )
        zf.writestr(
            "com/example/App.class",
            b"\xca\xfe\xba\xbe\x00\x00\x00\x3djavax/naming/InitialContext\x00java/io/ObjectInputStream\x00",
        )
        if signed_tampered:
            zf.writestr("META-INF/TEST.SF", "Signature-Version: 1.0\r\nSHA-256-Digest-Manifest: AAAA\r\n")
            zf.writestr("META-INF/TEST.RSA", b"NOT-VALID-PKCS7-BYTES")
    return bio.getvalue()


def _build_macho_with_codedir(*, tamper_page: bool = False) -> bytes:
    code_bytes = bytearray(b"\x90" * 256)
    page_hash = hashlib.sha256(code_bytes[:256]).digest()

    # CodeDirectory (CSMAGIC_CODEDIRECTORY = 0xFADE0C02)
    ident = b"com.example.macapp\x00"
    hash_offset = 44 + len(ident)
    cd_len = hash_offset + len(page_hash)
    cd = bytearray(cd_len)
    struct.pack_into(
        ">IIIIIIIIIBBBB",
        cd,
        0,
        0xFADE0C02,
        cd_len,
        0x20100,
        0x0002,  # CS_ADHOC
        hash_offset,
        44,
        0,
        1,  # n_code_slots
        256,  # code_limit
        32,  # hash_size
        2,   # SHA-256
        0,
        8,   # page_size = 256
    )
    cd[44 : 44 + len(ident)] = ident
    cd[hash_offset : hash_offset + 32] = page_hash

    sb_len = 12 + 8 + len(cd)
    superblob = struct.pack(">III", 0xFADE0CC0, sb_len, 1) + struct.pack(">II", 0, 20) + bytes(cd)

    sig_offset = 256
    # Build minimal Mach-O 64 LE with LC_CODE_SIGNATURE at sig_offset
    cmd = struct.pack("<IIII", 0x1D, 16, sig_offset, len(superblob))
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, len(cmd), 0x200000, 0)
    buf = bytearray(code_bytes + superblob)
    buf[: len(hdr)] = hdr
    buf[len(hdr) : len(hdr) + len(cmd)] = cmd
    # Recompute page hash after placing header & cmd
    real_hash = hashlib.sha256(buf[:256]).digest()
    cd_start_in_buf = sig_offset + 20
    buf[cd_start_in_buf + hash_offset : cd_start_in_buf + hash_offset + 32] = real_hash
    if tamper_page:
        buf[100] ^= 0xFF
    return bytes(buf)


class Phase1SecurityTests(unittest.TestCase):
    def test_jar_and_version_aware_cve_matching(self) -> None:
        vuln_jar = _build_jar_fixture("2.14.1")
        rep_vuln = analyze_bytes(vuln_jar, "app.jar")
        self.assertEqual(rep_vuln.artifact_type, "jar")
        cves = {v.cve_id for v in rep_vuln.vulnerabilities}
        self.assertIn("CVE-2021-44228", cves)
        rule_ids = {f.rule_id for f in rep_vuln.findings}
        self.assertIn("CAP-JAVA-JNDI-LOOKUP", rule_ids)
        self.assertIn("CAP-JAVA-DESERIALIZATION", rule_ids)

        # Fixed version MUST NOT trigger CVE solely by package name
        safe_jar = _build_jar_fixture("2.17.1")
        rep_safe = analyze_bytes(safe_jar, "app.jar")
        self.assertEqual(rep_safe.vulnerabilities, [])

    def test_wasm_binary_sections_imports_exports_and_iocs(self) -> None:
        wasm_bytes = _build_wasm_fixture()
        rep = analyze_bytes(wasm_bytes, "plugin.wasm")
        self.assertEqual(rep.artifact_type, "wasm")
        self.assertEqual(rep.architecture, "wasm32")
        self.assertIn("_start", rep.exports)
        imp_names = {i.qualified_name for i in rep.imports}
        self.assertIn("env!emscripten_run_script", imp_names)
        self.assertIn("wasi_snapshot_preview1!fd_write", imp_names)
        self.assertTrue(any("wasm-endpoint.example" in ind.value for ind in rep.indicators))
        self.assertIn("WASM-HOST-CAPABILITY", {f.rule_id for f in rep.findings})

    def test_extension_spoofing_mismatch_detection(self) -> None:
        pe_bytes = build_pe64_fixture()
        rep = analyze_bytes(pe_bytes, "invoice_2026.pdf")
        self.assertEqual(rep.artifact_type, "pe")
        self.assertIsNotNone(rep.format_mismatch)
        self.assertIn("FORMAT-EXTENSION-MISMATCH", {f.rule_id for f in rep.findings})

    def test_archive_traversal_symlink_and_bomb_protections(self) -> None:
        bio = io.BytesIO()
        with zipfile.ZipFile(bio, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\n")
            zf.writestr("../../evil.dll", b"MZ" + b"\x00" * 100)
            link_info = zipfile.ZipInfo("sym_link.txt")
            link_info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(link_info, "/etc/passwd")
            # Highly compressible payload triggering ratio check
            zf.writestr("bomb.txt", b"A" * (512 * 1024))

        budget = ArchiveBudget(max_compression_ratio=20.0)
        rep = analyze_bytes(bio.getvalue(), "malicious.jar", budget=budget)
        rule_ids = {f.rule_id for f in rep.findings}
        self.assertIn("ARCHIVE-PATH-TRAVERSAL", rule_ids)
        self.assertIn("ARCHIVE-SYMLINK-ENTRY", rule_ids)
        self.assertIn("ARCHIVE-COMPRESSION-BOMB", rule_ids)

    def test_asar_deep_json_recursion_guard(self) -> None:
        # Build 45-level deep JSON tree exceeding default max_json_depth=32
        tree: dict = {"files": {"leaf.js": {"size": 10, "offset": "0"}}}
        for i in range(45):
            tree = {"files": {f"d{i}": tree}}
        jb = json.dumps(tree).encode("utf-8")
        pad = (4 - (len(jb) % 4)) % 4
        hdr = struct.pack("<IIII", 4, 8 + len(jb) + pad, 4 + len(jb) + pad, len(jb)) + jb + b"\x00" * pad
        asar_bytes = hdr + b"console.log"
        rep = analyze_bytes(asar_bytes, "deep.asar")
        self.assertIn("ASAR-MAX-JSON-DEPTH", {f.rule_id for f in rep.findings})

    def test_malformed_binary_fuzz_never_crashes(self) -> None:
        rng = random.Random(42)
        prefixes = [b"MZ", b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\x00asm\x01\x00\x00\x00", b"PK\x03\x04", b"\x04\x00\x00\x00"]
        for i in range(40):
            pref = prefixes[i % len(prefixes)]
            noise = bytes(rng.getrandbits(8) for _ in range(rng.randint(16, 300)))
            rep = analyze_bytes(pref + noise, f"fuzz_{i}.bin")
            self.assertIsNotNone(rep.sha256)

    def test_yara_validation_and_scanning(self) -> None:
        pe_bytes = build_pe64_fixture(extra_strings=[b"BeaconSecretAgentV1"])
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            bin_p = tdir / "beacon.exe"
            bin_p.write_bytes(pe_bytes)
            yar_p = tdir / "detect.yar"
            yar_p.write_text(
                'rule Detect_Beacon : test {\n'
                '  meta:\n'
                '    severity = "high"\n'
                '    confidence = "high"\n'
                '    description = "Detects BeaconSecretAgentV1 marker"\n'
                '  strings:\n'
                '    $mz = { 4D 5A }\n'
                '    $s1 = "BeaconSecretAgentV1" ascii nocase\n'
                '  condition:\n'
                '    all of them\n'
                '}\n',
                encoding="utf-8",
            )
            ok, cnt, errs = validate_yara_rules(tdir)
            self.assertTrue(ok, msg=str(errs))
            self.assertEqual(cnt, 1)

            rep = analyze_file(bin_p, yara_path=tdir)
            self.assertEqual(len(rep.yara_matches), 1)
            self.assertIn("YARA-Detect_Beacon", {f.rule_id for f in rep.findings})

            bad_yar = tdir / "broken.yar"
            bad_yar.write_text("rule BadRule { strings: invalid_line }", encoding="utf-8")
            ok_bad, _c, errs_bad = validate_yara_rules(bad_yar)
            self.assertFalse(ok_bad)
            self.assertTrue(errs_bad)

    def test_signature_verification_pe_macho_jar_sigstore_and_checksums(self) -> None:
        # 1. Valid self-signed Authenticode PKCS#7 -> verification_unavailable (digest matches); tampered -> invalid
        pe_signed = build_pe64_fixture(signed=True)
        sig_pe = verify_artifact_signature(pe_signed, "pe")
        self.assertEqual(sig_pe.status, "verification_unavailable")
        self.assertIn("BinScope Test Publisher", sig_pe.signer)
        pe_tampered = bytearray(pe_signed)
        pe_tampered[0x410] ^= 0xFF
        self.assertEqual(verify_artifact_signature(bytes(pe_tampered), "pe").status, "invalid")

        # 2. Tampered JAR signature -> invalid
        tampered_jar = _build_jar_fixture("2.17.1", signed_tampered=True)
        sig_jar = verify_artifact_signature(tampered_jar, "jar")
        self.assertEqual(sig_jar.status, "invalid")

        # 3. Mach-O CodeDirectory ad-hoc vs tampered page
        macho_adhoc = _build_macho_with_codedir(tamper_page=False)
        self.assertEqual(verify_macho_signature(macho_adhoc).status, "untrusted")
        macho_tampered = _build_macho_with_codedir(tamper_page=True)
        self.assertEqual(verify_macho_signature(macho_tampered).status, "invalid")

        # 4. Real Sigstore bundle verification (ECDSA P-256 + X.509 SAN)
        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.datetime.now(datetime.timezone.utc)
        subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sigstore-test")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subj)
            .issuer_name(subj)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.RFC822Name("dev@binscope.dev")]), critical=False)
            .sign(key, hashes.SHA256())
        )
        payload = b"release-binary-bytes-v0.3.0"
        sig = key.sign(payload, ec.ECDSA(hashes.SHA256()))
        cert_der = cert.public_bytes(serialization.Encoding.DER)
        bundle = {
            "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.2",
            "verificationMaterial": {
                "certificate": {"rawBytes": base64.b64encode(cert_der).decode("ascii")},
                "tlogEntries": [{"logIndex": "12345"}],
            },
            "messageSignature": {
                "messageDigest": {
                    "algorithm": "SHA2_256",
                    "digest": base64.b64encode(hashlib.sha256(payload).digest()).decode("ascii"),
                },
                "signature": base64.b64encode(sig).decode("ascii"),
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            art = tdir / "artifact.bin"
            art.write_bytes(payload)
            bpath = tdir / "artifact.sigstore.json"
            bpath.write_text(json.dumps(bundle), encoding="utf-8")
            sums = tdir / "SHA256SUMS.txt"
            sums.write_text(f"{hashlib.sha256(payload).hexdigest()}  artifact.bin\n", encoding="utf-8")

            s_res = verify_sigstore_bundle(payload, bpath)
            self.assertEqual(s_res.status, "valid")
            self.assertEqual(s_res.signer, "dev@binscope.dev")
            self.assertEqual(verify_sigstore_bundle(b"tampered", bpath).status, "invalid")

            c_res = verify_checksums_file(art, payload, sums)
            self.assertEqual(c_res.status, "valid")
            self.assertEqual(verify_checksums_file(art, b"tampered", sums).status, "invalid")

            # CLI `binscope verify`
            self.assertEqual(cli_main(["verify", str(art), "--sigstore", str(bpath), "--require-valid"]), 0)
            self.assertEqual(cli_main(["verify", str(art), "--checksums", str(sums), "--require-valid"]), 0)

    def test_stale_cve_db_freshness_warning(self) -> None:
        jar_bytes = _build_jar_fixture("2.14.1")
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            jar_p = tdir / "app.jar"
            jar_p.write_bytes(jar_bytes)
            stale_db = tdir / "stale_cves.json"
            stale_db.write_text(
                json.dumps(
                    {
                        "database_timestamp": "2020-01-01T00:00:00Z",
                        "advisories": [],
                    }
                ),
                encoding="utf-8",
            )
            rep = analyze_file(jar_p, cve_db_path=stale_db)
            self.assertTrue(any("days old" in w for w in rep.warnings))


if __name__ == "__main__":
    unittest.main()
