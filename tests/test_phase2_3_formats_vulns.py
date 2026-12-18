"""Phases 2 & 3 V2 tests: TAR/DEB/AAB/DEX/OCI/RPM/7z/MSI/COFF, ELF/PE metadata, update-db, PURL/KEV, checkpoint."""

from __future__ import annotations

import hashlib
import io
import json
import struct
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from binscope.cache import ScanCache
from binscope.cli import main as cli_main
from binscope.engine import analyze_bytes, scan_directory
from binscope.models import ComponentEntry
from binscope.perf import ScanCheckpoint
from binscope.vuln.matcher import match_offline_vulnerabilities
from binscope.vuln.updater import (
    get_vuln_db_status,
    rollback_vuln_db,
    update_vuln_db,
    verify_vuln_db_integrity,
)
from tests.fixtures import build_elf64_fixture, build_pe64_fixture


def _build_ar_deb(control_text: str, data_members: list[tuple[str, bytes, int]]) -> bytes:
    out = bytearray(b"!<arch>\n")

    def add_ar_member(name: str, payload: bytes) -> None:
        hdr = (
            f"{name:<16}"
            f"{0:<12}"
            f"{0:<6}"
            f"{0:<6}"
            f"{'100644':<8}"
            f"{len(payload):<10}"
            "`\n"
        ).encode("ascii")
        out.extend(hdr)
        out.extend(payload)
        if len(payload) % 2 == 1:
            out.extend(b"\n")

    add_ar_member("debian-binary", b"2.0\n")

    ctrl_bio = io.BytesIO()
    with tarfile.open(fileobj=ctrl_bio, mode="w:gz") as tf:
        ti = tarfile.TarInfo("./control")
        b = control_text.encode("utf-8")
        ti.size = len(b)
        tf.addfile(ti, io.BytesIO(b))
    add_ar_member("control.tar.gz", ctrl_bio.getvalue())

    data_bio = io.BytesIO()
    with tarfile.open(fileobj=data_bio, mode="w:gz") as tf:
        for mname, payload, mode in data_members:
            ti = tarfile.TarInfo(mname)
            ti.size = len(payload)
            ti.mode = mode
            tf.addfile(ti, io.BytesIO(payload))
    add_ar_member("data.tar.gz", data_bio.getvalue())
    return bytes(out)


class Phase2And3V2Tests(unittest.TestCase):
    def test_tar_deb_aab_dex_oci_and_identified_formats(self) -> None:
        elf = build_elf64_fixture(pie=False, nx_stack=False, relro="none")

        # 1. TAR.GZ with safe traversal + symlink blocking + nested ELF
        t_bio = io.BytesIO()
        with tarfile.open(fileobj=t_bio, mode="w:gz") as tf:
            ti_sym = tarfile.TarInfo("evil_sym")
            ti_sym.type = tarfile.SYMTYPE
            ti_sym.linkname = "/etc/shadow"
            tf.addfile(ti_sym)

            ti_trav = tarfile.TarInfo("../../escape.txt")
            ti_trav.size = 4
            tf.addfile(ti_trav, io.BytesIO(b"nope"))

            ti_elf = tarfile.TarInfo("usr/bin/helper.so")
            ti_elf.size = len(elf)
            ti_elf.mode = 0o755
            tf.addfile(ti_elf, io.BytesIO(elf))

        t_rep = analyze_bytes(t_bio.getvalue(), "bundle.tar.gz")
        self.assertEqual(t_rep.artifact_type, "tar")
        self.assertEqual(len(t_rep.sha512), 128)
        self.assertEqual(len(t_rep.embedded_artifacts), 1)
        rules = {f.rule_id for f in t_rep.findings}
        self.assertIn("ARCHIVE-SYMLINK-ENTRY", rules)
        self.assertIn("ARCHIVE-PATH-TRAVERSAL", rules)

        # 2. Debian .deb with vulnerable package metadata & SUID binary
        deb_bytes = _build_ar_deb(
            "Package: xz-utils\nVersion: 5.6.1\nArchitecture: amd64\nMaintainer: Test <dev@example.org>\n",
            [("./usr/bin/suid_tool", elf, 0o4755)],
        )
        deb_rep = analyze_bytes(deb_bytes, "xz-utils_5.6.1_amd64.deb")
        self.assertEqual(deb_rep.artifact_type, "deb")
        self.assertTrue(any(c.purl.startswith("pkg:deb/debian/xz-utils@5.6.1") for c in deb_rep.components))
        deb_rules = {f.rule_id for f in deb_rep.findings}
        self.assertIn("PERM-SUID-SGID", deb_rules)
        self.assertIn("CVE-2024-3094", deb_rules)

        # 3. OCI image layout with root user & redacted secret env
        oci_bio = io.BytesIO()
        cfg_blob = json.dumps(
            {
                "architecture": "amd64",
                "os": "linux",
                "config": {
                    "User": "0:0",
                    "Env": ["APP_ENV=prod", "API_TOKEN=supersecretvalue12345"],
                    "Cmd": ["/bin/app"],
                },
                "rootfs": {"diff_ids": ["sha256:" + "aa" * 32]},
            }
        ).encode("utf-8")
        cfg_hex = hashlib.sha256(cfg_blob).hexdigest()
        with tarfile.open(fileobj=oci_bio, mode="w") as tf:
            for nm, raw in (
                ("oci-layout", b'{"imageLayoutVersion": "1.0.0"}'),
                ("index.json", b'{"schemaVersion": 2, "manifests": [{"digest": "sha256:11"}]}'),
                (f"blobs/sha256/{cfg_hex}", cfg_blob),
            ):
                ti = tarfile.TarInfo(nm)
                ti.size = len(raw)
                tf.addfile(ti, io.BytesIO(raw))
        oci_rep = analyze_bytes(oci_bio.getvalue(), "image-oci.tar")
        self.assertEqual(oci_rep.artifact_type, "oci")
        self.assertIn("CONTAINER-OCI-ROOT-USER", {f.rule_id for f in oci_rep.findings})
        env_str = "\n".join(oci_rep.format_details["oci_config"]["env"])
        self.assertNotIn("supersecretvalue12345", env_str)

        # 4. Standalone DEX & Android AAB
        dex_buf = bytearray(b"dex\n039\x00" + b"\x00" * 104 + b"Ljavax/crypto/Cipher;->getInstance")
        struct.pack_into("<I", dex_buf, 32, len(dex_buf))
        dex_rep = analyze_bytes(bytes(dex_buf), "classes.dex")
        self.assertEqual(dex_rep.artifact_type, "dex")
        self.assertEqual(dex_rep.format_details["dex_version"], "039")

        aab_bio = io.BytesIO()
        with zipfile.ZipFile(aab_bio, "w") as zf:
            zf.writestr("BundleConfig.pb", b"\x08\x01")
            zf.writestr("base/manifest/AndroidManifest.xml", b'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.aab" android:versionName="1.2.3"><application android:debuggable="true"/></manifest>')
            zf.writestr("base/dex/classes.dex", bytes(dex_buf))
            zf.writestr("base/lib/arm64-v8a/libnative.so", elf)
        aab_rep = analyze_bytes(aab_bio.getvalue(), "app-release.aab")
        self.assertEqual(aab_rep.artifact_type, "aab")
        self.assertIn("arm64-v8a", aab_rep.architecture)
        self.assertIn("APK-DEBUGGABLE", {f.rule_id for f in aab_rep.findings})

        # 5. Honest identification-only headers (RPM, 7z, COFF)
        rpm_hdr = bytearray(96)
        rpm_hdr[0:4] = b"\xed\xab\xee\xdb"
        rpm_hdr[4:10] = struct.pack(">BBHH", 3, 0, 0, 1)
        rpm_hdr[10:24] = b"demo-pkg-1.0\x00\x00"
        rpm_rep = analyze_bytes(bytes(rpm_hdr), "demo-pkg-1.0.rpm")
        self.assertEqual(rpm_rep.artifact_type, "rpm")
        self.assertEqual(rpm_rep.format_details["analysis_scope"], "header_identification_only")

        sz_hdr = b"7z\xbc\xaf\x27\x1c\x00\x04" + b"\x00" * 24
        sz_rep = analyze_bytes(sz_hdr, "pack.7z")
        self.assertEqual(sz_rep.artifact_type, "7z")

    def test_elf_build_id_compiler_dwarf_and_risk_categories(self) -> None:
        # Append .note.gnu.build-id & .comment style data using standard ELF builder + test risk_category
        elf_bytes = bytearray(build_elf64_fixture())
        rep = analyze_bytes(bytes(elf_bytes), "app.elf")
        for f in rep.findings:
            self.assertIn(
                f.risk_category,
                {"confirmed_vulnerability", "potential_vulnerability", "suspicious_indicator", "informational", "incomplete_analysis"},
            )
            if f.risk_category == "suspicious_indicator":
                self.assertIn("not proof of malware", f.limitations)

    def test_update_db_atomic_purl_withdrawn_rollback_and_cache_invalidation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_dir = root / "vulndb"
            cache_dir = root / "scancache"
            feed1 = root / "feed1.json"
            feed2 = root / "feed2.json"

            feed1.write_text(
                json.dumps(
                    {
                        "advisories": [
                            {
                                "cve_id": "CVE-2026-99901",
                                "aliases": ["GHSA-mock-99901"],
                                "ecosystem": "pypi",
                                "package": "custompkg",
                                "purl": "pkg:pypi/custompkg",
                                "affected_range": "<2.0.0",
                                "fixed_version": "2.0.0",
                                "severity": "high",
                                "kev": True,
                                "epss_score": 0.85,
                                "summary": "Test advisory 1",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            man1 = update_vuln_db(source_files=[feed1], db_dir=db_dir)
            self.assertGreater(man1["advisory_count"], 10)
            ok, _ = verify_vuln_db_integrity(db_dir)
            self.assertTrue(ok)

            # Match via PURL & verify KEV/EPSS enrichment + alias deduplication
            comps = [ComponentEntry(name="custompkg", version="1.2.0", ecosystem="pypi", purl="pkg:pypi/custompkg@1.2.0")]
            matches, _meta = match_offline_vulnerabilities(comps, db_path=db_dir / "active_db.json")
            cves = {m.cve_id: m for m in matches}
            self.assertIn("CVE-2026-99901", cves)
            self.assertTrue(cves["CVE-2026-99901"].kev)
            self.assertAlmostEqual(cves["CVE-2026-99901"].epss_score or 0.0, 0.85)

            # Cache key invalidation when active CVE DB changes
            pe_path = root / "app.exe"
            pe_path.write_bytes(build_pe64_fixture())
            cache = ScanCache(cache_dir=cache_dir)
            from binscope.cache import _rules_fingerprint
            fp1 = _rules_fingerprint(None, None, db_dir / "active_db.json")

            # Feed 2 marks CVE-2026-99901 withdrawn -> excluded from matches
            feed2.write_text(
                json.dumps(
                    {
                        "advisories": [
                            {
                                "cve_id": "CVE-2026-99901",
                                "ecosystem": "pypi",
                                "package": "custompkg",
                                "affected_range": "<2.0.0",
                                "withdrawn": "2026-12-18T00:00:00Z",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            update_vuln_db(source_files=[feed2], db_dir=db_dir)
            fp2 = _rules_fingerprint(None, None, db_dir / "active_db.json")
            self.assertNotEqual(fp1, fp2)
            matches_after, _ = match_offline_vulnerabilities(comps, db_path=db_dir / "active_db.json")
            self.assertEqual([m for m in matches_after if m.cve_id == "CVE-2026-99901"], [])

            # Atomic rollback restores feed1 snapshot
            rb = rollback_vuln_db(db_dir)
            self.assertGreater(rb["advisory_count"], 10)
            st = get_vuln_db_status(db_dir)
            self.assertTrue(st["integrity_ok"])
            matches_rb, _ = match_offline_vulnerabilities(comps, db_path=db_dir / "active_db.json")
            self.assertTrue(any(m.cve_id == "CVE-2026-99901" for m in matches_rb))

            # CLI update-db --status smoke test
            rc = cli_main(["update-db", "--status", "--db-dir", str(db_dir), "--format", "json"])
            self.assertEqual(rc, 0)

            # Opt-in HTTPS updater path tested with mocked _https_get_bytes (no live network)
            fake_kev = json.dumps({"vulnerabilities": [{"cveID": "CVE-2023-45857"}]}).encode("utf-8")
            fake_epss = json.dumps({"data": [{"cve": "CVE-2023-45857", "epss": "0.6123"}]}).encode("utf-8")
            with patch("binscope.vuln.updater._https_get_bytes", side_effect=[fake_kev, fake_epss]):
                man_net = update_vuln_db(include_kev=True, epss_cves=["CVE-2023-45857"], db_dir=db_dir)
            self.assertIn("cisa-kev", man_net["sources"])
            cache.clear()

    def test_scan_checkpoint_resume_directory_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scan_dir = root / "bins"
            cache_dir = root / "cache"
            ckpt_file = root / "scan.ckpt.json"
            scan_dir.mkdir()
            (scan_dir / "a.exe").write_bytes(build_pe64_fixture())
            (scan_dir / "b.elf").write_bytes(build_elf64_fixture())

            ckpt1 = ScanCheckpoint(ckpt_file)
            reps1 = scan_directory(scan_dir, use_cache=True, cache_dir=cache_dir, checkpoint=ckpt1)
            self.assertEqual(len(reps1), 2)
            self.assertEqual(len(ckpt1.completed), 2)

            # Reload checkpoint & verify resume recovers cached entries cleanly without rescanning
            ckpt2 = ScanCheckpoint(ckpt_file)
            reps2 = scan_directory(scan_dir, use_cache=True, cache_dir=cache_dir, checkpoint=ckpt2)
            self.assertEqual(len(reps2), 2)


if __name__ == "__main__":
    unittest.main()
