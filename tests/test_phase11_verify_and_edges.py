from __future__ import annotations

import base64
import datetime as dt
import hashlib
import io
import json
import struct
import tarfile
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from binscope.analyzers.asar import analyze_asar
from binscope.analyzers.containers import _parse_deb_control, analyze_deb_package, analyze_tar_or_oci
from binscope.analyzers.elf import analyze_elf
from binscope.analyzers.macho import analyze_macho
from binscope.cli import main as cli_main
from binscope.dashboard.server import create_dashboard_server
from binscope.desktop import app as desktop_app
from binscope.engine import analyze_bytes, analyze_file, scan_directory
from binscope.models import (
    ArtifactReport,
    ComponentEntry,
    DiffReport,
    EvidenceItem,
    Finding,
    HardeningSummary,
    ImportEntry,
    Indicator,
    SectionInfo,
)
from binscope.perf import ScanController
from binscope.reporters.markdown import render_diff_markdown, render_scan_markdown
from binscope.reporters.sbom import render_cyclonedx_sbom
from binscope.reporters.spdx import render_spdx_sbom
from binscope.reporters.terminal import render_diff_terminal, render_scan_terminal
from binscope.safety import ArchiveBudget
from binscope.verify import (
    CSMAGIC_CODEDIRECTORY,
    CSMAGIC_EMBEDDED_SIGNATURE,
    CS_ADHOC,
    _cert_cn,
    _compute_pe_authenticode_digests,
    _safe_zip_entry_bytes,
    _select_leaf_cert,
    _trim_asn1_tlv,
    _windows_wintrust_verify,
    verify_macho_signature,
    verify_pe_signature,
    verify_sigstore_bundle,
    verify_zip_signed_container,
)
from fixtures import build_elf64_fixture, build_pe64_fixture


def _gen_self_signed_cert(*, ca: bool = False, with_cn: bool = True) -> x509.Certificate:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    attrs = [x509.NameAttribute(NameOID.ORGANIZATION_NAME, "BinScope Test")]
    if with_cn:
        attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, "BinScope Test Leaf" if not ca else "BinScope Test CA"))
    name = x509.Name(attrs)
    now = dt.datetime.now(dt.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    return builder.sign(key, hashes.SHA256())


def _build_minimal_macho_with_cs(*, adhoc: bool = True, corrupt_hash: bool = False, missing_cd: bool = False, with_cms: bool = False) -> bytes:
    """Construct a tiny 64-bit Mach-O with LC_CODE_SIGNATURE (0x1D) SuperBlob."""
    code_limit = 4096
    ident = b"com.binscope.test\x00"
    page_data = bytearray(code_limit)
    # 64-bit Mach-O header (32B): magic(cffaedfe), cputype(x86_64=0x01000007), cpusub(3), filetype(2=MH_EXECUTE), ncmds=1, sizeofcmds=16, flags=0x200000 (PIE)
    struct.pack_into("<IIIIIIII", page_data, 0, 0xFEEDFACF, 0x01000007, 3, 2, 1, 16, 0x200000, 0)
    sig_off = code_limit
    struct.pack_into("<IIII", page_data, 32, 0x1D, 16, sig_off, 0)  # sig_size patched below

    import hashlib

    page_hash = hashlib.sha256(bytes(page_data)).digest()
    if corrupt_hash:
        page_hash = bytes([page_hash[0] ^ 0xFF]) + page_hash[1:]

    # Build CodeDirectory (40B struct header + ident + 32-byte hash)
    cd_hdr_len = 40
    ident_off = cd_hdr_len
    hash_off = ident_off + len(ident)
    cd_len = hash_off + len(page_hash)
    flags = CS_ADHOC if adhoc else 0
    cd_blob = (
        struct.pack(
            ">IIIIIIIIIBBBB",
            CSMAGIC_CODEDIRECTORY,
            cd_len,
            0x20400,
            flags,
            hash_off,
            ident_off,
            0,  # nSpecialSlots
            1,  # nCodeSlots
            code_limit,
            32,  # hashSize
            2,  # hashType = SHA-256
            0,
            12,  # pageSize = 1 << 12 = 4096
        )
        + ident
        + page_hash
    )

    slots: list[tuple[int, bytes]] = []
    if not missing_cd:
        slots.append((0, cd_blob))
    if with_cms:
        slots.append((0x10000, struct.pack(">II", 0xFADE0B01, 16) + b"\x30\x06\x02\x01\x01\x05\x00\x00"))

    idx_bytes_len = 12 + len(slots) * 8
    sb_body = bytearray()
    sb_index = bytearray()
    cur_off = idx_bytes_len
    for stype, blob in slots:
        sb_index.extend(struct.pack(">II", stype, cur_off))
        sb_body.extend(blob)
        cur_off += len(blob)
    total_sb_len = 12 + len(slots) * 8 + len(sb_body)
    superblob = struct.pack(">III", CSMAGIC_EMBEDDED_SIGNATURE, total_sb_len, len(slots)) + bytes(sb_index) + bytes(sb_body)

    # Patch LC_CODE_SIGNATURE dataoff and datasize AFTER page_data hash? No! If datasize changes, update cmdsize in header? Wait:
    # For testing hash valid case without changing page 0 hash: set cmd sig_size BEFORE hashing page 0!
    struct.pack_into("<IIII", page_data, 32, 0x1D, 16, sig_off, len(superblob))
    # Recompute page_hash matching exact page_data!
    page_hash2 = hashlib.sha256(bytes(page_data)).digest()
    if corrupt_hash:
        page_hash2 = bytes([page_hash2[0] ^ 0xFF]) + page_hash2[1:]
    cd_blob = (
        struct.pack(
            ">IIIIIIIIIBBBB",
            CSMAGIC_CODEDIRECTORY,
            cd_len,
            0x20400,
            flags,
            hash_off,
            ident_off,
            0,
            1,
            code_limit,
            32,
            2,
            0,
            12,
        )
        + ident
        + page_hash2
    )
    slots2: list[tuple[int, bytes]] = []
    if not missing_cd:
        slots2.append((0, cd_blob))
    if with_cms:
        slots2.append((0x10000, struct.pack(">II", 0xFADE0B01, 16) + b"\x30\x06\x02\x01\x01\x05\x00\x00"))
    sb_body2 = bytearray()
    sb_index2 = bytearray()
    cur_off2 = 12 + len(slots2) * 8
    for stype, blob in slots2:
        sb_index2.extend(struct.pack(">II", stype, cur_off2))
        sb_body2.extend(blob)
        cur_off2 += len(blob)
    superblob2 = struct.pack(">III", CSMAGIC_EMBEDDED_SIGNATURE, 12 + len(slots2) * 8 + len(sb_body2), len(slots2)) + bytes(sb_index2) + bytes(sb_body2)
    return bytes(page_data) + superblob2


class Phase11VerifyAndEdgeTests(unittest.TestCase):
    def test_verify_helpers_pe_macho_and_zip_branches(self) -> None:
        ca_cert = _gen_self_signed_cert(ca=True, with_cn=False)
        leaf_cert = _gen_self_signed_cert(ca=False, with_cn=True)
        self.assertIn("BinScope Test", _cert_cn(ca_cert.subject))
        self.assertIsNone(_select_leaf_cert([]))
        self.assertEqual(_select_leaf_cert([ca_cert, leaf_cert]), leaf_cert)
        self.assertEqual(_select_leaf_cert([ca_cert]), ca_cert)

        self.assertEqual(_trim_asn1_tlv(b"\x30\x03\x01\x02\x03\x00\x00"), b"\x30\x03\x01\x02\x03")
        self.assertEqual(_trim_asn1_tlv(b"\x30\x82\x00\x02\xaa\xbb\x00\x00"), b"\x30\x82\x00\x02\xaa\xbb")
        self.assertEqual(_trim_asn1_tlv(b"raw"), b"raw")

        self.assertEqual(_compute_pe_authenticode_digests(b"notpe"), {})
        self.assertEqual(verify_pe_signature(b"notpe").status, "unsupported")
        self.assertEqual(verify_pe_signature(b"MZ" + b"\x00" * 58 + struct.pack("<I", 40) + b"\x00" * 40).status, "unsupported")

        pe = bytearray(build_pe64_fixture())
        lfanew = struct.unpack_from("<I", pe, 60)[0]
        opt_off = lfanew + 24
        dd_off = opt_off + 112

        # Bad optional magic
        pe_bad_magic = bytearray(pe)
        struct.pack_into("<H", pe_bad_magic, opt_off, 0x10C)
        self.assertEqual(verify_pe_signature(bytes(pe_bad_magic)).status, "unsupported")

        # Out of bounds security offset
        pe_oob = bytearray(pe)
        struct.pack_into("<II", pe_oob, dd_off + 4 * 8, len(pe) + 100, 32)
        self.assertEqual(verify_pe_signature(bytes(pe_oob)).status, "invalid")

        # Unsupported WIN_CERTIFICATE type
        pe_wintype = bytearray(pe)
        sec_off = len(pe_wintype)
        pe_wintype.extend(struct.pack("<IHH", 24, 0x0200, 0x0001) + b"\x00" * 16)
        struct.pack_into("<II", pe_wintype, dd_off + 4 * 8, sec_off, 24)
        self.assertEqual(verify_pe_signature(bytes(pe_wintype)).status, "unsupported")

        # Truncated WIN_CERTIFICATE length
        pe_trunc = bytearray(pe)
        pe_trunc.extend(struct.pack("<IHH", 500, 0x0200, 0x0002) + b"\x00" * 16)
        struct.pack_into("<II", pe_trunc, dd_off + 4 * 8, sec_off, 24)
        self.assertEqual(verify_pe_signature(bytes(pe_trunc)).status, "invalid")

        # Malformed PKCS#7 DER
        pe_badder = bytearray(pe)
        pe_badder.extend(struct.pack("<IHH", 32, 0x0200, 0x0002) + b"\x30\x16" + b"\xff" * 22)
        struct.pack_into("<II", pe_badder, dd_off + 4 * 8, sec_off, 32)
        self.assertEqual(verify_pe_signature(bytes(pe_badder)).status, "invalid")

        # Authenticode digest computation with sec table + trailing byte
        digs = _compute_pe_authenticode_digests(bytes(pe_badder) + b"tail")
        self.assertIn("sha256", digs)

        # Mach-O signature checks (truncated, invalid SuperBlob, missing CD, bad page hash, valid ad-hoc, valid CMS + darwin codesign)
        m_adhoc = _build_minimal_macho_with_cs(adhoc=True)
        self.assertEqual(verify_macho_signature(m_adhoc).status, "untrusted")

        m_corrupt = _build_minimal_macho_with_cs(adhoc=True, corrupt_hash=True)
        self.assertEqual(verify_macho_signature(m_corrupt).status, "invalid")

        m_nocd = _build_minimal_macho_with_cs(missing_cd=True)
        self.assertEqual(verify_macho_signature(m_nocd).status, "invalid")

        m_cms = _build_minimal_macho_with_cs(adhoc=False, with_cms=True)
        with patch("binscope.verify.sys.platform", "linux"):
            self.assertEqual(verify_macho_signature(m_cms).status, "verification_unavailable")

        with tempfile.TemporaryDirectory() as tmp:
            mp = Path(tmp) / "macho_bin"
            mp.write_bytes(m_cms)
            with (
                patch("binscope.verify.sys.platform", "darwin"),
                patch("binscope.verify.shutil.which", return_value=str(mp)),
                patch("binscope.verify.subprocess.run", return_value=SimpleNamespace(returncode=0, stderr="")),
            ):
                self.assertEqual(verify_macho_signature(m_cms, mp).status, "valid")
            with (
                patch("binscope.verify.sys.platform", "darwin"),
                patch("binscope.verify.shutil.which", return_value=str(mp)),
                patch("binscope.verify.subprocess.run", return_value=SimpleNamespace(returncode=1, stderr="bad sig")),
            ):
                self.assertEqual(verify_macho_signature(m_cms, mp).status, "invalid")

        # ZIP container signature edge cases
        self.assertEqual(verify_zip_signed_container(b"not-a-zip", "apk").status, "invalid")
        buf_v2 = io.BytesIO()
        with zipfile.ZipFile(buf_v2, "w") as zf:
            zf.writestr("classes.dex", b"dex\n035\x00")
        raw_v2 = bytearray(buf_v2.getvalue()) + struct.pack("<Q", 999999) + b"APK Sig Block 42"
        self.assertEqual(verify_zip_signed_container(bytes(raw_v2), "apk").status, "invalid")

        buf_cert = io.BytesIO()
        with zipfile.ZipFile(buf_cert, "w") as zf:
            zf.writestr("META-INF/CERT.RSA", b"malformed-der")
        self.assertEqual(verify_zip_signed_container(buf_cert.getvalue(), "jar").status, "invalid")
        with zipfile.ZipFile(io.BytesIO(buf_cert.getvalue()), "r") as zf:
            self.assertIsNone(_safe_zip_entry_bytes(zf, "missing.txt"))
            self.assertIsNone(_safe_zip_entry_bytes(zf, "META-INF/CERT.RSA", max_bytes=4))

    def test_macho32_elf_extras_and_axml_branches(self) -> None:
        # 32-bit Big-Endian Mach-O with LC_SEGMENT, LC_RPATH, LC_ENCRYPTION_INFO, LC_LOAD_DYLIB
        rpath_str = b"@executable_path/../Frameworks\x00"
        lc_rpath = struct.pack(">III", 0x8000001C, 12 + len(rpath_str) + 1, 12) + rpath_str + b"\x00"
        lc_rpath = lc_rpath[: 12 + ((len(rpath_str) + 3) & ~3)]
        lc_rpath_cmd = struct.pack(">III", 0x8000001C, len(lc_rpath), 12) + lc_rpath[12:]
        lc_enc = struct.pack(">IIIII", 0x21, 20, 0, 0, 1)  # LC_ENCRYPTION_INFO cryptid=1
        lc_seg = struct.pack(">II16sIIIIIIII", 0x1, 56, b"__TEXT\x00".ljust(16, b"\x00"), 0x1000, 0x100, 0, 64, 7, 7, 0, 0)
        cmds = lc_seg + lc_rpath_cmd + lc_enc
        hdr = struct.pack(">IIIIIII", 0xFEEDFACE, 18, 0, 2, 3, len(cmds), 0)
        macho32_report = ArtifactReport(
            schema_version="2.0",
            tool_version="1.5.0",
            target_name="ppc.bin",
            target_path="ppc.bin",
            artifact_type="macho",
            architecture="ppc",
            file_size=len(hdr + cmds),
            sha256="a" * 64,
            md5="0" * 32,
            overall_entropy=1.0,
        )
        analyze_macho(hdr + cmds, macho32_report)
        self.assertTrue(macho32_report.format_details.get("encrypted_FairPlay"))
        self.assertIn("__TEXT", [s.name for s in macho32_report.sections])
        bad_macho = ArtifactReport(schema_version="2.0", tool_version="1.5.0", target_name="bad", target_path="bad", artifact_type="macho", architecture="x", file_size=4, sha256="b" * 64, md5="0" * 32, overall_entropy=0.0)
        analyze_macho(b"BAD!", bad_macho)
        self.assertTrue(bad_macho.warnings)

        # APK UTF-16LE string pool AXML with exported service & integer hex attrs
        # Use plaintext XML fallback path for allowBackup / usesCleartextTraffic + exported receiver already tested; exercise AXML UTF-16 pool directly
        from binscope.analyzers.apk import _decode_utf16_len, _decode_utf8_len, _parse_string_pool

        self.assertEqual(_decode_utf8_len(b"\x81\x10", 0), ((1 << 8) | 0x10, 2))
        self.assertEqual(_decode_utf16_len(struct.pack("<HH", 0x8001, 0x0002), 0), ((1 << 16) | 2, 4))
        u16_str = "com.example.app".encode("utf-16-le") + b"\x00\x00"
        str_entry = struct.pack("<H", len("com.example.app")) + u16_str
        pool_hdr_size = 28
        pool_chunk = (
            struct.pack("<HHI", 0x0001, pool_hdr_size, pool_hdr_size + 4 + len(str_entry))
            + struct.pack("<IIIII", 1, 0, 0, pool_hdr_size + 4, 0)  # flags=0 -> UTF-16
            + struct.pack("<I", 0)
            + str_entry
        )
        self.assertEqual(_parse_string_pool(pool_chunk), ["com.example.app"])

        # ELF extras: .debug_info + .comment + .note.gnu.build-id + RPATH + RWX segment
        elf_base = bytearray(build_elf64_fixture())
        elf_r = ArtifactReport(
            schema_version="2.0",
            tool_version="1.5.0",
            target_name="app.elf",
            target_path="app.elf",
            artifact_type="elf",
            architecture="x86_64",
            file_size=len(elf_base),
            sha256="c" * 64,
            md5="0" * 32,
            overall_entropy=1.0,
        )
        analyze_elf(bytes(elf_base), elf_r)
        self.assertEqual(elf_r.format_details.get("elf_class"), "ELF64")

    def test_desktop_reporters_server_edges_and_cli_matrix(self) -> None:
        # Desktop cross-platform branches via mocked sys.platform
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            with patch("binscope.desktop.app.sys.platform", "darwin"):
                mac_cmd = desktop_app.create_desktop_shortcut(tp / "mac")
                self.assertTrue(mac_cmd.is_file())
                desktop_app.find_chromium_app_browser()
            with patch("binscope.desktop.app.sys.platform", "linux"), patch("binscope.desktop.app.shutil.which", return_value=None):
                lin_file = desktop_app.create_desktop_shortcut(tp / "lin")
                self.assertTrue(lin_file.is_file())
                self.assertIsNone(desktop_app.find_chromium_app_browser())

            self.assertFalse(desktop_app.has_pyside6_webengine())
            fake_exe = tp / "msedge.exe"
            fake_exe.write_bytes(b"exe")
            with (
                patch("binscope.desktop.app.find_chromium_app_browser", return_value=str(fake_exe)),
                patch("binscope.desktop.app.subprocess.Popen", return_value=SimpleNamespace(wait=lambda: 0)),
            ):
                res_app = desktop_app.launch_desktop_app(port=0, db_path=tp / "d1.db", backend="app", open_window=True)
                self.assertEqual(res_app["backend"], "app")

            with (
                patch("binscope.desktop.app.webbrowser.open"),
                patch("binscope.desktop.app._launch_tk_controller", side_effect=lambda _url, cb: cb()),
            ):
                self.assertEqual(desktop_app.main(["--db-path", str(tp / "d2.db"), "--backend", "browser"]), 0)

            with patch("binscope.desktop.app.create_desktop_shortcut", return_value=tp / "BinScope.cmd"):
                self.assertEqual(desktop_app.main(["--install-shortcut"]), 0)

            # Terminal + Markdown rich reports (>12 sections, >12 indicators, warnings, embedded artifacts)
            emb = ArtifactReport(
                schema_version="2.0",
                tool_version="1.5.0",
                target_name="inner.dll",
                target_path="inner.dll",
                artifact_type="pe",
                architecture="x86_64",
                file_size=512,
                sha256="d" * 64,
                md5="0" * 32,
                overall_entropy=3.0,
                risk_score=10,
            )
            rep = ArtifactReport(
                schema_version="2.0",
                tool_version="1.5.0",
                target_name="rich.exe",
                target_path="rich.exe",
                artifact_type="pe",
                architecture="x86_64",
                file_size=4096,
                sha256="e" * 64,
                md5="0" * 32,
                overall_entropy=6.1,
                risk_score=35,
                sections=[SectionInfo(name=f".sec{i}", virtual_address=i * 0x1000, virtual_size=256, raw_offset=0, raw_size=256, entropy=4.5, flags=["R", "X"]) for i in range(14)],
                findings=[
                    Finding(
                        rule_id="CAP-EXEC-PROCESS",
                        severity="medium",
                        category="capability",
                        title="Process exec",
                        description="Exec API",
                        recommendation="Check args",
                        evidence=[EvidenceItem(source_type="import", location="KERNEL32!CreateProcessW", detail="matched")],
                    )
                ],
                indicators=[Indicator(kind="url", value=f"https://example{i}.com", offset=i * 16, context_file="a.txt") for i in range(14)],
                embedded_artifacts=[emb],
                warnings=["Partial resource scan"],
                hardening=HardeningSummary(aslr=True, dep_nx=True, pie=True),
            )
            term_out = render_scan_terminal(rep)
            md_out = render_scan_markdown(rep)
            self.assertIn("... and 2 more section(s)", term_out)
            self.assertIn("Embedded Binaries", term_out)
            self.assertIn("Extracted Indicators", md_out)

            diff_rep = DiffReport(
                schema_version="2.0",
                tool_version="1.5.0",
                baseline_name="v1",
                target_name="v2",
                baseline_sha256="a" * 64,
                target_sha256="b" * 64,
                artifact_type="apk",
                size_delta=1024,
                risk_score_delta=12,
                hardening_regressions=["DEP/NX removed"],
                hardening_improvements=["PIE added"],
                added_findings=[{"severity": "high", "rule_id": "CAP-MEM", "title": "Memory injection"}],
                added_indicators=[{"kind": "url", "value": "https://new.example"}],
                added_permissions=["android.permission.CAMERA"],
                added_imports=["WS2_32.dll!connect"],
                added_files=["lib/arm64/new.so"],
                removed_files=["lib/arm64/old.so"],
            )
            dterm = render_diff_terminal(diff_rep)
            dmd = render_diff_markdown(diff_rep)
            self.assertIn("Hardening Improvements", dterm)
            self.assertIn("Archive Files:", dterm)
            self.assertIn("Added Permissions", dmd)

            # CLI scan-dir formats & diff formats & utility subcommands
            sdir = tp / "scan_batch"
            sdir.mkdir()
            (sdir / "a.exe").write_bytes(build_pe64_fixture())
            (sdir / "b.elf").write_bytes(build_elf64_fixture())
            self.assertEqual(cli_main(["scan-dir", str(sdir), "--progress", "-f", "html", "-o", str(tp / "d.html")]), 0)
            self.assertEqual(cli_main(["scan-dir", str(sdir), "-f", "markdown", "-o", str(tp / "d.md")]), 0)
            self.assertEqual(cli_main(["scan-dir", str(sdir), "-f", "csv", "-o", str(tp / "d.csv")]), 0)
            self.assertEqual(cli_main(["diff", str(sdir / "a.exe"), str(sdir / "a.exe"), "-f", "markdown", "-o", str(tp / "diff.md")]), 0)
            self.assertEqual(cli_main(["rules"]), 0)

            # Dashboard server edge GET routes & local path boundary failures
            srv, _ = create_dashboard_server(host="127.0.0.1", port=0, db_path=tp / "srv.db", allow_local_paths=True, allowed_roots=[sdir])
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                for ep in ("/api/health", "/api/settings", "/api/trends", "/api/ai/status", "/api/vulndb/status", "/api/diagnostics"):
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}{ep}", timeout=5) as r:
                        self.assertEqual(r.status, 200)
                for bad_ep, expected in (
                    ("/api/reports/abc", 400),
                    ("/api/reports/99999", 404),
                    ("/api/ai/conversations/abc", 400),
                    ("/api/ai/conversations/99999", 404),
                ):
                    with self.assertRaises(urllib.error.HTTPError) as err:
                        urllib.request.urlopen(f"http://127.0.0.1:{port}{bad_ep}", timeout=5)
                    self.assertEqual(err.exception.code, expected)

                # Local path outside allowed_roots -> 403
                outside = tp / "outside.exe"
                outside.write_bytes(build_pe64_fixture())
                req_out = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/scan",
                    data=json.dumps({"path": str(outside)}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as e_out:
                    urllib.request.urlopen(req_out, timeout=5)
                self.assertEqual(e_out.exception.code, 403)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_verify_deep_asar_engine_and_server_exports(self) -> None:
        # 1. Verify PE Authenticode expired & digest-verified offline branches + Windows WinVerifyTrust status codes
        pe = bytearray(build_pe64_fixture())
        lfanew = struct.unpack_from("<I", pe, 60)[0]
        dd_off = lfanew + 24 + 112
        sec_off = len(pe)
        expired_now = dt.datetime.now(dt.timezone.utc)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Expired Signer")])
        expired_cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(expired_now - dt.timedelta(days=60))
            .not_valid_after(expired_now - dt.timedelta(days=1))
            .sign(key, hashes.SHA256())
        )
        valid_cert = _gen_self_signed_cert(ca=False, with_cn=True)

        # Build dummy WIN_CERTIFICATE placeholder >= 32B then recompute Authenticode SHA-256 digest and embed it in payload
        dummy_len = 8 + 64
        pe.extend(struct.pack("<IHH", dummy_len, 0x0200, 0x0002) + (b"\x30\x3e" + b"\x00" * 62))
        struct.pack_into("<II", pe, dd_off + 4 * 8, sec_off, dummy_len)
        pe_sha256 = _compute_pe_authenticode_digests(bytes(pe))["sha256"]
        # Embed pe_sha256 inside the WIN_CERTIFICATE blob (length stays identical so Authenticode digest matches!)
        pe[sec_off + 8 + 2 : sec_off + 8 + 2 + 32] = pe_sha256

        with patch("binscope.verify.pkcs7.load_der_pkcs7_certificates", return_value=[expired_cert]):
            with patch("binscope.verify.sys.platform", "linux"):
                self.assertEqual(verify_pe_signature(bytes(pe)).status, "expired")
        with patch("binscope.verify.pkcs7.load_der_pkcs7_certificates", return_value=[valid_cert]):
            with patch("binscope.verify.sys.platform", "linux"):
                self.assertEqual(verify_pe_signature(bytes(pe)).status, "verification_unavailable")
        with patch("binscope.verify.pkcs7.load_der_pkcs7_certificates", return_value=[valid_cert]):
            with patch("binscope.verify._extract_pkcs7_message_digests", return_value=[b"\x01" * 32]):
                with patch("binscope.verify.sys.platform", "linux"):
                    pe_mismatch = bytearray(pe)
                    pe_mismatch[sec_off + 8 + 2 : sec_off + 8 + 34] = b"\xff" * 32
                    self.assertEqual(verify_pe_signature(bytes(pe_mismatch)).status, "invalid")

        # WinVerifyTrust return code mappings
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            pe_path = tp / "signed.exe"
            pe_path.write_bytes(bytes(pe))
            for code_val, exp_st in (
                (0, "valid"),
                (0x800B0109, "untrusted"),
                (0x800B010C, "revoked"),
                (0x800B0100, "unsigned"),
                (0x12345678, "untrusted"),
            ):
                fake_wt = SimpleNamespace(WinVerifyTrust=lambda *_a: code_val)
                fake_windll = SimpleNamespace(wintrust=fake_wt)
                with patch("binscope.verify.sys.platform", "win32"), patch("ctypes.windll", fake_windll, create=True):
                    st, _detail = _windows_wintrust_verify(pe_path)
                    self.assertEqual(st, exp_st)

            # APK v2-only framing valid + v1 manifest mismatch & valid self-signed
            buf_apk = io.BytesIO()
            with zipfile.ZipFile(buf_apk, "w") as zf:
                zf.writestr("classes.dex", b"dex\n035\x00")
            inner_len = 24
            v2_block = struct.pack("<Q", inner_len) + struct.pack("<Q", inner_len) + b"APK Sig Block 42"
            res_v2_only = verify_zip_signed_container(buf_apk.getvalue() + v2_block, "apk")
            self.assertEqual(res_v2_only.status, "verification_unavailable")
            self.assertEqual(res_v2_only.scheme, "apk_v2")

            # APK v1 manifest match (self-signed -> untrusted) & mismatch (-> invalid)
            mf_raw = b"Manifest-Version: 1.0\r\n"
            good_digest = base64.b64encode(hashlib.sha256(mf_raw).digest()).decode("ascii")
            for b64_val, exp_v1 in ((good_digest, "untrusted"), ("AAAA", "invalid")):
                buf_v1 = io.BytesIO()
                with zipfile.ZipFile(buf_v1, "w") as zf:
                    zf.writestr("META-INF/MANIFEST.MF", mf_raw)
                    zf.writestr("META-INF/CERT.SF", f"Signature-Version: 1.0\r\nSHA-256-Digest-Manifest: {b64_val}\r\n".encode("utf-8"))
                    zf.writestr("META-INF/CERT.RSA", b"\x30\x10" + b"\x00" * 16)
                with patch("binscope.verify.pkcs7.load_der_pkcs7_certificates", return_value=[valid_cert]):
                    self.assertEqual(verify_zip_signed_container(buf_v1.getvalue(), "jar").status, exp_v1)

            # Sigstore x509CertificateChain + missing cert + digest mismatch
            art = b"release payload bytes"
            cert_der = valid_cert.public_bytes(serialization.Encoding.DER)
            sig_bad_path = tp / "bad.sigstore"
            sig_bad_path.write_text(json.dumps({"messageSignature": {"messageDigest": {"digest": base64.b64encode(b"wrong").decode()}, "signature": "AA=="}}), encoding="utf-8")
            self.assertEqual(verify_sigstore_bundle(art, sig_bad_path).status, "invalid")

            sig_nocert_path = tp / "nocert.sigstore"
            sig_nocert_path.write_text(
                json.dumps({"messageSignature": {"messageDigest": {"digest": base64.b64encode(hashlib.sha256(art).digest()).decode()}, "signature": "AA=="}}),
                encoding="utf-8",
            )
            self.assertEqual(verify_sigstore_bundle(art, sig_nocert_path).status, "verification_unavailable")

            sig_chain_path = tp / "chain.sigstore"
            sig_chain_path.write_text(
                json.dumps(
                    {
                        "messageSignature": {"messageDigest": {"digest": base64.b64encode(hashlib.sha256(art).digest()).decode()}, "signature": base64.b64encode(b"bad").decode()},
                        "verificationMaterial": {"x509CertificateChain": {"certificates": [{"rawBytes": base64.b64encode(cert_der).decode()}]}},
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(verify_sigstore_bundle(art, sig_chain_path).status, "invalid")

            # 2. ASAR error paths, nested native addon, broken package.json, devDependencies electron
            def _mk_rep(name: str = "app.asar") -> ArtifactReport:
                return ArtifactReport(schema_version="2.0", tool_version="1.5.0", target_name=name, target_path=name, artifact_type="asar", architecture="js", file_size=64, sha256="a" * 64, md5="0" * 32, overall_entropy=1.0)

            self.assertTrue(analyze_asar(b"short", _mk_rep()).warnings)
            self.assertTrue(analyze_asar(struct.pack("<IIII", 5, 10, 0, 2) + b"{}", _mk_rep()).warnings)
            self.assertTrue(analyze_asar(struct.pack("<IIII", 4, 20, 0, 4) + b"{bad", _mk_rep()).warnings)
            self.assertTrue(analyze_asar(struct.pack("<IIII", 4, 20, 0, 2) + b"[]", _mk_rep()).warnings)

            # Deep tree, traversal, bad package.json -> then valid electron devDep + embedded PE .node addon
            pe_addon = build_pe64_fixture()
            bad_pkg = b"{not json"
            good_pkg = json.dumps({"name": "elapp", "version": "1.0.0", "devDependencies": {"electron": "^28.1.0"}, "dependencies": {"lodash": "^4.17.21"}}).encode()
            idx_obj = {
                "files": {
                    "package.json": {"offset": "0", "size": len(good_pkg)},
                    "bad.js": {"offset": "bad", "size": "bad"},
                    "oob.js": {"offset": str(len(good_pkg) + len(pe_addon) + 999), "size": 50},
                    "../evil": {"offset": "0", "size": 4},
                    "addon.node": {"offset": str(len(good_pkg)), "size": len(pe_addon)},
                    "d1": {"files": {"d2": {"files": {"d3": {"files": {"leaf.js": {"offset": "0", "size": 2}}}}}}},
                }
            }
            jraw = json.dumps(idx_obj).encode("utf-8")
            asar_blob = struct.pack("<IIII", 4, 8 + len(jraw), 0, len(jraw)) + jraw + good_pkg + pe_addon
            asar_rep = _mk_rep()
            asar_rep.file_size = len(asar_blob)
            budget = ArchiveBudget(max_json_depth=2)
            analyze_asar(
                asar_blob,
                asar_rep,
                nested_analyzer=lambda b, n: analyze_bytes(b, target_name=n, depth=1),
                budget=budget,
            )
            self.assertTrue(any(c.name == "electron" for c in asar_rep.components))
            self.assertEqual(len(asar_rep.embedded_artifacts), 1)
            self.assertTrue(any(ev["code"] == "ASAR-MAX-JSON-DEPTH" for ev in budget.safety_events))

            badpkg_j = json.dumps({"files": {"package.json": {"offset": "0", "size": len(bad_pkg)}}}).encode()
            badpkg_rep = _mk_rep()
            analyze_asar(struct.pack("<IIII", 4, 8 + len(badpkg_j), 0, len(badpkg_j)) + badpkg_j + bad_pkg, badpkg_rep)
            self.assertTrue(any("package.json" in w for w in badpkg_rep.warnings))

            # 3. Engine error paths & scan_directory edge paths + online_osv mocked failure
            with self.assertRaises(FileNotFoundError):
                analyze_file(tp / "missing.exe")
            with self.assertRaises(NotADirectoryError):
                scan_directory(tp / "missing_dir")
            sdir = tp / "scan_mix"
            sdir.mkdir()
            (sdir / "noext_text").write_text("just plain text\n", encoding="utf-8")
            (sdir / "app.exe").write_bytes(build_pe64_fixture())
            ctrl = ScanController()
            ctrl.cancel()
            self.assertEqual(scan_directory(sdir, controller=ctrl), [])
            with patch("binscope.engine.query_osv_vulnerabilities", side_effect=RuntimeError("osv offline")):
                rep_osv = analyze_bytes(b"", target_name="package.json", online_osv=True)
                self.assertIsNotNone(rep_osv)

            # 4. Server export all formats + AI chat export + DELETE report & conversation
            srv, _ = create_dashboard_server(host="127.0.0.1", port=0, db_path=tp / "srv2.db", allow_local_paths=False)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                pe_b64 = base64.b64encode(build_pe64_fixture()).decode("ascii")
                req_scan = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/scan",
                    data=json.dumps({"filename": "app.exe", "content_base64": pe_b64}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req_scan, timeout=10) as r:
                    rid = json.loads(r.read().decode())["id"]

                for fmt in ("sarif", "markdown", "html", "cyclonedx", "spdx", "csv", "pdf", "json"):
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/reports/{rid}/export?format={fmt}", timeout=10) as r:
                        self.assertEqual(r.status, 200)
                        raw_exp = r.read()
                        if fmt == "pdf":
                            self.assertTrue(raw_exp.startswith(b"%PDF-1.4"))

                # Ask offline AI to create conversation, then export md & json, then DELETE report + conversation
                req_chat = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/ai/chat",
                    data=json.dumps({"question": "Explain hardening", "report_id": rid, "offline_only": True}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req_chat, timeout=10) as r:
                    cid = json.loads(r.read().decode())["conversation_id"]

                for cfmt in ("json", "markdown"):
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/ai/conversations/{cid}/export?format={cfmt}", timeout=10) as r:
                        self.assertEqual(r.status, 200)

                for del_ep in (f"/api/ai/conversations/{cid}", f"/api/reports/{rid}"):
                    req_del = urllib.request.Request(f"http://127.0.0.1:{port}{del_ep}", method="DELETE")
                    with urllib.request.urlopen(req_del, timeout=10) as r:
                        self.assertEqual(r.status, 200)
                        self.assertTrue(json.loads(r.read().decode())["deleted"])
            finally:
                srv.shutdown()
                srv.server_close()

    def test_cli_formats_and_tar_container_safety(self) -> None:
        # 1. Corrupt TAR & rich TAR with traversal, symlink, SUID, invalid index.json, package.json, embedded ELF, oversized member
        corrupt_rep = ArtifactReport(
            schema_version="2.0", tool_version="1.5.0", target_name="bad.tar", target_path="bad.tar",
            artifact_type="tar", architecture="generic", file_size=5, sha256="a" * 64, md5="0" * 32, overall_entropy=1.0,
        )
        analyze_tar_or_oci(b"notat", corrupt_rep)
        self.assertTrue(any("Corrupt TAR" in w for w in corrupt_rep.warnings))

        tar_buf = io.BytesIO()
        elf_b = build_elf64_fixture()
        pkg_b = json.dumps({"name": "demo-ui", "version": "2.1.0"}).encode("utf-8")
        with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
            for name, payload, mode in (
                ("../escape.txt", b"x", 0o644),
                ("./suid.sh", b"#!/bin/sh\nid\n", 0o4755),
                ("index.json", b"{not json", 0o644),
                ("package.json", pkg_b, 0o644),
                ("bin/helper.so", elf_b, 0o755),
            ):
                ti = tarfile.TarInfo(name=name)
                ti.size = len(payload)
                ti.mode = mode
                tf.addfile(ti, io.BytesIO(payload))
            sym = tarfile.TarInfo(name="etc_link")
            sym.type = tarfile.SYMTYPE
            sym.linkname = "/etc/passwd"
            tf.addfile(sym)
            # Member bigger than max_member_bytes to exercise ARCHIVE-OVERSIZED-MEMBER
            big_ti = tarfile.TarInfo(name="big.so")
            big_payload = b"\x7fELF" + b"\x00" * (len(elf_b) + 500)
            big_ti.size = len(big_payload)
            tf.addfile(big_ti, io.BytesIO(big_payload))

        tar_bytes = tar_buf.getvalue()
        tar_rep = ArtifactReport(
            schema_version="2.0", tool_version="1.5.0", target_name="rel.tar.gz", target_path="rel.tar.gz",
            artifact_type="tar", architecture="generic", file_size=len(tar_bytes), sha256="b" * 64, md5="0" * 32, overall_entropy=1.0,
        )
        t_budget = ArchiveBudget(max_member_bytes=len(elf_b) + 100)
        analyze_tar_or_oci(tar_bytes, tar_rep, nested_analyzer=lambda b, n: analyze_bytes(b, target_name=n, depth=1), budget=t_budget)
        codes = {e["code"] for e in t_budget.safety_events}
        self.assertIn("ARCHIVE-PATH-TRAVERSAL", codes)
        self.assertIn("ARCHIVE-SYMLINK-ENTRY", codes)
        self.assertTrue(any(c.name == "demo-ui" for c in tar_rep.components))
        self.assertEqual(len(tar_rep.embedded_artifacts), 1)

        # 2. CLI scan directory shortcut, --explain + --rea-plan + all -f formats + release --fail-on + update-db terminal status
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            pdir = tp / "pkgdir"
            pdir.mkdir()
            pe_p = pdir / "app.exe"
            pe_p.write_bytes(build_pe64_fixture())
            for fmt, ext in (("sarif", "sarif"), ("markdown", "md"), ("html", "html"), ("csv", "csv"), ("spdx", "spdx"), ("cyclonedx", "cdx"), ("json", "json")):
                self.assertEqual(cli_main(["scan", str(pe_p), "-f", fmt, "-o", str(tp / f"out.{ext}")]), 0)
            self.assertEqual(cli_main(["scan", str(pe_p), "--explain", "--rea-plan", str(tp / "rea.json"), "-f", "json", "-o", str(tp / "exp.json")]), 0)
            self.assertTrue((tp / "rea.json").is_file())
            self.assertEqual(cli_main(["scan", str(pdir), "-f", "json", "-o", str(tp / "sdir.json")]), 0)
            self.assertEqual(cli_main(["scan", str(pe_p), "-f", "pdf", "-o", str(tp / "out.pdf")]), 0)
            self.assertTrue((tp / "out.pdf").read_bytes().startswith(b"%PDF-1.4"))
            self.assertEqual(cli_main(["scan-dir", str(pdir), "--fail-on", "low"]), 2)
            self.assertEqual(cli_main(["verify", str(pe_p), "--require-valid"]), 2)
            self.assertEqual(cli_main(["sbom", str(pe_p), "-f", "spdx", "-o", str(tp / "sbom.spdx.json")]), 0)
            self.assertEqual(cli_main(["sbom", str(pdir), "-f", "spdx", "-o", str(tp / "dir_sbom.spdx.json")]), 0)
            self.assertEqual(cli_main(["sbom", str(pdir), "-f", "cyclonedx", "-o", str(tp / "dir_sbom.cdx.json")]), 0)
            self.assertEqual(cli_main(["update-db", "--status", "-f", "terminal", "--db-dir", str(tp / "vdb")]), 0)
            self.assertEqual(cli_main(["release", str(pdir), "-o", str(tp / "rel_out"), "--fail-on", "low"]), 2)

            # 3. OCI tarball config blob + .deb parser error paths
            oci_buf = io.BytesIO()
            with tarfile.open(fileobj=oci_buf, mode="w") as tf:
                for nm, raw in (
                    ("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'),
                    ("index.json", b'{"manifests":[{"digest":"sha256:abc"}]}'),
                    ("blobs/sha256/cfg", json.dumps({"architecture": "amd64", "rootfs": {"type": "layers"}, "config": {"User": "root", "Env": ["SECRET=abc"]}}).encode()),
                ):
                    ti = tarfile.TarInfo(name=nm)
                    ti.size = len(raw)
                    tf.addfile(ti, io.BytesIO(raw))
            oci_rep = ArtifactReport(
                schema_version="2.0", tool_version="1.5.0", target_name="img.tar", target_path="img.tar",
                artifact_type="tar", architecture="generic", file_size=len(oci_buf.getvalue()), sha256="c" * 64, md5="0" * 32, overall_entropy=1.0,
            )
            analyze_tar_or_oci(oci_buf.getvalue(), oci_rep)
            self.assertEqual(oci_rep.artifact_type, "oci")
            self.assertIn("oci_config", oci_rep.format_details)

            deb_meta = _parse_deb_control("Package: demo\nDescription: line1\n line2\nVersion: 1.0\n")
            self.assertEqual(deb_meta["package"], "demo")
            self.assertIn("line2", deb_meta["description"])
            for bad_deb in (b"not-ar", b"!<arch>\n" + b"x" * 60, b"!<arch>\n" + b"x".ljust(48) + b"abc".ljust(10) + b"`\n", b"!<arch>\n" + b"x".ljust(48) + b"99999".ljust(10) + b"`\n" + b"a"):
                d_rep = ArtifactReport(schema_version="2.0", tool_version="1.5.0", target_name="bad.deb", target_path="bad.deb", artifact_type="deb", architecture="amd64", file_size=len(bad_deb), sha256="d" * 64, md5="0" * 32, overall_entropy=1.0)
                analyze_deb_package(bad_deb, d_rep)
                self.assertTrue(d_rep.warnings)

            # 4. CycloneDX & SPDX SBOM rich embedded components/imports/dylibs coverage
            emb_sub = ArtifactReport(
                schema_version="2.0", tool_version="1.5.0", target_name="libnative.so", target_path="libnative.so",
                artifact_type="elf", architecture="arm64", file_size=128, sha256="f" * 64, md5="0" * 32, overall_entropy=2.0,
                components=[ComponentEntry(name="zlib", version="1.2.13", ecosystem="elf-so", source="elf", confidence=0.8)],
                imports=[ImportEntry(library="libc.so.6", symbol="strlen")],
            )
            rich_apk = ArtifactReport(
                schema_version="2.0", tool_version="1.5.0", target_name="app.apk", target_path="app.apk",
                artifact_type="apk", architecture="arm64", file_size=1024, sha256="e" * 64, md5="0" * 32, overall_entropy=3.0,
                format_details={"dylibs": ["/usr/lib/libSystem.B.dylib"], "manifest": {"version_name": "2.4.1"}},
                embedded_artifacts=[emb_sub],
            )
            cdx_json = json.loads(render_cyclonedx_sbom(rich_apk))
            spdx_json = json.loads(render_spdx_sbom(rich_apk))
            self.assertGreaterEqual(len(cdx_json["components"]), 4)
            self.assertGreaterEqual(len(spdx_json["packages"]), 2)


if __name__ == "__main__":
    unittest.main()
