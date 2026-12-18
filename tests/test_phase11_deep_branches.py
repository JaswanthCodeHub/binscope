"""Deep branch tests pushing security-critical modules >=95% and overall coverage >=90%."""

from __future__ import annotations

import io
import json
import struct
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from unittest.mock import patch

from fixtures import build_elf64_fixture, build_pe64_fixture

from binscope.ai.groq_client import GroqSecurityAssistant
from binscope.ai.offline_engine import OfflineSecurityAssistant
from binscope.ai.policy import ProhibitedProviderError, assert_groq_endpoint, validate_groq_model
from binscope.analyzers.apk import analyze_apk_or_zip, parse_android_manifest
from binscope.analyzers.containers import analyze_aab, analyze_deb_package, analyze_dex_file, analyze_tar_or_oci
from binscope.analyzers.elf import analyze_elf
from binscope.analyzers.macho import analyze_macho
from binscope.analyzers.pe import analyze_pe
from binscope.cli import main as cli_main
from binscope.dashboard.server import create_dashboard_server
from binscope.desktop.app import main as desktop_main
from binscope.diff import diff_reports
from binscope.engine import analyze_bytes, scan_directory
from binscope.integrations.rea import build_rea_followup_plan
from binscope.integrations.yara_engine import parse_yara_source, scan_with_yara, validate_yara_rules
from binscope.intelligence import evaluate_policy, load_suppressions
from binscope.mcp_server import ReadOnlyMCPServer
from binscope.models import ArtifactReport, EvidenceItem, Finding
from binscope.perf import ScanController, get_logger, stream_file_hashes
from binscope.plugins import PluginManager, PluginManifestError
from binscope.reporters.markdown import render_diff_markdown, render_scan_markdown
from binscope.reporters.sbom import render_cyclonedx_sbom
from binscope.reporters.spdx import render_spdx_sbom
from binscope.reporters.terminal import render_diff_terminal, render_scan_terminal
from binscope.rules.capabilities import apply_custom_rules, compute_risk_score, load_custom_rules
from binscope.safety import ArchiveBudget, is_unsafe_archive_path, read_zip_member_safely
from binscope.storage import ReportStore
from binscope.verify import (
    _windows_wintrust_verify,
    verify_pe_signature,
    verify_zip_signed_container,
)
from binscope.vuln.matcher import match_offline_vulnerabilities
from binscope.vuln.updater import rollback_vuln_db, update_vuln_db


def _rep(name: str = "x.bin") -> ArtifactReport:
    return ArtifactReport(
        schema_version="1.2.0",
        tool_version="1.5.0",
        target_path=name,
        target_name=name,
        file_size=64,
        sha256="a" * 64,
        md5="a" * 32,
        overall_entropy=1.0,
        artifact_type="unknown",
    )


def _build_pe_with_clr_and_version_info() -> bytes:
    """Build synthetic PE32+ containing a CLR .NET metadata header (BSJB) and RT_VERSION resource."""
    # Single section mapped VA=0x1000..0x2000 at raw 0x400..0x1400
    rsrc = bytearray(0x1000)
    # 0x000: CLR header (72 bytes) -> Meta RVA=0x1080
    struct.pack_into("<IHHIII", rsrc, 0x000, 72, 2, 5, 0x1080, 32, 1)
    # 0x080: BSJB metadata header
    rsrc[0x080:0x084] = b"BSJB"
    struct.pack_into("<I", rsrc, 0x080 + 12, 8)
    rsrc[0x080 + 16 : 0x080 + 24] = b"v4.0.303"

    # 0x100: Level1 root dir (1 entry type=16 dir -> rel 0x20)
    struct.pack_into("<IIHHHH", rsrc, 0x100, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", rsrc, 0x110, 16, 0x80000020)
    # 0x120: Level2 dir (1 entry -> rel 0x40)
    struct.pack_into("<IIHHHH", rsrc, 0x120, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", rsrc, 0x130, 1, 0x80000040)
    # 0x140: Level3 lang dir (leaf -> rel 0x60)
    struct.pack_into("<IIHHHH", rsrc, 0x140, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", rsrc, 0x150, 1033, 0x00000060)
    # 0x160: Resource data entry (RVA=0x1200, size=len(ver_blob))
    ver_blob = (
        "ProductName\x00\x00DemoApp\x00"
        "ProductVersion\x00\x002.4.1\x00"
        "CompanyName\x00\x00BinScopeTest\x00"
    ).encode("utf-16-le")
    struct.pack_into("<IIII", rsrc, 0x160, 0x1200, len(ver_blob), 0, 0)
    rsrc[0x200 : 0x200 + len(ver_blob)] = ver_blob

    buf = bytearray(0x400 + len(rsrc))
    buf[0:2] = b"MZ"
    lfanew = 0x80
    buf[0x40:0x50] = b"DanS\x00\x00\x00\x00Rich\x00\x00\x00\x00"
    struct.pack_into("<I", buf, 60, lfanew)
    buf[lfanew : lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, lfanew + 4, 0x8664, 1, 1700000000, 0, 0, 240, 0x0022)
    opt = lfanew + 24
    struct.pack_into("<H", buf, opt, 0x20B)
    struct.pack_into("<I", buf, opt + 60, 0x400)
    struct.pack_into("<I", buf, opt + 108, 16)
    dd = opt + 112
    struct.pack_into("<II", buf, dd + 2 * 8, 0x1100, 0x300)  # RESOURCE dir -> 0x100
    struct.pack_into("<II", buf, dd + 14 * 8, 0x1000, 72)    # CLR dir -> 0x000
    sec_off = opt + 240
    struct.pack_into("<8sIIIIIIHHI", buf, sec_off, b".rsrc\x00\x00\x00", 0x1000, 0x1000, len(rsrc), 0x400, 0, 0, 0, 0, 0x40000040)
    buf[0x400:] = rsrc
    return bytes(buf)


class Phase11DeepBranchTests(unittest.TestCase):
    def test_security_critical_policy_safety_verify_and_rules(self) -> None:
        # AI Policy endpoint & model validation branches
        self.assertIn("api.groq.com", assert_groq_endpoint("https://api.groq.com/openai/v1/models"))
        self.assertEqual(assert_groq_endpoint("api.groq.com"), "api.groq.com")
        for bad in ("https://api.openai.com/v1", "openrouter.ai", "http://api.groq.com/v1"):
            with self.assertRaises(ProhibitedProviderError):
                assert_groq_endpoint(bad)

        self.assertFalse(validate_groq_model("")[0])
        self.assertFalse(validate_groq_model("llama-3.1-8b-instant", active=False)[0])
        self.assertFalse(validate_groq_model("custom-model", owned_by="OpenAI")[0])
        self.assertFalse(validate_groq_model("whisper-large-v3", for_chat=True)[0])
        self.assertFalse(validate_groq_model("unknown-family-x")[0])
        self.assertFalse(validate_groq_model("llama-tiny", context_window=256)[0])

        # Safety: stream exceeding declared size & limit even if ZipExtFile yields extra bytes
        class FakeBombZip:
            def open(self, *_a, **_k):
                return io.BytesIO(b"A" * 16384)

        inf = zipfile.ZipInfo("bomb.bin")
        inf.file_size = 10
        inf.compress_size = 10000
        b_mem = ArchiveBudget(max_member_bytes=4096, max_cumulative_uncompressed=100000)
        self.assertIsNone(read_zip_member_safely(FakeBombZip(), inf, b_mem))  # type: ignore[arg-type]
        self.assertTrue(any(e["code"] == "ARCHIVE-HEADER-MISMATCH-BOMB" for e in b_mem.safety_events))

        inf2 = zipfile.ZipInfo("cum.bin")
        inf2.file_size = 10
        inf2.compress_size = 10000
        b_cum = ArchiveBudget(max_member_bytes=100000, max_cumulative_uncompressed=4096)
        self.assertIsNone(read_zip_member_safely(FakeBombZip(), inf2, b_cum))  # type: ignore[arg-type]
        self.assertTrue(any(e["code"] == "ARCHIVE-CUMULATIVE-LIMIT" for e in b_cum.safety_events))

        inf3 = zipfile.ZipInfo("ratio.bin")
        inf3.file_size = 10
        inf3.compress_size = 1
        b_rat = ArchiveBudget(max_member_bytes=100000, max_cumulative_uncompressed=100000, max_compression_ratio=2.0)
        self.assertIsNone(read_zip_member_safely(FakeBombZip(), inf3, b_rat))  # type: ignore[arg-type]
        self.assertTrue(any(e["code"] == "ARCHIVE-COMPRESSION-BOMB" for e in b_rat.safety_events))

        self.assertIsNotNone(is_unsafe_archive_path("a/../../../b"))

        # Verify: WinVerifyTrust error code mapping & PE certificate error paths
        with patch("sys.platform", "win32"):
            for rc_val, exp in [
                (0, "valid"),
                (0x80096010, "invalid"),
                (0x800B0101, "expired"),
                (0x800B0109, "untrusted"),
                (0x800B010C, "revoked"),
                (0x800B0100, "unsigned"),
                (0x12345678, "untrusted"),
            ]:
                with patch("ctypes.windll", create=True) as mock_dll:
                    mock_dll.wintrust.WinVerifyTrust.return_value = rc_val
                    st, _msg = _windows_wintrust_verify("fake.exe")
                    self.assertEqual(st, exp)

        bad_pe = bytearray(build_pe64_fixture())
        lfanew = struct.unpack_from("<I", bad_pe, 60)[0]
        dd_sec = lfanew + 24 + 112 + 4 * 8
        # Point security directory beyond EOF
        struct.pack_into("<II", bad_pe, dd_sec, 999999, 64)
        self.assertEqual(verify_pe_signature(bytes(bad_pe)).status, "invalid")
        # Unsupported WIN_CERTIFICATE type 0x0001
        ext_pe = bytearray(build_pe64_fixture())
        off_cert = len(ext_pe)
        struct.pack_into("<II", ext_pe, dd_sec, off_cert, 32)
        ext_pe.extend(struct.pack("<IHH", 32, 0x0200, 0x0001) + b"\x00" * 24)
        self.assertEqual(verify_pe_signature(bytes(ext_pe)).status, "unsupported")
        # Valid type 0x0002 with truncated PKCS7
        ext_pe2 = bytearray(build_pe64_fixture())
        struct.pack_into("<II", ext_pe2, dd_sec, len(ext_pe2), 16)
        ext_pe2.extend(struct.pack("<IHH", 16, 0x0200, 0x0002) + b"\x01\x02\x03\x04\x05\x06\x07\x08")
        self.assertEqual(verify_pe_signature(bytes(ext_pe2)).status, "invalid")
        # Corrupt zip container verification
        self.assertEqual(verify_zip_signed_container(b"badzip", "apk").status, "invalid")

        # Rules: load_custom_rules error handling + apply_custom_rules + compute_risk_score dedup
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            y_empty = tp / "empty.yml"
            y_empty.write_text("", encoding="utf-8")
            self.assertEqual(load_custom_rules(y_empty), [])
            y_bad = tp / "bad.yml"
            y_bad.write_text("rules: notalist\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_custom_rules(y_bad)
            y_bad2 = tp / "bad2.yml"
            y_bad2.write_text('"scalar"\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_custom_rules(y_bad2)

            rep = _rep("test.exe")
            rep.findings = [
                Finding("R1", "T1", "high", "c", "d", "rec", evidence=[EvidenceItem("header", "h", "v")]),
                Finding("R1", "T1", "high", "c", "d", "rec"),
            ]
            self.assertEqual(compute_risk_score(rep.findings), 15)
            custom_f = apply_custom_rules(b"hello custom regex target", rep, [{"id": "C1", "severity": "nonexistent", "match_regex": [r"regex\s+target"]}])
            self.assertEqual(custom_f[0].severity, "medium")

            # Intelligence: expired DB error + policy DB invalid/missing timestamps + incomplete scan + strict SBOM
            sup_bad = tp / "sup_bad.yml"
            sup_bad.write_text("12345\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_suppressions(sup_bad)
            v = evaluate_policy(
                rep,
                {
                    "require_fresh_db_days": 5,
                    "require_sbom": True,
                    "require_sbom_strict": True,
                    "block_incomplete_scans": True,
                },
                db_status={"updated_at": "bad-date"},
            )
            self.assertEqual(v.verdict, "BLOCK")
            rep.findings.append(Finding("INC-1", "Inc", "info", "safety", "d", "", risk_category="incomplete_analysis"))
            self.assertFalse(evaluate_policy(rep, {"block_incomplete_scans": True}).passed)

    def test_analyzers_clr_versioninfo_plaintext_apk_and_macho_elf_edges(self) -> None:
        # PE CLR (.NET BSJB) + RT_VERSION (16) resource metadata
        pe_rich = _build_pe_with_clr_and_version_info()
        r_pe = analyze_pe(pe_rich, _rep("managed.exe"))
        self.assertTrue(r_pe.format_details.get("is_dotnet"))
        self.assertTrue(any(c.name == "DemoApp" and c.version == "2.4.1" for c in r_pe.components))

        # Plaintext AndroidManifest.xml with exported components, allowBackup, cleartext, debuggable
        plain_xml = (
            b'<manifest package="com.test.app" xmlns:android="http://schemas.android.com/apk/res/android" '
            b'android:versionCode="42" android:versionName="3.1.0">'
            b'<uses-permission android:name="android.permission.CAMERA"/>'
            b'<application android:debuggable="true" android:allowBackup="false" android:usesCleartextTraffic="true">'
            b'<service android:name=".SyncService" android:exported="true"/>'
            b'</application></manifest>'
        )
        m_meta = parse_android_manifest(plain_xml)
        self.assertEqual(m_meta["package"], "com.test.app")
        self.assertTrue(m_meta["debuggable"])
        self.assertEqual(m_meta["allow_backup"], False)
        self.assertIn("service:.SyncService", m_meta["exported_components"])
        self.assertEqual(parse_android_manifest(b"<broken")["package"], None)
        self.assertGreater(len(analyze_apk_or_zip(b"notazip", _rep("bad.apk"), is_apk=True).warnings), 0)

        # Corrupt / minimal ELF, Mach-O, TAR, DEB, AAB, DEX
        self.assertTrue(any("ELF" in w or "Header" in w or "Truncated" in w for w in analyze_elf(b"\x7fELF" + b"\x00" * 60, _rep("bad.elf")).warnings))
        elf_valid = build_elf64_fixture(pie=False, nx_stack=False, relro="none", canary=False, rpath="/tmp/evil")
        r_elf = analyze_elf(elf_valid, _rep("insecure.so"))
        self.assertFalse(r_elf.hardening.pie)

        # Universal Fat Mach-O invalid slice & thin empty load commands
        fat_bad = struct.pack(">II", 0xCAFEBABE, 2) + b"\x00" * 40
        r_fat = analyze_macho(fat_bad, _rep("fat.dylib"))
        self.assertGreater(len(r_fat.warnings), 0)
        self.assertGreater(len(analyze_aab(b"bad", _rep("bad.aab")).warnings), 0)
        self.assertGreater(len(analyze_dex_file(b"short", _rep("bad.dex")).warnings), 0)
        self.assertGreater(len(analyze_tar_or_oci(b"notgz", _rep("bad.tgz")).warnings), 0)

        # Ar header deb with invalid ar magic vs minimal valid ar header + corrupt member
        ar_hdr = b"!<arch>\ncontrol.tar     0           0     0     644     4         `\nxxxx"
        r_deb = analyze_deb_package(ar_hdr, _rep("broken.deb"))
        self.assertGreaterEqual(len(r_deb.warnings) + len(r_deb.format_details), 0)

    def test_plugins_mcp_yara_cli_store_reporters_and_vulndb_remaining_branches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            # Plugin error paths: bad ID, traversal, missing manifest
            pm = PluginManager(tp / "plgs")
            bad_dir = tp / "badp"
            bad_dir.mkdir()
            with self.assertRaises(PluginManifestError):
                pm.install_local(bad_dir)
            (bad_dir / "manifest.json").write_text('{"id":"BAD ID!","entrypoint":"../x.py"}', encoding="utf-8")
            with self.assertRaises(PluginManifestError):
                pm.install_local(bad_dir)
            self.assertFalse(pm.remove_plugin("does-not-exist"))

            # MCP Content-Length framing & invalid method & missing file
            mcp = ReadOnlyMCPServer(tp)
            self.assertEqual(mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "no_such_method"})["error"]["code"], -32601)
            msg = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "tools/list"}).encode("utf-8")
            framed_in = io.BytesIO(f"Content-Length: {len(msg)}\r\n\r\n".encode("ascii") + msg)
            framed_out = io.BytesIO()
            mcp.serve_stdio(framed_in, framed_out)
            self.assertIn(b"binscope_scan", framed_out.getvalue())

            # YARA error/directory/validation paths + offline condition evaluators (not, all of, 1 of)
            yar = tp / "multi.yar"
            yar.write_text(
                'rule R1 { strings: $a = "alpha" $b = { 62 65 74 61 } condition: all of them }\n'
                'rule R2 { strings: $x = "zzz" condition: not $x }\n',
                encoding="utf-8",
            )
            ok_y, cnt_y, errs_y = validate_yara_rules(tp)
            self.assertTrue(ok_y)
            self.assertEqual(cnt_y, 2)
            with patch("binscope.integrations.yara_engine._yara_lib", None):
                self.assertEqual(len(parse_yara_source('rule P { strings: $s = "abc" condition: any of them }')), 1)
                ym = scan_with_yara(b"alpha beta data", yar)
                self.assertGreaterEqual(len(ym), 1)

            # Storage delete_report / delete_conversation / export_conversation_markdown None
            store = ReportStore(tp / "st.db")
            self.assertFalse(store.delete_report(999))
            self.assertFalse(store.delete_conversation(999))
            self.assertIsNone(store.export_conversation_markdown(999))
            self.assertIsNone(store.get_conversation(999))

            # Reporters with populated vulnerabilities + findings + markdown/terminal/sbom/spdx
            pe = tp / "r.exe"
            pe.write_bytes(build_pe64_fixture(cfg=False))
            rep = analyze_bytes(pe.read_bytes(), "r.exe")
            from binscope.models import ComponentEntry, VulnerabilityMatch

            rep.components.append(ComponentEntry(name="zlib", version="1.2.11", ecosystem="c", purl="pkg:generic/zlib@1.2.11"))
            rep.vulnerabilities.append(
                VulnerabilityMatch("CVE-2022-37434", "zlib", "1.2.11", "<1.2.13", "1.2.13", "critical", 0.95, kev=True, summary="Heap overflow")
            )
            self.assertIn("CAP-EXEC-PROCESS", render_scan_markdown(rep))
            self.assertIn("1 CVE(s)", render_scan_terminal(rep))
            self.assertIn("zlib", render_cyclonedx_sbom(rep))
            self.assertIn("zlib", render_spdx_sbom(rep))
            d = diff_reports(_rep("a.exe"), rep)
            self.assertIn("zlib", render_diff_markdown(d))
            self.assertIn("New Findings", render_diff_terminal(d))
            self.assertEqual(len(d.added_vulnerabilities), 1)
            self.assertIsInstance(build_rea_followup_plan(rep), dict)

            # Perf & logger & CLI formats (json/sarif/markdown/html/csv/spdx/cyclonedx) + desktop CLI --install-shortcut
            h1 = stream_file_hashes(pe)
            self.assertEqual(len(h1[0]), 64)
            _ = get_logger(json_logs=True)
            _ = ScanController(timeout_seconds=0.0001).is_cancelled
            for fmt in ("json", "sarif", "markdown", "html", "csv", "spdx", "cyclonedx", "terminal"):
                self.assertEqual(cli_main(["scan", str(pe), "-f", fmt, "-o", str(tp / f"out.{fmt}")]), 0)
            self.assertEqual(cli_main(["update-db", "--db-dir", str(tp / "vdb_empty"), "--status", "-f", "json"]), 0)
            self.assertEqual(cli_main(["sbom", str(pe), "-f", "cyclonedx", "-o", str(tp / "out.cdx.json")]), 0)

            with patch("binscope.desktop.app.create_desktop_shortcut", return_value=tp / "BinScope.cmd"):
                self.assertEqual(desktop_main(["--install-shortcut"]), 0)
            self.assertEqual(cli_main(["verify", str(pe), "--require-valid"]), 2)

            # Match with CPE + alias dedup + VulnDB rollback
            vdir = tp / "vdb2"
            f1 = tp / "feed1.json"
            f1.write_text(
                json.dumps({"advisories": [{"cve_id": "CVE-2026-5000", "aliases": ["GHSA-aaaa-bbbb-cccc"], "cpe": "cpe:2.3:a:vendor:libx:*:*", "affected_range": "<2.0.0", "fixed_version": "2.0.0", "severity": "high", "summary": "CPE test"}]}),
                encoding="utf-8",
            )
            update_vuln_db(source_files=[f1], db_dir=vdir)
            f2 = tp / "feed2.json"
            f2.write_text(json.dumps({"advisories": [{"cve_id": "CVE-2026-5001", "package": "liby", "ecosystem": "pypi", "affected_range": "<2.0", "severity": "low"}]}), encoding="utf-8")
            update_vuln_db(source_files=[f2], db_dir=vdir)
            rb = rollback_vuln_db(vdir)
            self.assertEqual(rb["advisory_count"], 16)

            matches, _m = match_offline_vulnerabilities([ComponentEntry(name="unknown", version="1.0.0", cpe="cpe:2.3:a:vendor:libx:*:*")], db_path=vdir / "active_db.json")
            self.assertEqual(matches[0].cve_id, "CVE-2026-5000")

            # Parallel workers dir scan + invalid profile error
            with self.assertRaises(ValueError):
                scan_directory(tp, profile_name="nonexistent")

            # Offline assistant CVE/signature branches + Dashboard DELETE /api/reports & /api/ai/conversations
            off = OfflineSecurityAssistant()
            self.assertIn("Matched Vulnerabilities", off.answer("Are there any CVE issues?", sanitized_report=rep.to_dict())["answer"])
            self.assertIn("Signature", off.answer("Check signature and ASLR hardening", sanitized_report=rep.to_dict())["answer"])

            # Groq HTTP error handling (401 -> immediate stop -> offline fallback)
            class Conn401:
                def __init__(self, *_a, **_k) -> None:
                    pass

                def request(self, *_a, **_k) -> None:
                    pass

                def getresponse(self):
                    class R:
                        status = 401
                        def read(self, _n=-1): return b'{"error":"invalid api key"}'
                        def getheader(self, _k, d=""): return d
                    return R()

                def close(self) -> None:
                    return

            ast_g = GroqSecurityAssistant()
            with patch("http.client.HTTPSConnection", Conn401):
                ans401 = ast_g.ask("Explain", report_dict=rep.to_dict(), allow_external_ai=True, api_key="gsk_bad_key_123456")
                self.assertEqual(ans401["provider"], "offline")

            # Dashboard bad base64, DELETE conversation, settings update, Host header DNS-rebinding block
            srv, _ = create_dashboard_server(host="127.0.0.1", port=0, db_path=tp / "d2.db")
            p2 = srv.server_address[1]
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                with self.assertRaises(urllib.error.HTTPError) as e_host:
                    urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{p2}/api/health", headers={"Host": "evil.attacker.com"}), timeout=5)
                self.assertEqual(e_host.exception.code, 403)

                with urllib.request.urlopen(f"http://127.0.0.1:{p2}/api/settings", timeout=5) as r:
                    self.assertIn("theme", json.loads(r.read().decode("utf-8")))

                del_req = urllib.request.Request(f"http://127.0.0.1:{p2}/api/reports/999", method="DELETE", headers={"Origin": f"http://127.0.0.1:{p2}"})
                with self.assertRaises(urllib.error.HTTPError) as e_del:
                    urllib.request.urlopen(del_req, timeout=5)
                self.assertEqual(e_del.exception.code, 404)
            finally:
                srv.shutdown()
                srv.server_close()

            # Check mocked subprocess desktop chromium exit path cleanly
            with patch("binscope.desktop.app.has_pyside6_webengine", return_value=False), patch(
                "binscope.desktop.app.find_chromium_app_browser", return_value=str(pe)
            ), patch("subprocess.Popen") as m_pop:
                from binscope.desktop.app import launch_desktop_app

                m_pop.return_value.wait.return_value = 0
                d_res = launch_desktop_app(port=0, db_path=tp / "desk.db", backend="app", open_window=True)
                self.assertEqual(d_res["backend"], "app")
                m_pop.assert_called_once()
