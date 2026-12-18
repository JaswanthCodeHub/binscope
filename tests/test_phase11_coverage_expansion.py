"""Comprehensive branch, parser-edge-case, AI-failover, verification, and CLI/REST coverage tests."""

from __future__ import annotations

import base64
import io
import json
import stat
import struct
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from datetime import date
from pathlib import Path
from unittest.mock import patch

from fixtures import (
    build_apk_fixture,
    build_asar_fixture,
    build_elf64_fixture,
    build_macho64_fixture,
    build_pe64_fixture,
)

from binscope.ai.catalog import ModelCooldownTracker, classify_task_tier, select_failover_chain
from binscope.ai.credentials import (
    delete_groq_api_key,
    detect_credential_backend,
    get_credential_status,
    get_groq_api_key,
    mask_api_key,
    set_groq_api_key,
)
from binscope.ai.groq_client import GroqSecurityAssistant
from binscope.ai.offline_engine import OfflineSecurityAssistant
from binscope.ai.policy import ProhibitedProviderError, assert_allowed_provider_name, validate_groq_model
from binscope.ai.retrieval import LocalEvidenceRetriever, validate_grounded_citations
from binscope.analyzers.asar import analyze_asar
from binscope.analyzers.containers import analyze_deb_package, analyze_dex_file, analyze_identified_container, analyze_tar_or_oci
from binscope.analyzers.elf import analyze_elf
from binscope.analyzers.indicators import extract_strings_with_offsets, scan_indicators
from binscope.analyzers.jar import analyze_jar
from binscope.analyzers.macho import analyze_macho
from binscope.analyzers.pe import analyze_pe
from binscope.analyzers.wasm import analyze_wasm
from binscope.cache import ScanCache
from binscope.cli import main as cli_main
from binscope.dashboard.server import create_dashboard_server
from binscope.desktop.app import create_desktop_shortcut, find_chromium_app_browser, launch_desktop_app
from binscope.diff import diff_reports
from binscope.engine import analyze_bytes, analyze_file, scan_directory
from binscope.integrations.yara_engine import parse_yara_source, scan_with_yara
from binscope.intelligence import (
    SuppressionRule,
    apply_suppressions,
    evaluate_policy,
    explain_report,
    load_policy,
    load_suppressions,
    validate_ai_explanation,
)
from binscope.models import ArtifactReport, ComponentEntry
from binscope.perf import ScanCheckpoint, ScanController
from binscope.reporters.csv_report import render_dir_csv, render_scan_csv
from binscope.reporters.html_report import render_diff_html, render_scan_html
from binscope.reporters.markdown import render_diff_markdown, render_scan_markdown
from binscope.reporters.sarif import render_diff_sarif
from binscope.reporters.sbom import render_cyclonedx_sbom
from binscope.reporters.spdx import render_spdx_sbom
from binscope.reporters.terminal import render_diff_terminal, render_scan_terminal
from binscope.safety import ArchiveBudget, check_zip_member_metadata, is_unsafe_archive_path, is_zip_symlink, read_zip_member_safely
from binscope.sdk import BinScopeClient
from binscope.utils import check_extension_mismatch, compute_all_hashes, detect_artifact_type
from binscope.verify import (
    verify_artifact_signature,
    verify_checksums_file,
    verify_macho_signature,
    verify_pe_signature,
    verify_sigstore_bundle,
    verify_zip_signed_container,
)
from binscope.vuln.matcher import match_offline_vulnerabilities, query_osv_vulnerabilities
from binscope.vuln.updater import get_vuln_db_status, rollback_vuln_db, update_vuln_db
from binscope.vuln.version import compare_versions, parse_version_tuple, version_in_range


def _wasm_section(sec_id: int, payload: bytes) -> bytes:
    n = len(payload)
    leb = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            leb.append(b | 0x80)
        else:
            leb.append(b)
            break
    return bytes([sec_id]) + bytes(leb) + payload


def _build_rich_wasm() -> bytes:
    def name(s: str) -> bytes:
        b = s.encode("utf-8")
        return bytes([len(b)]) + b

    custom = name("producers") + b"https://c2.example/wasm"
    imp_entries = (
        name("wasi") + name("proc_exit") + b"\x00\x00"
        + name("env") + name("tbl") + b"\x01\x70\x01\x01\x04"
        + name("env") + name("mem") + b"\x02\x01\x02\x08"
        + name("env") + name("glob") + b"\x03\x7f\x00"
    )
    imp = bytes([4]) + imp_entries
    mem = b"\x01\x01\x02\x10"
    exp = bytes([1]) + name("main") + b"\x00\x00"
    return (
        b"\x00asm\x01\x00\x00\x00"
        + _wasm_section(0, custom)
        + _wasm_section(2, imp)
        + _wasm_section(5, mem)
        + _wasm_section(7, exp)
    )


class _DummyHTTPResp:
    def __init__(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.status = status
        self._body = body
        self._pos = 0
        self._headers = headers or {}

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            chunk = self._body[self._pos :]
            self._pos = len(self._body)
            return chunk
        chunk = self._body[self._pos : self._pos + n]
        self._pos += len(chunk)
        return chunk

    def readline(self, _n: int = -1) -> bytes:
        idx = self._body.find(b"\n", self._pos)
        if idx == -1:
            chunk = self._body[self._pos :]
            self._pos = len(self._body)
            return chunk
        chunk = self._body[self._pos : idx + 1]
        self._pos = idx + 1
        return chunk

    def getheader(self, k: str, default: str = "") -> str:
        return self._headers.get(k, default)


def _blank_report(name: str, size: int = 0, atype: str = "unknown") -> ArtifactReport:
    return ArtifactReport(
        schema_version="1.2.0",
        tool_version="1.5.0",
        target_path=name,
        target_name=name,
        file_size=size,
        sha256="a" * 64,
        md5="a" * 32,
        overall_entropy=0.0,
        artifact_type=atype,
        architecture="unknown",
    )


class Phase11CoverageExpansionTests(unittest.TestCase):
    def test_ai_policy_credentials_catalog_streaming_and_offline(self) -> None:
        for bad_prov in ("openai", "xai", "grok", "gemini", "claude", "openrouter", "ollama", "llama.cpp"):
            with self.assertRaises(ProhibitedProviderError):
                assert_allowed_provider_name(bad_prov)
        assert_allowed_provider_name("groq")

        for bad_mod in ("openai/gpt-oss-120b", "gpt-4o", "o3-mini", "grok-3", "gemini-2.5-pro", "claude-sonnet"):
            ok, reason = validate_groq_model(bad_mod)
            self.assertFalse(ok)
            self.assertTrue(reason)
        ok_qwen, _ = validate_groq_model("qwen/qwen3-32b")
        self.assertTrue(ok_qwen)

        with self.assertRaises(ValueError):
            set_groq_api_key("   ")
        with self.assertRaises(ValueError):
            set_groq_api_key("gsk_abc\nxyz")
        self.assertEqual(mask_api_key("short"), "*****")

        res = set_groq_api_key("gsk_test_1234567890", use_os_store=False)
        self.assertEqual(res["backend"], "session-memory")
        self.assertEqual(get_groq_api_key(), "gsk_test_1234567890")
        st = get_credential_status()
        self.assertTrue(st["configured"])
        delete_groq_api_key()
        self.assertIsNone(get_groq_api_key())

        with patch("sys.platform", "darwin"), patch("shutil.which", return_value="/usr/bin/security"), patch(
            "subprocess.run", return_value=subprocess.CompletedProcess([], 0, stdout="gsk_mac_key\n", stderr="")
        ):
            self.assertEqual(detect_credential_backend(), "macos-keychain")
            s = set_groq_api_key("gsk_mac_key", use_os_store=True)
            self.assertEqual(s["backend"], "macos-keychain")
            delete_groq_api_key()

        with patch("sys.platform", "linux"), patch(
            "shutil.which", side_effect=lambda n: "/usr/bin/secret-tool" if n == "secret-tool" else None
        ), patch(
            "subprocess.run", return_value=subprocess.CompletedProcess([], 0, stdout="gsk_linux_key\n", stderr="")
        ):
            self.assertEqual(detect_credential_backend(), "linux-secret-service")
            s = set_groq_api_key("gsk_linux_key", use_os_store=True)
            self.assertEqual(s["backend"], "linux-secret-service")
            delete_groq_api_key()

        self.assertEqual(classify_task_tier("brief summary"), "fast")
        self.assertEqual(classify_task_tier("compare diff regression remediation", context_chars=500), "reasoning")
        self.assertEqual(classify_task_tier("huge", context_chars=25000), "long_context")
        self.assertEqual(classify_task_tier("img", has_image=True), "vision")

        cd = ModelCooldownTracker()
        cd.mark_cooldown("m1", 0.5)
        self.assertFalse(cd.is_available("m1"))
        cd.mark_retired("m2")
        self.assertFalse(cd.is_available("m2"))
        self.assertEqual(select_failover_chain([], task_tier="fast"), [])

        class FakeConn429ThenStream:
            call_n = 0

            def __init__(self, *_a, **_k) -> None:
                pass

            def request(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None) -> None:
                self._path = path
                FakeConn429ThenStream.call_n += 1

            def getresponse(self) -> _DummyHTTPResp:
                if self._path.endswith("/models"):
                    return _DummyHTTPResp(
                        200,
                        json.dumps(
                            {
                                "data": [
                                    {"id": "llama-3.3-70b-versatile", "active": True, "context_window": 131072},
                                    {"id": "llama-3.1-8b-instant", "active": True, "context_window": 131072},
                                    {"id": "openai/gpt-oss-120b", "active": True, "context_window": 131072},
                                ]
                            }
                        ).encode("utf-8"),
                    )
                if FakeConn429ThenStream.call_n == 2:
                    return _DummyHTTPResp(429, b'{"error":"rate limit"}', headers={"Retry-After": "1"})
                sse = (
                    b'data: {"choices":[{"delta":{"content":"Finding `HARDEN-PE-UNSIGNED` explained."}}]}\n'
                    b"data: [DONE]\n"
                )
                return _DummyHTTPResp(200, sse)

            def close(self) -> None:
                return

        assistant = GroqSecurityAssistant()
        with patch("http.client.HTTPSConnection", FakeConn429ThenStream):
            cat = assistant.refresh_catalog(api_key="gsk_fake_key_1234", force=True)
            self.assertGreaterEqual(len(cat["eligible_models"]), 2)
            self.assertTrue(any(r["id"] == "openai/gpt-oss-120b" for r in cat["rejected_models"]))

            events = list(
                assistant.stream_ask(
                    "Explain unsigned binary",
                    report_dict={"target_name": "a.exe", "artifact_type": "pe", "findings": [{"rule_id": "HARDEN-PE-UNSIGNED", "severity": "info", "title": "Unsigned"}]},
                    allow_external_ai=True,
                    api_key="gsk_fake_key_1234",
                )
            )
            self.assertTrue(any(e.get("type") == "done" for e in events))

        with patch("http.client.HTTPSConnection", FakeConn429ThenStream):
            cancel = threading.Event()
            cancel.set()
            ev_cancel = list(assistant.stream_ask("hi", allow_external_ai=True, api_key="gsk_fake_key_1234", stop_event=cancel))
            self.assertEqual(ev_cancel[-1].get("type"), "done")

        diff_ans = OfflineSecurityAssistant().answer(
            "What regressed in CVE and hardening?",
            sanitized_diff={
                "baseline_name": "a.exe",
                "target_name": "b.exe",
                "risk_score_delta": 15,
                "hardening_regressions": ["CFG disabled"],
                "added_findings": [{"rule_id": "CAP-EXEC", "severity": "high", "title": "Exec"}],
                "added_vulnerabilities": [{"cve_id": "CVE-2026-1", "severity": "critical"}],
            },
        )
        self.assertIn("Release Comparison", diff_ans["answer"])
        retr = LocalEvidenceRetriever()
        try:
            retr.index_payload({"target_name": "app.exe", "artifact_type": "pe", "findings": [{"rule_id": "R1", "title": "T1", "description": "openssl cve"}]})
            hits = retr.query("openssl", limit=3)
            self.assertEqual(len(hits), 1)
        finally:
            retr.close()
        ground = validate_grounded_citations("See CVE-2026-0001 and CVE-2099-99999", {"CVE-2026-0001"})
        self.assertIn("CVE-2026-0001", ground["verified_citations"])
        self.assertIn("CVE-2099-99999", ground["unverified_citations"])
        self.assertFalse(ground["is_grounded"])

    def test_safety_and_signature_verification_branches(self) -> None:
        self.assertIsNotNone(is_unsafe_archive_path(""))
        self.assertIsNotNone(is_unsafe_archive_path("bad\x00file"))
        self.assertIsNotNone(is_unsafe_archive_path("/etc/passwd"))
        self.assertIsNotNone(is_unsafe_archive_path("C:\\windows\\win.ini"))
        self.assertIsNotNone(is_unsafe_archive_path("sub/../../escape.txt"))

        budget = ArchiveBudget(max_entries=1, max_member_bytes=1024, max_cumulative_uncompressed=1024, max_compression_ratio=2.0)
        zi_big = zipfile.ZipInfo("big.bin")
        zi_big.file_size = 50000
        zi_big.compress_size = 100
        self.assertFalse(check_zip_member_metadata(zi_big, budget))

        zi_sym = zipfile.ZipInfo("link")
        zi_sym.external_attr = stat.S_IFLNK << 16
        self.assertTrue(is_zip_symlink(zi_sym))

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("zeros.bin", b"A" * 40000)
        with zipfile.ZipFile(io.BytesIO(buf.getvalue()), "r") as zf:
            info = zf.getinfo("zeros.bin")
            info.header_offset = -1
            b2 = ArchiveBudget()
            self.assertIsNone(read_zip_member_safely(zf, info, b2))

        self.assertEqual(verify_pe_signature(b"notpe").status, "unsupported")
        self.assertEqual(verify_macho_signature(b"notmacho").status, "unsupported")
        bad_macho = struct.pack("<IIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 16, 0) + b"\x00" * 4 + struct.pack("<IIII", 0x1D, 16, 5000, 128)
        self.assertEqual(verify_macho_signature(bad_macho).status, "invalid")

        m_bytes = build_macho64_fixture()
        with tempfile.TemporaryDirectory() as tmp:
            mp = Path(tmp) / "m.dylib"
            mp.write_bytes(m_bytes)
            with patch("sys.platform", "darwin"), patch("shutil.which", return_value=str(mp)), patch(
                "subprocess.run", return_value=subprocess.CompletedProcess([], 0, stdout="", stderr="signed ok")
            ):
                ver_m = verify_macho_signature(m_bytes, target_path=mp)
                self.assertIn(ver_m.status, {"valid", "untrusted"})

            f_art = Path(tmp) / "art.bin"
            f_art.write_bytes(b"payload")
            bad_bundle = Path(tmp) / "art.sigstore"
            bad_bundle.write_text(
                json.dumps(
                    {
                        "messageSignature": {
                            "messageDigest": {"digest": base64.b64encode(b"\x00" * 32).decode("ascii")},
                            "signature": base64.b64encode(b"sig").decode("ascii"),
                        }
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(verify_sigstore_bundle(b"payload", bad_bundle).status, "invalid")
            with self.assertRaises(FileNotFoundError):
                verify_sigstore_bundle(b"payload", Path(tmp) / "missing.sigstore")

            sums = Path(tmp) / "SHA256SUMS.txt"
            sums.write_text(f"{'0' * 64}  art.bin\n", encoding="utf-8")
            self.assertEqual(verify_checksums_file(f_art, b"payload", sums).status, "invalid")
            self.assertEqual(verify_artifact_signature(f_art, "unknown", b"payload").status, "unsigned")

            j_buf = io.BytesIO()
            with zipfile.ZipFile(j_buf, "w") as zf:
                zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nImplementation-Title: demo\nImplementation-Version: 1.2.3\n")
                zf.writestr("App.class", b"\xca\xfe\xba\xbehttp://evil.example/c2 ProcessBuilder")
            self.assertEqual(verify_zip_signed_container(j_buf.getvalue(), "jar").status, "unsigned")

    def test_analyzers_corrupt_and_feature_edges(self) -> None:
        self.assertTrue(any("DOS" in w or "Truncated" in w for w in analyze_pe(b"MZ", _blank_report("x", 2)).warnings))
        self.assertTrue(any("ELF" in w or "Truncated" in w for w in analyze_elf(b"\x7fELF", _blank_report("x", 4)).warnings))
        self.assertTrue(any("Truncated" in w for w in analyze_macho(b"\xfe", _blank_report("x", 1)).warnings))
        self.assertTrue(any("Truncated" in w for w in analyze_asar(b"asar", _blank_report("x", 4)).warnings))
        self.assertTrue(any("Corrupt" in w for w in analyze_jar(b"notzip", _blank_report("x", 6)).warnings))
        self.assertTrue(any("WebAssembly" in w or "truncated" in w.lower() for w in analyze_wasm(b"\x00asm", _blank_report("x", 4)).warnings))

        asar_bytes = build_asar_fixture({"package.json": b'{"name":"demo-electron","version":"1.2.3","dependencies":{"lodash":"4.17.20"}}', "main.js": b"require('child_process')"})
        self.assertGreaterEqual(len(analyze_asar(asar_bytes, _blank_report("a.asar", len(asar_bytes), "asar")).components), 1)

        j_buf = io.BytesIO()
        with zipfile.ZipFile(j_buf, "w") as zf:
            zf.writestr("META-INF/MANIFEST.MF", "Implementation-Title: my-lib\nImplementation-Version: 2.0.1\n")
            zf.writestr("../evil.class", b"ignored")
            zf.writestr("Ok.class", b"javax/naming/InitialContext http://c2.example/x")
        jar_rep = analyze_jar(j_buf.getvalue(), _blank_report("my.jar", 100, "jar"))
        self.assertEqual(jar_rep.components[0].name, "my-lib")

        wasm_bytes = _build_rich_wasm()
        wasm_rep = analyze_wasm(wasm_bytes, _blank_report("mod.wasm", len(wasm_bytes), "wasm"))
        self.assertEqual(len(wasm_rep.imports), 4)

        for ext, magic in [(".rpm", b"\xed\xab\xee\xdb" + b"\x00" * 16), (".7z", b"7z\xbc\xaf\x27\x1c" + b"\x00" * 20), (".msi", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 20)]:
            crep = analyze_identified_container(magic, _blank_report(f"x{ext}", len(magic), ext.lstrip(".")), ext.lstrip("."))
            self.assertTrue(crep.target_name.endswith(ext))
        self.assertGreater(len(analyze_tar_or_oci(b"badtar", _blank_report("x.tar", 6, "tar")).warnings), 0)
        self.assertGreater(len(analyze_deb_package(b"baddeb", _blank_report("x.deb", 6, "deb")).warnings), 0)
        self.assertEqual(analyze_dex_file(b"dex\n035\x00" + b"\x00" * 24, _blank_report("x.dex", 32, "dex")).artifact_type, "dex")

        sample = (
            "https://c2.example/payload AKIAIOSFODNN7EXAMPLE "
            "-----BEGIN RSA PRIVATE KEY----- http://10.20.30.40/cb cmd.exe"
        ).encode("utf-16-le") + b" 1.2.3.4 0.0.0.0 ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234"
        self.assertGreater(len(extract_strings_with_offsets(sample)), 0)
        inds = scan_indicators(sample, context_file="test.bin")
        self.assertTrue(any(i.kind == "url" for i in inds))
        self.assertTrue(any(i.kind == "secret" for i in inds))

        self.assertEqual(analyze_bytes(build_apk_fixture(), "x.apk").artifact_type, "apk")
        self.assertEqual(analyze_bytes(build_elf64_fixture(), "x.so").artifact_type, "elf")
        self.assertEqual(analyze_bytes(build_pe64_fixture(), "x.exe").artifact_type, "pe")

    def test_desktop_app_backends_shortcuts_and_dashboard_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            with patch("sys.platform", "linux"):
                self.assertEqual(create_desktop_shortcut(tmp_path / "apps").name, "binscope.desktop")
            with patch("sys.platform", "darwin"):
                self.assertTrue(create_desktop_shortcut(tmp_path / "BinScope.command").exists())
            with patch("sys.platform", "win32"):
                self.assertEqual(create_desktop_shortcut(tmp_path / "start").name, "BinScope Desktop.cmd")

            info = launch_desktop_app(port=0, db_path=tmp_path / "d.db", backend="auto", open_window=False)
            self.assertIn("http://127.0.0.1:", info["url"])
            info["server"].shutdown()
            info["server"].server_close()

            with patch("binscope.desktop.app.has_pyside6_webengine", return_value=False), patch(
                "binscope.desktop.app.find_chromium_app_browser", return_value=None
            ), patch("webbrowser.open") as m_wb, patch("binscope.desktop.app._launch_tk_controller") as m_tk:
                out = launch_desktop_app(port=0, db_path=tmp_path / "d2.db", backend="auto", open_window=True)
                self.assertEqual(out["backend"], "browser")
                m_wb.assert_called_once()
                m_tk.assert_called_once()

            find_chromium_app_browser()

            server, tok = create_dashboard_server(host="0.0.0.0", port=0, db_path=tmp_path / "dash.db")  # noqa: S104 - explicit non-loopback auth test
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                with self.assertRaises(urllib.error.HTTPError) as ctx401:
                    urllib.request.urlopen(f"http://127.0.0.1:{port}/api/reports", timeout=5)
                self.assertEqual(ctx401.exception.code, 401)

                hdrs = {"Authorization": f"Bearer {tok}"}
                with urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/api/diagnostics", headers=hdrs), timeout=5) as r:
                    self.assertIn("vulndb", json.loads(r.read().decode("utf-8")))
                with urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/api/vulndb/status", headers=hdrs), timeout=5) as r:
                    self.assertIn("advisory_count", json.loads(r.read().decode("utf-8")))
                with self.assertRaises(urllib.error.HTTPError) as ctx404:
                    urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/api/reports/999999", headers=hdrs), timeout=5)
                self.assertEqual(ctx404.exception.code, 404)

                with self.assertRaises(urllib.error.HTTPError) as ctx415:
                    urllib.request.urlopen(
                        urllib.request.Request(f"http://127.0.0.1:{port}/api/scan", data=b"raw", headers={**hdrs, "Content-Type": "text/plain"}, method="POST"),
                        timeout=5,
                    )
                self.assertEqual(ctx415.exception.code, 415)

                req_s = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/ai/stream",
                    data=json.dumps({"question": "Status?", "provider": "offline"}).encode("utf-8"),
                    headers={**hdrs, "Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req_s, timeout=5) as r:
                    self.assertIn(b'"type": "done"', r.read())
            finally:
                server.shutdown()
                server.server_close()

    def test_vulndb_intelligence_cache_perf_sdk_and_reporters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            with self.assertRaises(FileNotFoundError):
                rollback_vuln_db(tmp_path / "missing_vdb")

            class MockVulnConn:
                def __init__(self, host: str, timeout: float = 10) -> None:
                    self.host = host

                def request(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None) -> None:
                    self.path = path

                def getresponse(self) -> _DummyHTTPResp:
                    if "cisa" in self.host:
                        return _DummyHTTPResp(200, json.dumps({"vulnerabilities": [{"cveID": "CVE-2026-8888", "product": "demo", "shortDescription": "KEV test"}]}).encode("utf-8"))
                    if "first.org" in self.host:
                        return _DummyHTTPResp(200, json.dumps({"data": [{"cve": "CVE-2026-8888", "epss": "0.85"}]}).encode("utf-8"))
                    if "osv.dev" in self.host:
                        return _DummyHTTPResp(200, json.dumps({"results": [{"vulns": [{"id": "OSV-2026-1", "summary": "OSV test"}]}]}).encode("utf-8"))
                    return _DummyHTTPResp(404, b"")

                def close(self) -> None:
                    return

            vdir = tmp_path / "vdb"
            with patch("http.client.HTTPSConnection", MockVulnConn):
                up = update_vuln_db(include_kev=True, epss_cves=["CVE-2026-8888"], db_dir=vdir)
                self.assertGreater(up["advisory_count"], 1)
                self.assertGreaterEqual(up["kev_count"], 1)
                osv_res = query_osv_vulnerabilities([ComponentEntry(name="demo", version="1.0.0", ecosystem="pypi")])
                self.assertEqual(osv_res[0].cve_id, "OSV-2026-1")
            self.assertTrue(get_vuln_db_status(vdir)["integrity_ok"])

            self.assertIsInstance(parse_version_tuple("v1.2.3-rc1"), tuple)
            self.assertEqual(compare_versions("1.2.3", "1.2.4"), -1)
            self.assertEqual(compare_versions("1.2.3-rc1", "1.2.3"), -1)
            self.assertTrue(version_in_range("1.2.3", ">=1.0.0,<2.0.0"))
            self.assertFalse(version_in_range("2.0.0", ">=1.0.0,<2.0.0"))

            bad_ts_db = tmp_path / "bad_ts.json"
            bad_ts_db.write_text(json.dumps({"database_timestamp": "not-an-iso-date", "advisories": []}), encoding="utf-8")
            m_empty, meta = match_offline_vulnerabilities([ComponentEntry(name="x", version="1.0")], db_path=bad_ts_db)
            self.assertEqual(m_empty, [])
            self.assertIn("Unparseable", meta.get("freshness_warning", ""))

            corrupt_db = tmp_path / "corrupt.json"
            corrupt_db.write_text("{corrupt", encoding="utf-8")
            with self.assertRaises(json.JSONDecodeError):
                match_offline_vulnerabilities([ComponentEntry(name="x", version="1.0")], db_path=corrupt_db)

            ctrl = ScanController()
            ctrl.cancel()
            self.assertTrue(ctrl.is_cancelled)
            self.assertGreaterEqual(ctrl.elapsed_seconds(), 0.0)
            ckpt = ScanCheckpoint(tmp_path / "ckpt.json")
            ckpt.mark_done("a.exe", "abc")
            self.assertTrue(ckpt.is_done("a.exe", "abc"))
            ckpt.clear()
            self.assertFalse(ckpt.is_done("a.exe", "abc"))

            cache_path = tmp_path / "cache"
            ScanCache(cache_path)
            pe_path = tmp_path / "sample.exe"
            pe_path.write_bytes(build_pe64_fixture(cfg=False, exports=["Run"]))
            client = BinScopeClient(cache_dir=cache_path, use_cache=True)
            rep = client.scan_file(pe_path)
            _ = client.scan_directory(tmp_path)
            _ = client.diff(pe_path, pe_path)
            _ = client.verify(pe_path)
            _ = client.explain(rep)
            self.assertIn("bomformat", render_cyclonedx_sbom(rep).lower())
            self.assertIn("SPDX-2.3", render_spdx_sbom(rep))
            self.assertIn("BinScope", render_scan_html(rep))
            self.assertIn("BinScope Diff", render_diff_html(diff_reports(rep, rep)))
            self.assertIn("Risk", render_scan_markdown(rep))
            self.assertIn("Delta", render_diff_markdown(diff_reports(rep, rep)))
            self.assertIn("runs", render_diff_sarif(diff_reports(rep, rep)))
            self.assertIn("target", render_scan_csv(rep))
            self.assertIn("target", render_dir_csv([rep]))
            self.assertIn("target", render_scan_terminal(rep).lower())
            self.assertIn("baseline", render_diff_terminal(diff_reports(rep, rep)).lower())

            sup_file = tmp_path / "sups.yml"
            sup_file.write_text("suppressions:\n  - rule_id: HARDEN-PE-UNSIGNED\n    reason: Dev build\n    expires: '2020-01-01'\n", encoding="utf-8")
            apply_suppressions(rep, load_suppressions(sup_file), today=date(2026, 12, 18))
            self.assertTrue(any("expired" in w.lower() for w in rep.warnings))
            apply_suppressions(rep, [SuppressionRule("HARDEN-PE-UNSIGNED", "Active dev exemption", "2099-12-31")])
            self.assertTrue(validate_ai_explanation("Review HARDEN-PE-NO-CFG", rep))
            self.assertFalse(validate_ai_explanation("Found fake CVE-2099-1234", rep))

            pol_file = tmp_path / "pol.yml"
            pol_file.write_text("max_risk_score: 100\nrequire_sbom: false\n", encoding="utf-8")
            self.assertEqual(evaluate_policy(rep, load_policy(pol_file)).verdict, "PASS")
            _ = explain_report(rep)

            yara_src = 'rule Demo { strings: $a = "Run" nocase condition: any of them }'
            self.assertEqual(len(parse_yara_source(yara_src)), 1)
            yar_file = tmp_path / "demo.yar"
            yar_file.write_text(yara_src, encoding="utf-8")
            self.assertEqual(len(scan_with_yara(pe_path.read_bytes(), yar_file)), 1)
            self.assertEqual(detect_artifact_type("evil.png", pe_path.read_bytes()), "pe")
            self.assertIsNotNone(check_extension_mismatch("evil.png", "pe"))
            self.assertEqual(len(compute_all_hashes(b"x")["sha256"]), 64)

            self.assertEqual(cli_main(["rules"]), 0)
            self.assertEqual(cli_main(["clear-cache", "--cache-dir", str(cache_path)]), 0)
            self.assertEqual(cli_main(["ai", "What does ASLR do?", "--offline", "-f", "json"]), 0)
            self.assertEqual(cli_main(["ai", "What does this have?", "-t", str(pe_path), "--preview"]), 0)
            self.assertEqual(len(scan_directory(tmp_path)), 1)
            self.assertEqual(analyze_file(pe_path).artifact_type, "pe")
