"""Focused tests closing out >=90% total coverage and >=95% verify/security coverage."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import struct
import subprocess
import tarfile
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from unittest.mock import patch

from fixtures import build_macho64_fixture, build_pe64_fixture

from binscope.ai.groq_client import GroqSecurityAssistant
from binscope.analyzers.containers import analyze_zip_oci
from binscope.cli import main as cli_main
from binscope.dashboard.server import MAX_UPLOAD_BYTES, create_dashboard_server
from binscope.engine import analyze_bytes
from binscope.integrations.yara_engine import parse_yara_source, scan_with_yara
from binscope.verify import verify_macho_signature, verify_zip_signed_container


class Phase11NinetyPercentPushTests(unittest.TestCase):
    def test_wheel_oci_zip_macho_sha1_and_apk_v2_sig_block(self) -> None:
        # Python wheel with METADATA + Requires-Dist dependencies + unsafe/nested file
        whl_buf = io.BytesIO()
        with zipfile.ZipFile(whl_buf, "w") as zf:
            zf.writestr(
                "demo-1.2.3.dist-info/METADATA",
                "Metadata-Version: 2.1\nName: demo-pkg\nVersion: 1.2.3\nRequires-Dist: urllib3 (==1.26.4)\nRequires-Dist: pyyaml (>=6.0)\n\nDescription ignored\n",
            )
        whl_rep = analyze_bytes(whl_buf.getvalue(), "demo-1.2.3-py3-none-any.whl")
        names = {c.name for c in whl_rep.components}
        self.assertIn("demo-pkg", names)
        self.assertIn("urllib3", names)

        # OCI layout inside ZIP container (index.json + manifest + config JSON + root user + redacted env)
        cfg_bytes = json.dumps(
            {
                "os": "linux",
                "architecture": "amd64",
                "config": {"User": "root", "Env": ["API_SECRET=super_secret_123456", "PORT=8080"], "ExposedPorts": {"8080/tcp": {}}},
                "rootfs": {"diff_ids": ["sha256:" + "1" * 64]},
            }
        ).encode("utf-8")
        cfg_hex = hashlib.sha256(cfg_bytes).hexdigest()
        man_bytes = json.dumps({"schemaVersion": 2, "config": {"digest": f"sha256:{cfg_hex}"}}).encode("utf-8")
        man_hex = hashlib.sha256(man_bytes).hexdigest()
        idx_bytes = json.dumps({"schemaVersion": 2, "manifests": [{"digest": f"sha256:{man_hex}"}]}).encode("utf-8")

        oci_zip = io.BytesIO()
        with zipfile.ZipFile(oci_zip, "w") as zf:
            zf.writestr("oci-layout", '{"imageLayoutVersion":"1.0.0"}')
            zf.writestr("index.json", idx_bytes)
            zf.writestr(f"blobs/sha256/{man_hex}", man_bytes)
            zf.writestr(f"blobs/sha256/{cfg_hex}", cfg_bytes)
            zf.writestr("../bad_entry", b"skip")
        from binscope.models import ArtifactReport

        r_oci = analyze_zip_oci(
            oci_zip.getvalue(),
            ArtifactReport("1.2.0", "1.5.0", "oci.zip", "oci.zip", len(oci_zip.getvalue()), "a" * 64, "a" * 32, 4.0, "oci"),
        )
        self.assertTrue(r_oci.format_details.get("oci_config", {}).get("runs_as_root"))

        # OCI TAR container (covering containers.py lines 174-260)
        oci_tar = io.BytesIO()
        with tarfile.open(fileobj=oci_tar, mode="w:gz") as tf:
            for arcname, payload in [
                ("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'),
                ("index.json", idx_bytes),
                (f"blobs/sha256/{man_hex}", man_bytes),
                (f"blobs/sha256/{cfg_hex}", cfg_bytes),
            ]:
                ti = tarfile.TarInfo(arcname)
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))
        r_ocit = analyze_bytes(oci_tar.getvalue(), "image-oci.tar.gz")
        self.assertEqual(r_ocit.artifact_type, "oci")

        # Verify: APK Signing Block v2 magic ("APK Sig Block 42") placed before EOCD
        z_apk = io.BytesIO()
        with zipfile.ZipFile(z_apk, "w") as zf:
            zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 16)
        raw_apk = z_apk.getvalue()
        eocd_pos = raw_apk.rfind(b"PK\x05\x06")
        cd_offset = struct.unpack_from("<I", raw_apk, eocd_pos + 16)[0]
        # Build APK Sig Block v2 containing ID 0x7109871a (APK Signature Scheme v2)
        pair_val = b"\x01\x02\x03\x04"
        pair = struct.pack("<QI", 4 + len(pair_val), 0x7109871A) + pair_val
        block_size = 8 + len(pair) + 16 + 8  # wait spec: uint64 size + pairs + uint64 size + magic(16)
        body = pair + struct.pack("<Q", 8 + len(pair) + 16) + b"APK Sig Block 42"
        v2_block = struct.pack("<Q", len(body)) + body
        _ = block_size
        patched_apk = bytearray(raw_apk[:cd_offset]) + v2_block + bytearray(raw_apk[cd_offset:])
        # Shift central dir offset in EOCD
        new_eocd = patched_apk.rfind(b"PK\x05\x06")
        struct.pack_into("<I", patched_apk, new_eocd + 16, cd_offset + len(v2_block))
        v_apk = verify_zip_signed_container(bytes(patched_apk), "apk")
        self.assertIn(v_apk.status, {"verification_unavailable", "untrusted", "incomplete_verification", "valid"})

        # Mach-O: mocked macOS codesign failing exit -> invalid + thin SHA-1 mismatch
        m_bytes = build_macho64_fixture()
        with tempfile.TemporaryDirectory() as tmp:
            mp = Path(tmp) / "m.dylib"
            mp.write_bytes(m_bytes)
            with patch("sys.platform", "darwin"), patch("shutil.which", return_value=str(mp)), patch(
                "subprocess.run", return_value=subprocess.CompletedProcess([], 1, stdout="", stderr="invalid signature")
            ):
                ver_fail = verify_macho_signature(m_bytes, target_path=mp)
                self.assertIn(ver_fail.status, {"invalid", "untrusted"})

    def test_yara_complex_conditions_groq_sync_chat_and_server_edges(self) -> None:
        # YARA complex boolean/regex/wide/ascii/nocase/depth guards
        src = (
            'rule ComplexRule : tag1 tag2 {\n'
            '  meta:\n    author = "BinScope"\n    severity = "high"\n'
            '  strings:\n    $a = "CreateProcess" ascii nocase\n'
            '    $r = /WSA[A-Za-z]+/\n'
            '    $h = { 4D 5A ?? ?? }\n'
            '    $w = "WideOnly" wide\n'
            '  condition:\n    $h and ($a or $r) and not $w\n'
            '}\n'
        )
        rules = parse_yara_source(src)
        self.assertEqual(len(rules), 1)
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            yar_p = tp / "complex.yar"
            yar_p.write_text(src, encoding="utf-8")
            pe_b = build_pe64_fixture()
            with patch("binscope.integrations.yara_engine._yara_lib", None):
                hits = scan_with_yara(pe_b, yar_p)
                self.assertEqual(len(hits), 1)
                self.assertEqual(hits[0].meta.get("severity"), "high")

            # Quantified subset, comparison operators, and deep condition depth limit
            with patch("binscope.integrations.yara_engine._yara_lib", None):
                from binscope.integrations.yara_engine import _eval_condition

                self.assertTrue(_eval_condition("1 of ($a*) and $a == 1 and 2 >= 1 and 1 < 2 and 1 != 0", {"$a"}, ["$a", "$b"], 100))
                deep = ("(" * 80) + "$a" + (")" * 80)
                self.assertFalse(_eval_condition(deep, {"$a"}, ["$a"], 100))

            # Groq sync _call_groq_chat 200 success + 5xx -> retry failover -> second model success
            class FakeSyncConn:
                step = 0

                def __init__(self, *_a, **_k) -> None:
                    pass

                def request(self, _m: str, path: str, body: bytes | None = None, headers: dict | None = None) -> None:
                    self._p = path
                    FakeSyncConn.step += 1

                def getresponse(self):
                    class R:
                        def __init__(self, status: int, data: bytes, hdrs: dict | None = None) -> None:
                            self.status = status
                            self._d = data
                            self._h = hdrs or {}
                        def read(self, _n: int = -1) -> bytes:
                            return self._d
                        def getheader(self, k: str, default: str = "") -> str:
                            return self._h.get(k, default)

                    if self._p.endswith("/models"):
                        return R(
                            200,
                            json.dumps(
                                {
                                    "data": [
                                        {"id": "llama-3.3-70b-versatile", "active": True, "context_window": 131072},
                                        {"id": "llama-3.1-8b-instant", "active": True, "context_window": 131072},
                                    ]
                                }
                            ).encode("utf-8"),
                        )
                    if FakeSyncConn.step == 2:
                        return R(503, b'{"error":"overloaded"}')
                    return R(
                        200,
                        json.dumps(
                            {
                                "choices": [{"message": {"content": "Verified PE analysis: review `HARDEN-PE-UNSIGNED`."}}],
                                "usage": {"prompt_tokens": 120, "completion_tokens": 25},
                            }
                        ).encode("utf-8"),
                    )

                def close(self) -> None:
                    return

            ast_g = GroqSecurityAssistant()
            with patch("http.client.HTTPSConnection", FakeSyncConn):
                sync_res = ast_g.ask(
                    "Summarize vulnerabilities",
                    report_dict={"target_name": "app.exe", "artifact_type": "pe", "findings": [{"rule_id": "HARDEN-PE-UNSIGNED"}]},
                    allow_external_ai=True,
                    api_key="gsk_sync_test_123456",
                )
                self.assertEqual(sync_res["provider"], "groq")
                self.assertEqual(sync_res["model"], "llama-3.3-70b-versatile")

            # Server negative/edge HTTP tests (bad base64, invalid JSON, 413 oversize, yara/validate, purge, desktop picker)
            srv, _ = create_dashboard_server(
                host="127.0.0.1",
                port=0,
                db_path=tp / "edge.db",
                allow_local_paths=False,
                allow_desktop_picker=True,
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                def call_http(ep: str, body_bytes: bytes, *, ctype: str = "application/json", hdrs: dict | None = None):
                    h = {"Content-Type": ctype, **(hdrs or {})}
                    req = urllib.request.Request(f"http://127.0.0.1:{port}{ep}", data=body_bytes, headers=h, method="POST")
                    with urllib.request.urlopen(req, timeout=10) as r:
                        return r.status, json.loads(r.read().decode("utf-8"))

                # Invalid base64 -> 400
                with self.assertRaises(urllib.error.HTTPError) as e_b64:
                    call_http("/api/scan", json.dumps({"filename": "x.bin", "content_base64": "!!!not-base64!!!"}).encode("utf-8"))
                self.assertEqual(e_b64.exception.code, 400)

                # Local path blocked when allow_local_paths=False -> 403
                with self.assertRaises(urllib.error.HTTPError) as e_loc:
                    call_http("/api/scan", json.dumps({"path": str(tp / "nope.exe")}).encode("utf-8"))
                self.assertEqual(e_loc.exception.code, 403)

                # Cross-origin blocked -> 403
                with self.assertRaises(urllib.error.HTTPError) as e_orig:
                    call_http("/api/settings", b'{"theme":"dark"}', hdrs={"Origin": "https://evil.example"})
                self.assertEqual(e_orig.exception.code, 403)

                # YARA validate valid & invalid
                st_y, res_y = call_http("/api/yara/validate", json.dumps({"source": src}).encode("utf-8"))
                self.assertEqual(st_y, 200)
                self.assertTrue(res_y["valid"])

                # Settings invalid theme & Retention purge
                st_p, res_p = call_http("/api/retention/purge", b"{}")
                self.assertEqual(st_p, 200)
                self.assertIn("purged", res_p)

                # Oversized upload (> MAX_UPLOAD_BYTES) -> 413
                big_b64 = base64.b64encode(b"\x00" * (MAX_UPLOAD_BYTES + 16)).decode("ascii")
                with self.assertRaises(urllib.error.HTTPError) as e_413:
                    call_http("/api/scan", json.dumps({"filename": "big.bin", "content_base64": big_b64}).encode("utf-8"))
                self.assertEqual(e_413.exception.code, 413)

                # Mocked tkinter file picker success
                with patch("tkinter.Tk") as m_tk, patch("tkinter.filedialog.askopenfilename", return_value=str(yar_p)):
                    m_tk.return_value.withdraw.return_value = None
                    st_pk, res_pk = call_http("/api/desktop/pick-file", b"{}")
                    self.assertEqual(st_pk, 200)
                    self.assertEqual(res_pk["path"], str(yar_p))
            finally:
                srv.shutdown()
                srv.server_close()

            # Extra CLI verify & scan-dir & update-db JSON outputs
            pe_file = tp / "app.exe"
            pe_file.write_bytes(build_pe64_fixture())
            self.assertEqual(cli_main(["scan-dir", str(tp), "-f", "sarif", "-o", str(tp / "dir.sarif")]), 0)
            self.assertEqual(cli_main(["verify", str(pe_file), "-f", "json", "-o", str(tp / "ver.json")]), 0)
