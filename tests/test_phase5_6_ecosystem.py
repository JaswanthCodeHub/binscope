"""Phases 5-6 tests: SPDX 2.3, CycloneDX 1.5, SARIF 2.1.0 schema checks, CSV, SBOM diff, and Python SDK."""

from __future__ import annotations

import csv
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

import jsonschema

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from binscope import BinScopeClient
from binscope.cli import main as cli_main
from tests.fixtures import build_asar_fixture, build_pe64_fixture

SARIF_MIN_SCHEMA = {
    "type": "object",
    "required": ["version", "runs"],
    "properties": {
        "version": {"const": "2.1.0"},
        "runs": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "required": ["tool", "results"],
                "properties": {
                    "tool": {"type": "object", "required": ["driver"]},
                    "results": {"type": "array"},
                },
            },
        },
    },
}

CYCLONEDX_MIN_SCHEMA = {
    "type": "object",
    "required": ["bomFormat", "specVersion", "serialNumber", "version", "metadata", "components"],
    "properties": {
        "bomFormat": {"const": "CycloneDX"},
        "specVersion": {"const": "1.5"},
        "components": {"type": "array"},
    },
}

SPDX_MIN_SCHEMA = {
    "type": "object",
    "required": ["spdxVersion", "dataLicense", "SPDXID", "name", "documentNamespace", "creationInfo", "packages", "relationships"],
    "properties": {
        "spdxVersion": {"const": "SPDX-2.3"},
        "dataLicense": {"const": "CC0-1.0"},
        "packages": {"type": "array", "minItems": 1},
        "relationships": {"type": "array", "minItems": 1},
    },
}


class Phase5And6EcosystemTests(unittest.TestCase):
    def test_sdk_spdx_cyclonedx_sarif_csv_and_sbom_diff(self) -> None:
        asar_v1 = build_asar_fixture(
            {"package.json": json.dumps({"name": "cli", "version": "1.0.0", "dependencies": {"axios": "1.5.0"}}).encode("utf-8")}
        )
        asar_v2 = build_asar_fixture(
            {
                "package.json": json.dumps(
                    {"name": "cli", "version": "1.1.0", "dependencies": {"axios": "1.6.0", "lodash": "4.17.20"}}
                ).encode("utf-8")
            }
        )

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            p1 = tdir / "v1.asar"
            p2 = tdir / "v2.asar"
            pe_p = tdir / "app.exe"
            p1.write_bytes(asar_v1)
            p2.write_bytes(asar_v2)
            pe_p.write_bytes(build_pe64_fixture(aslr=True, dep=True, cfg=True, signed=True))

            client = BinScopeClient(cache_dir=tdir / "cache")
            r2 = client.scan_file(p2)

            # Validate SARIF, CycloneDX, SPDX against schemas
            sarif_doc = json.loads(client.export_report(r2, "sarif"))
            cdx_doc = json.loads(client.export_sbom(r2, "cyclonedx"))
            spdx_doc = json.loads(client.export_sbom(r2, "spdx"))

            jsonschema.validate(sarif_doc, SARIF_MIN_SCHEMA)
            jsonschema.validate(cdx_doc, CYCLONEDX_MIN_SCHEMA)
            jsonschema.validate(spdx_doc, SPDX_MIN_SCHEMA)

            # Validate CSV export rows
            csv_text = client.export_report(r2, "csv")
            rows = list(csv.reader(io.StringIO(csv_text)))
            self.assertGreaterEqual(len(rows), 2)
            self.assertEqual(rows[0][0], "target")

            # SBOM Diff captures dependency addition & version upgrade
            diff = client.diff(p1, p2)
            self.assertIn("npm:lodash@4.17.20", diff.sbom_diff["added_components"])
            self.assertTrue(
                any(ch["component"] == "npm:axios" and ch["baseline_version"] == "1.5.0" and ch["target_version"] == "1.6.0" for ch in diff.sbom_diff["changed_versions"])
            )

            # CLI `sbom` supports both spdx and directory targets
            spdx_out = tdir / "dir_spdx.json"
            self.assertEqual(cli_main(["sbom", str(p2), "--format", "spdx", "-o", str(spdx_out)]), 0)
            jsonschema.validate(json.loads(spdx_out.read_text(encoding="utf-8")), SPDX_MIN_SCHEMA)

            csv_out = tdir / "scan.csv"
            self.assertEqual(cli_main(["scan", str(pe_p), "--format", "csv", "-o", str(csv_out)]), 0)
            self.assertTrue(csv_out.read_text(encoding="utf-8").startswith("target,sha256"))


if __name__ == "__main__":
    unittest.main()
