"""Generate portable/PyInstaller build specifications and desktop packaging helpers (no fabricated binaries)."""

from __future__ import annotations

import json
import platform
import sys
from pathlib import Path


def generate_packaging_plan(output_dir: str | Path) -> dict[str, str]:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    spec_text = """# -*- mode: python ; coding: utf-8 -*-
# PyInstaller specification for building standalone BinScope Desktop executable.
# Note: Community/dev builds produced outside official signing keys are unsigned and labeled as such.
a = Analysis(
    ['src/binscope/desktop/app.py'],
    pathex=['src'],
    binaries=[],
    datas=[('src/binscope/vuln/data/offline_cves.json', 'binscope/vuln/data')],
    hiddenimports=['binscope.ai', 'binscope.analyzers.containers'],
    hookspath=[],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, [],
    exclude_binaries=True,
    name='BinScope',
    console=False,
)
coll = COLLECT(exe, a.binaries, a.zipfiles, a.datas, name='BinScope')
"""
    spec_path = out / "BinScope.spec"
    spec_path.write_text(spec_text, encoding="utf-8")

    manifest = {
        "host_os": platform.system(),
        "python": sys.version.split()[0],
        "pyinstaller_spec": str(spec_path),
        "wheel_entrypoint": "binscope-desktop",
        "unsigned_build_notice": "Self-compiled binaries without publisher Authenticode/Apple notarization remain clearly labeled as unsigned.",
    }
    manifest_path = out / "desktop_packaging_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {"spec": str(spec_path), "manifest": str(manifest_path)}


if __name__ == "__main__":
    target = Path(__file__).resolve().parents[1] / "dist" / "desktop-spec"
    print(json.dumps(generate_packaging_plan(target), indent=2))
