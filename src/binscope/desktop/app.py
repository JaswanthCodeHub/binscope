"""Cross-platform Desktop Application shell and launcher for BinScope."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import webbrowser
from pathlib import Path
from typing import Any, Sequence

from binscope import __version__
from binscope.dashboard.server import create_dashboard_server


def find_chromium_app_browser() -> str | None:
    """Locate Microsoft Edge or Google Chrome executable for standalone --app window mode."""
    candidates: list[str] = []
    if sys.platform == "win32":
        pf = os.environ.get("ProgramFiles", r"C:\Program Files")
        pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        local = os.environ.get("LOCALAPPDATA", "")
        candidates = [
            str(Path(pf86) / "Microsoft" / "Edge" / "Application" / "msedge.exe"),
            str(Path(pf) / "Microsoft" / "Edge" / "Application" / "msedge.exe"),
            str(Path(pf) / "Google" / "Chrome" / "Application" / "chrome.exe"),
            str(Path(pf86) / "Google" / "Chrome" / "Application" / "chrome.exe"),
            *(
                [str(Path(local) / "Google" / "Chrome" / "Application" / "chrome.exe")]
                if local
                else []
            ),
        ]
    elif sys.platform == "darwin":
        candidates = [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ]
    else:
        for name in ("google-chrome", "chromium", "chromium-browser", "microsoft-edge"):
            found = shutil.which(name)
            if found:
                candidates.append(found)

    for c in candidates:
        p = Path(c)
        if p.is_file():
            return str(p)
    return None


def has_pyside6_webengine() -> bool:
    try:
        import PySide6.QtWebEngineWidgets  # type: ignore[import-not-found] # noqa: F401
        return True
    except ImportError:
        return False


def create_desktop_shortcut(target_dir: str | Path | None = None) -> Path:
    """Create a cross-platform desktop/Start-Menu launcher entry without needing elevation."""
    python_exe = sys.executable
    if sys.platform == "win32":
        base = Path(target_dir) if target_dir else (
            Path(os.environ.get("APPDATA", str(Path.home())))
            / "Microsoft"
            / "Windows"
            / "Start Menu"
            / "Programs"
            / "BinScope"
        )
        base.mkdir(parents=True, exist_ok=True)
        cmd_path = base / "BinScope Desktop.cmd"
        cmd_path.write_text(
            f'@echo off\r\n"{python_exe}" -m binscope desktop\r\n',
            encoding="utf-8",
        )
        return cmd_path

    if sys.platform == "darwin":
        base = Path(target_dir) if target_dir else (Path.home() / "Applications" / "BinScope.command")
        base.parent.mkdir(parents=True, exist_ok=True)
        out = base / "BinScope.command" if base.is_dir() else base
        out.write_text(f'#!/usr/bin/env bash\n"{python_exe}" -m binscope desktop\n', encoding="utf-8")
        out.chmod(0o755)
        return out

    base = Path(target_dir) if target_dir else (Path.home() / ".local" / "share" / "applications")
    base.mkdir(parents=True, exist_ok=True)
    desktop_file = base / "binscope.desktop"
    desktop_file.write_text(
        "\n".join(
            [
                "[Desktop Entry]",
                "Type=Application",
                "Name=BinScope Security Platform",
                f"Comment=Offline Binary & Supply-Chain Security Platform v{__version__}",
                f'Exec="{python_exe}" -m binscope desktop',
                "Terminal=false",
                "Categories=Security;Development;",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    desktop_file.chmod(0o755)
    return desktop_file


def _launch_qt_window(url: str) -> None:  # pragma: no cover - requires optional PySide6 GUI display
    from PySide6.QtCore import QUrl  # type: ignore[import-not-found]
    from PySide6.QtWebEngineWidgets import QWebEngineView  # type: ignore[import-not-found]
    from PySide6.QtWidgets import QApplication, QMainWindow  # type: ignore[import-not-found]

    app = QApplication([f"BinScope {__version__}"])
    win = QMainWindow()
    win.setWindowTitle(f"BinScope Security Platform v{__version__}")
    win.resize(1360, 860)
    view = QWebEngineView(win)
    view.setUrl(QUrl(url))
    win.setCentralWidget(view)
    win.show()
    app.exec()


def _launch_tk_controller(url: str, server_shutdown_cb: Any) -> None:  # pragma: no cover - interactive GUI loop
    import tkinter as tk

    root = tk.Tk()
    root.title(f"BinScope Desktop v{__version__}")
    root.geometry("430x190")
    root.resizable(False, False)
    tk.Label(root, text=f"BinScope Security Platform v{__version__}", font=("Segoe UI", 12, "bold")).pack(pady=(16, 4))
    tk.Label(root, text=f"Local-first desktop server active at:\n{url}", font=("Segoe UI", 9)).pack(pady=(0, 12))
    btn_frame = tk.Frame(root)
    btn_frame.pack()
    tk.Button(btn_frame, text="Open Dashboard Window", width=22, command=lambda: webbrowser.open(url)).pack(side="left", padx=6)
    tk.Button(btn_frame, text="Stop & Exit", width=12, command=root.destroy).pack(side="left", padx=6)
    root.protocol("WM_DELETE_WINDOW", root.destroy)
    try:
        root.mainloop()
    finally:
        server_shutdown_cb()


def launch_desktop_app(
    *,
    port: int = 0,
    db_path: str | Path | None = None,
    backend: str = "auto",
    open_window: bool = True,
) -> dict[str, Any]:
    """Start loopback desktop backend and open Qt WebEngine, Chromium App window, or Tk controller."""
    srv, _tok = create_dashboard_server(
        host="127.0.0.1",
        port=port,
        db_path=db_path,
        allow_local_paths=True,
        allow_desktop_picker=True,
    )
    url = f"http://127.0.0.1:{srv.server_port}/?desktop=1"
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()

    chosen = backend.lower()
    if chosen == "auto":
        if has_pyside6_webengine():
            chosen = "qt"
        elif find_chromium_app_browser():
            chosen = "app"
        else:
            chosen = "browser"

    if not open_window:
        return {"url": url, "port": srv.server_port, "backend": chosen, "server": srv}

    try:
        if chosen == "qt" and has_pyside6_webengine():
            _launch_qt_window(url)
        elif chosen == "app":
            exe = find_chromium_app_browser()
            if exe and Path(exe).is_file():
                with tempfile.TemporaryDirectory(prefix="binscope_ui_") as profile_dir:
                    proc = subprocess.Popen(  # noqa: S603 - validated Chromium/Edge binary with fixed app flags
                        [exe, f"--app={url}", f"--user-data-dir={profile_dir}", "--new-window"],
                        shell=False,
                    )
                    proc.wait()
            else:
                _launch_tk_controller(url, srv.shutdown)
        else:
            webbrowser.open(url)
            _launch_tk_controller(url, srv.shutdown)
    finally:
        srv.shutdown()
        srv.server_close()

    return {"url": url, "port": srv.server_port, "backend": chosen}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="binscope-desktop", description="Launch BinScope Desktop Application.")
    parser.add_argument("--port", type=int, default=0, help="Localhost port (default: ephemeral)")
    parser.add_argument("--db-path", help="Custom SQLite workspace path")
    parser.add_argument("--backend", choices=["auto", "qt", "app", "browser"], default="auto", help="Desktop shell backend")
    parser.add_argument("--install-shortcut", action="store_true", help="Create OS application menu launcher and exit")
    args = parser.parse_args(argv)

    if args.install_shortcut:
        created = create_desktop_shortcut()
        print(f"Installed BinScope desktop launcher: {created}")
        return 0

    launch_desktop_app(port=args.port, db_path=args.db_path, backend=args.backend)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
