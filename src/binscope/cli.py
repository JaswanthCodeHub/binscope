"""Command-line interface for BinScope."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from binscope import __version__
from binscope.ai import GroqSecurityAssistant
from binscope.analyzers.indicators import load_binary_file
from binscope.cache import ScanCache
from binscope.dashboard.server import create_dashboard_server
from binscope.desktop.app import create_desktop_shortcut, launch_desktop_app
from binscope.diff import diff_reports
from binscope.engine import analyze_file, scan_directory
from binscope.integrations.rea import build_rea_followup_plan
from binscope.intelligence import evaluate_policy, explain_report, load_policy
from binscope.models import SEVERITY_ORDER
from binscope.mcp_server import ReadOnlyMCPServer
from binscope.perf import get_resource_profile
from binscope.plugins import PluginManager
from binscope.release import _combined_sarif, build_release_bundle
from binscope.reporters.csv_report import render_dir_csv, render_scan_csv
from binscope.reporters.html_report import render_diff_html, render_scan_html
from binscope.reporters.markdown import render_diff_markdown, render_scan_markdown
from binscope.reporters.pdf_report import render_diff_pdf, render_scan_pdf
from binscope.reporters.sarif import render_diff_sarif, render_scan_sarif
from binscope.reporters.sbom import render_cyclonedx_sbom
from binscope.reporters.spdx import render_spdx_sbom
from binscope.reporters.terminal import render_diff_terminal, render_scan_terminal
from binscope.rules.capabilities import IMPORT_CAPABILITY_RULES
from binscope.utils import detect_artifact_type
from binscope.verify import verify_artifact_signature
from binscope.vuln.updater import get_vuln_db_status, rollback_vuln_db, update_vuln_db


def _write_or_print(text: str | bytes, output_path: str | None) -> None:
    if isinstance(text, bytes):
        if not output_path:
            sys.stdout.buffer.write(text)
            sys.stdout.buffer.flush()
            return
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(text)
        return
    if output_path:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
    else:
        print(text)


def _exceeds_threshold(severities: list[str], threshold: str | None) -> bool:
    if not threshold:
        return False
    min_rank = SEVERITY_ORDER[threshold]
    return any(SEVERITY_ORDER.get(s, 0) >= min_rank for s in severities)


def _cmd_scan(args: argparse.Namespace) -> int:
    target_path = Path(args.target)
    if target_path.is_dir():
        # Support `binscope scan ./release` uniformly in addition to `binscope scan-dir`
        args.directory = args.target
        args.max_files = getattr(args, "max_files", 200)
        return _cmd_scan_dir(args)

    report = analyze_file(
        args.target,
        rules_path=args.rules,
        rea_bundle_path=args.rea_bundle,
        yara_path=args.yara,
        yara_timeout=args.yara_timeout,
        cve_db_path=args.cve_db,
        online_osv=args.online_osv,
        profile_name=args.profile,
        use_cache=not args.no_cache,
        cache_dir=args.cache_dir,
        suppressions_path=args.suppressions,
    )

    if getattr(args, "use_plugins", False):
        pm = PluginManager(plugins_dir=getattr(args, "plugins_dir", None))
        plugin_runs = pm.execute_rule_plugins(report)
        if plugin_runs:
            report.format_details["plugin_executions"] = plugin_runs

    if args.explain:
        report.format_details["explanation"] = explain_report(report)

    policy_verdict = None
    if args.policy:
        policy_verdict = evaluate_policy(report, load_policy(args.policy))
        report.format_details["policy_verdict"] = policy_verdict.to_dict()

    if args.rea_plan:
        plan = build_rea_followup_plan(report)
        Path(args.rea_plan).write_text(json.dumps(plan, indent=2), encoding="utf-8")

    fmt = args.format
    if fmt == "json":
        rendered = json.dumps(report.to_dict(), indent=2)
    elif fmt == "sarif":
        rendered = render_scan_sarif(report)
    elif fmt == "markdown":
        rendered = render_scan_markdown(report)
    elif fmt == "html":
        rendered = render_scan_html(report)
    elif fmt == "csv":
        rendered = render_scan_csv(report)
    elif fmt == "spdx":
        rendered = render_spdx_sbom(report)
    elif fmt == "cyclonedx":
        rendered = render_cyclonedx_sbom(report)
    elif fmt == "pdf":
        rendered = render_scan_pdf(report)
    else:
        rendered = render_scan_terminal(report)

    _write_or_print(rendered, args.output)

    if policy_verdict is not None and not policy_verdict.passed:
        return 2
    if _exceeds_threshold([f.severity for f in report.findings], args.fail_on):
        return 2
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    baseline = analyze_file(args.baseline, rules_path=args.rules, suppressions_path=args.suppressions)
    target = analyze_file(args.target, rules_path=args.rules, suppressions_path=args.suppressions)
    diff = diff_reports(baseline, target)

    policy_verdict = None
    if args.policy:
        policy_verdict = evaluate_policy(target, load_policy(args.policy), diff=diff)

    fmt = args.format
    if fmt == "json":
        rendered = json.dumps(diff.to_dict(), indent=2)
    elif fmt == "sarif":
        rendered = render_diff_sarif(diff)
    elif fmt == "markdown":
        rendered = render_diff_markdown(diff)
    elif fmt == "html":
        rendered = render_diff_html(diff)
    elif fmt == "pdf":
        rendered = render_diff_pdf(diff)
    else:
        rendered = render_diff_terminal(diff)

    _write_or_print(rendered, args.output)

    if policy_verdict is not None and not policy_verdict.passed:
        return 2
    if args.fail_on_regression and diff.has_regressions():
        return 2
    if _exceeds_threshold([str(f.get("severity", "info")) for f in diff.added_findings], args.fail_on):
        return 2
    return 0


def _cmd_rules(_args: argparse.Namespace) -> int:
    print("Built-in Capability Rules:")
    for rule in IMPORT_CAPABILITY_RULES:
        print(f"  - {rule['rule_id']:<24} [{rule['severity'].upper():<6}] {rule['title']}")
    print("\nAdditional built-in checks cover PE/ELF/Mach-O hardening, packing/entropy,")
    print("Electron ASAR security flags, Android AXML/APK permissions, and secret/IOC scanning.")
    return 0


def _cmd_scan_dir(args: argparse.Namespace) -> int:
    def _progress(done: int, total: int, name: str) -> None:
        if getattr(args, "progress", False):
            print(f"[{done}/{total}] {name}", file=sys.stderr)

    reports = scan_directory(
        args.directory,
        rules_path=args.rules,
        max_files=args.max_files,
        yara_path=getattr(args, "yara", None),
        cve_db_path=getattr(args, "cve_db", None),
        profile_name=getattr(args, "profile", "balanced"),
        use_cache=not getattr(args, "no_cache", False),
        cache_dir=getattr(args, "cache_dir", None),
        timeout_seconds=getattr(args, "timeout", None),
        progress_cb=_progress if getattr(args, "progress", False) else None,
        json_logs=getattr(args, "log_json", False),
        isolated_workers=getattr(args, "isolated_workers", False),
    )
    if args.format == "json":
        rendered = json.dumps([r.to_dict() for r in reports], indent=2)
    elif args.format == "csv":
        rendered = render_dir_csv(reports)
    elif args.format == "sarif":
        rendered = _combined_sarif(reports)
    elif args.format == "html":
        import html as _html

        rows = "".join(
            f"<tr><td><code>{_html.escape(r.target_name)}</code></td>"
            f"<td>{_html.escape(r.artifact_type.upper())}</td>"
            f"<td>{_html.escape(r.architecture)}</td>"
            f"<td>{r.risk_score}/100</td>"
            f"<td>{_html.escape(r.max_severity().upper())}</td>"
            f"<td>{len(r.findings)}</td></tr>"
            for r in reports
        )
        rendered = (
            "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
            "<title>BinScope Directory Audit</title></head>"
            "<body style='font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;padding:24px'>"
            f"<h1>BinScope Directory Audit ({len(reports)} artifact(s))</h1>"
            "<table border='1' cellpadding='6' cellspacing='0' style='border-collapse:collapse;border-color:#334155'>"
            "<thead><tr><th>Artifact</th><th>Type</th><th>Arch</th><th>Risk</th><th>Max</th><th>Findings</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></body></html>"
        )
    elif args.format == "markdown":
        lines = [
            f"# BinScope Release Directory Audit (`{Path(args.directory).name}`)",
            "",
            f"Scanned **{len(reports)}** artifact(s).",
            "",
            "| Artifact | Type | Arch | Risk Score | Max Severity | Findings |",
            "|---|---|---|---|---|---|",
        ]
        for r in reports:
            lines.append(
                f"| `{r.target_name}` | `{r.artifact_type.upper()}` | `{r.architecture}` | "
                f"**{r.risk_score}/100** | `{r.max_severity().upper()}` | {len(r.findings)} |"
            )
        rendered = "\n".join(lines) + "\n"
    else:
        lines = [
            "=" * 72,
            f"BinScope Directory Audit: {args.directory} ({len(reports)} artifact(s))",
            "=" * 72,
        ]
        for r in reports:
            lines.append(
                f"  - {r.target_name:<34} [{r.artifact_type.upper():<5} / {r.architecture:<7}] "
                f"risk={r.risk_score:>3}/100  max={r.max_severity().upper():<8}  findings={len(r.findings)}"
            )
        if not reports:
            lines.append("  No supported binary or package artifacts found.")
        lines.append("=" * 72)
        rendered = "\n".join(lines)

    _write_or_print(rendered, args.output)
    all_sevs = [f.severity for r in reports for f in r.findings]
    if _exceeds_threshold(all_sevs, args.fail_on):
        return 2
    return 0


def _cmd_sbom(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if target.is_dir():
        reports = scan_directory(target, rules_path=args.rules)
        if not reports:
            raise ValueError(f"No supported binary or package artifacts found in '{target}'")
        if args.format == "spdx":
            rendered = json.dumps([json.loads(render_spdx_sbom(r)) for r in reports], indent=2)
        else:
            rendered = json.dumps([json.loads(render_cyclonedx_sbom(r)) for r in reports], indent=2)
    else:
        report = analyze_file(target, rules_path=args.rules)
        rendered = render_spdx_sbom(report) if args.format == "spdx" else render_cyclonedx_sbom(report)
    _write_or_print(rendered, args.output)
    return 0


def _cmd_release(args: argparse.Namespace) -> int:
    summary = build_release_bundle(
        args.directory,
        args.output_dir,
        baseline_dir=args.baseline_dir,
        rules_path=args.rules,
        max_files=args.max_files,
    )
    print(
        f"BinScope release bundle generated in '{summary['output_dir']}': "
        f"{summary['artifact_count']} binary/package(s) audited, "
        f"{summary['checksum_count']} SHA-256 checksum(s), "
        f"max severity={summary['max_severity'].upper()}."
    )
    if args.fail_on_regression and summary["has_regression"]:
        return 2
    if _exceeds_threshold(summary["all_severities"], args.fail_on):
        return 2
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    p = Path(args.target)
    if p.is_symlink():
        raise ValueError(f"Refusing symbolic link target '{p.name}'")
    if not p.is_file():
        raise FileNotFoundError(f"Target not found: {p}")
    profile = get_resource_profile("balanced")
    data = load_binary_file(p, max_bytes=profile.max_file_bytes)
    atype = detect_artifact_type(p, data)
    sig = verify_artifact_signature(
        data,
        atype,
        target_path=p,
        sigstore_bundle=args.sigstore,
        checksums_path=args.checksums,
    )
    if args.format == "json":
        from dataclasses import asdict

        rendered = json.dumps(asdict(sig), indent=2)
    else:
        rendered = "\n".join(
            [
                f"Target        : {p.name} ({atype.upper()})",
                f"Status        : {sig.status.upper()}",
                f"Scheme        : {sig.scheme}",
                f"Trust Verified: {sig.trust_verified}",
                f"Signer        : {sig.signer or '-'}",
                f"Issuer        : {sig.issuer or '-'}",
                f"Algorithm     : {sig.algorithm or '-'}",
                f"Details       : {sig.details}",
            ]
        )
    _write_or_print(rendered, args.output)
    if args.require_valid and sig.status != "valid":
        return 2
    if sig.status == "invalid":
        return 2
    return 0


def _cmd_update_db(args: argparse.Namespace) -> int:
    if args.status:
        info = get_vuln_db_status(db_dir=args.db_dir)
    elif args.rollback:
        info = rollback_vuln_db(db_dir=args.db_dir)
    else:
        info = update_vuln_db(
            source_files=args.source_file,
            osv_ecosystems=args.osv_ecosystem,
            include_kev=args.include_kev,
            epss_cves=args.epss_cve,
            db_dir=args.db_dir,
        )
    if args.format == "json":
        print(json.dumps(info, indent=2))
    else:
        for k, v in info.items():
            print(f"{k:<20}: {v}")
    return 0


def _cmd_plugin(args: argparse.Namespace) -> int:
    pm = PluginManager(plugins_dir=getattr(args, "plugins_dir", None))
    action = args.plugin_action
    if action == "list":
        items = [p.to_dict() for p in pm.list_plugins()]
        print(json.dumps({"plugins": items}, indent=2))
        return 0
    if action == "install":
        res = pm.install_local(args.target)
        print(json.dumps(res.to_dict(), indent=2))
        return 0 if res.valid else 3
    if action == "validate":
        res = pm.validate_plugin(args.plugin_id)
        print(json.dumps(res.to_dict(), indent=2))
        return 0 if res.valid else 3
    if action == "enable":
        res = pm.enable_plugin(args.plugin_id)
        print(json.dumps(res.to_dict(), indent=2))
        return 0
    if action == "disable":
        res = pm.disable_plugin(args.plugin_id)
        print(json.dumps(res.to_dict(), indent=2))
        return 0
    if action == "remove":
        ok = pm.remove_plugin(args.plugin_id)
        print(json.dumps({"removed": ok, "plugin_id": args.plugin_id}, indent=2))
        return 0 if ok else 1
    return 1


def _cmd_mcp(args: argparse.Namespace) -> int:  # pragma: no cover - interactive stdio loop
    srv = ReadOnlyMCPServer(args.workspace_root)
    srv.serve_stdio()
    return 0


def _cmd_desktop(args: argparse.Namespace) -> int:  # pragma: no cover - interactive desktop GUI
    if args.install_shortcut:
        p = create_desktop_shortcut()
        print(f"Created BinScope desktop launcher: {p}")
        return 0
    launch_desktop_app(port=args.port, db_path=args.db_path, backend=args.backend)
    return 0


def _cmd_ai(args: argparse.Namespace) -> int:
    assistant = GroqSecurityAssistant()
    rep_dict = None
    if args.target:
        rep_dict = analyze_file(args.target).to_dict()
    if args.preview:
        prev = assistant.build_privacy_preview(args.question, report_dict=rep_dict)
        print(json.dumps(prev, indent=2))
        return 0
    res = assistant.ask(
        args.question,
        report_dict=rep_dict,
        selected_model=args.model,
        provider="offline" if args.offline else "groq",
        allow_external_ai=bool(args.opt_in_groq),
    )
    if args.format == "json":
        print(json.dumps(res, indent=2))
    else:
        print(res["answer"])
    return 0


def _cmd_dashboard(args: argparse.Namespace) -> int:  # pragma: no cover - interactive server loop
    import webbrowser

    server, token = create_dashboard_server(
        host=args.host,
        port=args.port,
        db_path=args.db_path,
        auth_token=args.auth_token,
        allowed_roots=getattr(args, "allowed_root", None) or None,
        allow_local_paths=getattr(args, "allow_local_paths", None),
    )
    url = f"http://{args.host}:{server.server_port}/"
    print(f"BinScope Dashboard running at {url} (Ctrl+C to stop)")
    if token:
        print(f"Non-loopback bind authentication enabled. Bearer token: {token}")
    if args.open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="binscope",
        description="BinScope — Binary supply-chain, capability, and release-diff auditor.",
    )
    parser.add_argument("--version", action="version", version=f"binscope {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Audit a single binary or package artifact")
    scan_p.add_argument("target", help="Path to PE, ELF, Mach-O, ASAR, APK, or ZIP artifact")
    scan_p.add_argument(
        "-f",
        "--format",
        choices=["terminal", "json", "sarif", "markdown", "html", "pdf", "csv", "spdx", "cyclonedx"],
        default="terminal",
        help="Output report format",
    )
    scan_p.add_argument("-o", "--output", help="Write report output to file instead of stdout")
    scan_p.add_argument("--rules", help="Path to custom YAML detection rules")
    scan_p.add_argument("--yara", help="Path to YARA rule file or directory")
    scan_p.add_argument("--yara-timeout", type=float, default=10.0, help="YARA scan timeout in seconds")
    scan_p.add_argument("--cve-db", help="Path to custom offline CVE JSON database")
    scan_p.add_argument("--online-osv", action="store_true", help="Opt in to querying OSV.dev for extracted components")
    scan_p.add_argument("--profile", choices=["low", "balanced", "fast"], default="balanced", help="Resource budget profile")
    scan_p.add_argument("--no-cache", action="store_true", help="Disable content-addressed scan cache")
    scan_p.add_argument("--cache-dir", help="Custom cache directory")
    scan_p.add_argument("--suppressions", help="Path to YAML/JSON suppressions file (requires reason and expires)")
    scan_p.add_argument("--policy", help="Path to declarative .binscope-policy.yml gate file")
    scan_p.add_argument("--explain", action="store_true", help="Attach deterministic offline security explanation")
    scan_p.add_argument("--use-plugins", action="store_true", help="Run enabled SHA-256 verified rule plugins on the report")
    scan_p.add_argument("--plugins-dir", help="Custom plugin installation directory")
    scan_p.add_argument("--rea-bundle", help="Path to exported REA JSON evidence bundle")
    scan_p.add_argument("--rea-plan", help="Write a Ghidra/JADX/REA follow-up checklist JSON")
    scan_p.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        help="Exit with code 2 if any finding meets or exceeds severity threshold",
    )
    scan_p.set_defaults(func=_cmd_scan)

    diff_p = sub.add_parser("diff", help="Compare two artifact versions for security and capability deltas")
    diff_p.add_argument("baseline", help="Path to older baseline artifact")
    diff_p.add_argument("target", help="Path to newer target artifact")
    diff_p.add_argument(
        "-f",
        "--format",
        choices=["terminal", "json", "sarif", "markdown", "html", "pdf"],
        default="terminal",
        help="Output report format",
    )
    diff_p.add_argument("-o", "--output", help="Write diff output to file instead of stdout")
    diff_p.add_argument("--rules", help="Path to custom YAML detection rules")
    diff_p.add_argument("--suppressions", help="Path to suppressions YAML/JSON file")
    diff_p.add_argument("--policy", help="Path to declarative release policy YAML")
    diff_p.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit with code 2 if hardening regressions or new high/critical findings appear",
    )
    diff_p.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        help="Exit with code 2 if any newly added finding meets or exceeds severity threshold",
    )
    diff_p.set_defaults(func=_cmd_diff)

    rules_p = sub.add_parser("rules", help="List built-in capability detection rules")
    rules_p.set_defaults(func=_cmd_rules)

    dir_p = sub.add_parser("scan-dir", help="Recursively audit all binary/package artifacts in a release folder")
    dir_p.add_argument("directory", help="Directory containing binaries or release artifacts")
    dir_p.add_argument(
        "-f",
        "--format",
        choices=["terminal", "json", "markdown", "sarif", "html", "csv"],
        default="terminal",
        help="Output report format",
    )
    dir_p.add_argument("-o", "--output", help="Write report output to file instead of stdout")
    dir_p.add_argument("--rules", help="Path to custom YAML detection rules")
    dir_p.add_argument("--max-files", type=int, default=200, help="Maximum artifacts to audit")
    dir_p.add_argument("--profile", choices=["low", "balanced", "fast"], default="balanced", help="Resource budget profile")
    dir_p.add_argument("--no-cache", action="store_true", help="Disable content-addressed scan cache")
    dir_p.add_argument("--cache-dir", help="Custom cache directory")
    dir_p.add_argument("--timeout", type=float, help="Overall directory scan timeout in seconds")
    dir_p.add_argument("--progress", action="store_true", help="Print scan progress to stderr")
    dir_p.add_argument("--log-json", action="store_true", help="Emit structured JSON log events")
    dir_p.add_argument(
        "--isolated-workers",
        action="store_true",
        help="Run batch parsers in isolated worker processes instead of threads",
    )
    dir_p.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        help="Exit with code 2 if any artifact finding meets or exceeds severity threshold",
    )
    dir_p.set_defaults(func=_cmd_scan_dir)

    sbom_p = sub.add_parser("sbom", help="Export CycloneDX v1.5 or SPDX v2.3 SBOM from reverse-engineered binary evidence")
    sbom_p.add_argument("target", help="Path to artifact or release directory")
    sbom_p.add_argument("-f", "--format", choices=["cyclonedx", "spdx"], default="cyclonedx", help="SBOM specification format")
    sbom_p.add_argument("-o", "--output", help="Write SBOM JSON to file instead of stdout")
    sbom_p.add_argument("--rules", help="Path to custom YAML detection rules")
    sbom_p.set_defaults(func=_cmd_sbom)

    rel_p = sub.add_parser(
        "release",
        help="Generate complete release verification bundle (audit Markdown/HTML/SARIF, CycloneDX SBOMs, SHA256SUMS)",
    )
    rel_p.add_argument("directory", help="Release build directory containing artifacts")
    rel_p.add_argument(
        "-o",
        "--output-dir",
        default="binscope-release-bundle",
        help="Output directory for checksums, SBOMs, and audit reports",
    )
    rel_p.add_argument("--baseline-dir", help="Optional previous release directory for regression diffing")
    rel_p.add_argument("--rules", help="Path to custom YAML detection rules")
    rel_p.add_argument("--max-files", type=int, default=200, help="Maximum artifacts to audit")
    rel_p.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit with code 2 if baseline-dir diff detects hardening regressions or new high/critical findings",
    )
    rel_p.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        help="Exit with code 2 if any artifact finding meets or exceeds severity threshold",
    )
    rel_p.set_defaults(func=_cmd_release)

    ver_p = sub.add_parser("verify", help="Verify cryptographic signatures (Authenticode, Mach-O, APK, JAR, Sigstore, SHA256SUMS)")
    ver_p.add_argument("target", help="Path to artifact to verify")
    ver_p.add_argument("--sigstore", help="Path to Sigstore bundle (.sigstore / .bundle)")
    ver_p.add_argument("--checksums", help="Path to SHA256SUMS.txt manifest")
    ver_p.add_argument("-f", "--format", choices=["terminal", "json"], default="terminal")
    ver_p.add_argument("-o", "--output", help="Write output to file instead of stdout")
    ver_p.add_argument("--require-valid", action="store_true", help="Exit 2 unless signature status is strictly 'valid'")
    ver_p.set_defaults(func=_cmd_verify)

    cache_p = sub.add_parser("clear-cache", help="Clear cached scan results")
    cache_p.add_argument("--cache-dir", help="Custom cache directory")
    cache_p.set_defaults(func=lambda a: (print(f"Cleared {ScanCache(cache_dir=a.cache_dir).clear()} cached report(s).") or 0))

    udb_p = sub.add_parser("update-db", help="Update, inspect, or roll back offline vulnerability advisory database")
    udb_p.add_argument("--source-file", action="append", help="Local JSON advisory bundle to merge (repeatable)")
    udb_p.add_argument("--osv-ecosystem", action="append", help="Opt-in OSV ecosystem zip feed (e.g. PyPI, npm, Maven)")
    udb_p.add_argument("--include-kev", action="store_true", help="Opt-in fetch of CISA Known Exploited Vulnerabilities")
    udb_p.add_argument("--epss-cve", action="append", help="Opt-in EPSS score lookup for specific CVE ID(s)")
    udb_p.add_argument("--status", action="store_true", help="Show active DB checksum, freshness, and advisory counts")
    udb_p.add_argument("--rollback", action="store_true", help="Roll back to previous_db.json snapshot")
    udb_p.add_argument("--db-dir", help="Custom vulnerability DB directory")
    udb_p.add_argument("-f", "--format", choices=["terminal", "json"], default="terminal")
    udb_p.set_defaults(func=_cmd_update_db)

    dash_p = sub.add_parser("dashboard", help="Launch local-first web security dashboard (127.0.0.1 by default)")
    dash_p.add_argument("--host", default="127.0.0.1", help="Bind address (non-loopback enforces bearer token auth)")
    dash_p.add_argument("--port", type=int, default=8420, help="HTTP port")
    dash_p.add_argument("--db-path", help="Custom SQLite report store path")
    dash_p.add_argument("--auth-token", help="Bearer token required when binding non-loopback")
    dash_p.add_argument(
        "--allowed-root",
        action="append",
        help="Restrict local path scans to directory root(s) (repeatable)",
    )
    dash_p.add_argument(
        "--allow-local-paths",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enable/disable host filesystem scanning endpoints on dashboard API",
    )
    dash_p.add_argument("--open-browser", action="store_true", help="Open dashboard URL in default browser")
    dash_p.set_defaults(func=_cmd_dashboard)

    desk_p = sub.add_parser("desktop", help="Launch BinScope cross-platform Desktop Application")
    desk_p.add_argument("--port", type=int, default=0, help="Localhost port (default: ephemeral)")
    desk_p.add_argument("--db-path", help="Custom SQLite workspace database path")
    desk_p.add_argument("--backend", choices=["auto", "qt", "app", "browser"], default="auto", help="Desktop shell backend")
    desk_p.add_argument("--install-shortcut", action="store_true", help="Install OS launcher shortcut and exit")
    desk_p.set_defaults(func=_cmd_desktop)

    ai_p = sub.add_parser("ai", help="Query BinScope Groq-only AI or deterministic Offline Security Explanation Engine")
    ai_p.add_argument("question", help="Security question to ask")
    ai_p.add_argument("-t", "--target", help="Optional binary/package to analyze as scan context")
    ai_p.add_argument("--model", default="auto", help="Approved Groq model ID or 'auto'")
    ai_p.add_argument("--offline", action="store_true", help="Force deterministic Offline Security Explanation Engine")
    ai_p.add_argument("--opt-in-groq", action="store_true", help="Explicitly consent to sending scrubbed metadata to Groq API")
    ai_p.add_argument("--preview", action="store_true", help="Show sanitized payload that would be transmitted to Groq and exit")
    ai_p.add_argument("-f", "--format", choices=["terminal", "json"], default="terminal")
    ai_p.set_defaults(func=_cmd_ai)

    plg_p = sub.add_parser("plugin", help="Manage SHA-256 verified, Groq-policy compliant BinScope plugins")
    plg_p.add_argument("--plugins-dir", help="Custom plugin installation directory")
    plg_sub = plg_p.add_subparsers(dest="plugin_action", required=True)
    plg_sub.add_parser("list", help="List installed plugins and verification status")
    pi = plg_sub.add_parser("install", help="Install a local plugin directory in disabled state")
    pi.add_argument("target", help="Path to plugin directory containing manifest.json")
    pv = plg_sub.add_parser("validate", help="Validate manifest, entrypoint path, SHA-256, and Groq AI policy")
    pv.add_argument("plugin_id")
    pe = plg_sub.add_parser("enable", help="Validate and enable an installed plugin")
    pe.add_argument("plugin_id")
    pd = plg_sub.add_parser("disable", help="Disable an installed plugin")
    pd.add_argument("plugin_id")
    pr = plg_sub.add_parser("remove", help="Remove an installed plugin")
    pr.add_argument("plugin_id")
    plg_p.set_defaults(func=_cmd_plugin)

    mcp_p = sub.add_parser("mcp", help="Run read-only workspace-scoped MCP stdio JSON-RPC 2.0 server")
    mcp_p.add_argument("--workspace-root", default=".", help="Workspace directory boundary for read-only MCP tools")
    mcp_p.set_defaults(func=_cmd_mcp)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # pragma: no cover - defensive CLI barrier
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
