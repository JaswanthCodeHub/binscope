"""Public Python SDK for embedding BinScope binary auditing and release verification in Python apps."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from binscope import __version__
from binscope.analyzers.indicators import load_binary_file
from binscope.diff import diff_reports
from binscope.engine import analyze_bytes, analyze_file, scan_directory
from binscope.intelligence import PolicyVerdict, evaluate_policy, explain_report, load_policy
from binscope.models import ArtifactReport, DiffReport, SignatureVerification
from binscope.perf import get_resource_profile
from binscope.release import build_release_bundle
from binscope.reporters.csv_report import render_scan_csv
from binscope.reporters.html_report import render_scan_html
from binscope.reporters.markdown import render_scan_markdown
from binscope.reporters.sarif import render_scan_sarif
from binscope.reporters.sbom import render_cyclonedx_sbom
from binscope.reporters.spdx import render_spdx_sbom
from binscope.utils import detect_artifact_type
from binscope.verify import verify_artifact_signature


class BinScopeClient:
    """High-level ergonomic Python SDK facade over BinScope core analyzers and gates."""

    def __init__(
        self,
        *,
        profile: str = "balanced",
        use_cache: bool = True,
        cache_dir: str | Path | None = None,
        rules_path: str | Path | None = None,
        yara_path: str | Path | None = None,
        cve_db_path: str | Path | None = None,
        suppressions_path: str | Path | None = None,
    ) -> None:
        self.profile = profile
        self.use_cache = use_cache
        self.cache_dir = cache_dir
        self.rules_path = rules_path
        self.yara_path = yara_path
        self.cve_db_path = cve_db_path
        self.suppressions_path = suppressions_path

    @property
    def version(self) -> str:
        return __version__

    def scan_file(self, target: str | Path, *, online_osv: bool = False) -> ArtifactReport:
        return analyze_file(
            target,
            rules_path=self.rules_path,
            yara_path=self.yara_path,
            cve_db_path=self.cve_db_path,
            online_osv=online_osv,
            profile_name=self.profile,
            use_cache=self.use_cache,
            cache_dir=self.cache_dir,
            suppressions_path=self.suppressions_path,
        )

    def scan_bytes(self, data: bytes, name: str) -> ArtifactReport:
        return analyze_bytes(
            data,
            target_name=name,
            yara_path=self.yara_path,
            cve_db_path=self.cve_db_path,
        )

    def scan_directory(self, directory: str | Path, *, max_files: int = 200) -> list[ArtifactReport]:
        return scan_directory(
            directory,
            rules_path=self.rules_path,
            max_files=max_files,
            yara_path=self.yara_path,
            cve_db_path=self.cve_db_path,
            profile_name=self.profile,
            use_cache=self.use_cache,
            cache_dir=self.cache_dir,
        )

    def diff(self, baseline: str | Path, target: str | Path) -> DiffReport:
        b = self.scan_file(baseline)
        t = self.scan_file(target)
        return diff_reports(b, t)

    def verify(
        self,
        target: str | Path,
        *,
        sigstore_bundle: str | Path | None = None,
        checksums_path: str | Path | None = None,
        follow_symlinks: bool = False,
    ) -> SignatureVerification:
        p = Path(target)
        if p.is_symlink() and not follow_symlinks:
            raise ValueError(f"Refusing symlink verify target '{p.name}' without follow_symlinks=True")
        profile = get_resource_profile(self.profile)
        data = load_binary_file(p, max_bytes=profile.max_file_bytes)
        atype = detect_artifact_type(p, data)
        return verify_artifact_signature(
            data,
            atype,
            target_path=p,
            sigstore_bundle=sigstore_bundle,
            checksums_path=checksums_path,
        )

    def export_sbom(self, report: ArtifactReport, fmt: str = "cyclonedx") -> str:
        if fmt.lower() == "spdx":
            return render_spdx_sbom(report)
        return render_cyclonedx_sbom(report)

    def export_report(self, report: ArtifactReport, fmt: str = "json") -> str:
        low = fmt.lower()
        if low == "sarif":
            return render_scan_sarif(report)
        if low == "html":
            return render_scan_html(report)
        if low == "markdown":
            return render_scan_markdown(report)
        if low == "csv":
            return render_scan_csv(report)
        if low == "spdx":
            return render_spdx_sbom(report)
        if low == "cyclonedx":
            return render_cyclonedx_sbom(report)
        import json

        return json.dumps(report.to_dict(), indent=2)

    def explain(self, report: ArtifactReport) -> dict[str, Any]:
        return explain_report(report)

    def evaluate_policy(
        self,
        report: ArtifactReport,
        policy_path: str | Path,
        diff: DiffReport | None = None,
    ) -> PolicyVerdict:
        return evaluate_policy(report, load_policy(policy_path), diff=diff)

    def release_bundle(
        self,
        target_dir: str | Path,
        output_dir: str | Path,
        *,
        baseline_dir: str | Path | None = None,
    ) -> dict[str, Any]:
        return build_release_bundle(
            target_dir,
            output_dir,
            baseline_dir=baseline_dir,
            rules_path=self.rules_path,
        )
