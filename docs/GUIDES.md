# BinScope Role Guides

## 1. Developers
- Audit a single compiled build or wheel locally:
  ```bash
  binscope scan dist/my_app.exe --explain
  ```
- Inspect changes before cutting a release:
  ```bash
  binscope diff prev/app.apk dist/app.apk --format markdown
  ```

## 2. Security Engineers & Reverse Engineers
- Combine BinScope triage with custom YARA rules and deep REA/Ghidra sessions:
  ```bash
  binscope scan suspect.dll --yara ./yara-rules --rea-plan ghidra_next_steps.json
  binscope verify suspect.dll --format json
  ```
- Launch the 12-page local dashboard for interactive section/SBOM/signature/diff inspection:
  ```bash
  binscope dashboard --open-browser
  ```

## 3. DevSecOps Teams
- Enforce declarative release gates in CI/CD (`examples/policies/strict-release.yml`):
  ```bash
  binscope diff baseline.exe candidate.exe --policy examples/policies/strict-release.yml --format sarif -o binscope.sarif
  ```
- Integrate GitHub Actions (`action.yml`) or GitLab CI (`examples/gitlab-ci.yml`).

## 4. Open-Source Maintainers
- Attach BinScope's automated release audit workflow (`examples/release-audit-workflow.yml`) so every GitHub Release includes `SHA256SUMS.txt`, SARIF, HTML audit reports, and CycloneDX/SPDX SBOMs.
- Add `.pre-commit-hooks.yaml` to catch accidental binary secrets or extension spoofing before commits land.

## 5. Software Release Managers
- Generate complete release verification bundles in one command:
  ```bash
  binscope release ./dist --output-dir ./release-bundle --baseline-dir ./prev-dist --fail-on-regression
  ```
