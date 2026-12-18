"""Read-only, workspace-scoped Model Context Protocol (MCP) stdio JSON-RPC 2.0 server."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, BinaryIO

from binscope import __version__
from binscope.ai.offline_engine import OfflineSecurityAssistant
from binscope.diff import diff_reports
from binscope.engine import analyze_file
from binscope.reporters.sbom import render_cyclonedx_sbom
from binscope.reporters.spdx import render_spdx_sbom
from binscope.verify import verify_artifact_signature


class MCPWorkspaceError(PermissionError):
    """Raised when an MCP request attempts to access files outside the workspace or via symlinks."""


def _resolve_workspace_file(workspace_root: Path, raw_path: str) -> Path:
    root = workspace_root.resolve()
    cleaned = str(raw_path).strip()
    if not cleaned or "\x00" in cleaned:
        raise MCPWorkspaceError("Invalid empty or null path")
    candidate = Path(cleaned)
    if not candidate.is_absolute():
        candidate = root / candidate
    if candidate.is_symlink():
        raise MCPWorkspaceError(f"Symlink paths are rejected by read-only MCP boundary: {raw_path}")
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise FileNotFoundError(f"Artifact not found in workspace: {raw_path}") from exc
    if resolved.is_symlink():
        raise MCPWorkspaceError("Resolved path is a symlink; access denied")
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise MCPWorkspaceError(f"Access outside workspace root rejected: {raw_path}") from exc
    if not resolved.is_file():
        raise MCPWorkspaceError(f"Target must be a regular file: {raw_path}")
    return resolved


MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "binscope_scan",
        "description": "Read-only static binary security scan within the configured workspace.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Relative or workspace-scoped file path"}},
            "required": ["path"],
        },
    },
    {
        "name": "binscope_inspect_metadata",
        "description": "Inspect file magic, architecture, SHA-256/SHA-512 hashes, hardening flags, and sections.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    },
    {
        "name": "binscope_compare_releases",
        "description": "Compare baseline and target release artifacts for regressions and added capabilities/CVEs.",
        "inputSchema": {
            "type": "object",
            "properties": {"baseline_path": {"type": "string"}, "target_path": {"type": "string"}},
            "required": ["baseline_path", "target_path"],
        },
    },
    {
        "name": "binscope_generate_sbom",
        "description": "Generate CycloneDX 1.5 or SPDX 2.3 SBOM JSON for a workspace artifact.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "format": {"type": "string", "enum": ["cyclonedx", "spdx"], "default": "cyclonedx"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "binscope_verify_signature",
        "description": "Verify Authenticode, Mach-O, APK, JAR, Sigstore, or SHA-256 signatures.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    },
    {
        "name": "binscope_explain_report",
        "description": "Generate an offline, deterministic, evidence-grounded explanation of scan findings.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "question": {"type": "string", "default": "Summarize findings and remediations"},
            },
            "required": ["path"],
        },
    },
]


class ReadOnlyMCPServer:
    """Pure-Python read-only stdio JSON-RPC 2.0 MCP server scoped strictly to workspace_root."""

    def __init__(self, workspace_root: str | Path) -> None:
        self.workspace_root = Path(workspace_root).resolve()

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        args = arguments or {}
        if name == "binscope_scan":
            target = _resolve_workspace_file(self.workspace_root, str(args.get("path", "")))
            rep = analyze_file(target)
            return rep.to_dict()

        if name == "binscope_inspect_metadata":
            target = _resolve_workspace_file(self.workspace_root, str(args.get("path", "")))
            rep = analyze_file(target)
            return {
                "target_name": rep.target_name,
                "artifact_type": rep.artifact_type,
                "architecture": rep.architecture,
                "file_size": rep.file_size,
                "sha256": rep.sha256,
                "sha512": rep.sha512,
                "overall_entropy": rep.overall_entropy,
                "hardening": rep.hardening.__dict__,
                "sections_count": len(rep.sections),
                "imports_count": len(rep.imports),
                "exports_count": len(rep.exports),
                "components_count": len(rep.components),
                "signature": rep.signature.__dict__,
            }

        if name == "binscope_compare_releases":
            base_p = _resolve_workspace_file(self.workspace_root, str(args.get("baseline_path", "")))
            targ_p = _resolve_workspace_file(self.workspace_root, str(args.get("target_path", "")))
            diff = diff_reports(analyze_file(base_p), analyze_file(targ_p))
            return diff.to_dict()

        if name == "binscope_generate_sbom":
            target = _resolve_workspace_file(self.workspace_root, str(args.get("path", "")))
            rep = analyze_file(target)
            fmt = str(args.get("format", "cyclonedx")).lower()
            raw = render_spdx_sbom(rep) if fmt == "spdx" else render_cyclonedx_sbom(rep)
            return json.loads(raw)

        if name == "binscope_verify_signature":
            target = _resolve_workspace_file(self.workspace_root, str(args.get("path", "")))
            rep = analyze_file(target)
            sig = verify_artifact_signature(target, rep.artifact_type, target.read_bytes())
            return sig.__dict__

        if name == "binscope_explain_report":
            target = _resolve_workspace_file(self.workspace_root, str(args.get("path", "")))
            rep = analyze_file(target)
            question = str(args.get("question", "Summarize findings and remediations"))
            return OfflineSecurityAssistant().answer(
                question,
                sanitized_report=rep.to_dict(),
                fallback_reason="Read-only offline MCP server",
            )

        raise ValueError(f"Unknown or disabled MCP tool: {name}")

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any] | None:
        rid = req.get("id")
        method = str(req.get("method", ""))
        params = req.get("params") or {}

        if method == "notifications/initialized" or rid is None:
            return None

        try:
            if method == "initialize":
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "serverInfo": {"name": "binscope-mcp", "version": __version__},
                        "capabilities": {"tools": {"listChanged": False}},
                    },
                }
            if method == "tools/list":
                return {"jsonrpc": "2.0", "id": rid, "result": {"tools": MCP_TOOLS}}
            if method == "tools/call":
                tool_name = str(params.get("name", ""))
                tool_args = params.get("arguments") or {}
                out = self.call_tool(tool_name, tool_args)
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(out, indent=2)}],
                        "isError": False,
                    },
                }
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        except MCPWorkspaceError as exc:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32001, "message": str(exc)}}
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": str(exc)}}

    def serve_stdio(self, stdin: BinaryIO | None = None, stdout: BinaryIO | None = None) -> None:
        inp = stdin or sys.stdin.buffer
        out = stdout or sys.stdout.buffer
        while True:
            raw_line = inp.readline()
            if not raw_line:
                break
            line = raw_line.strip()
            if not line:
                continue
            if line.lower().startswith(b"content-length:"):
                try:
                    length = int(line.split(b":", 1)[1].strip())
                except ValueError:
                    continue
                while True:
                    hdr = inp.readline()
                    if not hdr or hdr in (b"\r\n", b"\n"):
                        break
                payload = inp.read(length)
                req = json.loads(payload.decode("utf-8"))
                resp = self.handle_request(req)
                if resp is not None:
                    encoded = json.dumps(resp).encode("utf-8")
                    out.write(f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii") + encoded)
                    out.flush()
            else:
                req = json.loads(line.decode("utf-8"))
                resp = self.handle_request(req)
                if resp is not None:
                    out.write((json.dumps(resp) + "\n").encode("utf-8"))
                    out.flush()
