"""Built-in capability, hardening, and custom YAML rule evaluation."""

from __future__ import annotations

import posixpath
import re
from pathlib import Path
from typing import Any

import yaml

from binscope.models import (
    SEVERITY_ORDER,
    SEVERITY_WEIGHTS,
    ArtifactReport,
    EvidenceItem,
    Finding,
)

KNOWN_PACKER_SECTIONS = {
    "upx0",
    "upx1",
    "upx2",
    ".upx0",
    ".upx1",
    ".vmp0",
    ".vmp1",
    ".themida",
    ".enigma1",
    ".enigma2",
    ".aspack",
    ".adata",
    ".petite",
}

IMPORT_CAPABILITY_RULES: list[dict[str, Any]] = [
    {
        "rule_id": "CAP-EXEC-PROCESS",
        "title": "Process or shell execution capability",
        "severity": "medium",
        "category": "execution",
        "description": "Binary imports or references APIs capable of spawning OS commands or child processes.",
        "recommendation": "Verify command arguments are strictly parameterized and never derived from untrusted input.",
        "symbols": {
            "winexec",
            "shellexecutea",
            "shellexecutew",
            "shellexecuteexa",
            "shellexecuteexw",
            "createprocessa",
            "createprocessw",
            "createprocessasusera",
            "createprocessasuserw",
            "system",
            "popen",
            "_popen",
            "execve",
            "execl",
            "execlp",
            "execvp",
            "posix_spawn",
            "runtime.exec",
            "processbuilder",
        },
    },
    {
        "rule_id": "CAP-MEM-INJECTION",
        "title": "Cross-process memory or execution manipulation APIs",
        "severity": "high",
        "category": "privilege",
        "description": "Binary imports APIs commonly associated with dynamic memory protection changes, debugging, or process injection.",
        "recommendation": "Confirm legitimate need (e.g., JIT, profiler, crash reporter) and review call sites in a disassembler.",
        "symbols": {
            "virtualallocex",
            "writeprocessmemory",
            "createremotethread",
            "ntcreatethreadex",
            "queueuserapc",
            "setwindowshookexa",
            "setwindowshookexw",
            "ptrace",
            "process_vm_writev",
        },
    },
    {
        "rule_id": "CAP-DYNAMIC-LOAD",
        "title": "Dynamic runtime code or library loading",
        "severity": "low",
        "category": "execution",
        "description": "Artifact resolves libraries or code dynamically at runtime.",
        "recommendation": "Ensure dynamically loaded paths are absolute, signed, or integrity-checked.",
        "symbols": {
            "loadlibrarya",
            "loadlibraryw",
            "loadlibraryexa",
            "loadlibraryexw",
            "getprocaddress",
            "dlopen",
            "dlsym",
            "dexclassloader",
        },
    },
    {
        "rule_id": "CAP-NET-CLIENT",
        "title": "Network communication capability",
        "severity": "info",
        "category": "network",
        "description": "Artifact references socket or HTTP networking APIs.",
        "recommendation": "Audit destination endpoints and verify TLS certificate validation.",
        "symbols": {
            "wsastartup",
            "internetopena",
            "internetopenw",
            "internetconnecta",
            "internetconnectw",
            "httpsendrequesta",
            "httpsendrequestw",
            "winhttpopen",
            "urldownloadtofilea",
            "urldownloadtofilew",
            "socket",
            "connect",
            "getaddrinfo",
            "httpurlconnection",
            "okhttp",
        },
    },
    {
        "rule_id": "CAP-PERSISTENCE-OR-PRIV",
        "title": "Privilege adjustment or system persistence APIs",
        "severity": "medium",
        "category": "privilege",
        "description": "Binary imports Windows privilege, service, or registry modification APIs.",
        "recommendation": "Validate least-privilege execution and verify authorized installer/admin context.",
        "symbols": {
            "adjusttokenprivileges",
            "openscmanagera",
            "openscmanagerw",
            "createservicea",
            "createservicew",
            "regsetvalueexa",
            "regsetvalueexw",
        },
    },
]

DANGEROUS_ANDROID_PERMISSIONS = {
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_CALL_LOG",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
}

RELRO_RANK = {"none": 0, "partial": 1, "full": 2}


def _evaluate_hardening(report: ArtifactReport) -> list[Finding]:
    findings: list[Finding] = []
    h = report.hardening
    atype = report.artifact_type

    if atype == "pe":
        if h.aslr is False:
            findings.append(
                Finding(
                    rule_id="HARDEN-PE-NO-ASLR",
                    title="ASLR (DYNAMIC_BASE) disabled in PE header",
                    severity="medium",
                    category="hardening",
                    description="Optional header DllCharacteristics lacks IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE.",
                    recommendation="Compile with /DYNAMICBASE to enable Address Space Layout Randomization.",
                    evidence=[EvidenceItem("header", "DllCharacteristics", "DYNAMIC_BASE bit is 0")],
                )
            )
        if h.dep_nx is False:
            findings.append(
                Finding(
                    rule_id="HARDEN-PE-NO-DEP",
                    title="DEP/NX (NX_COMPAT) disabled in PE header",
                    severity="medium",
                    category="hardening",
                    description="Optional header DllCharacteristics lacks IMAGE_DLLCHARACTERISTICS_NX_COMPAT.",
                    recommendation="Compile with /NXCOMPAT to enforce non-executable data pages.",
                    evidence=[EvidenceItem("header", "DllCharacteristics", "NX_COMPAT bit is 0")],
                )
            )
        if h.cfg is False:
            findings.append(
                Finding(
                    rule_id="HARDEN-PE-NO-CFG",
                    title="Control Flow Guard (GUARD_CF) not enabled",
                    severity="low",
                    category="hardening",
                    description="Binary does not opt into Windows Control Flow Guard.",
                    recommendation="Compile with /guard:cf on MSVC toolchains for indirect-call protection.",
                    evidence=[EvidenceItem("header", "DllCharacteristics", "GUARD_CF bit is 0")],
                )
            )
        if h.signed is False:
            findings.append(
                Finding(
                    rule_id="HARDEN-PE-UNSIGNED",
                    title="PE binary has no Authenticode signature",
                    severity="info",
                    category="supply-chain",
                    description="IMAGE_DIRECTORY_ENTRY_SECURITY is empty; publisher authenticity cannot be verified.",
                    recommendation="Sign distributed Windows binaries with Authenticode before release.",
                    evidence=[EvidenceItem("header", "DataDirectory[SECURITY]", "Offset/Size is 0")],
                )
            )

    elif atype == "elf":
        if h.dep_nx is False:
            findings.append(
                Finding(
                    rule_id="HARDEN-ELF-EXEC-STACK",
                    title="Executable stack enabled (PT_GNU_STACK has PF_X)",
                    severity="high",
                    category="hardening",
                    description="ELF PT_GNU_STACK permits stack execution, weakening stack-overflow defenses.",
                    recommendation="Link without executable stack (-Wl,-z,noexecstack).",
                    evidence=[EvidenceItem("header", "PT_GNU_STACK", "PF_X flag is set")],
                )
            )
        if h.pie is False:
            findings.append(
                Finding(
                    rule_id="HARDEN-ELF-NO-PIE",
                    title="Binary is not Position-Independent (No PIE)",
                    severity="medium",
                    category="hardening",
                    description="ELF executable is not built as a position-independent executable (ET_DYN).",
                    recommendation="Compile and link with -fPIE -pie to enable full ASLR.",
                    evidence=[EvidenceItem("header", "e_type", str(report.format_details.get("elf_type", "")))],
                )
            )
        if h.relro == "none":
            findings.append(
                Finding(
                    rule_id="HARDEN-ELF-NO-RELRO",
                    title="RELRO mitigation missing",
                    severity="medium",
                    category="hardening",
                    description="No PT_GNU_RELRO segment found; GOT/PLT entries remain writable.",
                    recommendation="Link with -Wl,-z,relro,-z,now for Full RELRO.",
                    evidence=[EvidenceItem("header", "ProgramHeaders", "PT_GNU_RELRO absent")],
                )
            )
        elif h.relro == "partial":
            findings.append(
                Finding(
                    rule_id="HARDEN-ELF-PARTIAL-RELRO",
                    title="Partial RELRO only (lazy GOT binding)",
                    severity="low",
                    category="hardening",
                    description="PT_GNU_RELRO is present without BIND_NOW, leaving .got.plt writable at runtime.",
                    recommendation="Link with -Wl,-z,relro,-z,now to enable Full RELRO.",
                    evidence=[EvidenceItem("header", "PT_DYNAMIC", "DT_BIND_NOW / DF_BIND_NOW not set")],
                )
            )
        if h.stack_canary is False:
            findings.append(
                Finding(
                    rule_id="HARDEN-ELF-NO-CANARY",
                    title="No stack canary symbols observed",
                    severity="low",
                    category="hardening",
                    description="Neither __stack_chk_fail nor __stack_chk_guard was found in dynamic/symbol tables.",
                    recommendation="Compile with -fstack-protector-strong.",
                    evidence=[EvidenceItem("symbol", ".dynsym/.symtab", "__stack_chk_fail not found")],
                )
            )

        insecure_rpaths = {"", ".", "./", posixpath.join("/", "tmp"), posixpath.join("/", "var", "tmp")}
        for rp in report.format_details.get("rpaths", []):
            if any(bad in rp.split(":") for bad in insecure_rpaths):
                findings.append(
                    Finding(
                        rule_id="HARDEN-ELF-INSECURE-RPATH",
                        title="Insecure relative or world-writable RPATH/RUNPATH",
                        severity="high",
                        category="supply-chain",
                        description=f"ELF dynamic table contains risky library search path '{rp}'.",
                        recommendation="Remove relative or temporary directories from DT_RPATH/DT_RUNPATH.",
                        evidence=[EvidenceItem("header", "DT_RPATH/DT_RUNPATH", rp)],
                    )
                )

    for sec in report.sections:
        if sec.is_executable and sec.is_writable:
            findings.append(
                Finding(
                    rule_id="HARDEN-RWX-SECTION",
                    title=f"Writable and executable section '{sec.name}'",
                    severity="high",
                    category="hardening",
                    description="Memory regions marked both Writable and Executable violate W^X best practices.",
                    recommendation="Separate writable data from executable code sections.",
                    evidence=[
                        EvidenceItem(
                            "section",
                            sec.name,
                            f"flags={','.join(sec.flags)} raw_offset={hex(sec.raw_offset)}",
                        )
                    ],
                )
            )
        if sec.name.lower() in KNOWN_PACKER_SECTIONS:
            findings.append(
                Finding(
                    rule_id="PACKER-KNOWN-SECTION",
                    title=f"Known packer or protector section '{sec.name}'",
                    severity="medium",
                    category="obfuscation",
                    description="Section name matches a known binary packer or obfuscation wrapper.",
                    recommendation="Unpack or inspect original payload before approving release artifact.",
                    evidence=[EvidenceItem("section", sec.name, f"entropy={sec.entropy}")],
                )
            )
        elif sec.raw_size >= 512 and sec.entropy >= 7.25:
            findings.append(
                Finding(
                    rule_id="PACKER-HIGH-ENTROPY",
                    title=f"High-entropy section '{sec.name}' ({sec.entropy:.2f} bits/byte)",
                    severity="medium",
                    category="obfuscation",
                    description="Section entropy suggests packed, compressed, or encrypted payload data.",
                    recommendation="Inspect section contents to confirm legitimate compression vs hidden payload.",
                    evidence=[
                        EvidenceItem(
                            "section",
                            sec.name,
                            f"entropy={sec.entropy} raw_size={sec.raw_size} offset={hex(sec.raw_offset)}",
                        )
                    ],
                )
            )

    return findings


def _evaluate_imports_and_capabilities(report: ArtifactReport) -> list[Finding]:
    findings: list[Finding] = []
    symbol_map: dict[str, list[str]] = {}
    for imp in report.imports:
        key = imp.symbol.lower()
        symbol_map.setdefault(key, []).append(imp.qualified_name)

    for rule in IMPORT_CAPABILITY_RULES:
        matched: list[EvidenceItem] = []
        for sym_key in sorted(rule["symbols"]):
            if sym_key in symbol_map:
                for qname in symbol_map[sym_key][:3]:
                    matched.append(EvidenceItem("import", qname, f"Matched capability symbol '{sym_key}'"))
        if matched:
            findings.append(
                Finding(
                    rule_id=rule["rule_id"],
                    title=rule["title"],
                    severity=rule["severity"],
                    category=rule["category"],
                    description=rule["description"],
                    recommendation=rule["recommendation"],
                    evidence=matched[:12],
                )
            )
    return findings


def _evaluate_asar_and_apk(report: ArtifactReport) -> list[Finding]:
    findings: list[Finding] = []
    if report.artifact_type == "asar":
        caps = report.format_details.get("js_capabilities", [])
        grouped: dict[str, list[dict[str, Any]]] = {}
        for item in caps:
            grouped.setdefault(item["capability"], []).append(item)

        cap_specs = {
            "electron_node_integration": ("ELECTRON-NODE-INTEGRATION", "Electron nodeIntegration enabled", "high", "privilege"),
            "electron_context_isolation_off": ("ELECTRON-CONTEXT-ISOLATION-OFF", "Electron contextIsolation disabled", "high", "privilege"),
            "electron_web_security_off": ("ELECTRON-WEB-SECURITY-OFF", "Electron webSecurity disabled", "high", "privilege"),
            "child_process": ("CAP-JS-CHILD-PROCESS", "Node child_process execution imported", "medium", "execution"),
            "eval_or_function": ("CAP-JS-DYNAMIC-EVAL", "Dynamic JS evaluation (eval/Function)", "medium", "execution"),
            "electron_shell_open_external": ("CAP-ELECTRON-OPEN-EXTERNAL", "Electron shell.openExternal usage", "low", "execution"),
            "vm_execution": ("CAP-JS-VM-MODULE", "Node vm sandbox execution imported", "medium", "execution"),
        }
        for cap_id, items in grouped.items():
            if cap_id not in cap_specs:
                continue
            rule_id, title, sev, cat = cap_specs[cap_id]
            findings.append(
                Finding(
                    rule_id=rule_id,
                    title=title,
                    severity=sev,
                    category=cat,
                    description=items[0]["detail"],
                    recommendation="Verify Electron security checklist and validate untrusted inputs.",
                    evidence=[
                        EvidenceItem("script", f"{i['file']} @ {hex(i['offset'])}", i["detail"])
                        for i in items[:10]
                    ],
                )
            )
        if report.hardening.signed is False:
            findings.append(
                Finding(
                    rule_id="ASAR-NO-INTEGRITY",
                    title="ASAR header lacks per-file integrity hashes",
                    severity="low",
                    category="supply-chain",
                    description="Electron ASAR header entries do not include integrity checksums.",
                    recommendation="Enable Electron ASAR integrity fuse in production builds.",
                    evidence=[EvidenceItem("header", "asar_header", "No integrity metadata on file nodes")],
                )
            )

    elif report.artifact_type in {"apk", "aab"}:
        manifest = report.format_details.get("manifest", {})
        if report.artifact_type == "apk" and report.hardening.signed is False:
            findings.append(
                Finding(
                    rule_id="APK-UNSIGNED",
                    title="Android APK has no v1 or v2+ signature",
                    severity="high",
                    category="supply-chain",
                    description="Neither META-INF signature files nor APK Signing Block v2+ was detected.",
                    recommendation="Sign release APKs using apksigner (v2/v3).",
                    evidence=[EvidenceItem("archive_member", "META-INF/", "No signing certificate or v2 block")],
                )
            )
        if manifest.get("debuggable") is True:
            findings.append(
                Finding(
                    rule_id="APK-DEBUGGABLE",
                    title="Android application is marked android:debuggable=true",
                    severity="high",
                    category="hardening",
                    description="Debuggable APKs allow JDWP debugger attachment and runtime inspection in production.",
                    recommendation="Set android:debuggable=false for release builds.",
                    evidence=[EvidenceItem("manifest", "AndroidManifest.xml", "<application android:debuggable='true'>")],
                )
            )
        if manifest.get("uses_cleartext_traffic") is True:
            findings.append(
                Finding(
                    rule_id="APK-CLEARTEXT-TRAFFIC",
                    title="Android application permits cleartext HTTP traffic",
                    severity="medium",
                    category="network",
                    description="android:usesCleartextTraffic=true exposes network requests to interception.",
                    recommendation="Enforce HTTPS via network_security_config and disable cleartext traffic.",
                    evidence=[EvidenceItem("manifest", "AndroidManifest.xml", "usesCleartextTraffic=true")],
                )
            )
        if manifest.get("allow_backup") is True:
            findings.append(
                Finding(
                    rule_id="APK-ALLOW-BACKUP",
                    title="Android allowBackup enabled",
                    severity="low",
                    category="hardening",
                    description="android:allowBackup=true allows ADB backup extraction on unencrypted/debug devices.",
                    recommendation="Set android:allowBackup=false unless backup rules explicitly exclude secrets.",
                    evidence=[EvidenceItem("manifest", "AndroidManifest.xml", "allowBackup=true")],
                )
            )

        risky_perms = [p for p in report.permissions if p in DANGEROUS_ANDROID_PERMISSIONS]
        if risky_perms:
            findings.append(
                Finding(
                    rule_id="APK-SENSITIVE-PERMISSIONS",
                    title=f"APK requests {len(risky_perms)} high-impact Android permission(s)",
                    severity="medium",
                    category="privilege",
                    description="Sensitive Android device or user-data permissions declared in AndroidManifest.xml.",
                    recommendation="Audit each permission against documented user-facing functionality.",
                    evidence=[EvidenceItem("manifest", "AndroidManifest.xml", p) for p in risky_perms[:12]],
                )
            )

        exported = manifest.get("exported_components", [])
        if exported:
            findings.append(
                Finding(
                    rule_id="APK-EXPORTED-COMPONENTS",
                    title=f"APK exports {len(exported)} component(s) to external apps",
                    severity="info",
                    category="privilege",
                    description="Exported activities/services/receivers/providers can receive intents from third-party apps.",
                    recommendation="Ensure exported components enforce caller permissions or intent validation.",
                    evidence=[EvidenceItem("manifest", "AndroidManifest.xml", c) for c in exported[:12]],
                )
            )

    return findings


def _evaluate_indicators(report: ArtifactReport) -> list[Finding]:
    findings: list[Finding] = []
    secrets = [i for i in report.indicators if i.kind == "secret"]
    if secrets:
        findings.append(
            Finding(
                rule_id="SECRET-EXPOSED",
                title=f"Embedded credential or private key pattern ({len(secrets)})",
                severity="critical",
                category="secrets",
                description="High-confidence secret or private key material was detected inside shipped artifact bytes.",
                recommendation="Revoke and rotate exposed credentials immediately and remove them from the build pipeline.",
                evidence=[
                    EvidenceItem(
                        "string",
                        f"{s.context_file or 'binary'} @ {hex(s.offset)}",
                        f"{s.metadata.get('secret_type', 'secret')}: {s.value}",
                    )
                    for s in secrets[:10]
                ],
            )
        )

    http_urls = [
        i
        for i in report.indicators
        if i.kind == "url"
        and i.metadata.get("scheme") == "http"
        and "localhost" not in i.value
        and "127.0.0.1" not in i.value
    ]
    if http_urls:
        findings.append(
            Finding(
                rule_id="NET-PLAINTEXT-HTTP",
                title=f"Plaintext HTTP endpoint URLs embedded ({len(http_urls)})",
                severity="low",
                category="network",
                description="Artifact embeds unencrypted http:// URLs rather than HTTPS.",
                recommendation="Migrate external endpoints to TLS (https://) to prevent tampering or eavesdropping.",
                evidence=[
                    EvidenceItem("string", f"{u.context_file or 'binary'} @ {hex(u.offset)}", u.value)
                    for u in http_urls[:8]
                ],
            )
        )

    ext_ips = [i for i in report.indicators if i.kind == "ipv4" and not i.metadata.get("is_private")]
    if ext_ips:
        findings.append(
            Finding(
                rule_id="NET-HARDCODED-IPV4",
                title=f"Hardcoded public IPv4 address literal(s) ({len(ext_ips)})",
                severity="medium",
                category="network",
                description="Direct public IPv4 literals bypass DNS-based controls and often warrant supply-chain review.",
                recommendation="Verify ownership of hardcoded IPs and prefer authenticated domain endpoints.",
                evidence=[
                    EvidenceItem("string", f"{ip.context_file or 'binary'} @ {hex(ip.offset)}", ip.value)
                    for ip in ext_ips[:8]
                ],
            )
        )

    cmds = [i for i in report.indicators if i.kind == "command"]
    if cmds:
        findings.append(
            Finding(
                rule_id="EXEC-SUSPICIOUS-COMMAND",
                title=f"Embedded shell/command invocation strings ({len(cmds)})",
                severity="medium",
                category="execution",
                description="Artifact contains command-interpreter or persistence path strings.",
                recommendation="Inspect referenced string offsets to verify expected behavior.",
                evidence=[
                    EvidenceItem("string", f"{c.context_file or 'binary'} @ {hex(c.offset)}", c.value)
                    for c in cmds[:8]
                ],
            )
        )

    return findings


def _evaluate_jar_and_wasm(report: ArtifactReport) -> list[Finding]:
    findings: list[Finding] = []
    if report.artifact_type == "jar":
        if report.hardening.signed is False:
            findings.append(
                Finding(
                    rule_id="JAR-UNSIGNED",
                    title="Java JAR archive is unsigned",
                    severity="info",
                    category="supply-chain",
                    description="No META-INF/*.SF and certificate block found in JAR archive.",
                    recommendation="Sign distributed JAR packages with jarsigner or Sigstore.",
                    evidence=[EvidenceItem("archive_member", "META-INF/", "No JAR signature files")],
                )
            )
        apis = set(report.format_details.get("java_api_markers", []))
        if "ObjectInputStream" in apis:
            findings.append(
                Finding(
                    rule_id="CAP-JAVA-DESERIALIZATION",
                    title="Java ObjectInputStream deserialization API referenced",
                    severity="medium",
                    category="execution",
                    description="Deserializing untrusted streams with ObjectInputStream can permit gadget execution.",
                    recommendation="Use safe serialization formats (JSON) or Look-Ahead ObjectInputStream filters.",
                    evidence=[EvidenceItem("import", "jvm!ObjectInputStream", "Class bytecode references java/io/ObjectInputStream")],
                )
            )
        if "InitialContext.lookup" in apis:
            findings.append(
                Finding(
                    rule_id="CAP-JAVA-JNDI-LOOKUP",
                    title="Java JNDI InitialContext lookup referenced",
                    severity="medium",
                    category="network",
                    description="Dynamic JNDI lookups can expose remote class loading if names derive from untrusted input.",
                    recommendation="Restrict JNDI protocols and validate lookup targets.",
                    evidence=[EvidenceItem("import", "jvm!InitialContext.lookup", "Class bytecode references javax/naming/InitialContext")],
                )
            )
        if "Runtime.exec" in apis or "ProcessBuilder" in apis:
            findings.append(
                Finding(
                    rule_id="CAP-EXEC-PROCESS",
                    title="Java OS process execution API referenced",
                    severity="medium",
                    category="execution",
                    description="Bytecode references java.lang.Runtime or ProcessBuilder.",
                    evidence=[EvidenceItem("import", f"jvm!{api}", "Referenced in .class bytecode") for api in sorted(apis & {"Runtime.exec", "ProcessBuilder"})],
                )
            )

    elif report.artifact_type == "wasm":
        for imp in report.imports:
            if any(k in imp.symbol.lower() for k in ("eval", "emscripten_run_script", "fd_write", "sock_")):
                sev = "high" if "run_script" in imp.symbol.lower() or "eval" in imp.symbol.lower() else "info"
                findings.append(
                    Finding(
                        rule_id="WASM-HOST-CAPABILITY",
                        title=f"WebAssembly host import '{imp.qualified_name}'",
                        severity=sev,
                        category="execution" if sev == "high" else "network",
                        description="WASM module imports a host/WASI runtime bridge capability.",
                        evidence=[EvidenceItem("import", imp.qualified_name, "WASM Import section entry")],
                    )
                )
    return findings


def _evaluate_safety_and_mismatch(report: ArtifactReport) -> list[Finding]:
    findings: list[Finding] = []
    if report.format_mismatch:
        mm = report.format_mismatch
        findings.append(
            Finding(
                rule_id="FORMAT-EXTENSION-MISMATCH",
                title=f"File extension '{mm['extension']}' does not match detected magic '{mm['detected_type']}'",
                severity="high",
                category="obfuscation",
                description=(
                    f"Filename extension '{mm['extension']}' normally indicates {mm['expected_type']}, "
                    f"but binary header bytes identify {mm['detected_type'].upper()}."
                ),
                recommendation="Verify file provenance; spoofed extensions are commonly used to disguise executables.",
                evidence=[
                    EvidenceItem(
                        "header",
                        report.target_name,
                        f"extension={mm['extension']} magic={mm['detected_type']}",
                    )
                ],
            )
        )

    for ev in report.format_details.get("safety_events", []):
        code = ev.get("code", "ARCHIVE-SAFETY")
        sev = "high" if "TRAVERSAL" in code or "BOMB" in code or "SYMLINK" in code else "medium"
        findings.append(
            Finding(
                rule_id=code,
                title=f"Archive parser safety guard triggered ({code})",
                severity=sev,
                category="supply-chain",
                description=ev.get("detail", "Malformed or potentially hazardous archive structure skipped."),
                recommendation="Inspect container integrity before extracting or executing members.",
                evidence=[EvidenceItem("archive_member", ev.get("target", ""), ev.get("detail", ""))],
            )
        )
    return findings


def _evaluate_signature(report: ArtifactReport) -> list[Finding]:
    sig = report.signature
    if sig.status == "invalid":
        return [
            Finding(
                rule_id="SIG-INVALID",
                title=f"Cryptographic {sig.scheme} signature failed verification",
                severity="critical",
                category="supply-chain",
                description=sig.details or "Digital signature digest or cryptographic verification failed.",
                recommendation="Do NOT trust or deploy this artifact; it may be corrupted or tampered with after signing.",
                confidence="observed",
                confidence_score=0.98,
                evidence=[EvidenceItem("header", sig.scheme, sig.details)],
            )
        ]
    if sig.status == "expired":
        return [
            Finding(
                rule_id="SIG-EXPIRED",
                title=f"Cryptographic {sig.scheme} certificate has expired",
                severity="medium",
                category="supply-chain",
                description=sig.details or "Signature digest is intact, but signing certificate validity window has expired.",
                recommendation="Re-sign artifact with an active code-signing certificate or inspect countersignature timestamp.",
                confidence="observed",
                confidence_score=0.95,
                evidence=[EvidenceItem("header", sig.scheme, f"signer={sig.signer or 'unknown'}; {sig.details}")],
            )
        ]
    if sig.status == "revoked":
        return [
            Finding(
                rule_id="SIG-REVOKED",
                title=f"Cryptographic {sig.scheme} certificate has been revoked",
                severity="critical",
                category="supply-chain",
                description=sig.details or "Certificate trust store indicates signing certificate was revoked.",
                recommendation="Block deployment immediately and investigate compromised signing credentials.",
                confidence="observed",
                confidence_score=0.99,
                evidence=[EvidenceItem("header", sig.scheme, sig.details)],
            )
        ]
    if sig.status == "untrusted":
        return [
            Finding(
                rule_id="SIG-UNTRUSTED",
                title=f"Signature ({sig.scheme}) is not anchored to a trusted authority",
                severity="medium",
                category="supply-chain",
                description=sig.details or "Artifact is self-signed, ad-hoc signed, or expired.",
                recommendation="Verify publisher certificate thumbprint out-of-band or sign with a trusted CA/Sigstore identity.",
                evidence=[EvidenceItem("header", sig.scheme, f"signer={sig.signer or 'unknown'}; {sig.details}")],
            )
        ]
    return []


def _evaluate_vulnerabilities_and_yara(report: ArtifactReport) -> list[Finding]:
    findings: list[Finding] = []
    for v in report.vulnerabilities:
        base_sev = v.severity if v.severity in SEVERITY_ORDER else "high"
        kev_tag = " [CISA-KEV]" if getattr(v, "kev", False) else ""
        epss_note = f", EPSS={v.epss_score:.2%}" if getattr(v, "epss_score", None) is not None else ""
        findings.append(
            Finding(
                rule_id=f"CVE-{v.cve_id}" if not v.cve_id.startswith("CVE-") else v.cve_id,
                title=f"{v.cve_id}{kev_tag}: {v.component} {v.installed_version} ({v.affected_range})",
                severity="critical" if getattr(v, "kev", False) and base_sev == "high" else base_sev,
                category="vulnerability",
                description=v.summary or f"Component {v.component} version {v.installed_version} falls in {v.affected_range}.",
                recommendation=f"Upgrade {v.component} to {v.fixed_version} or later." if v.fixed_version else "Apply vendor security patch.",
                confidence="observed" if v.confidence >= 0.8 else "inferred",
                confidence_score=v.confidence,
                risk_category="confirmed_vulnerability",
                evidence=[
                    EvidenceItem(
                        "manifest",
                        f"{v.component}@{v.installed_version}",
                        f"Matched {v.source} range {v.affected_range} (fixed: {v.fixed_version or 'N/A'}{epss_note})",
                    )
                ],
            )
        )

    oci_cfg = report.format_details.get("oci_config")
    if isinstance(oci_cfg, dict) and oci_cfg.get("runs_as_root"):
        findings.append(
            Finding(
                rule_id="CONTAINER-OCI-ROOT-USER",
                title="OCI image configured to execute as root user",
                severity="medium",
                category="hardening",
                description=f"Container config user is '{oci_cfg.get('user', 'root')}', expanding blast radius if exploited.",
                recommendation="Configure a non-root USER in the container build manifest.",
                risk_category="potential_vulnerability",
                evidence=[EvidenceItem("manifest", "oci_config.User", str(oci_cfg.get("user", "root")))],
            )
        )

    suids = report.format_details.get("suid_sgid_entries") or []
    if suids:
        findings.append(
            Finding(
                rule_id="PERM-SUID-SGID",
                title=f"Archive embeds setuid/setgid privileged file(s) ({len(suids)})",
                severity="high",
                category="privilege",
                description="Setuid/setgid binaries inside distribution archives grant elevated privileges on execution.",
                recommendation="Audit necessity of SUID/SGID mode bits and strip unnecessary privilege escalation flags.",
                risk_category="potential_vulnerability",
                evidence=[EvidenceItem("archive_member", entry, "Mode has 04000/02000 bit set") for entry in suids[:6]],
            )
        )

    for ym in report.yara_matches:
        sev = str(ym.meta.get("severity", "medium")).lower()
        if sev not in SEVERITY_ORDER:
            sev = "medium"
        desc = str(ym.meta.get("description", f"Matched YARA rule '{ym.rule}' ({ym.namespace})"))
        findings.append(
            Finding(
                rule_id=f"YARA-{ym.rule}",
                title=f"YARA rule match: {ym.rule}",
                severity=sev,
                category="yara",
                description=desc,
                confidence="observed",
                confidence_score=0.9 if ym.confidence == "high" else 0.75,
                evidence=[
                    EvidenceItem(
                        "string",
                        f"offset {hex(s['offset'])}",
                        f"{s['identifier']}: {s['preview']}",
                    )
                    for s in ym.strings[:6]
                ]
                or [EvidenceItem("header", ym.namespace, f"YARA condition matched in {ym.rule}")],
            )
        )
    return findings


def load_custom_rules(rules_path: str | Path) -> list[dict[str, Any]]:
    """Load declarative YAML custom rules from disk."""
    raw = Path(rules_path).read_text(encoding="utf-8")
    parsed = yaml.safe_load(raw)
    if parsed is None:
        return []
    if isinstance(parsed, dict) and "rules" in parsed:
        rules = parsed["rules"]
    elif isinstance(parsed, list):
        rules = parsed
    else:
        raise ValueError("Custom rules YAML must be a list or mapping with a 'rules' key")
    if not isinstance(rules, list):
        raise ValueError("'rules' must be a list of rule objects")
    return [r for r in rules if isinstance(r, dict)]


def apply_custom_rules(
    data: bytes,
    report: ArtifactReport,
    custom_rules: list[dict[str, Any]],
) -> list[Finding]:
    """Evaluate user-defined YAML rules against raw bytes, imports, and indicators."""
    findings: list[Finding] = []
    import_syms = {imp.symbol.lower(): imp.qualified_name for imp in report.imports}
    indicator_vals = [(i.value, i.offset, i.context_file) for i in report.indicators]
    text_sample = data[: 8 * 1024 * 1024].decode("latin-1", errors="ignore")

    for rule in custom_rules:
        rid = str(rule.get("id", "CUSTOM-RULE"))
        title = str(rule.get("title", rid))
        severity = str(rule.get("severity", "medium")).lower()
        if severity not in SEVERITY_ORDER:
            severity = "medium"
        category = str(rule.get("category", "custom"))
        description = str(rule.get("description", "Matched custom BinScope YAML rule."))
        recommendation = str(rule.get("recommendation", ""))

        evidence: list[EvidenceItem] = []

        for imp_pat in rule.get("match_imports", []) or []:
            key = str(imp_pat).lower()
            if key in import_syms:
                evidence.append(EvidenceItem("import", import_syms[key], f"Matched custom import '{imp_pat}'"))

        for needle in rule.get("match_strings", []) or []:
            needle_str = str(needle)
            idx = text_sample.find(needle_str)
            if idx != -1:
                evidence.append(EvidenceItem("string", f"offset {hex(idx)}", f"Matched string '{needle_str}'"))
            else:
                for val, off, ctx in indicator_vals:
                    if needle_str in val:
                        evidence.append(EvidenceItem("string", f"{ctx or 'binary'} @ {hex(off)}", val))

        for rx in rule.get("match_regex", []) or []:
            compiled = re.compile(str(rx))
            m = compiled.search(text_sample)
            if m:
                evidence.append(
                    EvidenceItem("string", f"offset {hex(m.start())}", f"Regex '{rx}' matched '{m.group(0)[:80]}'")
                )

        if evidence:
            findings.append(
                Finding(
                    rule_id=rid,
                    title=title,
                    severity=severity,
                    category=category,
                    description=description,
                    recommendation=recommendation,
                    evidence=evidence[:10],
                )
            )
    return findings


def compute_risk_score(findings: list[Finding]) -> int:
    """Compute a deterministic 0-100 risk score from deduplicated findings."""
    seen_rules: set[str] = set()
    total = 0
    for f in findings:
        if f.rule_id in seen_rules:
            continue
        seen_rules.add(f.rule_id)
        total += SEVERITY_WEIGHTS.get(f.severity, 0)
    return min(100, total)


def evaluate_all_rules(
    data: bytes,
    report: ArtifactReport,
    custom_rules: list[dict[str, Any]] | None = None,
) -> list[Finding]:
    """Run all built-in and custom capability rules and sort by severity."""
    all_findings: list[Finding] = []
    all_findings.extend(_evaluate_hardening(report))
    all_findings.extend(_evaluate_imports_and_capabilities(report))
    all_findings.extend(_evaluate_asar_and_apk(report))
    all_findings.extend(_evaluate_jar_and_wasm(report))
    all_findings.extend(_evaluate_safety_and_mismatch(report))
    all_findings.extend(_evaluate_signature(report))
    all_findings.extend(_evaluate_vulnerabilities_and_yara(report))
    all_findings.extend(_evaluate_indicators(report))
    if custom_rules:
        all_findings.extend(apply_custom_rules(data, report, custom_rules))

    # Propagate high/critical embedded binary findings upward as supply-chain summary
    for emb in report.embedded_artifacts:
        high_emb = [f for f in emb.findings if SEVERITY_ORDER.get(f.severity, 0) >= SEVERITY_ORDER["high"]]
        if high_emb:
            all_findings.append(
                Finding(
                    rule_id="SUPPLY-CHAIN-EMBEDDED-RISK",
                    title=f"Embedded binary '{emb.target_name}' has {len(high_emb)} high/critical finding(s)",
                    severity=emb.max_severity(),
                    category="supply-chain",
                    description=f"Nested {emb.artifact_type.upper()} artifact flagged during recursive inspection.",
                    recommendation=f"Inspect embedded artifact '{emb.target_name}' directly.",
                    evidence=[EvidenceItem("archive_member", emb.target_name, f"{f.rule_id}: {f.title}") for f in high_emb[:6]],
                )
            )

    for f in all_findings:
        if not f.risk_category:
            if f.rule_id in {"SIG-INVALID", "SIG-REVOKED"} or f.rule_id.startswith("CVE-") or f.rule_id == "SECRET-EXPOSED":
                f.risk_category = "confirmed_vulnerability"
            elif (
                f.rule_id.startswith(("HARDEN-", "ASAR-", "ELECTRON-", "APK-", "CONTAINER-", "PERM-"))
                or f.rule_id in {"SIG-EXPIRED", "SIG-UNTRUSTED"}
            ):
                f.risk_category = "potential_vulnerability"
            elif f.rule_id.startswith("ARCHIVE-"):
                f.risk_category = "incomplete_analysis"
                f.limitations = f.limitations or "Archive parser truncated or skipped member due to safety budget."
            elif f.severity == "info" and f.rule_id not in {"CAP-NET-CLIENT"}:
                f.risk_category = "informational"
            else:
                f.risk_category = "suspicious_indicator"
                f.limitations = f.limitations or "Static indicator only; dual-use software legitimately uses similar APIs/strings (not proof of malware)."

    all_findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id))
    return all_findings
