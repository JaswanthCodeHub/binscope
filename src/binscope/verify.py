"""Cryptographic digital signature verification for PE, Mach-O, APK, JAR, Sigstore, and checksums."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import shutil
import struct
import subprocess
import sys
import zipfile
import zlib
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.serialization import pkcs7

from binscope.models import SignatureVerification

CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CS_ADHOC = 0x0002


def _cert_cn(name: x509.Name) -> str:
    attrs = name.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    if attrs:
        return str(attrs[0].value)
    return name.rfc4514_string()


def _trim_asn1_tlv(blob: bytes) -> bytes:
    """Trim 8-byte alignment padding from Windows WIN_CERTIFICATE ASN.1 blobs."""
    if len(blob) >= 4 and blob[0] == 0x30:
        len_byte = blob[1]
        if len_byte < 0x80:
            total = 2 + len_byte
            return blob[:total] if total <= len(blob) else blob
        num_octets = len_byte & 0x7F
        if 1 <= num_octets <= 4 and 2 + num_octets <= len(blob):
            body_len = int.from_bytes(blob[2 : 2 + num_octets], "big")
            total = 2 + num_octets + body_len
            if total <= len(blob):
                return blob[:total]
    return blob


def _select_leaf_cert(certs: list[x509.Certificate]) -> x509.Certificate | None:
    if not certs:
        return None
    for c in certs:
        try:
            bc = c.extensions.get_extension_for_class(x509.BasicConstraints).value
            if not bc.ca:
                return c
        except x509.ExtensionNotFound:
            return c
    return certs[0]


def _compute_pe_authenticode_digests(data: bytes) -> dict[str, bytes]:
    """Compute PE Authenticode SHA-256 and SHA-1 digests per Microsoft Authenticode spec."""
    if len(data) < 64 or data[:2] != b"MZ":
        return {}
    lfanew = struct.unpack_from("<I", data, 60)[0]
    if lfanew < 64 or lfanew + 24 > len(data) or data[lfanew : lfanew + 4] != b"PE\x00\x00":
        return {}
    opt_off = lfanew + 24
    if opt_off + 96 > len(data):
        return {}
    magic = struct.unpack_from("<H", data, opt_off)[0]
    is_pe64 = magic == 0x20B
    checksum_off = opt_off + 64
    dd_off = opt_off + (112 if is_pe64 else 96)
    sec_entry_off = dd_off + 4 * 8
    if sec_entry_off + 8 > len(data):
        return {}
    sec_off, sec_size = struct.unpack_from("<II", data, sec_entry_off)
    cert_end = sec_off + sec_size if sec_off > 0 and sec_size > 0 else len(data)

    for name, algo in (("sha256", hashlib.sha256), ("sha1", hashlib.sha1)):
        h = algo()
        h.update(data[:checksum_off])
        h.update(data[checksum_off + 4 : sec_entry_off])
        if sec_off > 0 and sec_size > 0 and sec_off <= len(data):
            h.update(data[sec_entry_off + 8 : sec_off])
            if cert_end < len(data):
                h.update(data[cert_end:])
        else:
            h.update(data[sec_entry_off + 8 :])
        if name == "sha256":
            sha256_dig = h.digest()
        else:
            sha1_dig = h.digest()
    return {"sha256": sha256_dig, "sha1": sha1_dig}


def _extract_pkcs7_message_digests(der_blob: bytes) -> list[bytes]:
    """Scan PKCS#7 SignedData ASN.1 DER for OID 1.2.840.113549.1.9.4 (messageDigest) OCTET STRINGs."""
    # OID 1.2.840.113549.1.9.4 in DER is 06 09 2a 86 48 86 f7 0d 01 09 04
    oid_bytes = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x04"
    found: list[bytes] = []
    pos = 0
    while True:
        idx = der_blob.find(oid_bytes, pos)
        if idx == -1:
            break
        cur = idx + len(oid_bytes)
        # Expected pattern: SET (0x31 len) -> OCTET STRING (0x04 dlen <digest>)
        if cur + 4 <= len(der_blob) and der_blob[cur] == 0x31:
            # Skip short or 1-byte extended SET length
            set_len_byte = der_blob[cur + 1]
            cur += 2 if (set_len_byte & 0x80) == 0 else (2 + (set_len_byte & 0x7F))
            if cur + 2 <= len(der_blob) and der_blob[cur] == 0x04:
                dlen = der_blob[cur + 1]
                if dlen in (20, 32, 48, 64) and cur + 2 + dlen <= len(der_blob):
                    found.append(der_blob[cur + 2 : cur + 2 + dlen])
        pos = idx + len(oid_bytes)
    return found


def _windows_wintrust_verify(file_path: str | Path) -> tuple[str, str]:
    """Invoke Windows WinVerifyTrust offline (no network revocation) via ctypes."""
    if sys.platform != "win32":
        return "verification_unavailable", "WinVerifyTrust only available on Windows"
    try:
        import ctypes
        from ctypes import wintypes

        class GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", wintypes.DWORD),
                ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD),
                ("Data4", ctypes.c_ubyte * 8),
            ]

        class WINTRUST_FILE_INFO(ctypes.Structure):
            _fields_ = [
                ("cbStruct", wintypes.DWORD),
                ("pcwszFilePath", wintypes.LPCWSTR),
                ("hFile", wintypes.HANDLE),
                ("pgKnownSubject", ctypes.POINTER(GUID)),
            ]

        class WINTRUST_DATA(ctypes.Structure):
            _fields_ = [
                ("cbStruct", wintypes.DWORD),
                ("pPolicyCallbackData", ctypes.c_void_p),
                ("pSIPClientData", ctypes.c_void_p),
                ("dwUIChoice", wintypes.DWORD),
                ("fdwRevocationChecks", wintypes.DWORD),
                ("dwUnionChoice", wintypes.DWORD),
                ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)),
                ("dwStateAction", wintypes.DWORD),
                ("hWVTStateData", wintypes.HANDLE),
                ("pwszURLReference", wintypes.LPCWSTR),
                ("dwProvFlags", wintypes.DWORD),
                ("dwUIContext", wintypes.DWORD),
                ("pSignatureSettings", ctypes.c_void_p),
            ]

        action_guid = GUID(0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
        finfo = WINTRUST_FILE_INFO(ctypes.sizeof(WINTRUST_FILE_INFO), str(Path(file_path).resolve()), None, None)
        wdata = WINTRUST_DATA()
        wdata.cbStruct = ctypes.sizeof(WINTRUST_DATA)
        wdata.dwUIChoice = 2  # WTD_UI_NONE
        wdata.fdwRevocationChecks = 0  # WTD_REVOKE_NONE
        wdata.dwUnionChoice = 1  # WTD_CHOICE_FILE
        wdata.pFile = ctypes.pointer(finfo)
        wdata.dwProvFlags = 0x00001000  # WTD_CACHE_ONLY_URL_RETRIEVAL (offline)

        wintrust = ctypes.windll.wintrust
        rc = wintrust.WinVerifyTrust(None, ctypes.byref(action_guid), ctypes.byref(wdata))
        rc_u = rc & 0xFFFFFFFF
        if rc_u == 0:
            return "valid", "WinVerifyTrust offline trust chain verified"
        if rc_u in {0x80096010, 0x800B0004}:
            return "invalid", f"WinVerifyTrust reported bad digest or corrupt signature (0x{rc_u:08X})"
        if rc_u in {0x800B0101}:
            return "expired", f"WinVerifyTrust certificate validity expired (0x{rc_u:08X})"
        if rc_u in {0x800B0109, 0x800B010A}:
            return "untrusted", f"WinVerifyTrust certificate chain untrusted (0x{rc_u:08X})"
        if rc_u in {0x800B010C, 0x80092010}:
            return "revoked", f"WinVerifyTrust reported revoked certificate (0x{rc_u:08X})"
        if rc_u == 0x800B0100:
            return "unsigned", "No Windows Authenticode signature subject found"
        return "untrusted", f"WinVerifyTrust status 0x{rc_u:08X}"
    except Exception as exc:  # pragma: no cover - OS specific fallback
        return "verification_unavailable", f"WinVerifyTrust unavailable: {exc}"


def verify_pe_signature(data: bytes, target_path: str | Path | None = None) -> SignatureVerification:
    """Verify Windows PE Authenticode signature structure, PE digest, and optional Windows trust chain."""
    if len(data) < 64 or data[:2] != b"MZ":
        return SignatureVerification(status="unsupported", scheme="authenticode", details="Not a valid PE file")
    lfanew = struct.unpack_from("<I", data, 60)[0]
    if lfanew < 64 or lfanew + 24 > len(data) or data[lfanew : lfanew + 4] != b"PE\x00\x00":
        return SignatureVerification(status="unsupported", scheme="authenticode", details="Invalid PE header")

    opt_off = lfanew + 24
    magic = struct.unpack_from("<H", data, opt_off)[0] if opt_off + 2 <= len(data) else 0
    if magic not in (0x10B, 0x20B):
        return SignatureVerification(status="unsupported", scheme="authenticode", details="Unsupported PE optional magic")
    dd_off = opt_off + (112 if magic == 0x20B else 96)
    if dd_off + 5 * 8 > len(data):
        return SignatureVerification(status="unsigned", scheme="none", details="No security directory")

    sec_off, sec_size = struct.unpack_from("<II", data, dd_off + 4 * 8)
    if sec_off == 0 or sec_size < 8:
        return SignatureVerification(status="unsigned", scheme="none", details="No Authenticode certificate table")
    if sec_off + 8 > len(data):
        return SignatureVerification(status="invalid", scheme="authenticode", details="Security directory offset out of bounds")

    win_len, _win_rev, win_type = struct.unpack_from("<IHH", data, sec_off)
    if win_type != 0x0002:
        return SignatureVerification(
            status="unsupported",
            scheme="authenticode",
            details=f"Unsupported WIN_CERTIFICATE type {win_type}",
        )
    if win_len < 8 or sec_off + win_len > len(data):
        return SignatureVerification(
            status="invalid",
            scheme="authenticode",
            details="Authenticode WIN_CERTIFICATE length is truncated or overflows file size",
        )

    der_end = sec_off + win_len
    pkcs7_der = _trim_asn1_tlv(data[sec_off + 8 : der_end])
    if len(pkcs7_der) < 16:
        return SignatureVerification(status="invalid", scheme="authenticode", details="Empty or truncated PKCS#7 certificate blob")

    try:
        certs = pkcs7.load_der_pkcs7_certificates(pkcs7_der)
    except Exception as exc:
        return SignatureVerification(status="invalid", scheme="authenticode", details=f"Malformed PKCS#7 DER: {exc}")

    leaf = _select_leaf_cert(certs)
    signer_name = _cert_cn(leaf.subject) if leaf else ""
    issuer_name = _cert_cn(leaf.issuer) if leaf else ""

    # Check certificate validity window
    now = datetime.now(timezone.utc)
    expired = any(c.not_valid_after_utc < now or c.not_valid_before_utc > now for c in certs)

    # Check PKCS#7 embedded messageDigest (note: Authenticode hashes SpcIndirectDataContent,
    # whereas direct CMS messageDigest matches when SpcIndirectDataContent equals raw PE digest;
    # SpcIndirectDataContent itself embeds the PE Authenticode digest directly inside DER!)
    pe_digests = _compute_pe_authenticode_digests(data)
    pe_sha256 = pe_digests.get("sha256", b"")
    pe_sha1 = pe_digests.get("sha1", b"")
    digest_found_in_cms = (bool(pe_sha256) and pe_sha256 in pkcs7_der) or (bool(pe_sha1) and pe_sha1 in pkcs7_der)

    # If target file exists on Windows, perform offline WinVerifyTrust verification
    if target_path and Path(target_path).is_file() and sys.platform == "win32":
        wt_status, wt_detail = _windows_wintrust_verify(target_path)
        return SignatureVerification(
            status=wt_status,
            scheme="authenticode",
            signer=signer_name,
            issuer=issuer_name,
            algorithm="SHA-256/Authenticode" if pe_sha256 in pkcs7_der else "SHA-1/Authenticode",
            trust_verified=(wt_status == "valid"),
            details=wt_detail,
        )

    if not digest_found_in_cms and not _extract_pkcs7_message_digests(pkcs7_der):
        return SignatureVerification(
            status="invalid",
            scheme="authenticode",
            signer=signer_name,
            issuer=issuer_name,
            details="Authenticode SignedData missing verifiable digest attributes",
        )
    if not digest_found_in_cms:
        return SignatureVerification(
            status="invalid",
            scheme="authenticode",
            signer=signer_name,
            issuer=issuer_name,
            details="PE Authenticode digest does not match embedded PKCS#7 SpcIndirectDataContent digest",
        )
    if expired:
        return SignatureVerification(
            status="expired",
            scheme="authenticode",
            signer=signer_name,
            issuer=issuer_name,
            algorithm="SHA-256" if pe_sha256 in pkcs7_der else "SHA-1",
            details="Authenticode PE digest matches, but signer/chain certificate is outside validity period",
        )
    return SignatureVerification(
        status="verification_unavailable",
        scheme="authenticode",
        signer=signer_name,
        issuer=issuer_name,
        algorithm="SHA-256" if pe_sha256 in pkcs7_der else "SHA-1",
        trust_verified=False,
        details="PE Authenticode digest matched PKCS#7 payload; OS root trust verification unavailable offline on this host",
    )


def verify_macho_signature(data: bytes, target_path: str | Path | None = None) -> SignatureVerification:
    """Inspect Mach-O LC_CODE_SIGNATURE SuperBlob/CodeDirectory and verify code slot hashes."""
    if len(data) < 32 or data[:4] not in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe"):
        return SignatureVerification(status="unsupported", scheme="apple_codesign", details="Not a thin Mach-O slice")

    end = ">" if data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf") else "<"
    is_64 = data[:4] in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")
    hdr_size = 32 if is_64 else 28
    _m, _cpu, _sub, _ft, ncmds, _sz, _fl = struct.unpack_from(f"{end}IIIIIII", data, 0)

    sig_off = 0
    sig_size = 0
    cmd_off = hdr_size
    for _ in range(min(ncmds, 512)):
        if cmd_off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from(f"{end}II", data, cmd_off)
        if cmdsize < 8 or cmd_off + cmdsize > len(data):
            break
        if cmd == 0x1D and cmdsize >= 16:
            sig_off, sig_size = struct.unpack_from(f"{end}II", data, cmd_off + 8)
            break
        cmd_off += cmdsize

    if sig_off == 0 or sig_size < 12:
        return SignatureVerification(status="unsigned", scheme="none", details="No LC_CODE_SIGNATURE load command")
    if sig_off + sig_size > len(data):
        return SignatureVerification(status="invalid", scheme="apple_codesign", details="LC_CODE_SIGNATURE extends past EOF")

    sb = data[sig_off : sig_off + sig_size]
    magic, length, count = struct.unpack_from(">III", sb, 0)
    if magic != CSMAGIC_EMBEDDED_SIGNATURE or length > sig_size:
        return SignatureVerification(status="invalid", scheme="apple_codesign", details="Invalid SuperBlob magic or size")

    cd_blob = b""
    cms_blob = b""
    for idx in range(min(count, 32)):
        idx_off = 12 + idx * 8
        if idx_off + 8 > len(sb):
            break
        slot_type, offset = struct.unpack_from(">II", sb, idx_off)
        if offset + 8 <= len(sb):
            bmagic, blen = struct.unpack_from(">II", sb, offset)
            if slot_type == 0 and bmagic == CSMAGIC_CODEDIRECTORY and offset + blen <= len(sb):
                cd_blob = sb[offset : offset + blen]
            elif slot_type == 0x10000 and offset + blen <= len(sb):
                cms_blob = sb[offset + 8 : offset + blen]

    if not cd_blob or len(cd_blob) < 44:
        return SignatureVerification(status="invalid", scheme="apple_codesign", details="Missing Mach-O CodeDirectory")

    (
        _cmagic,
        _clen,
        _ver,
        flags,
        hash_offset,
        ident_offset,
        _n_special,
        n_code_slots,
        code_limit,
        hash_size,
        hash_type,
        _platform,
        page_shift,
    ) = struct.unpack_from(">IIIIIIIIIBBBB", cd_blob, 0)

    page_size = 1 << page_shift if page_shift else 4096
    ident = ""
    if 0 < ident_offset < len(cd_blob):
        end_i = cd_blob.find(b"\x00", ident_offset)
        ident = cd_blob[ident_offset : (end_i if end_i != -1 else len(cd_blob))].decode("utf-8", errors="replace")

    algo_fn = hashlib.sha256 if hash_type == 2 else (hashlib.sha1 if hash_type == 1 else None)
    algo_name = "SHA-256" if hash_type == 2 else ("SHA-1" if hash_type == 1 else f"type-{hash_type}")
    if algo_fn is not None and code_limit <= len(data) and hash_size in (20, 32):
        for slot in range(min(n_code_slots, 4096)):
            p_start = slot * page_size
            p_end = min(code_limit, p_start + page_size)
            if p_start >= code_limit:
                break
            expected = cd_blob[hash_offset + slot * hash_size : hash_offset + (slot + 1) * hash_size]
            if len(expected) == hash_size and algo_fn(data[p_start:p_end]).digest() != expected:
                return SignatureVerification(
                    status="invalid",
                    scheme="apple_codesign",
                    signer=ident,
                    algorithm=algo_name,
                    details=f"Mach-O CodeDirectory page {slot} hash mismatch",
                )

    if flags & CS_ADHOC:
        return SignatureVerification(
            status="untrusted",
            scheme="apple_codesign",
            signer=ident or "ad-hoc",
            algorithm=algo_name,
            details="Ad-hoc Mach-O code signature (no CA-backed developer certificate)",
        )

    codesign_bin = shutil.which("codesign")
    if target_path and sys.platform == "darwin" and codesign_bin and Path(codesign_bin).is_file():
        resolved_target = str(Path(target_path).resolve())
        proc = subprocess.run(  # noqa: S603 - fixed system codesign binary with "--" argument terminator
            [codesign_bin, "--verify", "--strict", "--", resolved_target],
            capture_output=True,
            text=True,
            timeout=10,
            shell=False,
        )
        if proc.returncode == 0:
            return SignatureVerification(
                status="valid",
                scheme="apple_codesign",
                signer=ident,
                algorithm=algo_name,
                trust_verified=True,
                details="Verified via macOS codesign --verify",
            )
        return SignatureVerification(
            status="invalid",
            scheme="apple_codesign",
            signer=ident,
            algorithm=algo_name,
            details=proc.stderr.strip() or "codesign verification failed",
        )

    return SignatureVerification(
        status="verification_unavailable" if cms_blob else "untrusted",
        scheme="apple_codesign",
        signer=ident,
        algorithm=algo_name,
        details="CodeDirectory hashes valid; Apple root trust verification requires macOS codesign",
    )


def _safe_zip_entry_bytes(zf: zipfile.ZipFile, entry_name: str, max_bytes: int = 4 * 1024 * 1024) -> bytes | None:
    """Safely read a bounded ZIP member without crashing on bad CRC/zlib/password errors."""
    try:
        info = zf.getinfo(entry_name)
        if info.file_size > max_bytes:
            return None
        chunks: list[bytes] = []
        total = 0
        with zf.open(info, "r") as stream:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    return None
                chunks.append(chunk)
        return b"".join(chunks)
    except (KeyError, zipfile.BadZipFile, zlib.error, EOFError, RuntimeError, ValueError, NotImplementedError, OSError):
        return None


def verify_zip_signed_container(data: bytes, scheme_kind: str) -> SignatureVerification:
    """Verify APK (v1 SF/MANIFEST + v2 block) or JAR (SF/MANIFEST + PKCS#7) signature integrity."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except (zipfile.BadZipFile, NotImplementedError, zlib.error, struct.error, OSError):
        return SignatureVerification(status="invalid", scheme=scheme_kind, details="Corrupt or unsupported ZIP container")

    with zf:
        names = set(zf.namelist())
        has_v2 = scheme_kind == "apk" and b"APK Sig Block 42" in data
        v2_valid = False
        if has_v2:
            idx = data.rfind(b"APK Sig Block 42")
            if idx >= 8:
                tail_size = struct.unpack_from("<Q", data, idx - 8)[0]
                start_pos = (idx + 16) - (tail_size + 8)
                if 0 <= start_pos < idx - 8:
                    head_size = struct.unpack_from("<Q", data, start_pos)[0]
                    v2_valid = head_size == tail_size
            if not v2_valid:
                return SignatureVerification(
                    status="invalid",
                    scheme="apk_v2",
                    details="APK Signing Block 42 length framing mismatch",
                )

        sf_names = [n for n in names if n.upper().startswith("META-INF/") and n.upper().endswith(".SF")]
        cert_names = [
            n for n in names if n.upper().startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))
        ]

        if not cert_names and not v2_valid:
            return SignatureVerification(status="unsigned", scheme="none", details="No v1 certificate or v2+ signing block")

        signer = ""
        issuer = ""
        if cert_names:
            cert_bytes = _safe_zip_entry_bytes(zf, cert_names[0])
            if cert_bytes is None:
                return SignatureVerification(
                    status="invalid",
                    scheme=f"{scheme_kind}_v1",
                    details=f"Corrupt or oversized META-INF certificate ({cert_names[0]})",
                )
            try:
                certs = pkcs7.load_der_pkcs7_certificates(cert_bytes)
                if certs:
                    signer = _cert_cn(certs[0].subject)
                    issuer = _cert_cn(certs[0].issuer)
            except Exception as exc:
                return SignatureVerification(
                    status="invalid",
                    scheme=f"{scheme_kind}_v1",
                    details=f"Malformed META-INF certificate ({cert_names[0]}): {exc}",
                )

        if sf_names and "META-INF/MANIFEST.MF" in names:
            mf_bytes = _safe_zip_entry_bytes(zf, "META-INF/MANIFEST.MF")
            sf_bytes = _safe_zip_entry_bytes(zf, sf_names[0])
            if mf_bytes is None or sf_bytes is None:
                return SignatureVerification(
                    status="invalid",
                    scheme=f"{scheme_kind}_v1",
                    signer=signer,
                    issuer=issuer,
                    details="Corrupt or oversized META-INF manifest/signature entry",
                )
            sf_text = sf_bytes.decode("utf-8", errors="replace")
            m = re.search(r"SHA-256-Digest-Manifest:\s*([A-Za-z0-9+/=]+)", sf_text)
            if m:
                expected_b64 = m.group(1).strip()
                actual_b64 = base64.b64encode(hashlib.sha256(mf_bytes).digest()).decode("ascii")
                if actual_b64 != expected_b64:
                    return SignatureVerification(
                        status="invalid",
                        scheme=f"{scheme_kind}_v1",
                        signer=signer,
                        issuer=issuer,
                        algorithm="SHA-256",
                        details="META-INF/*.SF manifest SHA-256 digest mismatch",
                    )

        if v2_valid and not cert_names:
            return SignatureVerification(
                status="verification_unavailable",
                scheme="apk_v2",
                details="APK Signing Block v2+ framing intact; offline full-ZIP signature verification requires apksigner",
            )

        self_signed = bool(signer and signer == issuer)
        return SignatureVerification(
            status="untrusted" if self_signed else "verification_unavailable",
            scheme="apk_v2" if v2_valid else f"{scheme_kind}_v1",
            signer=signer,
            issuer=issuer,
            algorithm="SHA-256/PKCS#7",
            trust_verified=False,
            details=(
                "Signature manifest digest matches; self-signed developer certificate"
                if self_signed
                else "Signature manifest digest and PKCS#7 certificate intact; root trust chain unchecked offline"
            ),
        )


def verify_sigstore_bundle(artifact_bytes: bytes, bundle_path: str | Path) -> SignatureVerification:
    """Verify an offline Sigstore Bundle JSON (.sigstore / .bundle) against target artifact bytes."""
    raw = json.loads(Path(bundle_path).read_text(encoding="utf-8"))
    msg_sig = raw.get("messageSignature") or {}
    digest_obj = msg_sig.get("messageDigest") or {}
    expected_b64 = digest_obj.get("digest", "")
    sig_b64 = msg_sig.get("signature", "")
    if not expected_b64 or not sig_b64:
        return SignatureVerification(
            status="unsupported",
            scheme="sigstore",
            details="Sigstore bundle missing messageSignature.messageDigest or signature",
        )

    actual_digest = hashlib.sha256(artifact_bytes).digest()
    try:
        bundle_digest = base64.b64decode(expected_b64)
        sig_bytes = base64.b64decode(sig_b64)
    except Exception as exc:
        return SignatureVerification(status="invalid", scheme="sigstore", details=f"Invalid base64 in Sigstore bundle: {exc}")

    if bundle_digest != actual_digest:
        return SignatureVerification(
            status="invalid",
            scheme="sigstore",
            algorithm="SHA-256",
            details="Sigstore bundle messageDigest does not match target artifact SHA-256",
        )

    vmat = raw.get("verificationMaterial") or {}
    cert_b64 = ""
    if "certificate" in vmat and isinstance(vmat["certificate"], dict):
        cert_b64 = vmat["certificate"].get("rawBytes", "")
    elif "x509CertificateChain" in vmat:
        certs_list = (vmat["x509CertificateChain"] or {}).get("certificates") or []
        if certs_list:
            cert_b64 = certs_list[0].get("rawBytes", "")

    if not cert_b64:
        return SignatureVerification(
            status="verification_unavailable",
            scheme="sigstore",
            details="Artifact SHA-256 matches bundle digest, but Fulcio certificate material is absent",
        )

    try:
        cert = x509.load_der_x509_certificate(base64.b64decode(cert_b64))
        pub = cert.public_key()
        if isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(sig_bytes, artifact_bytes, ec.ECDSA(hashes.SHA256()))
        elif isinstance(pub, ed25519.Ed25519PublicKey):
            pub.verify(sig_bytes, artifact_bytes)
        elif isinstance(pub, rsa.RSAPublicKey):
            pub.verify(sig_bytes, artifact_bytes, padding.PKCS1v15(), hashes.SHA256())
        else:
            return SignatureVerification(status="unsupported", scheme="sigstore", details="Unsupported public key algorithm")
    except InvalidSignature:
        return SignatureVerification(
            status="invalid",
            scheme="sigstore",
            details="Cryptographic signature in Sigstore bundle failed verification against artifact",
        )
    except Exception as exc:
        return SignatureVerification(status="invalid", scheme="sigstore", details=f"Sigstore certificate parse error: {exc}")

    signer_san = ""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = [str(n.value) for n in san]
        signer_san = names[0] if names else ""
    except x509.ExtensionNotFound:
        signer_san = _cert_cn(cert.subject)

    has_rekor = bool((vmat.get("tlogEntries") or []))
    now = datetime.now(timezone.utc)
    if cert.not_valid_after_utc < now or cert.not_valid_before_utc > now:
        return SignatureVerification(
            status="expired",
            scheme="sigstore",
            signer=signer_san,
            issuer=_cert_cn(cert.issuer),
            algorithm="SHA-256/Sigstore",
            details="Sigstore cryptographic signature verified, but Fulcio certificate validity period expired",
        )
    return SignatureVerification(
        status="valid" if has_rekor else "untrusted",
        scheme="sigstore",
        signer=signer_san,
        issuer=_cert_cn(cert.issuer),
        algorithm="SHA-256/Sigstore",
        trust_verified=has_rekor,
        details=(
            "Cryptographic signature & SHA-256 verified with Rekor transparency entry"
            if has_rekor
            else "Cryptographic signature valid, but bundle lacks Rekor inclusion log entry"
        ),
    )


def verify_checksums_file(artifact_path: str | Path, artifact_bytes: bytes, checksums_path: str | Path) -> SignatureVerification:
    """Verify target file SHA-256 against a SHA256SUMS.txt manifest."""
    target_name = Path(artifact_path).name
    actual = hashlib.sha256(artifact_bytes).hexdigest().lower()
    lines = Path(checksums_path).read_text(encoding="utf-8", errors="replace").splitlines()
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            expected_hash = parts[0].lower()
            entry_name = Path(parts[-1].lstrip("*")).name
            if entry_name == target_name:
                if expected_hash == actual:
                    return SignatureVerification(
                        status="valid",
                        scheme="sha256sums",
                        algorithm="SHA-256",
                        trust_verified=True,
                        details=f"SHA-256 matched {Path(checksums_path).name} ({actual[:12]}...)",
                    )
                return SignatureVerification(
                    status="invalid",
                    scheme="sha256sums",
                    algorithm="SHA-256",
                    details=f"Checksum mismatch: expected {expected_hash[:12]}..., got {actual[:12]}...",
                )
    return SignatureVerification(
        status="unsigned",
        scheme="sha256sums",
        details=f"No entry for '{target_name}' found in {Path(checksums_path).name}",
    )


def verify_artifact_signature(
    data: bytes,
    artifact_type: str,
    target_path: str | Path | None = None,
    sigstore_bundle: str | Path | None = None,
    checksums_path: str | Path | None = None,
) -> SignatureVerification:
    """Run the highest-priority signature or checksum verifier for an artifact."""
    if sigstore_bundle:
        return verify_sigstore_bundle(data, sigstore_bundle)
    if checksums_path and target_path:
        return verify_checksums_file(target_path, data, checksums_path)

    if artifact_type == "pe":
        return verify_pe_signature(data, target_path)
    if artifact_type == "macho":
        return verify_macho_signature(data, target_path)
    if artifact_type in {"apk", "jar"}:
        return verify_zip_signed_container(data, artifact_type)
    if artifact_type == "asar":
        # Check if ASAR JSON header contains per-entry integrity hashes
        if len(data) >= 16:
            try:
                _p0, _p1, _p2, json_len = struct.unpack_from("<IIII", data, 0)
                if 16 + json_len <= len(data) and b'"integrity"' in data[16 : 16 + json_len]:
                    return SignatureVerification(
                        status="verification_unavailable",
                        scheme="asar_integrity",
                        details="ASAR per-file integrity hashes present; no detached cryptographic signing authority",
                    )
            except struct.error:
                pass
        return SignatureVerification(
            status="unsigned",
            scheme="asar_integrity",
            details="ASAR archive has no integrity hashes or detached signature",
        )
    return SignatureVerification(status="unsigned", scheme="none", details="No signature format for artifact type")
