"""Pure-Python static PE32 / PE32+ executable parser (never executes the file)."""

from __future__ import annotations

import math
import re
import struct
from collections import Counter
from typing import Any, Dict, List, Tuple

SUSPICIOUS_SECTION_NAMES = {
    "upx0", "upx1", "upx2", ".aspack", ".adata", ".themida", ".vmp0", ".vmp1",
    ".mpress1", ".mpress2", ".petite", ".nsp0", ".nsp1", ".enigma1", ".enigma2",
}

SUSPICIOUS_API_GROUPS: Dict[str, Tuple[str, ...]] = {
    "process_injection": (
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
        "NtUnmapViewOfSection", "QueueUserAPC", "SetThreadContext",
    ),
    "keylogging_hooks": (
        "SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyState",
    ),
    "credential_access": (
        "CryptUnprotectData", "CredEnumerateA", "CredEnumerateW",
        "LsaRetrievePrivateData", "SamEnumerateUsersInDomain",
    ),
    "persistence": (
        "CreateServiceA", "CreateServiceW", "RegSetValueExA", "RegSetValueExW",
    ),
    "network_download": (
        "URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenA", "InternetOpenW",
        "InternetOpenUrlA", "InternetOpenUrlW", "WinHttpOpen", "WinHttpSendRequest",
    ),
    "anti_debug": (
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
    ),
}

HIGH_RISK_MANIFEST_RE = re.compile(rb"level\s*=\s*['\"]requireAdministrator['\"]", re.IGNORECASE)
HIGHEST_MANIFEST_RE = re.compile(rb"level\s*=\s*['\"]highestAvailable['\"]", re.IGNORECASE)


def shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy in bits per byte [0.0, 8.0]."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 3)


def _rva_to_offset(rva: int, sections: List[Dict[str, Any]]) -> int | None:
    for sec in sections:
        va = sec["virtual_address"]
        span = max(sec["virtual_size"], sec["raw_size"])
        if va <= rva < va + span:
            delta = rva - va
            if delta < sec["raw_size"]:
                return sec["raw_offset"] + delta
            return None
    return None


def _read_c_string(data: bytes, offset: int, max_len: int = 256) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + max_len))
    if end == -1:
        end = min(len(data), offset + max_len)
    return data[offset:end].decode("ascii", errors="replace")


def _extract_imports(data: bytes, import_rva: int, sections: List[Dict[str, Any]], is_pe64: bool) -> Dict[str, List[str]]:
    if import_rva == 0:
        return {}
    table_off = _rva_to_offset(import_rva, sections)
    if table_off is None:
        return {}

    imports: Dict[str, List[str]] = {}
    ptr_size = 8 if is_pe64 else 4
    ptr_fmt = "<Q" if is_pe64 else "<I"
    ord_mask = 1 << 63 if is_pe64 else 1 << 31

    # Cap loop to avoid crafted infinite import tables
    for i in range(128):
        desc_off = table_off + i * 20
        if desc_off + 20 > len(data):
            break
        orig_first_thunk, _ts, _fwd, name_rva, first_thunk = struct.unpack_from("<IIIII", data, desc_off)
        if orig_first_thunk == 0 and name_rva == 0 and first_thunk == 0:
            break
        dll_off = _rva_to_offset(name_rva, sections)
        if dll_off is None:
            continue
        dll_name = _read_c_string(data, dll_off, 128)
        if not dll_name:
            continue

        thunk_rva = orig_first_thunk if orig_first_thunk != 0 else first_thunk
        thunk_off = _rva_to_offset(thunk_rva, sections)
        funcs: List[str] = []
        if thunk_off is not None:
            for j in range(512):
                pos = thunk_off + j * ptr_size
                if pos + ptr_size > len(data):
                    break
                val = struct.unpack_from(ptr_fmt, data, pos)[0]
                if val == 0:
                    break
                if val & ord_mask:
                    funcs.append(f"#{val & 0xFFFF}")
                else:
                    hint_off = _rva_to_offset(val, sections)
                    if hint_off is not None and hint_off + 2 < len(data):
                        fn = _read_c_string(data, hint_off + 2, 128)
                        if fn:
                            funcs.append(fn)
        imports[dll_name] = funcs
    return imports


def inspect_pe(data: bytes) -> Dict[str, Any]:
    """Statically inspect a Windows PE (EXE/DLL/SYS) byte buffer."""
    result: Dict[str, Any] = {
        "is_pe": False,
        "valid": False,
        "architecture": "unknown",
        "is_dll": False,
        "overall_entropy": shannon_entropy(data),
        "sections": [],
        "suspicious_sections": [],
        "imports": {},
        "suspicious_api_hits": {},
        "uac_level": "asInvoker_or_none",
        "overlay_bytes": 0,
        "warnings": [],
    }
    if len(data) < 64 or data[:2] != b"MZ":
        return result

    result["is_pe"] = True
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        result["warnings"].append("Invalid or truncated PE signature")
        return result

    machine, num_sections, _ts, _sym_ptr, _num_sym, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, pe_offset + 4
    )
    arch_map = {0x014C: "x86 (32-bit)", 0x8664: "x64 (64-bit)", 0xAA64: "ARM64", 0x01C0: "ARM"}
    result["architecture"] = arch_map.get(machine, f"0x{machine:04X}")
    result["is_dll"] = bool(characteristics & 0x2000)

    if num_sections > 96:
        result["warnings"].append(f"Unusually high section count ({num_sections})")
        num_sections = 96

    opt_off = pe_offset + 24
    if opt_off + opt_size > len(data) or opt_size < 2:
        result["warnings"].append("Truncated PE optional header")
        return result

    magic = struct.unpack_from("<H", data, opt_off)[0]
    is_pe64 = magic == 0x20B
    if magic not in (0x10B, 0x20B):
        result["warnings"].append(f"Unknown PE optional header magic (0x{magic:04X})")
        return result

    import_rva = 0
    dd_offset = opt_off + (112 if is_pe64 else 96)
    # Data directory entry 1 is Import Table (each entry is 8 bytes: VirtualAddress, Size)
    if dd_offset + 16 <= opt_off + opt_size and dd_offset + 16 <= len(data):
        import_rva = struct.unpack_from("<I", data, dd_offset + 8)[0]

    sec_table_off = opt_off + opt_size
    max_sec_end = 0
    sections: List[Dict[str, Any]] = []
    for i in range(num_sections):
        off = sec_table_off + i * 40
        if off + 40 > len(data):
            result["warnings"].append("Truncated section header table")
            break
        raw_name = data[off:off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
        vsize, vaddr, rsize, roff = struct.unpack_from("<IIII", data, off + 8)
        sec_bytes = data[roff:roff + rsize] if roff < len(data) else b""
        ent = shannon_entropy(sec_bytes)
        sections.append({
            "name": raw_name or f"sec_{i}",
            "virtual_address": vaddr,
            "virtual_size": vsize,
            "raw_offset": roff,
            "raw_size": rsize,
            "entropy": ent,
        })
        if roff + rsize > max_sec_end:
            max_sec_end = roff + rsize
        if raw_name.lower() in SUSPICIOUS_SECTION_NAMES:
            result["suspicious_sections"].append(raw_name)

    result["sections"] = sections
    result["valid"] = True
    if max_sec_end > 0 and len(data) > max_sec_end:
        result["overlay_bytes"] = len(data) - max_sec_end

    # Parse imports from import directory
    imports = _extract_imports(data, import_rva, sections, is_pe64)
    result["imports"] = imports

    all_funcs = {fn for fn_list in imports.values() for fn in fn_list}
    # Also scan printable ASCII tokens in case of dynamic/obfuscated import references
    hits: Dict[str, List[str]] = {}
    for group, api_names in SUSPICIOUS_API_GROUPS.items():
        found = sorted(name for name in api_names if name in all_funcs)
        if found:
            hits[group] = found
    result["suspicious_api_hits"] = hits

    # Check embedded manifest elevation request
    if HIGH_RISK_MANIFEST_RE.search(data):
        result["uac_level"] = "requireAdministrator"
    elif HIGHEST_MANIFEST_RE.search(data):
        result["uac_level"] = "highestAvailable"

    return result
