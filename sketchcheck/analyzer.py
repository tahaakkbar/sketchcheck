"""Main SketchCheck static triage engine and plain-English risk scorer."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import __version__
from .archive_inspector import inspect_archive
from .pe_inspector import inspect_pe
from .script_inspector import SCRIPT_EXTS, inspect_script
from .signature import check_authenticode
from .virustotal import lookup_hash

MAX_FULL_READ_BYTES = 64 * 1024 * 1024  # 64 MiB cap for in-memory binary inspection

DECOY_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp",
    ".mp4", ".mkv", ".avi", ".mp3", ".wav", ".txt", ".csv", ".zip",
}

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".com", ".pif", ".msi", ".msp", ".bat", ".cmd",
    ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".reg",
}

MAGIC_SIGNATURES: List[Tuple[bytes, str, set[str]]] = [
    (b"MZ", "Windows Executable (PE/EXE/DLL)", {".exe", ".dll", ".sys", ".scr", ".ocx", ".drv", ".cpl", ".efi", ".pyd"}),
    (b"\x7fELF", "Linux Executable (ELF)", {".elf", ".so", ".bin", ""}),
    (b"%PDF-", "PDF Document", {".pdf"}),
    (b"\x89PNG\r\n\x1a\n", "PNG Image", {".png"}),
    (b"\xff\xd8\xff", "JPEG Image", {".jpg", ".jpeg", ".jfif"}),
    (b"GIF87a", "GIF Image", {".gif"}),
    (b"GIF89a", "GIF Image", {".gif"}),
    (b"PK\x03\x04", "ZIP / Office / JAR / APK Archive", {".zip", ".jar", ".apk", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".ods", ".epub", ".whl", ".xpi", ".crx"}),
    (b"PK\x05\x06", "Empty ZIP Archive", {".zip"}),
    (b"Rar!\x1a\x07", "RAR Archive", {".rar"}),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip Archive", {".7z"}),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "Legacy Office / MSI Package", {".msi", ".msp", ".doc", ".xls", ".ppt", ".msg"}),
]

RLO_CHARS = {"\u202e", "\u202d", "\u2066", "\u2067", "\u2068", "\u2069"}
SPACE_PADDING_RE = re.compile(r"\s{4,}\.[A-Za-z0-9]{1,5}$")


def compute_hashes(path: Path) -> Dict[str, str]:
    """Stream-hash a file in 1 MiB chunks so large downloads don't eat RAM."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
    }


def detect_magic(header: bytes) -> Tuple[str, Optional[set[str]]]:
    for sig, label, expected_exts in MAGIC_SIGNATURES:
        if header.startswith(sig):
            return (label, expected_exts)
    return ("Unknown / Text / Raw Data", None)


def _add_reason(reasons: List[Dict[str, Any]], points: int, title: str, detail: str, category: str) -> None:
    reasons.append({
        "points": points,
        "title": title,
        "detail": detail,
        "category": category,
    })


def _extract_common_name(subject: Optional[str]) -> str:
    if not subject:
        return "Unknown Publisher"
    match = re.search(r"CN=([^,]+)", subject)
    return match.group(1).strip('" ') if match else subject


def analyze_file(
    file_path: str | Path,
    check_signature: bool = True,
    check_vt: bool = False,
    vt_api_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Run full static triage on a file and return a plain-English risk report."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")
    if not path.is_file():
        raise ValueError(f"Target is not a regular file: {path}")

    stat = path.stat()
    size_bytes = stat.st_size
    filename = path.name
    lower_name = filename.lower()
    ext = path.suffix.lower()
    stem = path.stem.lower()
    inner_ext = Path(stem).suffix.lower()

    hashes = compute_hashes(path)
    with path.open("rb") as fh:
        raw_data = fh.read(MAX_FULL_READ_BYTES)
    truncated = size_bytes > MAX_FULL_READ_BYTES
    magic_label, expected_exts = detect_magic(raw_data[:32])

    reasons: List[Dict[str, Any]] = []
    score = 0

    # 1. Filename deception checks
    if any(ch in filename for ch in RLO_CHARS):
        _add_reason(reasons, 45, "Filename spoofing character detected",
                    "Contains Unicode bidirectional override (RLO) characters often used to disguise .exe files.", "filename")
        score += 45

    if ext in EXECUTABLE_EXTENSIONS and inner_ext in DECOY_EXTENSIONS:
        _add_reason(reasons, 35, f"Double extension disguised as {inner_ext}",
                    f"File pretends to be a {inner_ext} document/media file, but actually ends in {ext}.", "filename")
        score += 35

    if SPACE_PADDING_RE.search(filename):
        _add_reason(reasons, 25, "Suspicious blank-space padding in filename",
                    "Extra spaces push the real file extension out of sight in Explorer.", "filename")
        score += 25

    if ext in {".docm", ".xlsm", ".pptm", ".xlam"}:
        _add_reason(reasons, 20, "Macro-enabled Office document",
                    "Office macro files can run arbitrary code when opened and macros are enabled.", "format")
        score += 20

    # 2. Magic-byte vs extension mismatch
    if expected_exts is not None and ext not in expected_exts:
        is_exec_disguise = magic_label.startswith(("Windows Executable", "Linux Executable"))
        pts = 40 if is_exec_disguise else 15
        _add_reason(
            reasons,
            pts,
            "File type does not match its extension",
            f"Extension is '{ext or '(none)'}', but the file header is actually {magic_label}.",
            "format",
        )
        score += pts

    # 3. Digital signature (Windows Authenticode)
    sig_info: Dict[str, Any] = {"supported": False, "status": "skipped", "signer": None, "issuer": None, "thumbprint": None}
    should_check_sig = check_signature and (ext in EXECUTABLE_EXTENSIONS or magic_label.startswith("Windows Executable"))
    if should_check_sig:
        sig_info = check_authenticode(path)
        status = sig_info.get("status", "unknown")
        if status == "Valid":
            publisher = _extract_common_name(sig_info.get("signer"))
            _add_reason(reasons, -15, f"Valid digital signature ({publisher})",
                        "Signed by a trusted certificate chain and file contents match the signature.", "signature")
            score -= 15
        elif status == "HashMismatch":
            _add_reason(reasons, 45, "Broken / tampered digital signature",
                        "This file was signed, but its contents were modified afterward (HashMismatch).", "signature")
            score += 45
        elif status == "NotSigned":
            _add_reason(reasons, 18, "Unsigned executable or installer",
                        "No publisher signature found. Common for tiny hobby tools, risky for random downloads.", "signature")
            score += 18
        elif status in ("NotTrusted", "UnknownError"):
            _add_reason(reasons, 25, f"Untrusted digital signature ({status})",
                        "Signature exists but Windows does not trust the certificate chain.", "signature")
            score += 25

    # 4. PE Executable deep static inspection
    pe_info = inspect_pe(raw_data) if raw_data[:2] == b"MZ" else {"is_pe": False}
    if pe_info.get("is_pe"):
        if not pe_info.get("valid"):
            _add_reason(reasons, 20, "Malformed or truncated Windows executable",
                        "; ".join(pe_info.get("warnings", [])) or "PE header could not be parsed cleanly.", "pe")
            score += 20
        else:
            ent = pe_info.get("overall_entropy", 0.0)
            high_ent_secs = [
                f"{s['name']} ({s['entropy']:.2f})"
                for s in pe_info.get("sections", [])
                if s.get("raw_size", 0) >= 1024 and s.get("entropy", 0.0) >= 7.3
            ]
            if ent >= 7.3:
                _add_reason(reasons, 22, f"Very high entropy ({ent:.2f} / 8.0) — likely packed or encrypted",
                            "Packed binaries hide their real code from basic scanners.", "pe")
                score += 22
            elif high_ent_secs:
                _add_reason(reasons, 18, f"Packed/encrypted section(s): {', '.join(high_ent_secs[:3])}",
                            "Even though overall file entropy is moderate, individual code/data sections appear heavily packed or encrypted.", "pe")
                score += 18
            elif ent >= 6.8:
                _add_reason(reasons, 10, f"Elevated entropy ({ent:.2f} / 8.0)",
                            "Some sections appear compressed or obfuscated.", "pe")
                score += 10

            if pe_info.get("suspicious_sections"):
                secs = ", ".join(pe_info["suspicious_sections"])
                _add_reason(reasons, 20, f"Packer/protector section names ({secs})",
                            "Commonly seen in UPX/Themida/VMProtect packed executables.", "pe")
                score += 20

            api_hits = pe_info.get("suspicious_api_hits", {})
            if "process_injection" in api_hits and len(api_hits["process_injection"]) >= 2:
                _add_reason(reasons, 30, "Imports process-injection APIs",
                            f"Found: {', '.join(api_hits['process_injection'])}. Used by cheats, injectors, and malware.", "pe")
                score += 30
            if "keylogging_hooks" in api_hits:
                _add_reason(reasons, 20, "Imports keyboard/input hook APIs",
                            f"Found: {', '.join(api_hits['keylogging_hooks'])}.", "pe")
                score += 20
            if "credential_access" in api_hits:
                _add_reason(reasons, 25, "Imports credential/secret access APIs",
                            f"Found: {', '.join(api_hits['credential_access'])}.", "pe")
                score += 25
            if "network_download" in api_hits and "persistence" in api_hits:
                _add_reason(reasons, 20, "Combines download + persistence APIs",
                            "Can download remote payloads and register startup/service entries.", "pe")
                score += 20

            if pe_info.get("uac_level") == "requireAdministrator":
                _add_reason(reasons, 10, "Requests Administrator privileges",
                            "Normal for installers, worth double-checking for small mods or viewers.", "pe")
                score += 10

            overlay = pe_info.get("overlay_bytes", 0)
            if overlay > 2 * 1024 * 1024 and size_bytes > 0 and (overlay / size_bytes) > 0.35:
                _add_reason(reasons, 15, f"Large appended overlay data ({overlay // 1024} KB)",
                            "Significant extra data attached past the end of normal executable sections.", "pe")
                score += 15

    # 5. Archive inspection (read-only)
    archive_info = inspect_archive(path) if ext in {".zip", ".jar", ".apk", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".whl"} or raw_data[:4] in (b"PK\x03\x04", b"PK\x05\x06") else {"is_zip": False}
    if archive_info.get("is_zip"):
        if archive_info.get("zip_bomb_warning"):
            _add_reason(reasons, 35, f"Extreme compression ratio ({archive_info['compression_ratio']}x)",
                        "Possible zip bomb — do not auto-extract without checking.", "archive")
            score += 35
        if archive_info.get("traversal_paths"):
            _add_reason(reasons, 40, "Archive contains path-traversal entries (zip-slip)",
                        f"Examples: {', '.join(archive_info['traversal_paths'][:3])}", "archive")
            score += 40
        if archive_info.get("double_extensions"):
            _add_reason(reasons, 35, "Archive hides double-extension executables",
                        f"Examples: {', '.join(archive_info['double_extensions'][:3])}", "archive")
            score += 35
        elif archive_info.get("executables_inside") and ext not in {".jar", ".apk", ".whl"}:
            _add_reason(reasons, 15, f"Archive contains {len(archive_info['executables_inside'])} executable/script file(s)",
                        f"Examples: {', '.join(archive_info['executables_inside'][:3])}", "archive")
            score += 15
        if archive_info.get("encrypted_entries", 0) > 0:
            _add_reason(reasons, 18, "Password-protected archive",
                        "Malware authors frequently zip payloads with passwords to hide from antivirus downloads.", "archive")
            score += 18
        if archive_info.get("has_office_macros"):
            _add_reason(reasons, 28, "Embedded Office VBA macro project detected",
                        "Contains vbaProject.bin/vbaData.xml which can execute macros on open.", "archive")
            score += 28

    # 6. Script inspection
    script_info = inspect_script(raw_data, ext) if (ext in SCRIPT_EXTS or (magic_label.startswith("Unknown") and size_bytes <= 1024 * 1024)) else {"is_script": False, "findings": [], "urls": []}
    for finding in script_info.get("findings", []):
        _add_reason(reasons, finding["weight"], finding["message"], f"Matched: {finding['match']}", "script")
        score += finding["weight"]

    # 7. Optional VirusTotal hash lookup (opt-in only)
    vt_info: Dict[str, Any] = {"checked": False}
    if check_vt:
        vt_info = lookup_hash(hashes["sha256"], api_key=vt_api_key)
        if vt_info.get("checked") and vt_info.get("found"):
            mal = vt_info.get("malicious", 0)
            susp = vt_info.get("suspicious", 0)
            if mal >= 5:
                _add_reason(reasons, 55, f"VirusTotal: {mal} engines flagged as malicious",
                            "Strong multi-vendor malware consensus.", "virustotal")
                score += 55
            elif mal >= 1 or susp >= 2:
                _add_reason(reasons, 30, f"VirusTotal: {mal} malicious, {susp} suspicious",
                            "Multiple security engines raised concerns.", "virustotal")
                score += 30
            elif vt_info.get("undetected", 0) + vt_info.get("harmless", 0) > 10:
                _add_reason(reasons, -10, "VirusTotal: 0 detections across known scanners",
                            "File hash is known and currently clean on VirusTotal.", "virustotal")
                score -= 10

    final_score = max(0, min(100, score))
    if final_score >= 55:
        verdict, color, summary = (
            "SKETCHY",
            "red",
            "Multiple strong warning signs. Do NOT run this unless you are 100% certain of the source.",
        )
    elif final_score >= 25:
        verdict, color, summary = (
            "CAUTION",
            "yellow",
            "Some amber flags found. Double-check where you downloaded this and consider scanning with VirusTotal / Defender.",
        )
    else:
        verdict, color, summary = (
            "LOOKS CLEAN",
            "green",
            "No obvious red flags found in static checks. Still not a 100% guarantee — keep antivirus enabled.",
        )

    if not reasons:
        _add_reason(reasons, 0, "No suspicious indicators found",
                    f"File header ({magic_label}) matches its extension and static heuristics looked normal.", "summary")

    return {
        "tool": "sketchcheck",
        "version": __version__,
        "file": {
            "name": filename,
            "path": str(path.resolve()),
            "extension": ext,
            "size_bytes": size_bytes,
            "magic_type": magic_label,
            "truncated_for_analysis": truncated,
        },
        "hashes": hashes,
        "risk_score": final_score,
        "verdict": verdict,
        "color": color,
        "summary": summary,
        "reasons": sorted(reasons, key=lambda r: r["points"], reverse=True),
        "signature": sig_info,
        "pe": pe_info,
        "archive": archive_info,
        "script": script_info,
        "virustotal": vt_info,
        "disclaimer": "Static triage helper only — never executes the file, and not a replacement for full antivirus software.",
    }
