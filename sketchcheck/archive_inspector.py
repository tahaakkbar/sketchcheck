"""Safe, read-only archive inspection (ZIP, JAR, APK, DOCX/XLSM) with zip-bomb guards."""

from __future__ import annotations

import zipfile
from pathlib import Path
from typing import Any, Dict, List

EXECUTABLE_EXTS = {
    ".exe", ".dll", ".scr", ".com", ".pif", ".msi", ".msp", ".bat", ".cmd",
    ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
    ".lnk", ".reg", ".jar", ".apk",
}
NESTED_ARCHIVE_EXTS = {".zip", ".rar", ".7z", ".tar", ".gz", ".xz", ".iso"}
MACRO_OFFICE_NAMES = ("vbaproject.bin", "vbadata.xml")

MAX_LIST_ENTRIES = 500
ZIP_BOMB_RATIO_THRESHOLD = 100.0
ZIP_BOMB_TOTAL_BYTES = 1024 * 1024 * 1024  # 1 GiB uncompressed


def _is_path_traversal(name: str) -> bool:
    norm = name.replace("\\", "/")
    if norm.startswith("/") or (len(norm) >= 2 and norm[1] == ":"):
        return True
    parts = [p for p in norm.split("/") if p]
    return ".." in parts


def inspect_archive(path: Path) -> Dict[str, Any]:
    """Inspect a ZIP-format archive without extracting anything to disk."""
    result: Dict[str, Any] = {
        "is_zip": False,
        "entry_count": 0,
        "compressed_bytes": 0,
        "uncompressed_bytes": 0,
        "compression_ratio": 0.0,
        "encrypted_entries": 0,
        "executables_inside": [],
        "nested_archives": [],
        "traversal_paths": [],
        "double_extensions": [],
        "has_office_macros": False,
        "zip_bomb_warning": False,
        "sample_entries": [],
        "error": None,
    }
    if not zipfile.is_zipfile(path):
        return result

    result["is_zip"] = True
    try:
        with zipfile.ZipFile(path, "r") as zf:
            infos = zf.infolist()
            result["entry_count"] = len(infos)

            total_comp = 0
            total_uncomp = 0
            execs: List[str] = []
            nested: List[str] = []
            traversal: List[str] = []
            double_ext: List[str] = []
            encrypted = 0

            for idx, info in enumerate(infos):
                if idx < MAX_LIST_ENTRIES:
                    result["sample_entries"].append({
                        "name": info.filename,
                        "size": info.file_size,
                        "compressed_size": info.compress_size,
                        "encrypted": bool(info.flag_bits & 0x1),
                    })
                total_comp += max(0, info.compress_size)
                total_uncomp += max(0, info.file_size)

                if info.flag_bits & 0x1:
                    encrypted += 1
                if _is_path_traversal(info.filename):
                    traversal.append(info.filename)

                lower = info.filename.lower()
                if any(m in lower for m in MACRO_OFFICE_NAMES):
                    result["has_office_macros"] = True

                fname = Path(lower).name
                suffix = Path(fname).suffix
                if suffix in EXECUTABLE_EXTS:
                    execs.append(info.filename)
                    # Check double extension inside zip (e.g., invoice.pdf.exe)
                    stem = Path(fname).stem
                    if Path(stem).suffix in {".pdf", ".jpg", ".jpeg", ".png", ".txt", ".doc", ".docx", ".xlsx", ".mp4"}:
                        double_ext.append(info.filename)
                elif suffix in NESTED_ARCHIVE_EXTS:
                    nested.append(info.filename)

            ratio = (total_uncomp / total_comp) if total_comp > 0 else (float(total_uncomp) if total_uncomp > 0 else 0.0)
            result["compressed_bytes"] = total_comp
            result["uncompressed_bytes"] = total_uncomp
            result["compression_ratio"] = round(ratio, 2)
            result["encrypted_entries"] = encrypted
            result["executables_inside"] = execs[:25]
            result["nested_archives"] = nested[:25]
            result["traversal_paths"] = traversal[:25]
            result["double_extensions"] = double_ext[:25]

            if (total_uncomp >= 10 * 1024 * 1024 and ratio >= ZIP_BOMB_RATIO_THRESHOLD) or total_uncomp >= ZIP_BOMB_TOTAL_BYTES:
                result["zip_bomb_warning"] = True
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        result["error"] = str(exc)

    return result
