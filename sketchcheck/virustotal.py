"""Optional opt-in VirusTotal SHA-256 hash lookup (never uploads files)."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from typing import Any, Dict, Optional

SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def lookup_hash(sha256: str, api_key: Optional[str] = None, timeout_s: float = 8.0) -> Dict[str, Any]:
    """Query VirusTotal v3 by SHA-256 hash only. Requires explicit opt-in & API key."""
    if not SHA256_RE.match(sha256 or ""):
        return {"checked": False, "error": "Invalid SHA-256 hash format"}
    key = (api_key or os.environ.get("VT_API_KEY") or "").strip()
    if not key:
        return {"checked": False, "reason": "No VT_API_KEY provided (hash lookup skipped)"}

    url = f"https://www.virustotal.com/api/v3/files/{sha256}"
    req = urllib.request.Request(url, headers={"x-apikey": key, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        stats = payload.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        return {
            "checked": True,
            "found": True,
            "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "undetected": int(stats.get("undetected", 0)),
            "harmless": int(stats.get("harmless", 0)),
            "permalink": f"https://www.virustotal.com/gui/file/{sha256}",
        }
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {
                "checked": True,
                "found": False,
                "message": "Hash not seen on VirusTotal yet (brand-new or rare file)",
            }
        return {"checked": False, "error": f"VirusTotal HTTP {exc.code}"}
    except (OSError, ValueError, urllib.error.URLError) as exc:
        return {"checked": False, "error": str(exc)}
