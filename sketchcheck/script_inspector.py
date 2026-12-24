"""Static pattern inspector for script files (.ps1, .bat, .cmd, .vbs, .js, .py, .sh, .hta)."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

SCRIPT_EXTS = {".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".py", ".sh", ".hta", ".wsf"}

RULES: List[Tuple[str, str, int, re.Pattern[str]]] = [
    ("encoded_command", "Uses encoded/obfuscated PowerShell or Base64 payload", 25,
     re.compile(r"(-enc(odedcommand)?\b|FromBase64String\s*\(|\[Convert\]::FromBase64)", re.IGNORECASE)),
    ("dynamic_exec", "Dynamically executes code at runtime (IEX/eval/exec)", 20,
     re.compile(r"(\bInvoke-Expression\b|\bIEX\s*[\(\$\"'`]|eval\s*\(|exec\s*\()", re.IGNORECASE)),
    ("downloader", "Downloads files from the internet via shell utility", 20,
     re.compile(r"(DownloadString|DownloadFile|Invoke-WebRequest|certutil[^\n]*-urlcache|bitsadmin|curl[^\n]*\|\s*(sh|bash)|wget[^\n]*\|\s*(sh|bash))", re.IGNORECASE)),
    ("defender_tamper", "Attempts to weaken or disable Windows Defender", 35,
     re.compile(r"(Add-MpPreference[^\n]*Exclusion|Set-MpPreference[^\n]*DisableRealtimeMonitoring|DisableAntiSpyware)", re.IGNORECASE)),
    ("hidden_window", "Runs silently in a hidden window", 15,
     re.compile(r"(-w(indowstyle)?\s+hidden|WScript\.Shell[^\n]*,\s*0\s*,|CREATE_NO_WINDOW)", re.IGNORECASE)),
    ("raw_ip_url", "Connects to a raw IP address instead of a domain name", 18,
     re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/|\b)", re.IGNORECASE)),
    ("webhook_exfil", "Contains Discord webhook or Telegram bot endpoint (common stealer pattern)", 25,
     re.compile(r"(discord(app)?\.com/api/webhooks/|api\.telegram\.org/bot)", re.IGNORECASE)),
    ("lolbin_spawn", "Invokes LOLBins commonly abused by malware (mshta/rundll32/regsvr32)", 20,
     re.compile(r"\b(mshta|rundll32|regsvr32)\b", re.IGNORECASE)),
    ("persistence_cmd", "Adds startup persistence (Run key or scheduled task)", 20,
     re.compile(r"(CurrentVersion\\Run|schtasks\s+/create)", re.IGNORECASE)),
]

URL_RE = re.compile(r"https?://[^\s'\"<>)\]]{4,120}", re.IGNORECASE)


def inspect_script(data: bytes, extension: str) -> Dict[str, Any]:
    """Scan a text/script file buffer for risky patterns."""
    text = data[:512 * 1024].decode("utf-8", errors="ignore")
    findings: List[Dict[str, Any]] = []
    for rule_id, message, weight, pattern in RULES:
        match = pattern.search(text)
        if match:
            snippet = match.group(0).strip().replace("\r", " ").replace("\n", " ")[:80]
            findings.append({
                "id": rule_id,
                "message": message,
                "weight": weight,
                "match": snippet,
            })

    urls = sorted(set(URL_RE.findall(text)))[:20]
    return {
        "is_script": extension.lower() in SCRIPT_EXTS,
        "findings": findings,
        "urls": urls,
    }
