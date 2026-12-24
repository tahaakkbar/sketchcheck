"""Windows Authenticode signature checker (read-only, never executes target file)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict


def check_authenticode(path: Path) -> Dict[str, Any]:
    """Query Windows Authenticode signature status safely without shell injection."""
    if sys.platform != "win32":
        return {"supported": False, "status": "unavailable", "signer": None, "issuer": None, "thumbprint": None}

    # Pass target path via environment variable so special characters (quotes, $, `) cannot inject commands.
    ps_script = (
        "$p = $env:SKETCHCHECK_TARGET; "
        "$sig = Get-AuthenticodeSignature -LiteralPath $p; "
        "$out = [ordered]@{ "
        "status = [string]$sig.Status; "
        "status_message = [string]$sig.StatusMessage; "
        "signer = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Subject } else { $null }; "
        "issuer = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Issuer } else { $null }; "
        "thumbprint = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Thumbprint } else { $null } "
        "}; "
        "$out | ConvertTo-Json -Compress"
    )
    import os
    env = os.environ.copy()
    env["SKETCHCHECK_TARGET"] = str(path.resolve())
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return {"supported": True, "status": "error", "signer": None, "issuer": None, "thumbprint": None}
        info = json.loads(proc.stdout.strip())
        info["supported"] = True
        return info
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        return {"supported": True, "status": "error", "error": str(exc), "signer": None, "issuer": None, "thumbprint": None}
