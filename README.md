# SketchCheck

**"Is this download sketchy?"**
An offline, zero-dependency safety checker that gives you a plain-English **Green / Yellow / Red** card for any EXE, installer, mod archive, Office document, or script — **without ever running it**.

![SketchCheck Demo](docs/demo.gif)

**[Download for Windows (`sketchcheck.exe`) — No Python Required](https://github.com/tahaakkbar/sketchcheck/releases/latest)**

## Features
- **100% Offline & Read-Only** — Never executes inspected files and never uploads files anywhere.
- **Magic-Byte & Deception Checks** — Spots double extensions (`invoice.pdf.exe`), Unicode RLO filename spoofing, space-padding tricks, and disguised executables (`vacation.jpg` that is actually an `MZ` binary).
- **Windows Authenticode Verification** — Safely checks digital publisher signatures (`Valid`, `NotSigned`, `HashMismatch`, `NotTrusted`) with zero shell injection.
- **Pure-Python PE32 / PE32+ Inspector** — Parses sections, Shannon entropy (including individual packed sections even when overall entropy is diluted!), suspicious packer names (`UPX0`, `Themida`, `VMProtect`), import API combos (process injection, keylogging hooks, credential access, download+persistence), UAC elevation requests, and large appended overlays.
- **Safe Archive Inspection (ZIP/JAR/APK/DOCX)** — Lists contents without extracting; flags zip-bombs, zip-slip path traversal (`../`), hidden executables, password-protected payloads, double extensions, and embedded Office VBA macros (`vbaProject.bin`).
- **Script Triage (`.ps1`, `.bat`, `.vbs`, `.js`, `.py`, `.sh`, `.hta`)** — Flags encoded PowerShell, Defender tampering, hidden windows, dynamic execution (`IEX`/`eval`), raw-IP URLs, LOLBins, and Discord/Telegram exfil webhooks.
- **Optional Hash-Only VirusTotal Check** — Opt-in (`--vt` or checkbox with `VT_API_KEY`). Sends only the SHA-256 hash — never the file itself.
- **CLI + Drag-and-Drop Web Dashboard + Windows Right-Click Menu**

## Quick Start

Zero external Python packages required (Python 3.10+):

```bash
# Scan any file in the terminal (exit code: 0=clean, 1=caution, 2=sketchy)
python -m sketchcheck scan "C:\Path\To\download.exe"

# Output structured JSON
python -m sketchcheck scan download.zip --json

# Optional VirusTotal hash-only check
$env:VT_API_KEY="your_key"
python -m sketchcheck scan download.exe --vt

# Launch the drag-and-drop web dashboard
python -m sketchcheck ui
```

### Add to Windows Right-Click Menu (No Admin Required)
```powershell
powershell -ExecutionPolicy Bypass -File scripts/install_context_menu.ps1
```
Remove it anytime with `scripts/uninstall_context_menu.ps1`.

## Running Tests
```bash
python -m unittest discover -s tests -v
```

> **Disclaimer:** SketchCheck is a fast static triage helper, not a replacement for full antivirus software. A green result means no obvious static red flags were found — always stay cautious with untrusted downloads.

## License
MIT — see [LICENSE](LICENSE).
