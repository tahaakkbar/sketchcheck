"""Local HTTP server for the SketchCheck drag-and-drop safety dashboard."""

from __future__ import annotations

import json
import mimetypes
import sys
import tempfile
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict
from urllib.parse import unquote, urlparse

from . import __version__
from .analyzer import analyze_file


def _resolve_web_dir() -> Path:
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bundled = Path(meipass) / "sketchcheck" / "web"
        if bundled.is_dir():
            return bundled
    return Path(__file__).resolve().parent / "web"


WEB_DIR = _resolve_web_dir()
MAX_UPLOAD_BYTES = 64 * 1024 * 1024


def make_handler(default_check_sig: bool = True):
    class SketchCheckHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _serve_static(self, rel_path: str) -> None:
            clean = rel_path.lstrip("/") or "index.html"
            candidate = (WEB_DIR / clean).resolve()
            if WEB_DIR.resolve() not in candidate.parents and candidate != WEB_DIR.resolve():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden"})
                return
            if not candidate.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
                return
            mime, _ = mimetypes.guess_type(str(candidate))
            content = candidate.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", f"{mime or 'application/octet-stream'}; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(content)

        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path == "/api/health":
                self._send_json(HTTPStatus.OK, {"ok": True, "app": "sketchcheck", "version": __version__})
                return
            self._serve_static(path)

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            if path != "/api/scan":
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
                return
            raw_len = self.headers.get("Content-Length", "0")
            try:
                length = int(raw_len)
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length"})
                return
            if length < 0 or length > MAX_UPLOAD_BYTES:
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "File exceeds 64 MiB dashboard limit"})
                return

            orig_name = unquote(self.headers.get("X-File-Name", "download.bin"))
            # Strip directory separators so filename cannot traverse out of temp dir
            safe_name = Path(orig_name.replace("\\", "/")).name or "download.bin"
            check_vt = self.headers.get("X-Check-VT", "0") == "1"
            vt_key = self.headers.get("X-VT-Key") or None
            data = self.rfile.read(length) if length > 0 else b""

            try:
                with tempfile.TemporaryDirectory(prefix="sketchcheck_") as tmp:
                    tmp_resolved = Path(tmp).resolve()
                    cleaned_disk_name = safe_name.replace("\x00", "").replace(":", "_")
                    if cleaned_disk_name in ("", ".", ".."):
                        cleaned_disk_name = "download.bin"
                    target = (tmp_resolved / cleaned_disk_name).resolve()
                    if target.parent != tmp_resolved:
                        target = tmp_resolved / "download.bin"
                    target.write_bytes(data)
                    report = analyze_file(
                        target,
                        check_signature=default_check_sig,
                        check_vt=check_vt,
                        vt_api_key=vt_key,
                    )
                    report["file"]["name"] = orig_name
                    self._send_json(HTTPStatus.OK, report)
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})

    return SketchCheckHandler


def create_server(host: str = "127.0.0.1", port: int = 8766, check_sig: bool = True) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(default_check_sig=check_sig))


def serve(host: str = "127.0.0.1", port: int = 8766, open_browser: bool = True) -> int:
    server = create_server(host, port)
    url = f"http://{host}:{server.server_address[1]}/"
    print(f"SketchCheck dashboard running at {url} (Ctrl+C to stop)")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down SketchCheck.")
    finally:
        server.server_close()
    return 0
