"""Stdlib HTTP server for the Cognition Fabric live frontend.

Zero runtime dependencies: uses :class:`http.server.ThreadingHTTPServer`. It
serves the static SPA and a tiny JSON API backed by a single shared
:class:`~webapp.session.DemoSession`.

    GET  /                 -> static/index.html
    GET  /static/<file>    -> static asset
    GET  /api/state        -> current snapshot
    POST /api/step         -> {"n": int}         advance the incident stream
    POST /api/action       -> {"type": str, ...} inject an attack / chaos event
    POST /api/reset        -> reboot the mesh

Run:  python -m webapp   (or  python -m webapp.server --port 8000 --no-browser)
"""

from __future__ import annotations

import argparse
import json
import os
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional

try:
    from webapp.session import DemoSession
except ImportError:  # pragma: no cover - running as a plain script
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from webapp.session import DemoSession

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")

_CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
}

# One session shared across all request threads (DemoSession is lock-guarded).
SESSION = DemoSession()


class Handler(BaseHTTPRequestHandler):
    server_version = "CognitionFabric/0.2"

    # ---- helpers --------------------------------------------------------
    def _send_json(self, obj, status: int = 200) -> None:
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, path: str) -> None:
        if not os.path.isfile(path):
            self._send_json({"error": "not found"}, 404)
            return
        ext = os.path.splitext(path)[1].lower()
        with open(path, "rb") as f:
            body = f.read()
        self.send_response(200)
        self.send_header("Content-Type",
                         _CONTENT_TYPES.get(ext, "application/octet-stream"))
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> dict:
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length <= 0:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError):
            return {}

    def _safe_static(self, rel: str) -> Optional[str]:
        """Resolve a /static/ path, refusing traversal outside STATIC_DIR."""
        target = os.path.normpath(os.path.join(STATIC_DIR, rel))
        if os.path.commonpath([target, STATIC_DIR]) != STATIC_DIR:
            return None
        return target

    def log_message(self, *args) -> None:  # silence default request logging
        return

    # ---- routing --------------------------------------------------------
    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            self._send_file(os.path.join(STATIC_DIR, "index.html"))
        elif path == "/api/state":
            self._send_json(SESSION.snapshot())
        elif path.startswith("/static/"):
            target = self._safe_static(path[len("/static/"):])
            if target is None:
                self._send_json({"error": "forbidden"}, 403)
            else:
                self._send_file(target)
        else:
            self._send_json({"error": "not found"}, 404)

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        body = self._read_body()
        try:
            if path == "/api/step":
                self._send_json(SESSION.step(int(body.get("n", 1))))
            elif path == "/api/action":
                kind = body.pop("type", "")
                self._send_json(SESSION.action(kind, **body))
            elif path == "/api/reset":
                self._send_json(SESSION.reset())
            else:
                self._send_json({"error": "not found"}, 404)
        except ValueError as e:
            self._send_json({"error": str(e)}, 400)
        except Exception as e:  # pragma: no cover - defensive
            self._send_json({"error": f"{type(e).__name__}: {e}"}, 500)


def serve(host: str = "127.0.0.1", port: int = 8000,
          open_browser: bool = True) -> None:
    httpd = ThreadingHTTPServer((host, port), Handler)
    url = f"http://{host}:{port}/"
    print(f"Cognition Fabric live demo -> {url}")
    print("  (Ctrl+C to stop)")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down.")
    finally:
        httpd.server_close()


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(description="Cognition Fabric live web demo")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--no-browser", action="store_true",
                    help="do not auto-open a browser window")
    args = ap.parse_args(argv)
    serve(args.host, args.port, open_browser=not args.no_browser)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
