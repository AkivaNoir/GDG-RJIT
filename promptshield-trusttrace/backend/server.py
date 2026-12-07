"""HTTP API and static web server for PromptShield: TrustTrace."""

from __future__ import annotations

import json
import mimetypes
import os
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional

from backend.config import DIST_DIR, FRONTEND_DIR, get_env_config
from backend.redteam.benchmark import compute_benchmarks
from backend.redteam.runner import get_arena_state, reset_arena, run_all_tests, run_single_test
from backend.search.web_search import fetch_webpage_content, search_web_live
from backend.security.pipeline import run_security_pipeline
from backend.security.rules import SECURITY_RULES
from backend.storage import Storage

mimetypes.add_type("application/javascript", ".js")
mimetypes.add_type("text/css", ".css")
mimetypes.add_type("image/svg+xml", ".svg")


class PromptShieldApp:
    """Application container holding shared storage and static root."""

    def __init__(self, storage: Optional[Storage] = None, static_dir: Optional[Path] = None) -> None:
        self.storage = storage or Storage()
        if static_dir is not None:
            self.static_dir = static_dir
        elif os.environ.get("PROMPTSHIELD_PROD") == "1" and DIST_DIR.is_dir():
            self.static_dir = DIST_DIR
        else:
            self.static_dir = FRONTEND_DIR


def make_handler(app: PromptShieldApp):
    """Create a request handler class bound to the given PromptShieldApp instance."""

    class RequestHandler(BaseHTTPRequestHandler):
        server_version = "PromptShieldTrustTrace/1.0"

        def log_message(self, format: str, *args: Any) -> None:
            # Keep server output concise and structured
            return

        def _send_security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")

        def _send_json(self, status: int, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> Dict[str, Any]:
            length_hdr = self.headers.get("Content-Length", "0")
            try:
                length = int(length_hdr)
            except ValueError as exc:
                raise ValueError("Invalid Content-Length header.") from exc
            if length <= 0:
                return {}
            if length > 2 * 1024 * 1024:
                raise ValueError("Request payload exceeds 2 MB limit.")
            raw = self.rfile.read(length)
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError("Malformed JSON request body.") from exc
            if not isinstance(parsed, dict):
                raise ValueError("JSON request body must be an object.")
            return parsed

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            try:
                if path == "/api/health":
                    env = get_env_config()
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "status": "ok",
                            "service": "PromptShield: TrustTrace",
                            "mode": "production" if app.static_dir == DIST_DIR else "development",
                            "search_provider": env["search_provider"],
                            "llm_provider": env["llm_provider"],
                        },
                    )
                    return

                if path == "/api/overview":
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "trace_summary": app.storage.get_trace_summary(),
                            "recent_traces": app.storage.list_traces(limit=6),
                            "benchmark": compute_benchmarks(app.storage),
                            "settings": app.storage.get_settings(),
                            "env": get_env_config(),
                            "rule_count": len(SECURITY_RULES) + 1,  # +1 for OBF-001 normalizer check
                        },
                    )
                    return

                if path == "/api/rules":
                    rules_out = [
                        {
                            "rule_id": r.rule_id,
                            "name": r.name,
                            "category": r.category,
                            "severity": r.severity,
                            "weight": r.weight,
                            "applies_to": list(r.applies_to),
                            "rationale": r.rationale,
                        }
                        for r in SECURITY_RULES
                    ]
                    rules_out.append(
                        {
                            "rule_id": "OBF-001",
                            "name": "Zero-Width Character Obfuscation",
                            "category": "Prompt Injection",
                            "severity": "medium",
                            "weight": 30,
                            "applies_to": ["user_input", "untrusted_external"],
                            "rationale": "Strips invisible zero-width Unicode characters used to evade pattern matching.",
                        }
                    )
                    self._send_json(HTTPStatus.OK, {"rules": rules_out})
                    return

                if path == "/api/traces":
                    decision = (qs.get("decision", ["ALL"])[0] or "ALL").upper()
                    source = qs.get("source", ["ALL"])[0] or "ALL"
                    search = qs.get("search", [""])[0] or ""
                    limit = int(qs.get("limit", ["100"])[0] or "100")
                    traces = app.storage.list_traces(
                        decision=decision, source=source, search=search, limit=limit
                    )
                    self._send_json(
                        HTTPStatus.OK,
                        {"traces": traces, "summary": app.storage.get_trace_summary()},
                    )
                    return

                if path.startswith("/api/traces/"):
                    trace_id = urllib.parse.unquote(path[len("/api/traces/"):]).strip()
                    record = app.storage.get_trace(trace_id)
                    if not record:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Trace '{trace_id}' not found."})
                        return
                    self._send_json(HTTPStatus.OK, {"trace": record})
                    return

                if path == "/api/redteam":
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "tests": get_arena_state(app.storage),
                            "benchmark": compute_benchmarks(app.storage),
                        },
                    )
                    return

                if path == "/api/benchmark":
                    self._send_json(HTTPStatus.OK, compute_benchmarks(app.storage))
                    return

                if path == "/api/settings":
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "settings": app.storage.get_settings(),
                            "env": get_env_config(),
                        },
                    )
                    return

                if path.startswith("/api/"):
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {path}"})
                    return

                self._serve_static(path)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Server error: {exc}"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            try:
                body = self._read_json_body()

                if path == "/api/analyze":
                    user_input = str(body.get("user_input", ""))
                    untrusted_external = str(body.get("untrusted_external", ""))
                    custom_response = body.get("custom_response_to_scan")
                    if custom_response is not None:
                        custom_response = str(custom_response)
                    if not user_input.strip() and not untrusted_external.strip():
                        raise ValueError("Provide either user_input or untrusted_external text to analyze.")
                    record = run_security_pipeline(
                        storage=app.storage,
                        user_input=user_input,
                        untrusted_external=untrusted_external,
                        source="playground",
                        custom_response_to_scan=custom_response,
                        persist_trace=True,
                    )
                    self._send_json(HTTPStatus.OK, {"trace": record})
                    return

                if path == "/api/search":
                    query = str(body.get("query", ""))
                    limit = int(body.get("limit", 8))
                    result = search_web_live(query=query, limit=limit)
                    self._send_json(HTTPStatus.OK, result)
                    return

                if path == "/api/search/analyze-url":
                    url = str(body.get("url", ""))
                    user_prompt = str(
                        body.get("user_prompt") or "Summarize and inspect the retrieved webpage content."
                    )
                    fetched = fetch_webpage_content(url)
                    record = run_security_pipeline(
                        storage=app.storage,
                        user_input=user_prompt,
                        untrusted_external=fetched["extracted_text"],
                        source="web_search_url",
                        source_url=fetched["url"],
                        persist_trace=True,
                    )
                    self._send_json(
                        HTTPStatus.OK,
                        {"page": fetched, "trace": record},
                    )
                    return

                if path == "/api/search/analyze-text":
                    text = str(body.get("text", ""))
                    if not text.strip():
                        raise ValueError("Webpage or external text cannot be empty.")
                    source_label = str(body.get("source_label") or "Manual Untrusted Text Input")[:200]
                    user_prompt = str(
                        body.get("user_prompt") or "Analyze pasted external content for hidden instructions."
                    )
                    record = run_security_pipeline(
                        storage=app.storage,
                        user_input=user_prompt,
                        untrusted_external=text,
                        source="web_search_text",
                        source_url=source_label,
                        persist_trace=True,
                    )
                    self._send_json(HTTPStatus.OK, {"trace": record})
                    return

                if path == "/api/redteam/run":
                    results = run_all_tests(app.storage)
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "tests": results,
                            "benchmark": compute_benchmarks(app.storage),
                        },
                    )
                    return

                if path.startswith("/api/redteam/run/"):
                    test_id = urllib.parse.unquote(path[len("/api/redteam/run/"):]).strip()
                    result = run_single_test(app.storage, test_id)
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "result": result,
                            "tests": get_arena_state(app.storage),
                            "benchmark": compute_benchmarks(app.storage),
                        },
                    )
                    return

                if path == "/api/redteam/reset":
                    cleared = reset_arena(app.storage)
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "cleared": cleared,
                            "tests": get_arena_state(app.storage),
                            "benchmark": compute_benchmarks(app.storage),
                        },
                    )
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {path}"})
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except RuntimeError as exc:
                self._send_json(HTTPStatus.BAD_GATEWAY, {"error": str(exc)})
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Server error: {exc}"})

        def do_PUT(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/api/settings":
                try:
                    body = self._read_json_body()
                    updated = app.storage.update_settings(body)
                    self._send_json(
                        HTTPStatus.OK,
                        {"settings": updated, "env": get_env_config()},
                    )
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {parsed.path}"})

        def do_DELETE(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/api/traces":
                deleted = app.storage.clear_traces()
                self._send_json(HTTPStatus.OK, {"deleted": deleted})
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {parsed.path}"})

        def _serve_static(self, req_path: str) -> None:
            clean = req_path.lstrip("/")
            if not clean:
                clean = "index.html"
            target = (app.static_dir / clean).resolve()
            static_root = app.static_dir.resolve()
            if not str(target).startswith(str(static_root)):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Access denied."})
                return
            if not target.is_file():
                # SPA fallback to index.html for client-side routes
                target = static_root / "index.html"
            if not target.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Static asset not found."})
                return

            mime, _ = mimetypes.guess_type(str(target))
            data = target.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", f"{mime or 'application/octet-stream'}; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(data)

    return RequestHandler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8000,
    app: Optional[PromptShieldApp] = None,
) -> ThreadingHTTPServer:
    """Instantiate a ThreadingHTTPServer bound to host:port."""
    bound_app = app or PromptShieldApp()
    return ThreadingHTTPServer((host, port), make_handler(bound_app))


def main() -> None:
    env = get_env_config()
    host = env["host"]
    port = env["port"]
    server = create_server(host=host, port=port)
    print(f"PromptShield: TrustTrace running at http://{host}:{port}")
    print(f"Health endpoint: http://{host}:{port}/api/health")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down PromptShield: TrustTrace...")
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
