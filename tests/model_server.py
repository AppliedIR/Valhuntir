"""A model server on 127.0.0.1 shaped like the measured one: GET /v1/models
lists the models, GET /v1/responses answers 405 (POST only), and every
request is logged as "METHOD path" (a POST with its body)."""

import http.server
import json
import threading

import pytest


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _answer(self, status, body):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        s = self.server
        s.log.append(f"GET {self.path}")
        if self.path == "/v1/models":
            data = [
                {"id": m, "object": "model", "owned_by": "llm", "created": 0}
                | ({"max_model_len": w} if w else {})
                for m, w in s.models.items()
            ]
            body = json.dumps({"object": "list", "data": data})
            self._answer(s.status.get("models", 200), body)
        elif self.path == "/v1/responses":
            self._answer(
                s.status.get("responses", 405), '{"detail":"Method Not Allowed"}'
            )
        else:
            self._answer(404, '{"detail":"Not Found"}')


@pytest.fixture
def server():
    """Serves models {"m": 256000, "m2": 256000} (id: max_model_len, None for
    no field); .status sets a route's status ("models", "responses")."""
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    s.log, s.status = [], {}
    s.models = {"m": 256000, "m2": 256000}
    s.url = f"http://127.0.0.1:{s.server_port}"
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s
    s.shutdown()
    s.server_close()
