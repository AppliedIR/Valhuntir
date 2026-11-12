"""A model server on 127.0.0.1 shaped like the measured one: GET /v1/models
lists the models, GET /v1/responses answers 405 (POST only), a POST there
answers as .probe sets, and every request is logged as "METHOD path" (a POST
with its body). The bodies are the captured server's, verbatim."""

import http.server
import json
import threading

import pytest

# a 400 to max_output_tokens 100000000, in its two measured shapes
BODY_256K = '{"error":{"message":"max_output_tokens=100000000 cannot be greater than max_model_len=max_total_tokens=256000. Please request fewer output tokens. (parameter=max_output_tokens, value=100000000)","type":"BadRequestError","param":"max_output_tokens","code":400}}'
BODY_1M = '{"error":{"message":"max_output_tokens=100000000 cannot be greater than max_model_len=1048576. Please request fewer output tokens. (parameter=max_output_tokens, value=100000000)","type":"BadRequestError","param":"max_output_tokens","code":400}}'
# a 200 to max_output_tokens 1
BODY_INCOMPLETE = '{"id":"resp_bf91b9b6354d899d","created_at":1794445589,"incomplete_details":{"reason":"max_output_tokens"},"instructions":null,"metadata":null,"model":"nvidia/DeepSeek-V4.1-Flash-NVFP4","object":"response","output":[{"id":"rs_866b98cc4d5dfc91","summary":[],"type":"reasoning","content":[{"text":"The","type":"reasoning_text"}],"encrypted_content":null,"status":null}],"parallel_tool_calls":true,"temperature":1.0,"tool_choice":"none","tools":[],"top_p":1.0,"background":false,"max_output_tokens":1,"max_tool_calls":null,"previous_response_id":null,"prompt":null,"reasoning":null,"service_tier":"auto","status":"incomplete","text":null,"top_logprobs":null,"truncation":"disabled","usage":{"input_tokens":33,"input_tokens_details":{"cached_tokens":0,"cache_write_tokens":0,"input_tokens_per_turn":[],"cached_tokens_per_turn":[]},"output_tokens":1,"output_tokens_details":{"reasoning_tokens":1,"tool_output_tokens":0,"output_tokens_per_turn":[],"tool_output_tokens_per_turn":[]},"total_tokens":34},"user":null,"presence_penalty":0.0,"frequency_penalty":0.0,"kv_transfer_params":null,"ec_transfer_params":null,"input_messages":null,"output_messages":null}'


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

    def do_POST(self):
        s = self.server
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        s.log.append(f"POST {self.path} {raw}")
        reply = s.probe.get(json.loads(raw).get("model"), (404, "{}"))
        if reply == "silent":  # takes the connection, never answers
            s.stop.wait(600)
        elif reply == "trickle":  # a 200, then one byte a second
            self.send_response(200)
            self.send_header("Content-Length", "600")
            self.end_headers()
            for _ in range(600):
                if s.stop.wait(1):
                    break
                self.wfile.write(b" ")
                self.wfile.flush()
        else:
            self._answer(*reply)


@pytest.fixture
def server():
    """Serves models {"m": 256000, "m2": 256000} (id: max_model_len, None for
    no field); .status sets a route's status ("models", "responses");
    .probe[model] is the POST's (status, body), "silent" or "trickle"."""
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    s.log, s.status, s.probe, s.stop = [], {}, {}, threading.Event()
    s.models = {"m": 256000, "m2": 256000}
    s.url = f"http://127.0.0.1:{s.server_port}"
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s
    s.stop.set()
    s.shutdown()
    s.server_close()
