#!/usr/bin/env python3
"""Keyless local model endpoint stub for path/session probe workflows.

Provides minimal OpenAI Chat Completions/Responses, Anthropic Messages, and
Gemini generateContent-compatible responses so auth-gated CLIs can complete a
bounded single-turn session against 127.0.0.1 without cloud credentials.

Privacy: request headers, prompts, and completion bodies are never logged,
stored, or written to the report. Only aggregate counts and byte totals are
recorded.
"""

from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODEL_TEXT = "Aperture probe response."
MAX_BODY_BYTES = 2 * 1024 * 1024
MAX_REQUESTS = 500


class ProbeState:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.started_at = time.time()
        self.total = 0
        self.by_path: dict[str, int] = {}
        self.bytes_in = 0
        self.bytes_out = 0
        self.auth_present = 0
        self.rejected = 0

    def next_request(self) -> bool:
        with self._lock:
            if self.total >= MAX_REQUESTS:
                self.rejected += 1
                return False
            self.total += 1
            return True

    def record(self, path: str, in_bytes: int, out_bytes: int, auth: bool) -> None:
        with self._lock:
            self.by_path[path] = self.by_path.get(path, 0) + 1
            self.bytes_in += in_bytes
            self.bytes_out += out_bytes
            if auth:
                self.auth_present += 1

    def report(self) -> dict:
        with self._lock:
            return {
                "schemaVersion": 1,
                "totalRequests": self.total,
                "byPath": dict(sorted(self.by_path.items())),
                "bytesIn": self.bytes_in,
                "bytesOut": self.bytes_out,
                "authPresentRequests": self.auth_present,
                "rejectedRequests": self.rejected,
                "elapsedSeconds": round(time.time() - self.started_at, 3),
            }


def _openai_chat_response(model: str) -> dict:
    return {
        "id": "chatcmpl-aperture-probe",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model or "probe-model",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": MODEL_TEXT},
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
    }


def _openai_chat_sse(model: str) -> bytes:
    created = int(time.time())
    name = model or "probe-model"
    chunks = [
        {
            "id": "chatcmpl-aperture-probe",
            "object": "chat.completion.chunk",
            "created": created,
            "model": name,
            "choices": [
                {"index": 0, "delta": {"role": "assistant", "content": MODEL_TEXT}, "finish_reason": None}
            ],
        },
        {
            "id": "chatcmpl-aperture-probe",
            "object": "chat.completion.chunk",
            "created": created,
            "model": name,
            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        },
    ]
    out = "".join("data: " + json.dumps(chunk) + "\n\n" for chunk in chunks)
    return (out + "data: [DONE]\n\n").encode()


def _openai_responses_payload(model: str) -> dict:
    return {
        "id": "resp_aperture_probe",
        "object": "response",
        "created_at": int(time.time()),
        "status": "completed",
        "model": model or "probe-model",
        "output": [
            {
                "id": "msg_aperture_probe",
                "type": "message",
                "role": "assistant",
                "status": "completed",
                "content": [{"type": "output_text", "text": MODEL_TEXT, "annotations": []}],
            }
        ],
        "usage": {
            "input_tokens": 10,
            "input_tokens_details": {"cached_tokens": 0},
            "output_tokens": 5,
            "output_tokens_details": {"reasoning_tokens": 0},
            "total_tokens": 15,
        },
    }


def _openai_responses_sse(model: str) -> bytes:
    resp = _openai_responses_payload(model)
    events = [
        ("response.created", {"type": "response.created", "response": resp}),
        (
            "response.output_item.added",
            {
                "type": "response.output_item.added",
                "output_index": 0,
                "item": {**resp["output"][0], "content": []},
            },
        ),
        (
            "response.content_part.added",
            {
                "type": "response.content_part.added",
                "item_id": "msg_aperture_probe",
                "output_index": 0,
                "content_index": 0,
                "part": {"type": "output_text", "text": "", "annotations": []},
            },
        ),
        (
            "response.output_text.delta",
            {
                "type": "response.output_text.delta",
                "item_id": "msg_aperture_probe",
                "output_index": 0,
                "content_index": 0,
                "delta": MODEL_TEXT,
            },
        ),
        (
            "response.output_text.done",
            {
                "type": "response.output_text.done",
                "item_id": "msg_aperture_probe",
                "output_index": 0,
                "content_index": 0,
                "text": MODEL_TEXT,
            },
        ),
        (
            "response.output_item.done",
            {"type": "response.output_item.done", "output_index": 0, "item": resp["output"][0]},
        ),
        ("response.completed", {"type": "response.completed", "response": resp}),
    ]
    return "".join(f"event: {name}\ndata: {json.dumps(data)}\n\n" for name, data in events).encode()


def _anthropic_message(model: str) -> dict:
    return {
        "id": "msg_aperture_probe",
        "type": "message",
        "role": "assistant",
        "model": model or "probe-model",
        "content": [{"type": "text", "text": MODEL_TEXT}],
        "stop_reason": "end_turn",
        "stop_sequence": None,
        "usage": {
            "input_tokens": 10,
            "cache_creation_input_tokens": 0,
            "cache_read_input_tokens": 0,
            "output_tokens": 5,
        },
    }


def _anthropic_sse(model: str) -> bytes:
    message = _anthropic_message(model)
    events = [
        (
            "message_start",
            {
                "type": "message_start",
                "message": {**message, "content": [], "usage": {**message["usage"], "output_tokens": 0}},
            },
        ),
        (
            "content_block_start",
            {
                "type": "content_block_start",
                "index": 0,
                "content_block": {"type": "text", "text": ""},
            },
        ),
        (
            "content_block_delta",
            {
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "text_delta", "text": MODEL_TEXT},
            },
        ),
        ("content_block_stop", {"type": "content_block_stop", "index": 0}),
        (
            "message_delta",
            {
                "type": "message_delta",
                "delta": {"stop_reason": "end_turn", "stop_sequence": None},
                "usage": {"output_tokens": 5},
            },
        ),
        ("message_stop", {"type": "message_stop"}),
    ]
    return "".join(f"event: {name}\ndata: {json.dumps(data)}\n\n" for name, data in events).encode()


def _gemini_response(model: str) -> dict:
    return {
        "candidates": [
            {
                "content": {"role": "model", "parts": [{"text": MODEL_TEXT}]},
                "finishReason": "STOP",
                "index": 0,
            }
        ],
        "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5, "totalTokenCount": 15},
        "modelVersion": model or "probe-model",
    }


class ProbeHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    state: ProbeState

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003 - silence default stderr logging
        return

    def _send(
        self,
        status: int,
        body: bytes,
        content_type: str = "application/json",
        path: str = "",
        in_bytes: int = 0,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if body:
            self.wfile.write(body)
        auth = bool(self.headers.get("Authorization") or self.headers.get("x-api-key") or self.headers.get("x-goog-api-key"))
        self.state.record(path, in_bytes, len(body), auth)

    def _send_json(self, status: int, payload, path: str, in_bytes: int = 0) -> None:
        body = json.dumps(payload).encode()
        self._send(status, body, "application/json", path, in_bytes)

    def _read_json(self) -> tuple[dict, int] | None:
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            length = 0
        if length < 0 or length > MAX_BODY_BYTES:
            return None
        data = self.rfile.read(length) if length else b""
        if not data:
            return {}, len(data)
        try:
            parsed = json.loads(data.decode("utf-8", "replace"))
        except Exception:
            return None
        return (parsed if isinstance(parsed, dict) else {}), len(data)

    def do_GET(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path
        if not self.state.next_request():
            self._send_json(429, {"error": {"message": "probe stub request limit reached"}}, path)
            return
        if path in ("/health", "/healthz"):
            self._send_json(200, {"status": "ok"}, path)
            return
        if path in ("/v1/models", "/models"):
            self._send_json(
                200,
                {
                    "object": "list",
                    "data": [{"id": "probe-model", "object": "model", "created": 0, "owned_by": "local-probe"}],
                },
                path,
            )
            return
        if path == "/v1beta/models":
            self._send_json(
                200,
                {"models": [{"name": "models/probe-model", "displayName": "probe-model", "supportedGenerationMethods": ["generateContent", "streamGenerateContent"]}]},
                path,
            )
            return
        self._send_json(404, {"error": {"message": "unknown endpoint"}}, path)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if not self.state.next_request():
            self._send_json(429, {"error": {"message": "probe stub request limit reached"}}, path)
            return
        read = self._read_json()
        if read is None:
            self._send_json(400, {"error": {"message": "invalid or oversized request body"}}, path)
            return
        body, in_bytes = read
        model = body.get("model")
        model = model if isinstance(model, str) and model else "probe-model"

        if path in ("/v1/chat/completions", "/chat/completions"):
            if body.get("stream") is True:
                self._send(200, _openai_chat_sse(model), "text/event-stream", path, in_bytes)
            else:
                self._send_json(200, _openai_chat_response(model), path, in_bytes)
            return

        if path in ("/v1/responses", "/responses"):
            if body.get("stream") is True:
                self._send(200, _openai_responses_sse(model), "text/event-stream", path, in_bytes)
            else:
                self._send_json(200, _openai_responses_payload(model), path, in_bytes)
            return

        if path in ("/v1/messages", "/messages"):
            if body.get("stream") is True:
                self._send(200, _anthropic_sse(model), "text/event-stream", path, in_bytes)
            else:
                self._send_json(200, _anthropic_message(model), path, in_bytes)
            return

        if path in ("/v1/messages/count_tokens", "/messages/count_tokens"):
            self._send_json(200, {"input_tokens": 10}, path, in_bytes)
            return

        if path.startswith("/v1beta/models/") or path.startswith("/v1/models/"):
            rest = path.split("/models/", 1)[1]
            name, _, action = rest.partition(":")
            if action == "generateContent":
                self._send_json(200, _gemini_response(name), path, in_bytes)
                return
            if action == "streamGenerateContent":
                query = urllib.parse.parse_qs(parsed.query)
                if query.get("alt") == ["sse"]:
                    self._send(200, ("data: " + json.dumps(_gemini_response(name)) + "\n\n").encode(), "text/event-stream", path, in_bytes)
                else:
                    self._send_json(200, [_gemini_response(name)], path, in_bytes)
                return
            if action == "countTokens":
                self._send_json(200, {"totalTokens": 10}, path, in_bytes)
                return

        self._send_json(404, {"error": {"message": "unknown endpoint"}}, path, in_bytes)


class StubServer:
    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.state = ProbeState()
        handler = type("BoundProbeHandler", (ProbeHandler,), {"state": self.state})
        self.httpd = ThreadingHTTPServer((host, port), handler)
        self.httpd.daemon_threads = True
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        host, port = self.httpd.server_address[:2]
        return f"http://{host}:{port}"

    def start(self) -> "StubServer":
        self._thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=3)

    def report(self) -> dict:
        return self.state.report()


def _selftest() -> int:
    server = StubServer().start()
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def post(path: str, payload: dict, headers: dict | None = None) -> tuple[int, bytes]:
            req = urllib.request.Request(
                server.base_url + path,
                data=json.dumps(payload).encode(),
                headers={"Content-Type": "application/json", **(headers or {})},
                method="POST",
            )
            with opener.open(req, timeout=5) as resp:
                return resp.status, resp.read()

        status, raw = post("/v1/chat/completions", {"model": "m", "messages": []})
        assert status == 200 and json.loads(raw)["choices"][0]["message"]["content"] == MODEL_TEXT
        status, raw = post("/v1/chat/completions", {"model": "m", "messages": [], "stream": True})
        assert status == 200 and b"data: [DONE]" in raw
        status, raw = post("/v1/responses", {"model": "m", "input": "hi", "stream": True}, {"Authorization": "Bearer test"})
        assert status == 200 and b"response.completed" in raw
        status, raw = post("/v1/messages", {"model": "m", "messages": [], "stream": True})
        assert status == 200 and b"message_stop" in raw
        status, raw = post("/v1beta/models/gemini-probe:generateContent", {"contents": []})
        assert status == 200 and json.loads(raw)["candidates"][0]["content"]["parts"][0]["text"] == MODEL_TEXT
        status, raw = post("/v1beta/models/gemini-probe:streamGenerateContent?alt=sse", {"contents": []})
        assert status == 200 and raw.startswith(b"data: ")
        report = server.report()
        assert report["totalRequests"] == 6, report
        assert report["authPresentRequests"] == 1, report
    finally:
        server.stop()
    print("ok: probe model stub self-test passed")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--report", default="", help="optional JSON report path (aggregate counters only)")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return _selftest()

    server = StubServer(args.host, args.port).start()
    stop = threading.Event()

    def handle_signal(_signum, _frame) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)
    print(f"READY {server.base_url}", flush=True)
    try:
        while not stop.wait(0.2):
            pass
    finally:
        report = server.report()
        if args.report:
            with open(args.report, "w", encoding="utf-8") as fh:
                json.dump(report, fh, indent=2, sort_keys=True)
                fh.write("\n")
        server.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
