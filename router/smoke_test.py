#!/usr/bin/env python3
"""
End-to-end checks for strata-router against two fake boxes that behave like
Strata with "parallel" OFF: one request at a time, everyone else waits in the
server FIFO. A NON-streaming wait is silent; a STREAMING one emits Strata's
": keep-alive" comments (the slow-stream fake route), because that is exactly
the behavior a fill-read relay would destroy. That wait is the thing a proxy
usually breaks with a read timeout or a home-made 429, so it is simulated
faithfully here.

The four rules under test:
  1 passthrough  -- SSE event names, thinking/tool_use blocks, cache_control,
                     Retry-After and status codes all arrive intact
  2 queue        -- a request parked behind another one waits and succeeds;
                     the router never invents a 429; a backend 429 is relayed
  3 affinity     -- one conversation stays on one box, its key is stable as the
                     transcript grows, and new work avoids the box with queue depth
  4 failover     -- only connection failure removes a box; its conversations
                     migrate and the survivor keeps answering

    python smoke_test.py
"""
from __future__ import annotations

import ast
import http.client
import io
import json
import logging
import os
import select
import socket
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:                     # M2-A/P1-3: check() 的紅字 detail 可能含 CJK fixture,
    sys.stdout.reconfigure(errors="replace")   # cp950/Big5 控制台只能印成 mojibake,
    sys.stderr.reconfigure(errors="replace")   # 絕不許把 summary 與 verdict 一起吞掉
except Exception:
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
ROUTER = os.path.join(HERE, "router.py")
# The suite reads its own source in several locks. NEVER re-open it by the
# bare script name after this line: __main__.__file__ stays RELATIVE through Python 3.8 (bpo-20443
# made it absolute only in 3.9), and the load-time chdir below would strand
# every bare read (DV-R24's L1 face, the CI 3.8 leg). HERE is fixed above.
_SELF = os.path.join(HERE, "smoke_test.py")
sys.path.insert(0, HERE)
import router as R  # noqa: E402  -- direct import for startup-validation unit checks

# RED LINE, and it is load-bearing: a router booted WITHOUT --config anchors
# the keys-file default to the CURRENT DIRECTORY. Smoke may be launched from
# anywhere (repo root, router/, any friend folder) and any of those cwds can
# be a live deployment whose router.keys.json is its working keyring -- every
# subprocess boot and every in-process apply_keys(cfg, None) below would
# silently READ that file. Anchor all of it in a private temp dir first.
# (Wording per M2-B/P3-3; the chdir itself is untouched and stays load-bearing.)
os.chdir(tempfile.mkdtemp(prefix="strata-smoke-cwd-"))

ROUTER_PORT, ROUTER2_PORT, ROUTER3_PORT, ROUTER4_PORT, A_PORT, B_PORT, C_PORT, D_PORT = \
    9199, 9196, 9195, 9194, 9197, 9198, 9192, 9191
ROUTER5_PORT, E_PORT, F_PORT, G_PORT = 9190, 9189, 9188, 9187
P_PROBE_PORT = 9186  # dedicated fake for the --probe honesty guards (v1.2.9)
RW_FAKE, RW_ROUTER, TOK_ROUTER, LAN_ROUTER = 9182, 9183, 9184, 9185  # v1.2.10 L2-2 guards
GH_A, GH_B, GH_ROUTER = 9181, 9180, 9179                              # v1.2.11 L2-3 guards
LIE_FAKE, LIE_ROUTER = 9178, 9177                                     # v1.2.12 stress-P1 guards

FAILS, CHECKS = [], []
FAKE_ERRORS = []          # last swallowed FakeStrata tracebacks (see handle_error)


def check(label, cond, detail=""):
    (CHECKS if cond else FAILS).append(label + ((" -- " + detail) if detail and not cond else ""))
    print(("  PASS  " if cond else "  FAIL  ") + label + (("  [" + detail + "]") if detail and not cond else ""))


def _bindable23(host):
    """DV-R31 second closing case (R23-2): probe RUN TIME whether an address can
    be bound at all. BSD-family loopback (macOS) binds only configured addresses --
    on the CI macOS runner 127.0.0.2 dies with [Errno 49] Can't assign requested
    address (sealed run23 log), while Linux/Windows admit all of 127/8. The lab's
    'bindable but nameless' premise must be probed, never assumed as POSIX law."""
    try:
        s = socket.socket()
        try:
            s.bind((host, 0))
        finally:
            s.close()
        return True
    except OSError:
        return False


class FakeStrata:
    """Enough of the Strata surface for the router: OpenAI+Anthropic endpoints,
    /v1/status load reporting, and -- with serial=True -- one-slot service with
    a real FIFO in front of it."""

    def __init__(self, port, box_id, hold=0.0, serial=False, deny_count_tokens=False):
        self.port, self.box_id = port, box_id
        self.hold = hold                       # seconds of "prompt read" per request
        self.serial = serial                   # one request at a time, like parallel=off
        self.deny_count_tokens = deny_count_tokens
        self.always_429 = False
        self.force_load = None    # when set, the status endpoints return exactly this
        self.blind = False        # when True, status endpoints answer 500 (mid-update box)
        self.lie = False          # when True, GET /v1/lie answers with RAW smuggled framing
                                  # (v1.2.12, stress P1/F1: bare-CR split + CORS passthrough)
        self.require_key = None   # when set, every endpoint demands this exact key
        self.seen_auths = []      # every auth header ever received (endpoint or poll)
        self.seen_controls = []   # every x-strata-control ever received (must stay EMPTY -- L2-3/M1)
        self.seen_hdr_names = []  # header NAMES of each POST served (v1.2.13 Q2/F4:
                                  # junk names must never ride the request path in)
        self.hang_seen_at = None  # when the hang-stream route saw ITS client (the router) hang up
        self.beat_lag_s = 0.0     # after a hangup, keep COUNTING the dead request
                                  # this long -- real Strata notices a parked
                                  # stream only at its next keep-alive beat
        self.gate = threading.Semaphore(1 if serial else 1000)
        self.lock = threading.Lock()
        self.arriving = 0                      # requests inside the box (queued + serving)
        self.busy = 0                          # requests actually decoding
        self.httpd = None

    def load(self):
        if self.force_load is not None:
            return self.force_load
        with self.lock:
            arriving = self.arriving
        # Strata's real /v1/status schema, decoys included: concurrency.serving
        # is the slot COUNT (capacity), the vram section reports MiB numbers --
        # the router must read activity.in_flight (running + waiting) and never
        # let a capacity field outrank it.
        return {"concurrency": {"serving": 1 if self.serial else 16, "requested": 1 if self.serial else 16},
                "activity": {"requests": 0, "in_flight": arriving, "last_request_at": None},
                "vram": {"reserve_mib": 700, "expert_slots": 1200, "expert_cache_mib": 1536, "elastic": True}}

    def start(self):
        outer = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *a):
                pass

            def _key_state(self):
                # distinguish MISSING from WRONG so a test can tell "no key was
                # injected" apart from "a different key was injected"
                outer.seen_auths.append(self.headers.get("authorization") or self.headers.get("x-api-key") or "")
                outer.seen_controls.append(self.headers.get("x-strata-control"))
                if outer.require_key is None:
                    return "ok"
                auth = self.headers.get("authorization") or ""
                given = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
                given = given or (self.headers.get("x-api-key") or "")
                if not given:
                    return "missing"
                return "ok" if given == outer.require_key else "wrong"

            def _key_ok(self):
                return self._key_state() == "ok"

            def _deny(self):
                return self._send(401, ('{"error":{"type":"authentication_error","message":"%s API key"}}'
                                        % self._key_state()).encode())

            def _send(self, code, body, ctype="application/json", extra=None):
                self.send_response(code)
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.send_header("content-type", ctype)
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()

            def do_GET(self):
                if not self._key_ok():
                    return self._deny()
                if outer.lie and self.path == "/v1/lie":
                    # RAW response, no http.server framing: a bare CR splits
                    # X-Box into two headers for http.client (it rebuilds them
                    # clean -- indistinguishable downstream), and the CORS
                    # header is the one relayed shape a browser could read
                    # through. The router must strip CORS and keep the wire.
                    self.wfile.write(
                        b"HTTP/1.1 200 OK\r\nX-Box: yes\rX-Injected: yes\r\n"
                        b"access-control-allow-origin: http://evil.test\r\n"
                        b"content-type: application/json\r\ncontent-length: 2\r\n\r\n{}")
                    self.wfile.flush()
                    self.close_connection = True
                    return
                if outer.lie and self.path == "/v1/lieline":
                    # v1.2.13, stress Q1/Q2A-1: the reason PHRASE is written
                    # verbatim into the status line by send_response, so a CR
                    # inside it is a second line to WHATWG-fetch parsers --
                    # a forged header riding ABOVE every header-side filter.
                    self.wfile.write(
                        b"HTTP/1.1 200 ok\rAccess-Control-Allow-Origin: http://evil.test\r\n"
                        b"content-type: application/json\r\ncontent-length: 2\r\n\r\n{}")
                    self.wfile.flush()
                    self.close_connection = True
                    return
                if outer.lie and self.path == "/v1/liect":
                    # R6-C/P3-1 (v1.2.17): NUL smuggled INSIDE the content-type
                    # value -- the one header the router skips in the sanitized
                    # relay loop and rebuilds from getheader afterwards, so
                    # that reattach gate must sanitize too. RAW write keeps the
                    # \x00 exactly as a lying box's socket would send it.
                    self.wfile.write(
                        b"HTTP/1.1 200 OK\r\nx-nul: a\x00b\r\n"
                        b"content-type: text/plain; q\x00z=1\r\ncontent-length: 2\r\n\r\n{}")
                    self.wfile.flush()
                    self.close_connection = True
                    return
                if self.path == "/v1/status":
                    if outer.blind:
                        return self._send(500, b'{"error":"updating"}')
                    return self._send(200, json.dumps(outer.load()).encode())
                if self.path == "/metrics":
                    if outer.blind:
                        return self._send(500, b"unavailable 1\n", "text/plain")
                    with outer.lock:
                        bus, arr = outer.busy, outer.arriving
                    # Strata's /metrics in Prometheus form (llama.cpp names):
                    # processing = running, deferred = waiting for the turn
                    return self._send(200, ("llamacpp:requests_processing %d\nllamacpp:requests_deferred %d\n"
                                            % (bus, max(0, arr - bus))).encode(), "text/plain")
                if self.path in ("/v1/models", "/models"):
                    return self._send(200, json.dumps({"object": "list", "data": [{"id": "test-model"}]}).encode())
                return self._send(404, b'{"error":"nope"}')

            def do_POST(self):
                if not self._key_ok():
                    return self._deny()
                with outer.lock:
                    outer.arriving += 1
                try:
                    self._handle()
                finally:
                    with outer.lock:
                        outer.arriving -= 1

            def _handle(self):
                n = int(self.headers.get("content-length") or 0)
                raw = self.rfile.read(n) if n else b""
                obj = json.loads(raw.decode()) if raw else {}
                outer.seen_hdr_names.append([k.lower() for k in self.headers.keys()])

                if outer.lie and self.path == "/v1/big":
                    # v1.2.13, stress Q1/Q2A-7: a header line past http.client's
                    # 64 KB cap makes the ROUTER's getresponse raise LineTooLong
                    # -- the box DID answer, in framing nobody should parse.
                    self.wfile.write(b"HTTP/1.1 200 OK\r\nX-Big: " + b"A" * 100000 +
                                     b"\r\ncontent-length: 2\r\n\r\n{}")
                    self.wfile.flush()
                    self.close_connection = True
                    return

                if self.path.endswith("/responses"):
                    # OpenAI Responses API, what Codex actually speaks
                    return self._send(200, json.dumps({
                        "id": "resp_" + outer.box_id, "object": "response", "status": "completed",
                        "model": obj.get("model"),
                        "output": [{"type": "reasoning", "id": "rs_1", "summary": [{"type": "summary_text", "text": "thinking on " + outer.box_id}]},
                                   {"type": "message", "id": "msg_1", "role": "assistant", "content": [{"type": "output_text", "text": "ok", "annotations": []}]}],
                        "usage": {"input_tokens": 11, "output_tokens": 3},
                    }).encode())

                if self.path.endswith("/count_tokens"):
                    if outer.deny_count_tokens:
                        return self._send(404, b'{"error":{"message":"not implemented"}}')
                    return self._send(200, b'{"input_tokens":123}')
                if outer.always_429:
                    # exactly what Strata does once an admission cap + queue timeout is on
                    return self._send(429, b'{"error":{"type":"rate_limit_error","code":"queue_wait_timeout"}}',
                                      extra={"retry-after": "1"})

                if obj.get("model") == "stall":
                    # (v1.2.11, review L2-3/M2) parked WITHOUT first byte --
                    # the exact shape a read-timeout abandons: the router is
                    # gone but we keep COUNTING the request like real Strata
                    # does until its next beat would notice.
                    time.sleep(4.0)
                    try:
                        self._send(200, b'{"id":"stalled","model":"stall"}')
                    except OSError:
                        pass
                    return

                if obj.get("model") == "slow-stream":
                    # what real Strata does with a STREAM parked behind the
                    # single turn (server.py QUEUE_BEAT_S=10): the 200 + SSE
                    # headers are already out and a ": keep-alive" comment
                    # trickles every ~10 s (0.5 s here) while the stream stays
                    # open. The relay must carry it through LIVE -- a fill-read
                    # buffers everything to EOF and the client sees nothing.
                    self.send_response(200)
                    self.send_header("content-type", "text/event-stream")
                    self.end_headers()
                    self.wfile.write(b": keep-alive\n\n")
                    self.wfile.flush()
                    time.sleep(0.5)
                    self.wfile.write(b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
                    self.wfile.flush()
                    return

                if obj.get("model") == "hang-stream":
                    # A long parked stream that pings for up to 10 s. The fake
                    # watches ITS client (the router) with MSG_PEEK -- exactly
                    # real Strata's _watch_client -- so the test can measure
                    # whether a hung-up CALLER actually releases the box.
                    self.send_response(200)
                    self.send_header("content-type", "text/event-stream")
                    self.end_headers()
                    self.wfile.write(b": keep-alive\n\n")
                    self.wfile.flush()
                    _t = time.monotonic()
                    while time.monotonic() - _t < 10.0:
                        try:
                            _r, _, _ = select.select([self.connection], [], [], 0.25)
                            if _r and self.connection.recv(1, socket.MSG_PEEK) == b"":
                                outer.hang_seen_at = time.monotonic()   # the router hung up on us
                                time.sleep(min(outer.beat_lag_s, 10.0))  # dead until the beat notices
                                return
                        except (ConnectionError, OSError, ValueError):
                            outer.hang_seen_at = time.monotonic()
                            time.sleep(min(outer.beat_lag_s, 10.0))
                            return
                        try:
                            self.wfile.write(b": keep-alive\n\n")
                            self.wfile.flush()
                        except OSError:
                            return
                    return

                if obj.get("model") == "die-midway":
                    # The box dies WHILE PARKING the request -- never a first
                    # byte, then the connection itself goes away (the friend
                    # closing their laptop mid-queue). The request reached the
                    # box, so this is a stall (rule 4: no eject, no retry
                    # invitation), and the overflow's provisional re-home must
                    # fizzle -- not linger to landmine the lane's next turn.
                    time.sleep(1.0)
                    try:
                        self.connection.close()
                    except OSError:
                        pass
                    return

                # the FIFO: wait for the single slot, then decode. Nothing is sent
                # to the client while waiting, which is what breaks naive proxies.
                got = outer.gate.acquire(timeout=60)
                if not got:
                    return self._send(503, b'{"error":"gate"}')
                with outer.lock:
                    outer.busy += 1
                try:
                    if outer.hold:
                        time.sleep(outer.hold)
                    self.send_response(200)
                    self.send_header("content-type", "text/event-stream")
                    self.end_headers()
                    events = [
                        {"type": "message_start", "message": {"id": "msg_1", "role": "assistant", "model": "test-model", "usage": {"input_tokens": 7, "output_tokens": 1}}},
                        {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": "hmm " + outer.box_id}},
                        {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "x"}},
                        {"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "tu_1", "name": "exec_command", "input": {}}},
                        {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "{\"cmd\":\"ls\"}"}},
                        {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 4}},
                        {"type": "message_stop"},
                    ]
                    for e in events:
                        self.wfile.write(("event: " + e["type"] + "\ndata: " + json.dumps(e) + "\n\n").encode())
                        self.wfile.flush()
                        time.sleep(0.02)
                finally:
                    with outer.lock:
                        outer.busy -= 1
                    outer.gate.release()

        class S(ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = True
            # request_queue_size was raised to 256 chasing the ~0.5% reset
            # flakes -- WORSE. Backlog 5 RSTs the overflow connection in ms
            # (poll fails, poller retries next tick, nobody notices); a deep
            # queue holds those connections UNREAD instead, and one stalled
            # poll blocks the poller's whole tick (status_timeout 3s), making
            # every box look blind at once -- tier placement flips to the
            # peer on a bench race. The default stays; the flakes live in the
            # TCP stack, and the checks that could get bitten re-ask once.

            def handle_error(self, *a):
                # Swallow the noise (client aborts are constant on this bench)
                # but never swallow the EVIDENCE: the last 50 tracebacks live
                # in FAKE_ERRORS for the repro loops and the suite footer to
                # read. A silent swallow made the 1-in-300 reset invisible for
                # three rounds of chasing.
                try:
                    import traceback as _tb
                    FAKE_ERRORS.append("".join(_tb.format_exception(*sys.exc_info()))[:400])
                    while len(FAKE_ERRORS) > 50:
                        FAKE_ERRORS.pop(0)
                except Exception:
                    pass

        self.httpd = S(("127.0.0.1", self.port), H)
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def kill(self):
        try:
            self.httpd.shutdown()
            self.httpd.server_close()
        except Exception:
            pass


def call(port, path, body, extra=None, timeout=60.0):
    """POST a Messages request; returns (status, headers, raw_body, wall_seconds)."""
    data = json.dumps(body).encode()
    hdrs = {"content-type": "application/json", "x-api-key": "strata-local"}
    for k, v in (extra or {}).items():
        if v is None:
            hdrs.pop(k, None)
        else:
            hdrs[k] = v
    t0 = time.monotonic()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    conn.request("POST", path, body=data, headers=hdrs)
    r = conn.getresponse()
    chunks = []
    while True:
        b = r.read(8192)
        if not b:
            break
        chunks.append(b)
    out = b"".join(chunks).decode("utf-8", "replace")
    got = {k.lower(): v for k, v in r.getheaders()}
    conn.close()
    return r.status, got, out, round(time.monotonic() - t0, 2)


def get(port, path):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15.0)
    conn.request("GET", path)
    r = conn.getresponse()
    body = r.read().decode()
    conn.close()
    return r.status, body


def stats(port):
    return json.loads(get(port, "/__router/stats")[1])


def conv(tag, turns=1):
    msgs = [{"role": "user", "content": "conversation " + tag + " turn 1"}]
    for i in range(2, turns + 1):
        msgs.append({"role": "assistant", "content": "answer " + str(i)})
        msgs.append({"role": "user", "content": "conversation " + tag + " turn " + str(i)})
    return {
        "model": "test-model",
        "max_tokens": 16,
        "system": [{"type": "text", "text": "You are a coding agent.", "cache_control": {"type": "ephemeral", "ttl": "1h"}}],
        "tools": [{"name": "exec_command", "description": "run", "input_schema": {"type": "object"}}],
        "metadata": {"user_id": json.dumps({"session_id": "sess-" + tag})},
        "messages": msgs,
    }


def wait_for(cond, timeout=25.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            if cond():
                return True
        except OSError:
            pass   # not-listening window: BSD/macOS refuse a pre-bind probe
                   # instantly; some Windows configs instead HANG it to its
                   # timeout (both measured, DV-R31). A probe's "no answer
                   # yet" is absence, not verdict -- the verdict is the
                   # timeout, and every caller's check still goes red when
                   # wait_for returns False. Same law the _raw probes already
                   # carry; get() was the unguarded twin.
        time.sleep(0.1)
    return False


def _term(p):
    """Terminate a lab router Popen AND reap it (DV-R31): terminate() alone
    is not death -- the next section's prove-free gate (_free25) can arrive
    while the child is still dying, and a dying child still owns its
    sockets (a slow-dying listener holds its port past its own teardown).
    The wait is bounded and can never crash the VERDICT: wait, on timeout
    kill and wait again, and a child that survives even SIGKILL is NAMED,
    never silently carried. Windows reclaims a dead child's handle under us
    sometimes (WinError 6 seen at suite teardown, twice) -- and a crash at
    teardown swallows the suite's VERDICT, which is worse than the race.
    A handle already gone is the state terminate() wanted anyway -- and the
    same reclaim can raise from wait()/kill() themselves, not only from
    terminate(): every such raise says child gone-or-going (the goal), so
    each is caught BY TYPE and the NOTE fires only on a real timeout that
    outlived SIGKILL (a kill() that raises was a reclaim, not a survival)."""
    try:
        p.terminate()
    except OSError:
        pass
    try:
        p.wait(timeout=10)
    except OSError:
        pass                                 # handle reclaimed: child gone
    except subprocess.TimeoutExpired:
        try:
            p.kill()
        except OSError:
            return                           # reclaimed between wait and kill
        try:
            p.wait(timeout=10)
        except OSError:
            pass                             # reclaimed mid-kill: goal state
        except subprocess.TimeoutExpired:
            print("  NOTE: lab child pid %s survived SIGKILL -- its port "
                  "ownership is unresolved and the next prove-free gate will "
                  "name it" % p.pid)


def spawn(fn, *a):
    box = {}

    def run():
        try:
            box["r"] = fn(*a)
        except Exception as exc:
            box["err"] = repr(exc)

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t, box


def main():
    # both boxes identical, like the real setup: same model, same config,
    # parallel OFF (one slot, FIFO in front)
    a = FakeStrata(A_PORT, "a", hold=0.55, serial=True)
    b = FakeStrata(B_PORT, "b", hold=0.55, serial=True, deny_count_tokens=True)
    a.start()
    b.start()
    # the one boot whose death is the suite's death gets a speaking witness:
    # stderr to a temp file, dumped the moment the green wait lands red.
    # DEVNULL made the first macOS run a bare traceback with no accused (DV-R31).
    lab_err_path = os.path.join(tempfile.gettempdir(),
                                "strata_lab_%d.stderr" % ROUTER_PORT)
    lab_err = open(lab_err_path, "wb")
    proc = subprocess.Popen(
        [sys.executable, ROUTER,
         "--backend", "a=http://127.0.0.1:%d" % A_PORT,
         "--backend", "b=http://127.0.0.1:%d" % B_PORT,
         "--listen", "127.0.0.1", "--port", str(ROUTER_PORT),
         "--max-connect-failures", "2", "--down-backoff", "2",
         "--status-interval", "0.2", "--log-level", "WARNING"],
        stdout=subprocess.DEVNULL, stderr=lab_err,
    )
    try:
        booted = wait_for(lambda: get(ROUTER_PORT, "/healthz")[0] == 200, 20)
        if not booted:
            try:
                lab_err.flush()
                with open(lab_err_path, "rb") as _lef:
                    _etail = _lef.read()[-4000:].decode("utf-8", "replace")
                print("---- lab router stderr (boot failed; tail) ----")
                print(_etail if _etail.strip() else "(the router said nothing)")
            except OSError:
                pass
        check("router starts and /healthz is green", booted)

        print("")
        print("1) passthrough -- nothing is translated")
        st, h, body, _ = call(ROUTER_PORT, "/v1/messages", conv("alpha"))
        check("Anthropic SSE stream arrives intact", st == 200 and "event: message_stop" in body and "thinking_delta" in body, "status=%s %s" % (st, body[:100]))
        check("tool_use / input_json_delta preserved", '"input_json_delta"' in body and "exec_command" in body)
        check("thinking block preserved", '"type": "thinking"' in body)
        check("chosen box and placement exposed", h.get("x-strata-backend") in ("a", "b") and h.get("x-strata-placement") == "placed", str(h))
        st2, body2 = get(ROUTER_PORT, "/v1/models")
        check("GET /v1/models passes through", st2 == 200 and "test-model" in body2, body2[:60])

        # Codex: Responses API, no metadata.user_id, so the conversation has to be
        # recognised from its stable prompt prefix instead
        resp_body = {"model": "test-model", "input": [{"role": "user", "content": "codex task 42"}],
                     "tools": [{"type": "function", "name": "exec_command"}]}
        st5, h5, b5, _ = call(ROUTER_PORT, "/v1/responses", resp_body)
        j5 = json.loads(b5) if b5.startswith("{") else {}
        check("Responses API passes through untranslated", st5 == 200 and j5.get("object") == "response" and "reasoning" in b5, "status=%s %s" % (st5, b5[:90]))
        grew = dict(resp_body)
        grew["input"] = resp_body["input"] + [{"type": "function_call", "name": "exec_command", "arguments": "{}"},
                                              {"role": "user", "content": "keep going"}]
        st6, h6, b6, _ = call(ROUTER_PORT, "/v1/responses", grew)
        check("without metadata, the prompt prefix pins the conversation",
              h5.get("x-strata-affinity", "").startswith("prefix:") and h6.get("x-strata-backend") == h5.get("x-strata-backend"),
              "%s on %s then %s on %s" % (h5.get("x-strata-affinity"), h5.get("x-strata-backend"), h6.get("x-strata-affinity"), h6.get("x-strata-backend")))
        other = dict(resp_body)
        other["input"] = [{"role": "user", "content": "a different codex task 43"}]
        st7, h7, _b7, _ = call(ROUTER_PORT, "/v1/responses", other)
        check("a different first input is a different conversation", h7.get("x-strata-affinity") != h5.get("x-strata-affinity"), str(h7.get("x-strata-affinity")))

        print("")
        print("3) affinity -- one conversation, one box")
        picks = [call(ROUTER_PORT, "/v1/messages", conv("alpha", turns=3))[1].get("x-strata-backend") for _ in range(4)]
        check("same conversation pinned to one box across turns", len(set(picks)) == 1, str(picks))
        k1 = call(ROUTER_PORT, "/v1/messages", conv("beta"))[1].get("x-strata-affinity")
        k2 = call(ROUTER_PORT, "/v1/messages", conv("beta", turns=5))[1].get("x-strata-affinity")
        check("affinity key from metadata.user_id is stable as the transcript grows",
              bool(k1) and k1.startswith("meta:") and k1 == k2, "%s vs %s" % (k1, k2))

        # lanes: one SESSION id (metadata.user_id) carries many parallel
        # branches (Claude Code subagents share it). The session is only the
        # SCOPE; the first-turn hash makes each branch its own lane --
        # otherwise every subagent queues behind the session's single sticky
        # box while the second box idles (observed in production).
        _l1 = conv("shared-session")
        _l2 = conv("shared-session")
        _l2["messages"][0]["content"] = "conversation shared-session BRANCH-2 task 1"
        _s1, h_l1, _b1, _w = call(ROUTER_PORT, "/v1/messages", _l1)
        _s2, h_l2, _b2, _w = call(ROUTER_PORT, "/v1/messages", _l2)
        check("same session id + different first turn = separate lanes",
              h_l1.get("x-strata-affinity") != h_l2.get("x-strata-affinity")
              and h_l1.get("x-strata-affinity", "").startswith("meta:")
              and "/prefix:" in h_l1.get("x-strata-affinity", ""),
              "%s vs %s" % (h_l1.get("x-strata-affinity"), h_l2.get("x-strata-affinity")))
        _l2g = json.loads(json.dumps(_l2))
        _l2g["messages"] += [{"role": "assistant", "content": "x"},
                             {"role": "user", "content": "branch-2 turn 2"}]
        _s3, h_l2b, _b3, _w = call(ROUTER_PORT, "/v1/messages", _l2g)
        check("a lane keeps its box across its own turns (sticky, lane-level)",
              h_l2b.get("x-strata-placement") == "sticky"
              and h_l2b.get("x-strata-backend") == h_l2.get("x-strata-backend"),
              "%s/%s" % (h_l2b.get("x-strata-backend"), h_l2b.get("x-strata-placement")))
        got, cthr = [], []

        def fire(i):
            _st, hh, _bb, _w = call(ROUTER_PORT, "/v1/messages", conv("conc-%d" % i))
            got.append(hh.get("x-strata-backend"))

        for i in range(4):
            tt = threading.Thread(target=fire, args=(i,), daemon=True)
            tt.start()
            cthr.append(tt)
        for tt in cthr:
            tt.join(90)
        check("4 concurrent conversations spread over both boxes", set(got) == {"a", "b"}, str(got))

        print("")
        print("2) queue -- a request parked behind another one waits, it does not fail")
        parked = []

        def park(i):
            st, hh, bb, wall = call(ROUTER_PORT, "/v1/messages", conv("park-%d" % i), extra={"x-strata-pin": "a"})
            parked.append((st, wall, "message_stop" in bb, hh.get("x-strata-placement")))

        threads = []
        for i in range(3):
            t = threading.Thread(target=park, args=(i,), daemon=True)
            t.start()
            threads.append(t)
        # sample WHILE all three are inside the box: the during-load call below
        # waits out one hold, by which time the first parked request is gone
        maxbox, maxin = 0, 0
        for _ in range(8):
            bx = {x["id"]: x for x in stats(ROUTER_PORT)["backends"]}
            maxbox = max(maxbox, bx["a"]["reported"].get("serving") or 0)   # Strata activity.in_flight = running + waiting
            maxin = max(maxin, bx["a"]["inflight"])
            time.sleep(0.1)
        stq, hq, bq, wallq = call(ROUTER_PORT, "/v1/messages", conv("during-load"))
        check("new work routes around the box that is queueing", hq.get("x-strata-backend") == "b", "landed on %s" % hq.get("x-strata-backend"))
        for t in threads:
            t.join(90)
        check("router accounted for the full queue depth", max(maxin, maxbox) >= 3, "inflight=%s box in_flight=%s" % (maxin, maxbox))
        check("router read the backend's own load report (activity.in_flight)", maxbox >= 3, str(maxbox))
        check("queued requests all completed -- none dropped, none refused", len(parked) == 3 and all(x[0] == 200 and x[2] for x in parked), str(parked))
        waits = [x[1] for x in parked]
        check("they really waited behind a single slot",
              min(waits) >= 0.6 and max(waits) >= 1.4 and max(waits) - min(waits) >= 0.6, str(waits))
        bx = {x["id"]: x for x in stats(ROUTER_PORT)["backends"]}
        # the wait must surface as TIME, not as an error. The box-wide avg_ttfb
        # is a rolling mix of every stream this run (the fast count_tokens 200s
        # dilute it) -- asserted as a soft floor only; the hard signal is
        # last_ttfb: the parked request is the freshest stream on the pinned box,
        # so its 1.4-2.2 s wait lands there deterministically (T4 flake fix).
        check("the wait is visible as time-to-first-byte, not as an error",
              (bx["a"]["avg_ttfb_s"] or 0) >= 0.4 and (bx["a"]["stats"]["last_ttfb"] or 0) >= 0.9,
              json.dumps({k: (v["avg_ttfb_s"], v["stats"]["last_ttfb"]) for k, v in bx.items()}))
        r0 = stats(ROUTER_PORT)["router"]
        check("explicit pin honoured", r0.get("pinned", 0) >= 3, json.dumps(r0)[:160])
        stz, hz, bz, _ = call(ROUTER_PORT, "/v1/messages", conv("badpin"), extra={"x-strata-pin": "ghost"})
        check("pin to an unknown box falls back instead of failing", stz == 200 and hz.get("x-strata-backend") in ("a", "b"), "status=%s box=%s" % (stz, hz.get("x-strata-backend")))

        a.always_429 = b.always_429 = True
        st4, h4, b4, _ = call(ROUTER_PORT, "/v1/messages", conv("pushback"))
        check("backend 429 relayed verbatim; the router adds none", st4 == 429 and "queue_wait_timeout" in b4, "status=%s %s" % (st4, b4[:80]))
        check("Retry-After and backend id survive the relay", h4.get("retry-after") == "1" and h4.get("x-strata-backend") in ("a", "b"), str(h4)[:120])
        bx = {x["id"]: x for x in stats(ROUTER_PORT)["backends"]}
        check("busy boxes stay healthy after 429s", all(x["state"] == "healthy" for x in bx.values()), json.dumps({k: v["state"] for k, v in bx.items()}))
        a.always_429 = b.always_429 = False

        before = stats(ROUTER_PORT)["router"]["count_tokens_synthesized"]
        stc, hc, bc, _ = call(ROUTER_PORT, "/v1/messages/count_tokens", conv("gamma"), extra={"x-strata-pin": "b"})
        after = stats(ROUTER_PORT)["router"]["count_tokens_synthesized"]
        check("count_tokens synthesized when the box 404s it", stc == 200 and "input_tokens" in bc and after == before + 1, "status=%s %s" % (stc, bc[:60]))
        # R4-B1 (DV-R4): the rescue replaced the box's ANSWER but not its
        # FACE. A client steering by response headers (the README's own
        # x-strata-affinity lane key) lost its box identity at the exact
        # moment the box dropped count_tokens -- the relay of the SAME turn
        # would have carried them. The synthesized answer must answer
        # through the same exposure-gated header face (see router.py's
        # synth block vs the relay's send_header trio).
        check("the synthesized count_tokens answers through the placement face too (backend/affinity/placement headers -- R4-B1)",
              hc.get("x-strata-backend") == "b" and hc.get("x-strata-placement") == "pinned"
              and hc.get("x-strata-affinity"),
              str(hc)[:200])
        stc2, _, bc2, _ = call(ROUTER_PORT, "/v1/messages/count_tokens", conv("gamma2"), extra={"x-strata-pin": "a"})
        check("count_tokens passed through when the box implements it", stc2 == 200 and '"input_tokens":123' in bc2.replace(" ", ""), bc2[:60])

        print("")
        print("4) failover -- only connection failure removes a box")
        home = call(ROUTER_PORT, "/v1/messages", conv("alpha"))[1].get("x-strata-backend")
        victim, survivor = (a if home == "a" else b), (b if home == "a" else a)
        victim.kill()
        check("dead box detected from connection errors",
              wait_for(lambda: {x["id"]: x for x in stats(ROUTER_PORT)["backends"]}[victim.box_id]["state"] == "down", 25))
        st2, h2, b2, _ = call(ROUTER_PORT, "/v1/messages", conv("alpha"))
        check("the conversation keeps working after failover", st2 == 200 and "message_stop" in b2, "status=%s" % st2)
        check("its turns migrated to the survivor", h2.get("x-strata-backend") == survivor.box_id, str(h2.get("x-strata-backend")))
        check("the move is labelled migrated", h2.get("x-strata-placement") == "migrated", str(h2.get("x-strata-placement")))
        sth, hb = get(ROUTER_PORT, "/healthz")
        check("/healthz green while one box survives", sth == 200, hb[:100])
        st3, h3, b3, _ = call(ROUTER_PORT, "/v1/messages", conv("alpha"))
        check("migrated conversation stays on the survivor (no ping-pong)", h3.get("x-strata-backend") == survivor.box_id, str(h3.get("x-strata-backend")))

        print("")
        print("recovery")
        back = FakeStrata(victim.port, victim.box_id, hold=0.55, serial=True)
        back.start()
        if victim.box_id == "a":
            a = back          # the live server on A_PORT is now `back`, not `a`
        else:
            b = back
        check("dead box rejoins by itself (status-poller recovery; the one-slot trial is phase 7)",
              wait_for(lambda: {x["id"]: x for x in stats(ROUTER_PORT)["backends"]}[victim.box_id]["state"] != "down", 30))
        st4, h4, b4, _ = call(ROUTER_PORT, "/v1/messages", conv("after-recovery"))
        check("new work uses the recovered box again", st4 == 200, str(h4.get("x-strata-backend")))
        r = stats(ROUTER_PORT)["router"]
        # The audit predates passthrough_gets (v1.2.16 gave keyless GETs their
        # own terminal); without subtracting that term, ANY passive monitor
        # poking /v1/models eats the 6-request slack and this check fails on
        # a router that decided everything correctly. Generalize the formula
        # like the closed identity did.
        check("decisions fully accounted for",
              r["sticky_hits"] + r["new_placements"] + r["migrations"] + r["pinned"] + r.get("pin_misses", 0) + r.get("last_resort", 0) + r.get("passthrough_gets", 0) >= r["requests"] - 6,
              json.dumps(r)[:220])
        print("")
        print("router decisions:", json.dumps(r, indent=2)[:420])

        print("")
        print("5) tiers -- local first; the borrowed box only when it is verifiably idle")
        a.hold = b.hold = 1.2   # widen the window so busy-phase assertions cannot race
        proc2 = subprocess.Popen(
            [sys.executable, ROUTER,
             "--backend", '{"id":"L","url":"http://127.0.0.1:%d","priority":0,"max_inflight":1,"require_idle":true}' % A_PORT,
             "--backend", '{"id":"R","url":"http://127.0.0.1:%d","priority":1,"max_inflight":1,"require_idle":true}' % B_PORT,
             "--listen", "127.0.0.1", "--port", str(ROUTER2_PORT),
             "--max-connect-failures", "2", "--down-backoff", "2",
             "--status-interval", "0.2", "--log-level", "WARNING"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            check("tiered router starts", wait_for(lambda: get(ROUTER2_PORT, "/healthz")[0] == 200, 20))

            def tcall(tag, turns=1, extra=None):
                return call(ROUTER2_PORT, "/v1/messages", conv(tag, turns), extra=extra)

            def tiers():
                return {x["id"]: x for x in stats(ROUTER2_PORT)["backends"]}

            st, h, _b, _w = tcall("tier-idle")
            check("idle primary takes the conversation", h.get("x-strata-backend") == "L", str(h.get("x-strata-backend")))
            bx = tiers()
            check("tier knobs visible in stats",
                  bx["L"]["priority"] == 0 and bx["R"]["priority"] == 1 and bx["L"]["max_inflight"] == 1
                  and bx["R"]["require_idle"] is True,
                  json.dumps({k: [v["priority"], v["max_inflight"], v["require_idle"], v["accepting"]] for k, v in bx.items()}))

            t1, r1 = spawn(tcall, "tier-hold-L")
            check("primary occupancy visible live", wait_for(lambda: tiers()["L"]["inflight"] >= 1, 5))
            t2, r2 = spawn(tcall, "tier-overflow")
            t2.join(30)
            t1.join(30)
            check("local full -> overflow goes to the idle peer", r2["r"][1].get("x-strata-backend") == "R",
                  str(r2.get("r", r2.get("err")))[:80])

            st, h, _b, _w = tcall("tier-overflow", turns=3)
            check("an overflowed conversation stays where it warmed its cache",
                  h.get("x-strata-backend") == "R" and h.get("x-strata-placement") == "sticky",
                  str(h.get("x-strata-backend")) + "/" + str(h.get("x-strata-placement")))

            # lane overflow: a lane that ALREADY lives on a box queues to a
            # peer that is open NOW instead of queueing at home behind whoever
            # holds the slot (this is what spreads subagent branches). The
            # other lane's holder must leave before the next block's timing.
            _ov0, h_ov0, _bo0, _wo0 = tcall("lane-home-L")          # homes on L (idle)
            th, rh = spawn(tcall, "lane-home-holder")                # takes L's slot
            wait_for(lambda: tiers()["L"]["inflight"] >= 1, 5)
            _ov1, h_ovf, _bo1, _wo1 = tcall("lane-home-L", turns=3)  # follow-up: home full
            th.join(30)
            check("a lane whose home is FULL overflows to the open peer (placement=overflow)",
                  h_ovf.get("x-strata-backend") == "R" and h_ovf.get("x-strata-placement") == "overflow",
                  "%s/%s" % (h_ovf.get("x-strata-backend"), h_ovf.get("x-strata-placement")))
            _r_ovf = json.loads(get(ROUTER2_PORT, "/__router/stats")[1])["router"]
            check("overflow is counted in the router metrics",
                  _r_ovf.get("overflow_placements", 0) >= 1, json.dumps(_r_ovf)[:160])
            _ov2, h_ovs, _bo2, _wo2 = tcall("lane-home-L", turns=5)
            check("the overflowed lane now sticks to where it re-homed",
                  h_ovs.get("x-strata-backend") == "R" and h_ovs.get("x-strata-placement") == "sticky",
                  "%s/%s" % (h_ovs.get("x-strata-backend"), h_ovs.get("x-strata-placement")))

            tl, rl = spawn(tcall, "tier-hold-L2")
            check("primary full", wait_for(lambda: tiers()["L"]["inflight"] >= 1, 5))
            tr, rr = spawn(tcall, "tier-hold-R")
            check("borrowed box full too", wait_for(lambda: tiers()["R"]["inflight"] >= 1, 5))
            t3, r3 = spawn(tcall, "tier-both-busy")
            tl.join(30)
            tr.join(30)
            t3.join(30)
            check("when neither box accepts, the conversation queues at the primary -- never refused",
                  r3["r"][0] == 200 and r3["r"][1].get("x-strata-backend") == "L" and r3["r"][3] >= 1.2,
                  "status=%s box=%s wall=%s" % (r3["r"][0], r3["r"][1].get("x-strata-backend"), r3["r"][3]))

            b.force_load = {"concurrency": {"serving": 1},                        # capacity, must be ignored
                            "activity": {"in_flight": 2},                          # the peer's owner is working
                            "vram": {"reserve_mib": 700, "expert_slots": 1200}}    # MiB decoys
            check("peer's own (external) load confirmed by two consecutive reports",
                  wait_for(lambda: tiers()["R"].get("ext_streak", 0) >= 2, 6))
            tp, rp = spawn(tcall, "tier-pin-L", 1, {"x-strata-pin": "L"})
            wait_for(lambda: tiers()["L"]["inflight"] >= 1, 5)
            tc, rc = spawn(tcall, "tier-courtesy")
            tp.join(30)
            tc.join(30)
            check("never borrowed past the peer's own work -- waits at home instead",
                  rc["r"][0] == 200 and rc["r"][1].get("x-strata-backend") == "L",
                  "status=%s box=%s" % (rc["r"][0], rc["r"][1].get("x-strata-backend")))
            b.force_load = None

            b.blind = True    # the peer is mid-update: inference fine, load reporting dead
            check("a silent peer ages out of the idle verdict",
                  wait_for(lambda: (tiers()["R"].get("reported_age_s") or 0) > 5.4, 12))
            bx = tiers()
            check("blind but still healthy: blind never ejects a box (rule 4)",
                  bx["R"]["state"] == "healthy" and bx["R"]["accepting"] is False,
                  "state=%s accepting=%s" % (bx["R"]["state"], bx["R"]["accepting"]))
            tp2, rp2 = spawn(tcall, "tier-pin-L2", 1, {"x-strata-pin": "L"})
            wait_for(lambda: tiers()["L"]["inflight"] >= 1, 5)
            tb, rb = spawn(tcall, "tier-blind-peer")
            tp2.join(30)
            tb.join(30)
            check("blind peer is not borrowed -- queues at home",
                  rb["r"][0] == 200 and rb["r"][1].get("x-strata-backend") == "L", str(rb["r"][1].get("x-strata-backend")))
            b.blind = False
            check("peer becomes borrowable again the instant its reporting returns",
                  wait_for(lambda: (tiers()["R"].get("reported_age_s") or 99) < 1.0 and tiers()["R"]["accepting"], 10))

            # v1.2.6 guards (L2 review): a peer that dies AFTER pick() chose it
            # must cost the turn a queue, never a 502 (M1); queueing at a
            # closed-gate home must stay visible in gate_bypass_borrow (M2).
            _dp0, _h_dp0, _b_dp0, _w_dp0 = tcall("lane-dead-peer")      # homes on L (idle)
            thk, rhk = spawn(tcall, "lane-dead-holder")                 # takes L's slot
            wait_for(lambda: tiers()["L"]["inflight"] >= 1, 5)
            _ov_before = json.loads(get(ROUTER2_PORT, "/__router/stats")[1])["router"].get("overflow_placements", 0)
            b.kill()                                                    # peer unreachable from here
            _dp1, h_dp1, b_dp1, _w_dp1 = tcall("lane-dead-peer", turns=3)
            thk.join(30)
            check("a peer that dies mid-overflow costs the turn a QUEUE, never a 502",
                  _dp1 == 200 and h_dp1.get("x-strata-backend") == "L"
                  and h_dp1.get("x-strata-placement") == "sticky"
                  and "unreachable" not in (b_dp1 or ""),
                  "status=%s box=%s placement=%s body=%s" % (_dp1, h_dp1.get("x-strata-backend"),
                                                             h_dp1.get("x-strata-placement"), (b_dp1 or "")[:80]))
            _r_after = json.loads(get(ROUTER2_PORT, "/__router/stats")[1])["router"]
            check("an overflow that never got a first byte does not count as a placement",
                  _r_after.get("overflow_placements", 0) == _ov_before, json.dumps(_r_after)[:200])
            b = FakeStrata(B_PORT, "b", hold=1.2, serial=True, deny_count_tokens=True)
            b.start()
            _gb0 = json.loads(get(ROUTER2_PORT, "/__router/stats")[1])["router"].get("gate_bypass_borrow", 0)
            b.force_load = {"activity": {"in_flight": 2}}               # the owner is back: gate closes
            check("borrowed home's gate confirmed closed (two reports of foreign load)",
                  wait_for(lambda: tiers()["R"].get("ext_streak", 0) >= 2, 12))
            tg2, rg2 = spawn(tcall, "tier-hold-L3")                     # L full: overflow has nowhere to go
            wait_for(lambda: tiers()["L"]["inflight"] >= 1, 5)
            _g2s, h_g2s, _g2b, _g2w = tcall("lane-home-L", turns=7)     # this lane lives on R (re-homed above)
            _gb1 = json.loads(get(ROUTER2_PORT, "/__router/stats")[1])["router"].get("gate_bypass_borrow", 0)
            tg2.join(30)
            b.force_load = None
            check("queueing at a closed-gate borrowed home is counted -- never invisible",
                  _g2s == 200 and h_g2s.get("x-strata-backend") == "R"
                  and h_g2s.get("x-strata-placement") == "sticky" and _gb1 >= _gb0 + 1,
                  "status=%s box=%s bypass=%s->%s" % (_g2s, h_g2s.get("x-strata-backend"), _gb0, _gb1))

            # v1.2.7 F1 guard (L1-1 review): the router releases an aborted
            # request immediately, but the box keeps COUNTING it until its own
            # next keep-alive beat. That ghost must never close the courtesy
            # gate and exile an innocent lane onto the borrowed box.
            a.beat_lag_s = 2.5
            _gh0 = json.loads(get(ROUTER2_PORT, "/__router/stats")[1])["router"].get("overflow_placements", 0)
            tm, rm = spawn(tcall, "ghost-main")            # homes on L (idle right now)
            wait_for(lambda: tiers()["L"]["inflight"] >= 1, 5)
            _ghb = conv("ghost-sib")
            _ghb["model"] = "hang-stream"
            _ghr = json.dumps(_ghb).encode()
            _gs = socket.create_connection(("127.0.0.1", ROUTER2_PORT), timeout=10)
            _gs.sendall(b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                        b"content-type: application/json\r\nx-strata-pin: L\r\ncontent-length: %d\r\n\r\n"
                        % (ROUTER2_PORT, len(_ghr)) + _ghr)
            _gs.settimeout(8)
            _gd = b""
            while b": keep-alive" not in _gd:
                _gg = _gs.recv(65536)
                if not _gg:
                    break
                _gd += _gg
            check("guard setup: ghost sibling pinned onto the home box L",
                  b"x-strata-backend: l" in _gd.lower() and b"placement: pinned" in _gd.lower(),
                  _gd[:60].decode("latin-1", "replace"))
            tm.join(30)                                   # main lane's turn completes; sibling keeps pinging
            _ab0g = tiers()["L"]["stats"]["aborted_by_client"]
            _gs.close()                                   # kill the sibling's caller (the ESC)
            # wait for the release to be BOOKED (watchdog latency is load-
            # dependent) -- still deep inside the box's 2.5 s ghost window.
            # Firing on a fixed sleep here once raced a slow watchdog and
            # measured the sibling's own CAP hold, not the ghost.
            check("the abort releases the home slot and is booked as an abort, not a failure",
                  wait_for(lambda: tiers()["L"]["stats"]["aborted_by_client"] > _ab0g
                           and tiers()["L"]["inflight"] == 0, 5))
            time.sleep(0.8)   # let the poller sample the ghost twice: the OLD code's
            # ext_streak hits 2 here and exiles the lane -- this instant is the guard
            _gst, hgs, _gbb, _gw = tcall("ghost-main", turns=3)   # follow-up lands inside the ghost window
            _gL = tiers()["L"]
            check("an aborted request of OURS never closes home's gate and exiles the lane",
                  _gst == 200 and hgs.get("x-strata-backend") == "L"
                  and hgs.get("x-strata-placement") == "sticky",
                  "%s/%s L@followup=%s" % (hgs.get("x-strata-backend"), hgs.get("x-strata-placement"),
                  json.dumps({k: _gL.get(k) for k in ("inflight", "ext_streak", "state", "reported", "accepting")})[:220]))
            check("the ghost window also does not tick overflow_placements",
                  json.loads(get(ROUTER2_PORT, "/__router/stats")[1])["router"].get("overflow_placements", 0) == _gh0)
            wait_for(lambda: (tiers()["L"].get("reported") or {}).get("serving", 9) == 0, 10)
            a.beat_lag_s = 0.0
        finally:
            _term(proc2)
            try:
                proc2.wait(timeout=5)
            except Exception:
                proc2.kill()
            a.hold = b.hold = 0.55
            b.force_load = None
            b.blind = False

        print("")
        print("5b) the retry door -- one lane's overlapping overflows settle alone (v1.2.8)")
        # SDK retries of a parked turn are EXPECTED traffic (README says so).
        # When a retry overflows while the lane's first overflow is still in
        # flight, the lane-keyed provisional entry used to be silently
        # overwritten: whichever request answered first re-homed the lane
        # onto the OTHER one's box, and the second one's rollback popped a
        # mismatched entry and 502'd over a live home (review L1-2/M1). A
        # third box with tier order makes the overlap reachable on loopback.
        e = FakeStrata(E_PORT, "e", hold=1.2, serial=True)
        f = FakeStrata(F_PORT, "f", hold=2.2, serial=True)
        g = FakeStrata(G_PORT, "g", hold=2.2, serial=True)
        e.start(), f.start(), g.start()
        proc7 = subprocess.Popen(
            [sys.executable, ROUTER,
             "--backend", '{"id":"N1","url":"http://127.0.0.1:%d","priority":0,"max_inflight":1,"require_idle":true}' % E_PORT,
             "--backend", '{"id":"N2","url":"http://127.0.0.1:%d","priority":1,"max_inflight":1,"require_idle":true}' % F_PORT,
             "--backend", '{"id":"N3","url":"http://127.0.0.1:%d","priority":2,"max_inflight":1,"require_idle":true}' % G_PORT,
             "--listen", "127.0.0.1", "--port", str(ROUTER5_PORT),
             "--max-connect-failures", "2", "--down-backoff", "2",
             "--status-interval", "0.2", "--log-level", "WARNING"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            check("retry-door router starts (three tiers)",
                  wait_for(lambda: get(ROUTER5_PORT, "/healthz")[0] == 200, 20))

            def qcall(tag, turns=1, extra=None, path="/v1/messages", model=None):
                body = conv(tag, turns)
                if model:
                    body["model"] = model
                return call(ROUTER5_PORT, path, body, extra=extra)

            def qtiers():
                return {x["id"]: x for x in stats(ROUTER5_PORT)["backends"]}

            def qm():
                return stats(ROUTER5_PORT)["router"]

            # ---- M1: the same lane overflows twice; the retry's box dies ----
            _s0, _h0, _, _ = qcall("retry-lane")                     # homes on N1
            th1, rh1 = spawn(qcall, "retry-holder")                  # takes N1's slot
            wait_for(lambda: qtiers()["N1"]["inflight"] >= 1, 5)
            tA, rA = spawn(qcall, "retry-lane")                      # lane turn: N1 full -> overflow N2 (parks)
            time.sleep(0.25)
            tB, rB = spawn(lambda: qcall("retry-lane", model="die-midway"))  # the RETRY, same lane: N2 at cap -> overflow N3
            wait_for(lambda: qtiers()["N3"]["inflight"] >= 1, 5)
            check("both provisional re-homes are in flight together (the old lane-keyed map held ONE)",
                  qm().get("overflow_pending") == 2, json.dumps(qm())[:160])
            tA.join(30)
            tB.join(30)
            check("two overlapping overflows of ONE lane were in flight together, each with its own pending entry",
                  rA["r"][1].get("x-strata-backend") == "N2" and rA["r"][1].get("x-strata-placement") == "overflow"
                  and rB["r"][0] == 502 and "may still complete" in (rB["r"][2] or ""),
                  "tA=%s/%s tB=%s %s" % (rA["r"][1].get("x-strata-backend"), rA["r"][1].get("x-strata-placement"),
                                         rB["r"][0], (rB["r"][2] or "")[:60]))
            check("the retry that died mid-park FIZZLES its provisional re-home (counted, drained)",
                  wait_for(lambda: qm().get("overflow_pending", 99) == 0, 6)
                  and qm().get("overflow_fizzles", 0) >= 1,
                  json.dumps({k: qm().get(k) for k in ("overflow_pending", "overflow_fizzles", "overflow_placements")}))
            _st3, _hst3, _, _ = qcall("retry-lane", turns=3)
            check("the lane re-homed to the box that ANSWERED -- not the retry's dead-end box",
                  _hst3.get("x-strata-backend") == "N2" and _hst3.get("x-strata-placement") == "sticky",
                  "%s/%s" % (_hst3.get("x-strata-backend"), _hst3.get("x-strata-placement")))
            th1.join(30)

            # ---- M2: capacity-only queueing with the gate OPEN is not a bypass ----
            _gb0 = qm().get("gate_bypass_borrow", 0)
            th2, rh2 = spawn(qcall, "cap-e")                          # ours, on every box...
            th3, rh3 = spawn(qcall, "cap-f")
            th4, rh4 = spawn(qcall, "cap-g")
            wait_for(lambda: all(qtiers()[i]["inflight"] >= 1 for i in ("N1", "N2", "N3")), 6)
            _s4, _h4, _b4, _w4 = qcall("cap-fourth")                  # ...so this one queues at N1
            _gb1 = qm().get("gate_bypass_borrow", 0)
            th2.join(30), th3.join(30), th4.join(30)
            check("pure-CAPACITY queueing (gate open, load is all ours) never ticks gate_bypass_borrow",
                  _s4 == 200 and _h4.get("x-strata-backend") == "N1" and _gb1 == _gb0,
                  "status=%s box=%s bypass=%s->%s wall=%s" % (_s4, _h4.get("x-strata-backend"), _gb0, _gb1, _w4))

            # ---- S1: an operator pin survives a late overflow commit ----
            th7, rh7 = spawn(qcall, "pin-block-e")                    # N1 busy with OURS...
            wait_for(lambda: qtiers()["N1"]["inflight"] >= 1, 5)
            th5, rh5 = spawn(qcall, "pin-holder", 1, {"x-strata-pin": "N2"})   # ...N2 busy too...
            wait_for(lambda: qtiers()["N2"]["inflight"] >= 1, 5)
            tC, rC = spawn(qcall, "retry-lane")                        # lane (at N2) -> overflow parks at N3
            wait_for(lambda: qtiers()["N3"]["inflight"] >= 1, 5)
            _sp, hp, _, _ = qcall("retry-lane", turns=4, extra={"x-strata-pin": "N1"})   # operator pins it N1
            tC.join(30)                                                # N3 answers -> commit must NOT stomp the pin
            _sf, hsf, _, _ = qcall("retry-lane", turns=5)
            th5.join(30), th7.join(30)
            check("an operator pin is not silently overwritten by a pending overflow commit",
                  _sf == 200 and hsf.get("x-strata-backend") == "N1" and hsf.get("x-strata-placement") == "sticky",
                  "%s/%s pinned=%s" % (hsf.get("x-strata-backend"), hsf.get("x-strata-placement"),
                                       hp.get("x-strata-placement")))

            # ---- S2: count_tokens (warms nothing) must not exile the lane ----
            th6, rh6 = spawn(qcall, "ct-holder")                       # N1 busy with OURS
            wait_for(lambda: qtiers()["N1"]["inflight"] >= 1, 5)
            _sc, hc, bc, _ = qcall("retry-lane", path="/v1/messages/count_tokens")   # overflows to N2, answers 200
            th6.join(30)
            wait_for(lambda: qtiers()["N1"]["inflight"] == 0, 8)
            _s7, hs7, _, _ = qcall("retry-lane", turns=3)
            check("a count_tokens preview that overflowed does NOT re-home the conversation",
                  _sc == 200 and "input_tokens" in bc and hs7.get("x-strata-backend") == "N1"
                  and hs7.get("x-strata-placement") == "sticky",
                  "ct=%s follow=%s/%s" % (_sc, hs7.get("x-strata-backend"), hs7.get("x-strata-placement")))
            check("its provisional entry fizzles too -- nothing stays pending after every request ended",
                  wait_for(lambda: qm().get("overflow_pending", 99) == 0, 6),
                  json.dumps(qm())[:200])

            # ---- the closed identity: every request settles in ONE counter ----
            # DV-R12 F-4: this lock was TERM-BLIND -- it summed 8 of the 12
            # terminals and pinned the residual at ==1, but that 1 was not a
            # law, just one request settling in a term the sum did not read.
            # The canonical 12-terminal identity (v1.2.16, S12) is residual
            # ZERO; this pool now reads by the same law, so a future leak can
            # no longer hide in the gap between the sum and the pinned one.
            _r7 = qm()
            _term_sum = sum(_r7.get(k, 0) for k in ("sticky_hits", "new_placements",
                                                    "migrations", "pinned", "last_resort",
                                                    "overflow_placements", "overflow_rollbacks",
                                                    "overflow_fizzles", "overflow_evictions",
                                                    "operator_cancelled", "passthrough_gets",
                                                    "preview_passes"))
            check("placement counters form a CLOSED identity over ALL 12 terminals (requests == SUM; no terminal optional, no residual pinned)",
                  _r7["requests"] == _term_sum and _r7.get("pin_misses", 0) == 0,
                  "requests=%s terminals=%s %s" % (_r7["requests"], _term_sum,
                  json.dumps({k: _r7.get(k) for k in
                  ("sticky_hits", "new_placements", "pinned", "preview_passes",
                   "operator_cancelled", "overflow_placements", "overflow_rollbacks",
                   "overflow_fizzles")})[:240]))
        finally:
            _term(proc7)
            try:
                proc7.wait(timeout=5)
            except Exception:
                proc7.kill()
            for bx3 in (e, f, g):
                try:
                    bx3.kill()
                except Exception:
                    pass

        # Direct Pool contracts for the two deaths HTTP timing cannot stage
        # (review L1-2 M1's destructive-pop door and M3's double-release):
        # rollback must release the alt reservation EXACTLY once, leave a
        # SIBLING request's pending entry untouched, and when the home raced
        # into DOWN it must MIGRATE onward -- never hand back a None that the
        # handler would turn into a 502 over still-live boxes.
        _ch = R.Backend("ch", "http://127.0.0.1:1", cfg={})
        _ca2 = R.Backend("ca2", "http://127.0.0.1:2", cfg={})
        _ca3 = R.Backend("ca3", "http://127.0.0.1:3", cfg={})
        _cl = R.Backend("cl", "http://127.0.0.1:4", cfg={})
        _cp = R.Pool([_ch, _ca2, _ca3, _cl], {})
        _cp._overflow_pending[11] = ("meta:m1/lane:m1", "ch", "ca2")
        _cp._overflow_pending[12] = ("meta:m1/lane:m1", "ch", "ca3")
        _ca2.inflight = _ca3.inflight = 1
        _co = _cp.overflow_rollback("meta:m1/lane:m1", 12, "ca3", 4096)     # the SIBLING's alt died
        check("a sibling overflow's rollback releases only its OWN reservation and leaves the lane's other pending intact",
              _co is not None and _co[0] is _ch and _co[1] == "sticky" and _co[2] is True
              and _ca3.inflight == 0 and _ca2.inflight == 1
              and list(_cp._overflow_pending) == [11],
              "out=%s ca3=%s ca2=%s pend=%s" % (_co and (_co[0].id, _co[1]), _ca3.inflight, _ca2.inflight,
                                                list(_cp._overflow_pending)))
        _co and _ch.end()                                              # the request's finally, once
        _cp._overflow_pending[13] = ("meta:m1/lane:m1", "ch", "ca3")
        _ca3.inflight = 2                                              # a live lane ALSO rides ca3
        _ch.state = R.DOWN                                             # home died inside the same request
        _co2 = _cp.overflow_rollback("meta:m1/lane:m1", 13, "ca3", 4096)
        check("a rollback whose home died mid-request releases the alt EXACTLY once and migrates -- no None, no 502",
              _co2 is not None and _co2[0] is _cl and _co2[1] == "migrated"
              and _ca3.inflight == 1 and _cl.inflight == (1 if _co2[2] else 0),
              "out=%s ca3=%s cl_inflight=%s" % (_co2 and (_co2[0].id, _co2[1]), _ca3.inflight, _cl.inflight))
        # Review L1-3/L1: _affinity_drop_backend deletes pending entries whose
        # home (or alt) just died -- the third uncounted bucket the closed
        # identity promised not to have. Those drops must tick fizzles, or a
        # home migration silently swallows requests from the ledger.
        _fz_before = _cp.metrics["overflow_fizzles"]
        _cp._overflow_pending[97] = ("meta:x/lane:x", "ca9", "cl")
        _pend_before = len(_cp._overflow_pending)
        _cp._affinity_drop_backend("ca9")
        check("dropping a dead backend's pending re-homes books each one as a fizzle (identity stays closed)",
              list(_cp._overflow_pending) == [11]          # sibling's entry survives, 97 is gone
              and _cp.metrics["overflow_fizzles"] == _fz_before + 1,
              "pend %s->%s fizzles %s->%s" % (_pend_before, len(_cp._overflow_pending),
                                              _fz_before, _cp.metrics["overflow_fizzles"]))

        print("")
        print("5c) the probe answers BUSY boxes honestly (v1.2.9, review L1-3/S2)")
        _pf = FakeStrata(P_PROBE_PORT, "probebox")
        _pf.start()
        try:
            # hang-stream parks like a box whose slot is taken: 200 + SSE
            # headers already out, keep-alive beats for up to 10 s. The old
            # non-streaming fill-read blocked on it (on a real box: for the
            # whole queue wait, budget 60 s) and printed "unreachable" for a
            # HEALTHY box. Streaming probe + verdict-at-headers answers now.
            _pbe = R.Backend("pb", "http://127.0.0.1:%d" % P_PROBE_PORT,
                             cfg={"probe_model": "hang-stream"})
            _pt0 = time.monotonic()
            _pc, _ = R._probe_messages(_pbe, "/v1/messages")
            _pdt = time.monotonic() - _pt0
            check("a parked stream gets its verdict at the headers (pre-fix this blocked ~10 s / budget 60 s)",
                  _pc == 200 and _pdt < 2.0, "code=%s in %.2fs" % (_pc, _pdt))
            _pc2, _ = R._probe_messages(
                R.Backend("pb2", "http://127.0.0.1:%d" % P_PROBE_PORT, cfg={}), "/v1/messages")
            check("an idle box still answers OK over the streaming probe (no false negatives)",
                  _pc2 == 200, "code=%s" % _pc2)
            _pc3, _ = R._probe_messages(R.Backend("pb3", "http://127.0.0.1:9", cfg={}), "/v1/messages")
            check("a truly dead port still returns None -- honest 'unreachable' for cold/dead boxes survives",
                  _pc3 is None, "code=%s" % _pc3)
        finally:
            _pf.kill()

        print("")
        print("5d) adversarial edges -- hostile framing, control trust, rewrite (v1.2.10, review L2-2)")

        def _raw(port, blob, host="127.0.0.1", read=4.0):
            try:
                _s = socket.create_connection((host, port), 5)
            except OSError:
                # boot races (wait_for loops) and server-side resets: a raw
                # probe sees "nothing", it never crashes the suite
                return b""
            _s.settimeout(read)
            try:
                try:
                    _s.sendall(blob)
                except OSError:
                    pass        # server may answer and close before the junk lands
                _d = b""
                try:
                    while len(_d) < 65536:
                        _g = _s.recv(4096)
                        if not _g:
                            break
                        _d += _g
                        # the headers alone don't carry the named error --
                        # read through to the body, or until the server closes
                except (socket.timeout, OSError):
                    pass
                return _d
            finally:
                _s.close()

        # M1: int(x,16) accepted "-1" (read(-1) = read to EOF, walking past
        # max_body_mb) and "-2" (ValueError inside read: handler died with
        # ZERO response bytes). Strict hex, or a named 400.
        _pre = (b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                b"content-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n") % ROUTER_PORT
        _codes = [_raw(ROUTER_PORT, _pre + _f + b"XX junk XX\r\n0\r\n\r\n")
                  for _f in (b"-2\r\n", b"-1\r\n", b"0x21\r\n", b"1_0\r\n")]
        check("hostile chunk sizes (-2, -1, 0x21, 1_0) all get a named 400 -- never silent death, never an unbounded read",
              all(b"400" in c and b"bad chunk framing" in c for c in _codes), repr(_codes)[:180])
        _st, _h, _b, _w = call(ROUTER_PORT, "/v1/messages", conv("chunk-liveness"))
        check("main router answers normally after the hostile framing", _st == 200, "status=%s" % _st)

        # L2: OPTIONS was aliased onto do_POST -- a preflight-style OPTIONS
        # would EXECUTE the destructive clear.
        _aff0 = stats(ROUTER_PORT)["router"]["affinity_keys"]
        _o = _raw(ROUTER_PORT, b"OPTIONS /__router/sticky/clear HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n" % ROUTER_PORT)
        _aff1 = stats(ROUTER_PORT)["router"]["affinity_keys"]
        check("OPTIONS /__router/sticky/clear is 405, not a destructive clear (and lanes survive)",
              b"405" in _o and _aff1 == _aff0 and _aff0 > 0, "code=%s aff %s->%s" % (_o.split(b" ")[1] if b" " in _o else b"?", _aff0, _aff1))

        _rwf = FakeStrata(RW_FAKE, "rwbox")
        _rwf.start()
        proc6 = None
        try:
            # M3: the ONE sanctioned body edit ran after the connection opened,
            # with an except-list missing TypeError (unhashable model ->
            # thread death) and an ensure_ascii=False re-encode (lone surrogate
            # -> UnicodeEncodeError CHARGED TO A HEALTHY BOX: connect_errors,
            # DOWN flaps, x-strata-pin choosing which box eats it).
            proc6 = subprocess.Popen(
                [sys.executable, ROUTER,
                 "--backend", '{"id":"t","url":"http://127.0.0.1:%d"}' % RW_FAKE,
                 "--listen", "127.0.0.1", "--port", str(RW_ROUTER),
                 "--rewrite-model", "in-model=out-model"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            wait_for(lambda: get(RW_ROUTER, "/healthz")[0] == 200)
            _mb = {"model": ["x"], "max_tokens": 8, "messages": [{"role": "user", "content": "m-list"}]}
            _st, _h, _b, _w = call(RW_ROUTER, "/v1/messages", _mb)
            _surr = {"model": "in-model", "max_tokens": 8, "system": "pre\ud800post",
                     "messages": [{"role": "user", "content": "m-surr"}]}
            _st2, _h2, _b2, _w2 = call(RW_ROUTER, "/v1/messages", _surr)
            _rws = stats(RW_ROUTER)["backends"][0]
            check("unhashable model and a lone-surrogate body neither kill the relay nor bill the healthy box (v1.2.10)",
                  _st == 200 and _st2 == 200
                  and _rws["stats"]["connect_errors"] == 0 and _rws["state"] == "healthy",
                  "list=%s surr=%s errs=%s state=%s" % (_st, _st2, _rws["stats"]["connect_errors"], _rws["state"]))

            # control token: pin + sticky/clear gated when set (M2/L1 hardening)
            _tcfg = {"listen": "127.0.0.1", "port": TOK_ROUTER,
                     "backends": [{"id": "t", "url": "http://127.0.0.1:%d" % RW_FAKE}],
                     "control_token": "tok-smoke-9d41"}
            with open("smoke-tok.json", "w", encoding="utf-8") as _tf:
                json.dump(_tcfg, _tf)
            proc7 = subprocess.Popen([sys.executable, ROUTER, "--config", "smoke-tok.json"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                wait_for(lambda: get(TOK_ROUTER, "/healthz")[0] == 200)
                call(TOK_ROUTER, "/v1/messages", conv("tok-warm"))
                _s1, _h1, _b1, _w1 = call(TOK_ROUTER, "/v1/messages", conv("tok-pin"),
                                          extra={"x-strata-pin": "t"})
                _s2, _h2, _b2, _w2 = call(TOK_ROUTER, "/__router/sticky/clear", {})
                _aff2 = stats(TOK_ROUTER)["router"]["affinity_keys"]
                _s3, _h3, _b3, _w3 = call(TOK_ROUTER, "/v1/messages", conv("tok-pin2"),
                                          extra={"x-strata-pin": "t", "x-strata-control": "tok-smoke-9d41"})
                _s4, _h4, _b4, _w4 = call(TOK_ROUTER, "/__router/sticky/clear", {},
                                          extra={"x-strata-control": "tok-smoke-9d41"})
                check("with control_token set: pin and clear without x-strata-control are 403, lanes survive",
                      _s1 == 403 and _s2 == 403 and _aff2 > 0, "pin=%s clear=%s aff=%s" % (_s1, _s2, _aff2))
                check("...and with the token both work: the pin lands, the clear clears",
                      _s3 == 200 and _h3.get("x-strata-placement") == "pinned"
                      and _s4 == 200 and int(json.loads(_b4).get("cleared_affinity_keys", 0)) >= 1,
                      "pin=%s place=%s clear=%s" % (_s3, _h3.get("x-strata-placement"), _b4[:60]))
                # M1 (L2-3): the token gates the ROUTER -- it must never travel
                # on the forwarded turn to the box (mirror deploy would hand it
                # to the peer's machine on every pinned request).
                check("the control token never reaches the box (L2-3/M1): the fake saw no x-strata-control, "
                      "pinned turns included",
                      all(not c for c in _rwf.seen_controls),
                      "seen=%r" % ([c for c in _rwf.seen_controls if c],)[:140])
                # L1 (L2-3): compare_digest raises TypeError on non-ASCII --
                # must 403, not kill the handler with zero response bytes.
                _nasty = _raw(TOK_ROUTER, b"POST /__router/sticky/clear HTTP/1.1\r\n"
                              b"Host: 127.0.0.1:%d\r\ncontent-length: 2\r\n"
                              b"x-strata-control: caf\xc3\xa9\r\n\r\n{}" % TOK_ROUTER)
                check("a non-ASCII x-strata-control gets a named 403, not a dead connection (L2-3/L1)",
                      b"403" in _nasty and b"control token required" in _nasty, _nasty[:130])
            finally:
                proc7.kill()
                try:
                    proc7.wait(timeout=5)
                except Exception:
                    pass

            # M4: bound off-loopback -- Host: localhost must NOT pass anymore.
            # Premise "127.0.0.2 binds" is PROBED (DV-R31 second closing case:
            # BSD-family loopback refuses unconfigured addresses -- run #23 died
            # it named [Errno 49]). Where the premise fails, THIS site asserts the
            # named death instead; the guard law itself rides the Windows/Linux
            # legs. One check per site per OS either way -- the footer count holds.
            _m4_ok = _bindable23("127.0.0.2")
            _m4f = open("smoke-m4.err", "wb")
            _lcfg = {"listen": "127.0.0.2", "port": LAN_ROUTER,
                     "backends": [{"id": "t", "url": "http://127.0.0.1:%d" % RW_FAKE}]}
            with open("smoke-lan.json", "w", encoding="utf-8") as _lf:
                json.dump(_lcfg, _lf)
            proc8 = subprocess.Popen([sys.executable, ROUTER, "--config", "smoke-lan.json"],
                                     stdout=subprocess.DEVNULL, stderr=_m4f)
            try:
                if _m4_ok:
                    wait_for(lambda: _raw(LAN_ROUTER, b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.2:%d\r\n\r\n" % LAN_ROUTER,
                                          host="127.0.0.2").find(b"200") >= 0)
                    _noHost = _raw(LAN_ROUTER, b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n", host="127.0.0.2")
                    check("a non-loopback bind refuses Host: localhost -- loopback NAMES are not a free pass off-loopback",
                          b"403" in _noHost, _noHost[:120])
                else:
                    wait_for(lambda: proc8.poll() is not None, timeout=10.0)
                    _m4f.flush()
                    with open("smoke-m4.err", "rb") as _m4r:
                        _m4txt = _m4r.read().decode("utf-8", "replace")
                    check("M4 premise gate (BSD loopback): 127.0.0.2 refuses to bind on this OS -- the router dies NAMED (DV-R31 second closing case; the Host-guard law rides the Windows/Linux legs)",
                          proc8.poll() is not None and proc8.returncode not in (0, None)
                          and "Errno" in _m4txt and "assign" in _m4txt.lower(),
                          "rc=%s %s" % (proc8.returncode, _m4txt[-160:]))
            finally:
                proc8.kill()
                try:
                    proc8.wait(timeout=5)
                except Exception:
                    pass
                try:
                    _m4f.close()
                except Exception:
                    pass
        finally:
            if proc6:
                proc6.kill()
                try:
                    proc6.wait(timeout=5)
                except Exception:
                    pass
            _rwf.kill()

        print("")
        print("5e) ghosts, locks and the keys file (v1.2.11, review L2-3)")

        # M2 (L2-3): a request the ROUTER abandoned on read timeout (sent, no
        # first byte) must register ghost debt like a client abort does --
        # otherwise the box keeps counting our corpse, the courtesy gate reads
        # it as external load, and our own zombie closes our own home's gate
        # and exiles the lane to the borrowed box.
        _ghA, _ghB = FakeStrata(GH_A, "gh-a"), FakeStrata(GH_B, "gh-b")
        _ghA.start(), _ghB.start()
        _gcfg = {"listen": "127.0.0.1", "port": GH_ROUTER,
                 "status_interval": 0.4, "read_timeout": 1.5,
                 "backends": [
                     {"id": "ga", "url": "http://127.0.0.1:%d" % GH_A,
                      "require_idle": True, "max_inflight": 1, "priority": 0},
                     {"id": "gb", "url": "http://127.0.0.1:%d" % GH_B,
                      "require_idle": True, "max_inflight": 1, "priority": 1}]}
        with open("smoke-gh.json", "w", encoding="utf-8") as _gf:
            json.dump(_gcfg, _gf)
        procgh = subprocess.Popen([sys.executable, ROUTER, "--config", "smoke-gh.json"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_for(lambda: get(GH_ROUTER, "/healthz")[0] == 200)
            wait_for(lambda: all(x["status_ok"] for x in stats(GH_ROUTER)["backends"]))
            _s0, _h0, _b0, _w0 = call(GH_ROUTER, "/v1/messages", conv("gh-lane"))
            check("guard setup: the ghost lane is homed on ga",
                  _s0 == 200 and _h0.get("x-strata-backend") == "ga",
                  "%s %s" % (_s0, _h0.get("x-strata-backend")))
            _ovf0 = stats(GH_ROUTER)["router"]["overflow_placements"]
            _sb = conv("gh-lane", 2)
            _sb["model"] = "stall"
            _stt, _htd, _bd, _wt = call(GH_ROUTER, "/v1/messages", _sb, timeout=10.0)
            check("guard setup: the stall turn dies as the documented backend_timeout 502",
                  _stt == 502 and "backend_timeout" in _bd, "%s %s" % (_stt, _bd[:80]))
            time.sleep(1.0)   # >=2 polls of ga while it still counts our corpse
            _s3g, _h3g, _b3g, _w3g = call(GH_ROUTER, "/v1/messages", conv("gh-lane", 3))
            _ovf1 = stats(GH_ROUTER)["router"]["overflow_placements"]
            check("a read-timeout corpse never closes its OWN home's gate: the lane stays home, "
                  "zero overflow (pre-fix: ext_streak saw our zombie, exiled the lane; L2-3/M2)",
                  _s3g == 200 and _h3g.get("x-strata-backend") == "ga" and _ovf1 == _ovf0,
                  "be=%s place=%s ovf %s->%s" % (_h3g.get("x-strata-backend"),
                                                 _h3g.get("x-strata-placement"), _ovf0, _ovf1))
        finally:
            procgh.kill()
            try:
                procgh.wait(timeout=5)
            except Exception:
                pass
            _ghA.kill(), _ghB.kill()

        # M3 (L2-3): the DOWN/HEALTHY log lines used to fire INSIDE the backend
        # lock -- one blocked log sink (piped stderr nobody reads, quick-edit
        # freeze) would then freeze every begin/end/pick touching that box.
        _m3 = R.Backend("m3x", "http://127.0.0.1:9")
        _m3res = {}
        _oW, _oI = R.LOG.warning, R.LOG.info

        def _probeW(*a):
            _m3res["down"] = _m3.lock.acquire(blocking=False)
            if _m3res["down"]:
                _m3.lock.release()

        def _probeI(*a):
            _m3res["heal"] = _m3.lock.acquire(blocking=False)
            if _m3res["heal"]:
                _m3.lock.release()

        R.LOG.warning, R.LOG.info = _probeW, _probeI
        try:
            _m3.note_connect_failure("probe", 1, 1.0)   # forces the DOWN transition
            _m3.note_success()                          # ...and the recovery
        finally:
            R.LOG.warning, R.LOG.info = _oW, _oI
        check("DOWN/HEALTHY transitions log OUTSIDE the backend lock -- a blocked log sink can "
              "no longer freeze the box's whole begin/end/pick path (L2-3/M3)",
              _m3res.get("down") is True and _m3res.get("heal") is True, str(_m3res))

        # L5 (L2-3): the 4096 cap must ACCOUNT for its evictions -- an
        # un-counted one is exactly the silent ledger hole the closed identity
        # exists to make impossible.
        with _cp.lock:
            _cp._overflow_pending.clear()
            for _i in range(4096):
                _cp._overflow_pending[_i] = ("meta:fill/lane:fill", "h", "a")
            _ev0 = _cp.metrics["overflow_evictions"]
            _cp._stash_pending(9999, ("meta:x/lane:x", "ca9", "cl"))
            _ev_ok = (_cp.metrics["overflow_evictions"] == _ev0 + 1
                      and 9999 in _cp._overflow_pending and 0 not in _cp._overflow_pending
                      and len(_cp._overflow_pending) == 4096)
            _cp._overflow_pending.clear()
        check("overflow-cap evictions get their own counter (the identity can self-verify; L2-3/L5)",
              _ev_ok, "evictions=%s" % _cp.metrics["overflow_evictions"])

        # L2 (L2-3): str(None) == "None" would become a usable key, and a
        # "control": null an illusory gate whose secret is the word "None".
        _nullkeys = os.path.join(os.getcwd(), "smoke-nullkeys.json")
        with open(_nullkeys, "w", encoding="utf-8") as _nk:
            json.dump({"local": None, "control": None}, _nk)
        try:
            R._read_keys_file(_nullkeys)
            _null_refused = False
        except SystemExit as _e2:
            _null_refused = "not a string" in str(_e2)
        check("a non-string keys-file value (null/true/...) is refused -- no gate whose secret "
              "is the word 'None' (L2-3/L2)", _null_refused)

        # L3+L4 (L2-3): --set-key must rewrite atomically (no O_TRUNC corpse)
        # and must not silently mutate the sibling entries it did not touch.
        _kdir2 = tempfile.mkdtemp(prefix="strata-keys2-")
        _kpath2 = os.path.join(_kdir2, "router.keys.json")
        with open(_kpath2, "w", encoding="utf-8") as _k2:
            json.dump({"local": "old-ka", "remote": "  padded-peer  "}, _k2)
        _ogp = R.getpass.getpass
        try:
            R.getpass.getpass = lambda prompt="": "new-ka"
            _rc2 = R.set_key({"backends": [{"id": "local", "url": "http://127.0.0.1:1"},
                                           {"id": "remote", "url": "http://127.0.0.1:1"}]},
                             "local", None, _kpath2)
        finally:
            R.getpass.getpass = _ogp
        _back2 = R._read_keys_file(_kpath2)          # decrypted view (v1.2.14)
        _raw2 = open(_kpath2, "rb").read()
        _sealed2 = (not R._dpapi_enabled()) or (b"new-ka" not in _raw2 and b"padded-peer" not in _raw2)
        check("--set-key rewrites atomically and leaves untouched siblings byte-faithful "
              "(no silent strip, no stale .new; L2-3/L3+L4); on Windows no key bytes survive in the raw file",
              _rc2 == 0 and _back2.get("local") == "new-ka"
              and _back2.get("remote") == "  padded-peer  "
              # the .lock sibling stays by design (deleting it would break a
              # waiting writer -- R4-B/F3); what must NOT survive is a .new temp
              and sorted(n for n in os.listdir(_kdir2) if not n.endswith(".lock")) == ["router.keys.json"]
              and _sealed2,
              "rc=%s entries=%s sealed=%s dir=%s" % (_rc2, sorted(_back2), _sealed2, sorted(os.listdir(_kdir2))))

        print("")
        print("5f) 2x2 stress guards -- protocol edges (P1) + scope/lane integrity & metric honesty (P2), v1.2.12")

        # F2: absolute-form request-target used to ride into the box's request
        # line verbatim. Origin-form only, refused by name.
        _ab = _raw(ROUTER_PORT, b"GET http://127.0.0.1:%d/v1/models HTTP/1.1\r\n"
                   b"Host: 127.0.0.1:%d\r\n\r\n" % (ROUTER_PORT, ROUTER_PORT))
        check("absolute-form request target gets a named 400 (never relayed into the box; stress P1/F2)",
              b"400" in _ab and b"origin-form" in _ab, repr(_ab[:90]))

        # F3: a >1 MB body on a refused route used to lose the refusal to a
        # Windows RST -- the caller learned nothing. The drain now finishes
        # politely, so the 403 SURVIVES a 2 MB sender.
        _s3 = socket.create_connection(("127.0.0.1", ROUTER_PORT), 5)
        _s3.settimeout(10.0)
        try:
            _s3.sendall(b"POST /v1/messages HTTP/1.1\r\nHost: evil.test\r\n"
                        b"content-length: 2097152\r\ncontent-type: application/json\r\n\r\n"
                        + b"x" * (2 << 20))
            _s3.shutdown(socket.SHUT_WR)      # a finished sender DESERVES the refusal
            _d3 = b""
            try:
                while True:
                    _g = _s3.recv(4096)
                    if not _g:
                        break
                    _d3 += _g
            except OSError:
                pass
        finally:
            _s3.close()
        check("the rebinding 403 REACHES a 2 MB sender (timed graceful drain; stress P1/F3)",
              b"403" in _d3 and b"rebinding" in _d3, repr(_d3[:90]))

        # F4: the chunked reader no longer terminates early, forgives the CRLF,
        # or runs an unbounded trailer loop.
        _c4a = _raw(ROUTER_PORT, _pre + b"\r\n5\r\nhello\r\n0\r\n\r\n")
        check("empty line at chunk-size position = named 400, never a silent truncated body (stress P1/F4)",
              b"400" in _c4a and b"before the final chunk" in _c4a, repr(_c4a[:90]))
        _c4b = _raw(ROUTER_PORT, _pre + b"5\r\nhelloXY0\r\n0\r\n\r\n")
        check("chunk data not followed by CRLF = named 400 (strict terminator; stress P1/F4)",
              b"400" in _c4b and b"not terminated by CRLF" in _c4b, repr(_c4b[:90]))
        _c4c = _raw(ROUTER_PORT, _pre + b"0\r\n" + b"X-T: 1\r\n" * 65 + b"\r\n")
        check("trailer flood past 64 lines gets a named 400 (bounded read; stress P1/F4)",
              b"400" in _c4c and b"trailer" in _c4c, repr(_c4c[:90]))
        _c4d = b""
        _sh = socket.create_connection(("127.0.0.1", ROUTER_PORT), 5)
        _sh.settimeout(6.0)
        try:
            _sh.sendall(b"HEAD /v1/models HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                        b"transfer-encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n" % ROUTER_PORT)
            try:
                while b"\r\n\r\n" not in _c4d and len(_c4d) < 8192:
                    _g = _sh.recv(4096)
                    if not _g:
                        break
                    _c4d += _g
            except OSError:
                pass
            _after = b""
            try:      # a pipelined FOLLOW-UP must meet a dead socket: the chunked
                      # leftovers died with the connection, never a second request
                _sh.sendall(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n" % ROUTER_PORT)
                _after = _sh.recv(4096) or b""
            except OSError:
                _after = b""
        finally:
            _sh.close()
        _st, _h, _b, _w = call(ROUTER_PORT, "/v1/messages", conv("head-chunk-live"))
        check("chunked do_HEAD CLOSES the socket (a pipelined follow-up meets nothing) instead of "
              "letting the leftovers become a second request -- router stays healthy (stress P1/F4)",
              b"HTTP/1.1" in _c4d and not _after and _st == 200,
              "head=%s after=%r live=%s" % (repr(_c4d[:60]), _after[:60], _st))

        # F6: the IPv6 Host literal was chopped by rsplit(":",1) -- [::1] 403'd.
        _h6a = _raw(ROUTER_PORT, b"GET /healthz HTTP/1.1\r\nHost: [::1]\r\n\r\n")
        _h6b = _raw(ROUTER_PORT, b"GET /healthz HTTP/1.1\r\nHost: [::1]:%d\r\n\r\n" % ROUTER_PORT)
        check("Host: [::1] and [::1]:port both parse and pass the loopback guard (stress P1/F6)",
              b"200" in _h6a and b"200" in _h6b, repr(_h6a[:40]) + repr(_h6b[:40]))

        # F9: HTTP/1.0 has no chunked coding -- the framing MUST adapt.
        _r10 = _raw(ROUTER_PORT, b"GET /v1/models HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
        _body10 = _r10.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in _r10 else b""
        check("HTTP/1.0 caller gets close-delimited framing, not chunked: no TE header, no "
              "chunk framing in the body, no 0-chunk (stress P1/F9)",
              b"200" in _r10 and b"transfer-encoding" not in _r10.lower()
              and _body10.startswith(b"{") and b"0\r\n\r\n" not in _r10, repr(_r10[:90]))
        _st, _h, _b, _w = call(ROUTER_PORT, "/v1/messages", conv("http10-live"))
        check("the main router answers 1.1 callers normally after the HTTP/1.0 probe", _st == 200, "status=%s" % _st)

        # F1: a LYING box answers with raw framing -- bare-CR split headers and
        # an access-control-allow-origin. http.client rebuilds the split pair
        # clean (trust model), but the CORS relay is the one shape a browser
        # could read through -- stripped by name.
        _lie = FakeStrata(LIE_FAKE, "liebox")
        _lie.lie = True
        _lie.start()
        _proc_lie = subprocess.Popen(
            [sys.executable, ROUTER,
             "--backend", '{"id":"lie","url":"http://127.0.0.1:%d"}' % LIE_FAKE,
             "--listen", "127.0.0.1", "--port", str(LIE_ROUTER), "--log-level", "WARNING"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_for(lambda: get(LIE_ROUTER, "/healthz")[0] == 200)
            _lc = http.client.HTTPConnection("127.0.0.1", LIE_ROUTER, timeout=10)
            _lc.request("GET", "/v1/lie")
            _lr = _lc.getresponse()
            _ls, _lao, _lbody = _lr.status, _lr.getheader("access-control-allow-origin"), _lr.read()
            _lc.close()
            check("access-control-* from a lying box NEVER rides the passthrough (browser-read "
                  "channel closed); status+body relay intact (stress P1/F1)",
                  _ls == 200 and _lao is None and _lbody == b"{}",
                  "status=%s ao=%r body=%r" % (_ls, _lao, _lbody[:40]))
        finally:
            _proc_lie.kill()
            try:
                _proc_lie.wait(timeout=5)
            except Exception:
                pass
            _lie.kill()

        # F8: the keys file refuses non-string values since v1.2.11 -- the
        # INLINE config door gets the same doctrine.
        _t8 = dict(R.DEFAULTS)
        _t8["backends"] = [{"id": "t", "url": "http://127.0.0.1:9", "backend_api_key": True}]
        _t8["backend_api_key"] = 12345
        _t8["control_token"] = True
        _t8["rewrite_model"] = {"in": {"bad": "shape"}, "ok": "fine"}
        _p8 = R.validate_cfg(_t8, R.make_pool(_t8), strict=False)
        _k8 = " ".join(k for k, _w in _p8)
        check("inline typed junk (true/123 as key/token, dict as rewrite value) refuses boot -- "
              "keys-file doctrine at the inline door (stress P1/F8)",
              "t.backend_api_key" in _k8 and _k8.count("backend_api_key") >= 2
              and "control_token" in _k8 and "rewrite_model" in _k8, _k8[:200])

        # P2(a/b): the scope must survive type flattening, anon must see everything.
        def _ak(body):
            return R.affinity_key_of("/v1/messages", body, {})
        _msgs = [{"role": "user", "content": "identical first turn"}]
        _u1 = json.dumps({"metadata": {"user_id": 1}, "messages": _msgs}).encode()
        _u2 = json.dumps({"metadata": {"user_id": 2}, "messages": _msgs}).encode()
        _us = json.dumps({"metadata": {"user_id": "1"}, "messages": _msgs}).encode()
        check("non-string metadata.user_id still SCOPES: sessions 1, 2 and \"1\" with an identical "
              "first turn get three distinct lanes (stress P2a)",
              len({_ak(_u1), _ak(_u2), _ak(_us)}) == 3 and all(_ak(_u1).startswith("meta:") for _ in [0]),
              "%s %s %s" % (_ak(_u1)[:14], _ak(_u2)[:14], _ak(_us)[:14]))
        _c1 = json.dumps({"prompt_cache_key": 12345, "messages": _msgs}).encode()
        _c2 = json.dumps({"prompt_cache_key": "12345", "messages": _msgs}).encode()
        check("prompt_cache_key 12345 and \"12345\" are no longer the same session "
              "(type aliasing dead; stress P2a)", _ak(_c1) != _ak(_c2), "%s == %s?" % (_ak(_c1)[:14], _ak(_c2)[:14]))
        _pfx = b"NOTJSON" + b"p" * 70000
        _a1, _a2 = _pfx + b"-one", _pfx + b"-two"
        check("anon lanes hash the FULL body: two malformed bodies past 64 KB with an identical "
              "prefix part ways (stress P2b)", _ak(_a1) != _ak(_a2) and _ak(_a1).startswith("anon:"),
              "%s %s" % (_ak(_a1)[:16], _ak(_a2)[:16]))

        # P2(C4): the last-resort counter is honest in BOTH directions.
        _lcfg = dict(R.DEFAULTS)
        _lcfg["backends"] = [{"id": "t", "url": "http://127.0.0.1:9", "require_idle": True}]
        _lcfg["status_interval"] = 3600
        _lp = R.make_pool(_lcfg)
        _lb = _lp.backends[0]           # gate CLOSED (never reported): unknown != idle
        _bg0, _nc = _lb.begin, [0]

        def _race_begin():
            _nc[0] += 1                 # first reservation loses the race (trial),
            return False if _nc[0] == 1 else _bg0()   # the fallback one wins

        _lb.begin = _race_begin
        _m0 = {k: _lp.metrics[k] for k in ("new_placements", "last_resort", "gate_bypass_borrow")}
        _lbe, _lreason, _lres, _ltok = _lp.pick("meta:r/lane:race")
        check("a reservation race at a LIVE box books as placed + borrow, never as last_resort "
              "(metric honesty; stress P2/C4)",
              _lreason == "placed" and _lres
              and _lp.metrics["new_placements"] == _m0["new_placements"] + 1
              and _lp.metrics["last_resort"] == _m0["last_resort"]
              and _lp.metrics["gate_bypass_borrow"] == _m0["gate_bypass_borrow"] + 1,
              "reason=%s %s" % (_lreason, _lp.metrics["last_resort"]))
        _lp2 = R.make_pool(_lcfg)
        _lb2 = _lp2.backends[0]
        _lb2.state = R.DOWN
        _lb2.down_until = time.monotonic() + 60
        _lr0 = _lp2.metrics["last_resort"]
        _lbe2, _lreason2, _lres2, _ltok2 = _lp2.pick("meta:r/lane:down")
        check("all boxes in down-cooldown still forward (never reject) and book the HONEST "
              "last_resort (stress P2/C4)",
              _lreason2 == "last_resort" and not _lres2
              and _lp2.metrics["last_resort"] == _lr0 + 1,
              "reason=%s res=%s" % (_lreason2, _lres2))

        print("")
        print("5g) stress-Q guards (v1.2.13) -- status-line smuggling, honest error taxonomy, counters")

        # Q2A-1 / Q2A-7 / Q2-F1 / Q2A-3 all need the lying box: one rig.
        _qlie = FakeStrata(LIE_FAKE, "liebox")
        _qlie.lie = True
        _qlie.start()
        _qproc = subprocess.Popen(
            [sys.executable, ROUTER,
             "--backend", '{"id":"lie","url":"http://127.0.0.1:%d"}' % LIE_FAKE,
             "--listen", "127.0.0.1", "--port", str(LIE_ROUTER), "--log-level", "WARNING"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_for(lambda: get(LIE_ROUTER, "/healthz")[0] == 200)

            # Q2A-1: CR inside the reason phrase rides the WIRE STATUS LINE
            # verbatim (send_response does not escape it), and a lone CR ends
            # the line for WHATWG-fetch parsers -- a forged header above every
            # header-side filter. The sanitizer must relay the standard phrase.
            _ql = _raw(LIE_ROUTER, b"GET /v1/lieline HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                       b"Connection: close\r\n\r\n" % LIE_ROUTER, read=6.0)
            _qfirst = _ql.split(b"\r\n", 1)[0]      # an INTERNAL CR is the smuggling
            check("CR-injected reason phrase NEVER reaches the caller's status line: the forged "
                  "header dies, standard phrase + real status + body survive (stress Q1/Q2A-1)",
                  _ql.startswith(b"HTTP/1.1 200 OK") and b"\r" not in _qfirst
                  and b"access" not in _ql.lower()
                  and b"2\r\n{}" in _ql and _ql.endswith(b"0\r\n\r\n"),
                  "first=%r total=%s" % (_qfirst[:80], len(_ql)))

            # Q2A-7: a box that ANSWERS with an over-long header line raises
            # LineTooLong in the router's own parser. That is NOT the "did not
            # start answering, may still complete" timeout story -- nothing is
            # in flight. Honest 502, box keeps its health (it did answer).
            _qs, _qh, _qb, _qw = call(LIE_ROUTER, "/v1/big",
                                      {"model": "test-model", "messages": [{"role": "user", "content": "q2a7"}]})
            _qafter = stats(LIE_ROUTER)
            check("unparseable box response answers as backend_protocol_error, never the 'may still "
                  "complete' timeout lie; a box that answered keeps its health (stress Q1/Q2A-7)",
                  _qs == 502 and "backend_protocol_error" in _qb
                  and _qafter["backends"][0]["state"] == "healthy",
                  "status=%s body=%r" % (_qs, _qb[:110]))

            # Q2-F1: the window between the box's first byte and headers_out
            # used to book EVERY caller-side write failure as "no first byte
            # after send" (stream error + ghost debt + timeout 502) -- against
            # a box that had ANSWERED. 25 RST-during-relay probes; the storm
            # must move NOT ONE stream_error (the old code's own probes landed
            # in that branch; the new code can only land in the two abort
            # branches, neither of which charges the box).
            # The probe rides "slow-stream" and waits for the first RELAYED
            # byte before RST-ing (open-source fix batch): firing the RST
            # right after sendall left "mid-relay" to the race, and a piped
            # stdout (run_all_tests captures) shifts that race -- the storm
            # then completed relays instead of aborting them and booked zero
            # aborts. First byte in hand = the box answered AND the relay is
            # live; the router's next write to the dead socket then fails by
            # construction, in console AND pipe modes alike.
            _qb0 = stats(LIE_ROUTER)["backends"][0]["stats"]
            for _qi in range(25):
                try:
                    _qc = socket.create_connection(("127.0.0.1", LIE_ROUTER), 5)
                    _qc.settimeout(10)
                    _qjb = json.dumps({"model": "slow-stream",
                                       "messages": [{"role": "user", "content": "q2f1-%d" % _qi}]}).encode()
                    _qc.sendall(b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                                b"content-type: application/json\r\ncontent-length: %d\r\n\r\n"
                                % (LIE_ROUTER, len(_qjb)) + _qjb)
                    _qc.recv(1)          # blocks till the relay is verifiably live
                    _qc.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    _qc.close()          # RST while the answer is mid-relay
                except OSError:
                    pass
            time.sleep(1.2)              # let every handler thread reach its except
            _qb1 = stats(LIE_ROUTER)["backends"][0]["stats"]
            check("caller RST during relay of an ALREADY-ANSWERED request books as an abort, never "
                  "as a backend stall: zero stream_errors across a 25-shot RST storm (stress Q2/F1)",
                  _qb1["stream_errors"] == _qb0["stream_errors"]
                  and _qb1["aborted_by_client"] > _qb0["aborted_by_client"],
                  "stream %s->%s aborted %s->%s" % (_qb0["stream_errors"], _qb1["stream_errors"],
                                                    _qb0["aborted_by_client"], _qb1["aborted_by_client"]))

            # Q2A-3: OPTIONS must answer 405 on EVERY path (the README always
            # said so) -- it used to alias into do_POST, so a preflight-shaped
            # probe either EXECUTED a real inference or left a chunked body
            # unread on the socket.
            _qr0 = stats(LIE_ROUTER)["router"]["requests"]
            _qo1 = _raw(LIE_ROUTER, b"OPTIONS /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                        b"Connection: close\r\n\r\n" % LIE_ROUTER)
            _qo2 = _raw(LIE_ROUTER, b"OPTIONS /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                        b"transfer-encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n" % LIE_ROUTER, read=8.0)
            _qr1 = stats(LIE_ROUTER)["router"]["requests"]
            check("OPTIONS answers a named 405 on EVERY path (no silent do_POST proxy), even with a "
                  "chunked body -- eaten politely, requests stays flat (stress Q1/Q2A-3)",
                  b"405" in _qo1 and b"405" in _qo2 and b"OPTIONS" in _qo2 and _qr1 == _qr0,
                  "o1=%r o2=%r requests %s->%s" % (_qo1[:30], _qo2[:30], _qr0, _qr1))

            # Q2A-2 + Q2-F6 (in-process): the control gate's two wiring holes.
            _t9 = dict(R.DEFAULTS)
            _t9["backends"] = [{"id": "t", "url": "http://127.0.0.1:9"}]
            _t9["control_token"] = "NEVER\r\nX-Injected: 1"      # ASCII, but carries CR/LF
            _p9 = [k for k, _w in R.validate_cfg(_t9, R.make_pool(_t9), strict=False)]
            check("a control_token carrying control bytes (ASCII CR/LF sneaks past isascii) refuses "
                  "boot -- its gate could never open for its owner (stress Q1/Q2A-2)",
                  "control_token" in " ".join(_p9), " ".join(_p9)[:160])

            class _GateA:
                cfg = {"control_token": "inline-only"}           # inline set, apply_keys skipped
                headers = {}
            class _GateB:
                cfg = {"control_token": "inline-only"}
                headers = {"x-strata-control": "inline-only"}
            class _GateC:
                cfg = {"_control_token": ""}                     # the normal no-token boot
                headers = {}
            check("an embedded boot that skipped apply_keys still HONORS its inline control_token "
                  "(fails closed without the header, opens with it; the real no-token boot stays "
                  "open -- stress Q2/F6)",
                  not R.Handler._control_ok(_GateA()) and R.Handler._control_ok(_GateB())
                  and R.Handler._control_ok(_GateC()),
                  "A=%s B=%s C=%s" % (R.Handler._control_ok(_GateA()),
                                      R.Handler._control_ok(_GateB()),
                                      R.Handler._control_ok(_GateC())))
        finally:
            _qproc.kill()
            try:
                _qproc.wait(timeout=5)
            except Exception:
                pass
            _qlie.kill()

        # Q2A-4 = Q2/F5: the rebinding guard must RECOGNIZE IPv6 literals in
        # Origin/Referer -- it used to parse "[::1]" down to "[" and 403 its
        # own owner (fail-closed, but closed on the wrong side).
        _g1 = _raw(ROUTER_PORT, b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                   b"Origin: http://[::1]:9999\r\nConnection: close\r\n\r\n" % ROUTER_PORT)
        _g2 = _raw(ROUTER_PORT, b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                   b"Origin: http://[::2]:9999\r\nConnection: close\r\n\r\n" % ROUTER_PORT)
        check("Origin: http://[::1] is admitted as the local caller it is, while http://[::2] "
              "still gets the named 403 (stress Q1/Q2A-4 = Q2/F5)",
              _g1.startswith(b"HTTP/1.1 200") and b"403" in _g2 and b"cross-origin" in _g2,
              "g1=%r g2=%r" % (_g1[:34], _g2[:34]))

        # Q2A-5: a door-refusal against a CHUNKED body (TE outranks any
        # content-length -- nothing to count down) must still reach its
        # sender: eat the body under the quiet deadline, THEN answer+close.
        _qcs = socket.create_connection(("127.0.0.1", ROUTER_PORT), 5)
        _qcs.settimeout(8.0)
        try:
            _qhead = (b"POST http://evil.test/v1/messages HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                      b"transfer-encoding: chunked\r\n\r\n" % ROUTER_PORT)
            _qcs.sendall(_qhead + (b"1000\r\n" + b"z" * 4096 + b"\r\n") * 50 + b"0\r\n\r\n")
            _qcs.shutdown(socket.SHUT_WR)          # honest FIN: the drain ends at EOF
            _qcd = b""
            try:
                while len(_qcd) < 65536:
                    _qcg = _qcs.recv(4096)
                    if not _qcg:
                        break
                    _qcd += _qcg
            except OSError:
                pass
        finally:
            _qcs.close()
        check("absolute-form + chunked: the 400 reaches the sender over a live socket instead of "
              "being RST-flushed away (stress Q1/Q2A-5)",
              _qcd.startswith(b"HTTP/1.1 400") and b"origin-form" in _qcd,
              "%r" % _qcd[:60])

        # Q2/F4: junk header NAMES (non-token) used to ride the request path
        # into the box verbatim -- betting the box's parser on shapes ours
        # rejects. They must be dropped on the way out; good headers unaffected.
        _hn0 = (len(a.seen_hdr_names), len(b.seen_hdr_names))
        _qhs = socket.create_connection(("127.0.0.1", ROUTER_PORT), 5)
        _qhs.settimeout(8.0)
        try:
            _qhb = json.dumps({"model": "test-model",
                               "messages": [{"role": "user", "content": "q2f4-name"}]}).encode()
            _qhs.sendall(b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                         b"content-type: application/json\r\n"
                         b"x(bad: smuggled\r\nx-good-marker: keep\r\n"
                         b"content-length: %d\r\nConnection: close\r\n\r\n" % (ROUTER_PORT, len(_qhb)) + _qhb)
            _qhd = b""
            try:
                while len(_qhd) < 65536:
                    _qhg = _qhs.recv(4096)
                    if not _qhg:
                        break
                    _qhd += _qhg
            except OSError:
                pass
        finally:
            _qhs.close()
        _qnames = [n for _lst in (a.seen_hdr_names[_hn0[0]:], b.seen_hdr_names[_hn0[1]:])
                   for _seen in _lst for n in _seen]
        check("a junk header NAME never rides the request path into the box (token-only names); "
              "legitimate headers still forward (stress Q2/F4)",
              _qhd.startswith(b"HTTP/1.1 200") and "x-good-marker" in _qnames
              and not any("(" in n or " " in n or ":" in n for n in _qnames),
              "new names=%r" % (_qnames[:8],))

        # Q2/F3: the identity's LAST term must be observable -- a pin takeover
        # drops a lane's pending re-homes; those cancellations are counted now
        # (requests == placements + fizzles + evictions + operator_cancelled).
        _ocfg = dict(R.DEFAULTS)
        _ocfg["backends"] = [{"id": "a", "url": "http://127.0.0.1:9"},
                             {"id": "b", "url": "http://127.0.0.1:9"}]
        _ocfg["status_interval"] = 3600
        _op = R.make_pool(_ocfg)
        with _op.lock:
            _op._stash_pending("t1", ("laneQ", "a", "b"))
            _op._stash_pending("t2", ("laneQ", "a", "b"))
            _op._stash_pending("t3", ("laneR", "a", "b"))
        _op._overflow_drop_key("laneQ")
        check("operator-cancelled overflow re-homes are COUNTED (identity closeable from /stats "
              "alone after an operator touches the lane; stress Q2/F3)",
              _op.metrics["operator_cancelled"] == 2 and len(_op._overflow_pending) == 1
              and "operator_cancelled" in _op.status(),
              "cancelled=%s pending=%s" % (_op.metrics["operator_cancelled"], len(_op._overflow_pending)))

        # Q2/F2: with every tier refusing, the last-resort forward used to pick
        # its box by load_score's random tie-break and try begin() ONCE -- a
        # coin flip could book last_resort(reserved=False) while another box
        # had its half-open trial free for exactly this forward. The walk tries
        # each candidate in load order, so the trial actually gets taken.
        _owcfg = dict(R.DEFAULTS)
        _owcfg["backends"] = [{"id": "ob1", "url": "http://127.0.0.1:9", "require_idle": True},
                              {"id": "ob2", "url": "http://127.0.0.1:9", "require_idle": True}]
        _owcfg["status_interval"] = 3600          # never reported -> gate closed (unknown != idle)
        _owp = R.make_pool(_owcfg)
        _ob1, _ob2 = _owp.by_id["ob1"], _owp.by_id["ob2"]
        _ow_ok = True
        for _wi in range(6):
            _ob1.state = R.DOWN
            _ob1.down_until = time.monotonic() + 60      # mid-cooldown: no trial possible
            _ob1.trial_open = False
            _ob2.state = R.DOWN
            _ob2.down_until = time.monotonic() - 1       # cooldown over: trial IS possible
            _ob2.trial_open = False
            _obe, _oreason, _ores, _ = _owp.pick("meta:q/f2:lane")
            # begin() OPENS the half-open trial -- flipping the box DOWN ->
            # SUSPECT -- so the C4 branch may honestly book the forward as
            # "placed"; what Q2/F2 demanded is that the reserved forward LANDS
            # on the trial-free candidate EVERY round, never on a coin flip.
            if not (_oreason in ("placed", "last_resort") and _ores and _obe.id == "ob2"):
                _ow_ok = False
                break
            _ob2.trial_open = False                      # release the trial for the next round
        check("last-resort takes the candidate whose half-open trial is actually FREE (deterministic "
              "walk in load order, never the reserved-False coin flip; stress Q2/F2)", _ow_ok,
              "last try: reason=%s reserved=%s box=%s" % (_oreason, _ores, _obe.id))

        print("")
        print("6) per-backend keys -- each box authenticates with its own key")
        a.require_key, b.require_key = "smoke-ka-9d41", "smoke-kb-9d41"
        _k3log = open("keyrelay_router.err", "wb")   # DV-R24/L1b: this rig's WARNING line "no first byte after X s (stays healthy, not retried)" is the death witness -- DEVNULL ate it and a post-mortem could only reconstruct the death sentence from a 60-char truncated check detail (the lesson of this file's own flake)
        proc3 = subprocess.Popen(
            [sys.executable, ROUTER,
             "--backend", '{"id":"L","url":"http://127.0.0.1:%d","backend_api_key":"smoke-ka-9d41"}' % A_PORT,
             "--backend", '{"id":"R","url":"http://127.0.0.1:%d","backend_api_key":"smoke-kb-9d41"}' % B_PORT,
             "--listen", "127.0.0.1", "--port", str(ROUTER3_PORT),
             "--status-interval", "0.2", "--log-level", "WARNING"],
            stdout=subprocess.DEVNULL, stderr=_k3log,
        )
        try:
            check("per-key router starts", wait_for(lambda: get(ROUTER3_PORT, "/healthz")[0] == 200, 20))

            def kstats():
                return {x["id"]: x for x in stats(ROUTER3_PORT)["backends"]}

            check("status polls authenticate with each box's own key",
                  wait_for(lambda: all(kstats()[i]["status_ok"] and (kstats()[i]["reported"] or {}).get("serving") is not None
                                       for i in ("L", "R")), 10))
            check("stats prove a key is configured per box, never expose the key",
                  all(kstats()[i]["has_api_key"] is True for i in ("L", "R")))
            _raws = get(ROUTER3_PORT, "/__router/stats")[1]
            check("the raw stats body contains NEITHER box key anywhere (T1)",
                  "smoke-ka-9d41" not in _raws and "smoke-kb-9d41" not in _raws, _raws[:80])
            st, h, _bb, _w = call(ROUTER3_PORT, "/v1/messages", conv("key-pin-L"),
                                  extra={"x-api-key": None, "x-strata-pin": "L"})
            check("client without a key -> router injects the LOCAL box's key",
                  st == 200 and h.get("x-strata-backend") == "L", "status=%s box=%s" % (st, h.get("x-strata-backend")))
            st, h, _bb, _w = call(ROUTER3_PORT, "/v1/messages", conv("key-pin-R"),
                                  extra={"x-api-key": None, "x-strata-pin": "R"})
            check("the borrowed box accepted a DIFFERENT key of its own",
                  st == 200 and h.get("x-strata-backend") == "R", "status=%s box=%s" % (st, h.get("x-strata-backend")))
            _s14 = stats(ROUTER3_PORT)
            _bL14 = next(b for b in _s14["backends"] if b["id"] == "L")
            check("v1.2.14: /stats carries started_at/uptime_s/status_interval facts and they are sane",
                  isinstance(_s14.get("started_at"), int) and 0 < _s14["started_at"] <= int(time.time()) + 2
                  and _s14.get("uptime_s", -1) >= 0
                  and isinstance(_s14.get("status_interval"), (int, float))
                  and 0 < _s14["status_interval"] <= 3600,
                  str({k: _s14.get(k) for k in ("started_at", "uptime_s", "status_interval")}))
            check("v1.2.14: finished requests feed the box's bytes_out counter and the rolling ttfb window",
                  _bL14["stats"].get("bytes_out", 0) > 0 and _bL14.get("recent_ttfb_n", 0) >= 1
                  and _bL14.get("recent_ttfb_avg_s") is not None,
                  "bytes=%s n=%s avg=%s" % (_bL14["stats"].get("bytes_out"),
                                            _bL14.get("recent_ttfb_n"), _bL14.get("recent_ttfb_avg_s")))
            st, h, _bb, _w = call(ROUTER3_PORT, "/v1/messages", conv("key-client-wins"),
                                  extra={"x-api-key": "wrong-on-purpose", "x-strata-pin": "R"})
            check("a caller's stale shim key is REPLACED by the configured box key (S2: shim bearer must not 401 the boxes)",
                  st == 200 and h.get("x-strata-backend") == "R",
                  "status=%s box=%s %s" % (st, h.get("x-strata-backend"), _bb[:60]))
            b.require_key = "smoke-kb-rotated-9d41"   # peer rotated their key; our borrower copy went stale

            def _keypin(cx, api):
                # The fake box occasionally accepts then dies pre-first-byte
                # under these back-to-back pairs (~1% reproduced in a focused
                # 300-iteration loop, C9); the router's answer to that is
                # PINNED elsewhere (502, no retry on a POST, box stays
                # healthy). So the harness may re-ask a box that was NEVER
                # answered -- but ONLY that exact failure; any other 502
                # still fails. DV-R19 split the old ONE timeout sentence into
                # honest per-death sentences, and this gate must match the
                # TWO never-answered ones: the slow-clock "accepted the
                # request but did not start answering" AND the fast
                # "accepted the request, then closed the connection before
                # any final answer" -- the death this box actually performs.
                # Matching only the first orphaned this gate at the split
                # (DV-R24's L1 face: one fast death = one FAIL, measured
                # burned=1; widened: one-shot recovers at burned=2, six
                # straight deaths still book red). A box that got as far as
                # an INFORMATIONAL status has answered -- the two 1xx
                # sentences match neither string BY DOCTRINE (an absorbed
                # 1xx is an answer of a kind; re-asking risks the duplicate
                # turn the 502 itself warns about), so their exclusion is
                # law, not a second orphan.
                for _try in range(6):
                    _st, _h, _bb, _w = call(ROUTER3_PORT, "/v1/messages", conv(cx),
                                            extra={"x-api-key": api, "x-strata-pin": "R"})
                    if _st != 502 or ("accepted the request but" not in _bb
                                      and "then closed the connection before any final answer" not in _bb):
                        return _st, _bb
                    time.sleep(0.15)
                return _st, _bb
            st, _bb = _keypin("key-stale", None)
            st2, _bb2 = _keypin("key-nooverride", "smoke-kb-rotated-9d41")
            check("the caller CANNOT override the configured key -- even the RIGHT one sent by the client still 401s (the router's copy rules)",
                  st2 == 401, "status=%s" % st2)
            bx = kstats()
            check("stale borrower key: injected AS-IS, 401 relayed, box stays in the pool (rule 4)",
                  st == 401 and "wrong API key" in _bb and bx["R"]["state"] == "healthy",
                  "status=%s state=%s body=%s" % (st, bx["R"]["state"], _bb[:60]))
        finally:
            a.require_key = b.require_key = None
            check("stats expose gate_bypass_borrow -- the fail-open borrow is countable (B8)",
                  "gate_bypass_borrow" in stats(ROUTER_PORT)["router"])
            st, _h, _bb, _w = call(ROUTER_PORT, "/v1/messages", conv("key-passthru"),
                                   extra={"x-api-key": "caller-passthru-7f3"})
            check("backend WITHOUT a configured key still receives the caller's auth verbatim",
                  st == 200 and ("caller-passthru-7f3" in a.seen_auths or "caller-passthru-7f3" in b.seen_auths),
                  "status=%s" % st)
            _term(proc3)
            try:
                proc3.wait(timeout=5)
            except Exception:
                proc3.kill()
            _k3log.close()

        print("")
        print("7) L2-review regressions -- refutation-tested defects must stay dead")

        # startup validation: typo'd / mistyped / placeholder knobs refuse to serve
        badcfg = dict(R.DEFAULTS)
        badcfg["max_body_mb"] = "big"
        badcfg["backends"] = [
            {"id": "x", "url": "http://127.0.0.1:1", "priority": "high", "require_idle": "false"},
            {"id": "y", "url": "http://127.0.0.1:2", "backend_api_key": "REPLACE-WITH-THIS-BOX-KEY"},
            {"id": "z", "url": "http://127.0.0.1:3", "backend_api_key": "密钥-cannot-be-a-header"},
        ]
        badpool = R.make_pool(badcfg)
        problems = R.validate_cfg(badcfg, badpool, strict=False)
        pkeys = " ".join(k for k, _w in problems)
        check("startup validation catches mistyped knobs, string booleans, placeholders and unsendable keys",
              "max_body_mb" in pkeys and "x.priority" in pkeys and "x.require_idle" in pkeys
              and "y.backend_api_key" in pkeys and "z.backend_api_key" in pkeys,
              "; ".join("%s: %s" % p for p in problems)[:220])
        try:
            R.validate_cfg(badcfg, badpool, strict=True)
            refused = False
        except SystemExit:
            refused = True
        check("a bad config refuses to serve instead of silently failing open", refused)

        # pre-v1.2.18 round-1 face M (P2 + narrow TPs): an empty listen "" booted
        # and bound EVERY interface (netstat-proven) while the rebinding guard
        # went on trusting Host: localhost -- a silent fail-open on a router that
        # injects keys; and a malformed-SHAPE inline key echoed its raw value
        # into every problems sink (both boot branches, sentinel-proven). Both
        # must die at the door: empty listen refused BY NAME, key values never
        # echoed -- only the type name is safe to print for key-shaped fields.
        _sent = "SENTINEL-KEY-SHAPE-9f13"
        _empty = dict(R.DEFAULTS)
        _empty["listen"] = ""
        _empty["backends"] = [{"id": "a", "url": "http://127.0.0.1:1", "priority": 0}]
        _eprob = " ".join("%s: %s" % pk for pk in R.validate_cfg(_empty, R.make_pool(_empty), strict=False))
        check("an empty listen is refused BY NAME (a bare '' would bind every interface "
              "behind a loopback-trusting guard)",
              "listen" in _eprob and "interface" in _eprob.lower(), _eprob[:160])
        try:
            R.validate_cfg(_empty, R.make_pool(_empty), strict=True)
            _refused_empty = False
        except SystemExit:
            _refused_empty = True
        check("an empty listen alone refuses to serve in strict boot (fail-open lock)", _refused_empty)
        _shape = dict(R.DEFAULTS)
        _shape["backends"] = [{"id": "a", "url": "http://127.0.0.1:1", "priority": 0,
                               "backend_api_key": [_sent]}]
        _shape["control_token"] = {"nested": _sent}
        _sj = " ".join("%s: %s" % pk for pk in R.validate_cfg(_shape, R.make_pool(_shape), strict=False))
        check("a malformed-shape inline backend_api_key/control_token is refused BY TYPE "
              "with the value never echoed",
              _sent not in _sj and _sj.count("must be a JSON string") >= 2, _sj[:200])

        # pre-1.2.18 round-2 (OS-O F-1 + adjudication reclass of F-3): a NON-STRING
        # listen died AFTER a lying "listening on http://None" INFO with a raw
        # gaierror traceback -- and int 0 collapses the rebinding guard's falsy
        # branch back to loopback-name trust while glibc parses "0" as INADDR_ANY:
        # the exact fail-open fix5 closed, re-opened on Linux via a JSON number.
        _tparts = []
        for _badln in (0, None, False):
            _t = dict(R.DEFAULTS)
            _t["listen"] = _badln
            _t["backends"] = [{"id": "a", "url": "http://127.0.0.1:1", "priority": 0}]
            _tparts += ["%s: %s" % pk for pk in R.validate_cfg(_t, R.make_pool(_t), strict=False)]
        _tprob = " ".join(_tparts)
        check("a non-string listen (0/null/false) is refused BY TYPE pre-bind -- no "
              "bind-time traceback, no lying 'listening' INFO (probe side)",
              _tprob.count("listen: must be a JSON string") >= 3, _tprob[:200])
        try:
            _t2 = dict(R.DEFAULTS)
            _t2["listen"] = 0
            _t2["backends"] = [{"id": "a", "url": "http://127.0.0.1:1", "priority": 0}]
            R.validate_cfg(_t2, R.make_pool(_t2), strict=True)
            _refused_t = False
        except SystemExit:
            _refused_t = True
        check("strict boot refuses a non-string listen too (guard-collapse fail-open lock)", _refused_t)

        # Open-source readiness L2 (OSB/P2-1): the stranger journey's FIRST
        # command is `--config router.json`, typed before step 0 ever created
        # that file. A raw FileNotFoundError wall must not be the project's
        # introduction -- boot names the file and points at the example.
        try:
            R.build_cfg(["--config", "no-such-router-box.json"])
            _cfgerr = ""
        except SystemExit as _exc_cfg:
            _cfgerr = str(_exc_cfg.code if _exc_cfg.code is not None else "")
        except FileNotFoundError as _exc_cfg:
            _cfgerr = "FileNotFoundError: %s" % _exc_cfg
        check("a missing --config dies with a named error and the example hint",
              "config file not found" in _cfgerr.lower()
              and "router.remote.example.json" in _cfgerr, _cfgerr[:200])

        # OS-C/C-5: the same door had wider frames -- a directory, an empty
        # file, or broken bytes died with a raw traceback (rc=1 but pre-bind,
        # so INFO-grade; still the first thing a stranger typos). Unreadable
        # must die BY NAME like the missing case: this check passes a
        # directory as --config and forbids any traceback in the death.
        try:
            R.build_cfg(["--config", os.path.dirname(os.path.abspath(__file__))])
            _cfgerr2 = ""
        except SystemExit as _exc_cfg:
            _cfgerr2 = str(_exc_cfg.code if _exc_cfg.code is not None else "")
        except OSError as _exc_cfg:
            _cfgerr2 = "OSError: %s" % _exc_cfg
        check("an unreadable --config (a directory here) dies with a named error, never a traceback",
              "config file not readable" in _cfgerr2.lower()
              and "traceback" not in _cfgerr2.lower(), _cfgerr2[:200])

        # Review L1-3/L2: a PRISTINE placeholder config (global placeholder,
        # no keys file) already refuses boot with the NAMED placeholder error
        # -- the shared-fallback warning then piled a false "wrong key for a
        # borrowed box" alarm on a config that holds no key at all.
        _vcfg = dict(R.DEFAULTS)
        _vcfg["backends"] = [{"id": "bx", "url": "http://127.0.0.1:8080", "require_idle": True}]
        _vcfg["backend_api_key"] = "REPLACE-WITH-THIS-BOX-KEY"
        _vsink = []

        class _VH(logging.Handler):
            def emit(self, record):
                _vsink.append(record.getMessage())

        _vh = _VH()
        R.LOG.addHandler(_vh)
        try:
            R.apply_keys(_vcfg, os.path.join(os.getcwd(), "smoke-vcfg.json"))
            _vprob = R.validate_cfg(_vcfg, R.make_pool(_vcfg), strict=False)
        finally:
            R.LOG.removeHandler(_vh)
        _vtxt = " | ".join(_vsink) + " || " + " | ".join("%s: %s" % pk for pk in _vprob)
        check("a placeholder config gets the named placeholder error WITHOUT a false shared-fallback-key warning",
              any("placeholder" in pk[1] for pk in _vprob) and not any("resolved from" in m for m in _vsink),
              _vtxt[:220])

        # DNS-rebinding guard: the router injects keys, so it must know its callers
        st, _h, _bb, _w = call(ROUTER_PORT, "/v1/messages", conv("guard-host"), extra={"Host": "attacker.example.com"})
        check("foreign Host refused (rebinding guard)", st == 403, "status=%s" % st)
        st, _h, _bb, _w = call(ROUTER_PORT, "/v1/messages", conv("guard-origin"), extra={"origin": "http://evil.example.com"})
        check("cross-origin browser caller refused", st == 403, "status=%s" % st)
        _conn = http.client.HTTPConnection("127.0.0.1", ROUTER_PORT, timeout=10)
        _conn.request("GET", "/healthz", headers={"referer": "http://evil.example.com/x"})
        st = _conn.getresponse().status
        _conn.close()
        check("admin routes guarded too (foreign Referer -> 403)", st == 403, "status=%s" % st)
        st, _h, _bb, _w = call(ROUTER_PORT, "/v1/messages", conv("guard-ok"))
        check("normal local caller unaffected by the guard", st == 200, "status=%s" % st)

        # control chars in the path die at the edge; they never become a fake outage
        bx0 = {x["id"]: x for x in stats(ROUTER_PORT)["backends"]}
        errs0 = sum(bx0[i]["stats"]["connect_errors"] for i in bx0)
        worst = b""
        for _i in range(3):
            _s = socket.create_connection(("127.0.0.1", ROUTER_PORT), timeout=5)
            _s.sendall(b"POST /a\x01b HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nContent-Length: 0\r\n\r\n" % ROUTER_PORT)
            worst = _s.recv(4096)
            _s.close()
        bx1 = {x["id"]: x for x in stats(ROUTER_PORT)["backends"]}
        errs1 = sum(bx1[i]["stats"]["connect_errors"] for i in bx1)
        check("control-char path -> 400 at the edge, never charged to a backend (rule 4 stays clean)",
              worst.startswith(b"HTTP/1.1 400")
              and errs1 == errs0
              and all(bx1[i]["state"] == "healthy" for i in bx1),
              "resp=%r errs %s->%s" % (worst[:16], errs0, errs1))

        # non-ASCII in the request line: http.client sends the line as ASCII,
        # so a high-bit byte must die at the edge, never mid-relay (A2)
        _s = socket.create_connection(("127.0.0.1", ROUTER_PORT), timeout=5)
        _s.sendall(b"GET /caf\xe9 HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n" % ROUTER_PORT)
        _resp = _s.recv(4096)
        _s.close()
        check("non-ASCII request path -> 400 at the edge (no handler death)",
              _resp.startswith(b"HTTP/1.1 400"), repr(_resp[:40]))

        # S1 regression: bytes must CROSS the relay while the stream is still
        # open. The fake sends a keep-alive comment then sits silent 0.5 s --
        # exactly what Strata does every 10 s for a parked stream. A relay
        # using read(n) buffers it to EOF; read1 delivers it now.
        _lbody = conv("live-stream")
        _lbody["model"] = "slow-stream"
        _lraw = json.dumps(_lbody).encode()
        _s = socket.create_connection(("127.0.0.1", ROUTER_PORT), timeout=10)
        _s.sendall(b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:%d\r\ncontent-type: application/json\r\n"
                   b"content-length: %d\r\n\r\n" % (ROUTER_PORT, len(_lraw)) + _lraw)
        _s.settimeout(5)
        _t0 = time.monotonic()
        _data = b""
        _early = False
        while time.monotonic() - _t0 < 3.0:
            try:
                _got = _s.recv(65536)
            except (socket.timeout, OSError):
                break
            if not _got:
                break
            _data += _got
            if b": keep-alive" in _data:
                _early = (time.monotonic() - _t0) < 0.45
                break
        _rest = b""
        while b"message_stop" not in _rest:
            try:
                _g2 = _s.recv(65536)
            except (socket.timeout, OSError):
                break
            if not _g2:
                break
            _rest += _g2
        _s.close()
        check("SSE relays LIVE: keep-alive crosses mid-stream (<0.45 s while the fake sits silent 0.5 s)",
              _early, "keep-alive at %.2fs" % (time.monotonic() - _t0))
        check("the same live stream still arrives whole (terminator intact)",
              b"message_stop" in (_data + _rest), repr((_data + _rest)[-60:]))

        # v1.2.4: a KILLED caller must release the box in ~1 s even while the
        # stream is silent. Writes to a dead localhost socket keep "succeeding"
        # (OS send buffers), so without the router's MSG_PEEK watchdog a killed
        # agent burns its full FIFO+prefill time for a corpse and starves
        # everyone queued behind it (observed in production).
        _bx = {x["id"]: x for x in stats(ROUTER_PORT)["backends"]}
        errs0_h = sum(x["stats"]["stream_errors"] for x in _bx.values())
        ab0_h = sum(x["stats"]["aborted_by_client"] for x in _bx.values())
        a.hang_seen_at = None
        b.hang_seen_at = None
        _hbody = conv("hang-1")
        _hbody["model"] = "hang-stream"
        _hraw = json.dumps(_hbody).encode()
        _s = socket.create_connection(("127.0.0.1", ROUTER_PORT), timeout=10)
        _s.sendall(b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:%d\r\ncontent-type: application/json\r\n"
                   b"content-length: %d\r\n\r\n" % (ROUTER_PORT, len(_hraw)) + _hraw)
        _s.settimeout(8)
        _hd = b""
        while b": keep-alive" not in _hd:
            _g = _s.recv(65536)
            if not _g:
                break
            _hd += _g
        _hbox = "a" if b"x-strata-backend: a" in _hd.lower() else "b"
        _t0 = time.monotonic()
        _s.close()   # the caller hangs up mid-stream while the fake still "thinks"
        _rel = wait_for(lambda: getattr({"a": a, "b": b}[_hbox], "hang_seen_at") is not None, 3.0)
        _seen = getattr({"a": a, "b": b}[_hbox], "hang_seen_at")
        check("caller hangup releases the BACKEND in ~1 s (watchdog, not a lucky write)",
              _rel and (_seen - _t0) < 2.5, "box=%s dt=%s" % (_hbox, "n/a" if _seen is None else round(_seen - _t0, 2)))
        time.sleep(0.8)   # let the relay thread land its attribution
        _bx = {x["id"]: x for x in stats(ROUTER_PORT)["backends"]}
        errs1_h = sum(x["stats"]["stream_errors"] for x in _bx.values())
        ab1_h = sum(x["stats"]["aborted_by_client"] for x in _bx.values())
        check("the hangup counts as a client abort, NOT as stream errors or a box failure",
              ab1_h > ab0_h and errs1_h == errs0_h and all(x["state"] == "healthy" for x in _bx.values()),
              "aborted %s->%s stream_err %s->%s" % (ab0_h, ab1_h, errs0_h, errs1_h))
        check("router answers normally right after a watchdog release", get(ROUTER_PORT, "/healthz")[0] == 200)

        # ...and the watchdog must NOT fire on a pipelined client: readable
        # DATA is the next request, not a hangup (Strata's rule, kept verbatim).
        _pbody = conv("pipe-1")
        _pbody["model"] = "hang-stream"
        _praw = json.dumps(_pbody).encode()
        _s = socket.create_connection(("127.0.0.1", ROUTER_PORT), timeout=10)
        _s.sendall(b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:%d\r\ncontent-type: application/json\r\n"
                   b"content-length: %d\r\n\r\n" % (ROUTER_PORT, len(_praw)) + _praw)
        _s.sendall(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n" % ROUTER_PORT)
        _s.settimeout(12)
        _acc = b""
        while b'"ok"' not in _acc:
            try:
                _g = _s.recv(65536)
            except (socket.timeout, OSError):
                break
            if not _g:
                break
            _acc += _g
        _s.close()
        check("pipelined bytes mid-stream mean NEXT REQUEST, not hangup (data != death)",
              _acc.count(b"HTTP/1.1 200") >= 2 and b'"ok"' in _acc and b"0\r\n\r\n" in _acc,
              "200s=%d head=%r" % (_acc.count(b"HTTP/1.1 200"), _acc[:40]))

        # HEAD: header-only framing, or the terminator desyncs the next response
        _conn = http.client.HTTPConnection("127.0.0.1", ROUTER_PORT, timeout=10)
        _conn.request("HEAD", "/v1/messages")
        _r = _conn.getresponse()
        hd = {k.lower(): v for k, v in _r.getheaders()}
        _conn.close()
        check("HEAD response carries no chunk framing", "transfer-encoding" not in hd and hd.get("content-length") == "0", str(hd)[:160])

        # admin POST with a body must drain it before answering (keep-alive framing)
        _conn = http.client.HTTPConnection("127.0.0.1", ROUTER_PORT, timeout=10)
        _conn.request("POST", "/__router/sticky/clear", body=b"x", headers={"content-type": "text/plain"})
        _conn.getresponse().read()
        _conn.request("POST", "/__router/sticky/clear")
        st = _conn.getresponse().status
        _conn.close()
        check("keep-alive stays framed after a body-carrying admin POST", st == 200, "status=%s" % st)

        # A5: read-timeout on a QUEUED request -- honest 502, box stays healthy.
        # A2: half-open trial admits exactly one; everyone else migrates.
        c = FakeStrata(C_PORT, "c", hold=0.3, serial=True)    # 0.3 < read-timeout 0.5: the head of the queue succeeds,
        d = FakeStrata(D_PORT, "d", hold=0.02, serial=True)   # anything parked behind it times out honestly
        c.start()
        d.start()
        proc4 = subprocess.Popen(
            [sys.executable, ROUTER,
             "--backend", "c=http://127.0.0.1:%d" % C_PORT,
             "--backend", "d=http://127.0.0.1:%d" % D_PORT,
             "--listen", "127.0.0.1", "--port", str(ROUTER4_PORT),
             "--max-connect-failures", "2", "--down-backoff", "2",
             "--status-interval", "0.2", "--read-timeout", "0.5", "--log-level", "WARNING"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            check("regression router starts", wait_for(lambda: get(ROUTER4_PORT, "/healthz")[0] == 200, 20))

            def ccall(tag, turns=1, extra=None):
                return call(ROUTER4_PORT, "/v1/messages", conv(tag, turns), extra=extra)

            def bx4():
                return {x["id"]: x for x in stats(ROUTER4_PORT)["backends"]}

            parked4 = []

            def park4(i):
                parked4.append(ccall("to-q-%d" % i, 1, {"x-strata-pin": "c"}))

            ts4 = [threading.Thread(target=park4, args=(i,), daemon=True) for i in range(3)]
            for t in ts4:
                t.start()
            for t in ts4:
                t.join(30)
            timed_out = [x for x in parked4 if x[0] == 502 and "backend_timeout" in x[2]]
            ok4 = [x for x in parked4 if x[0] == 200]
            check("queued requests past the read timeout get an honest backend_timeout (no retry bait)",
                  len(timed_out) >= 1 and len(ok4) >= 1 and "may still complete" in timed_out[0][2],
                  str([(x[0], x[2][:50]) for x in parked4])[:200])
            check("a slow-but-connected box stays healthy -- busy is not dead (rule 4)",
                  bx4()["c"]["state"] == "healthy" and bx4()["c"]["stats"]["connect_errors"] == 0,
                  "state=%s errs=%s" % (bx4()["c"]["state"], bx4()["c"]["stats"]["connect_errors"]))

            ccall("trial-conv", 1, {"x-strata-pin": "c"})     # home = c
            c.kill()
            check("dead home box detected", wait_for(lambda: bx4()["c"]["state"] == "down", 20))
            res5 = []

            def burst5():
                # /v1/responses answers instantly on the fake (no SSE event loop),
                # and the body's metadata.user_id keeps the SAME affinity key, so
                # the burst cannot be mistaken for read-timeouts queued on d
                res5.append(call(ROUTER4_PORT, "/v1/responses", conv("trial-conv", turns=4)))

            th5 = [threading.Thread(target=burst5, daemon=True) for _ in range(5)]
            for t in th5:
                t.start()
            for t in th5:
                t.join(30)
            on_d = [x for x in res5 if x[0] == 200 and x[1].get("x-strata-backend") == "d"]
            migrated_any = [x for x in res5 if x[1].get("x-strata-placement") == "migrated"]
            dead502 = [x for x in res5 if x[0] == 502]
            check("sticky traffic on a dead home converges on the survivor -- at most one eats the trial",
                  len(res5) == 5 and len(on_d) >= 4 and len(dead502) <= 1 and len(migrated_any) >= 1,
                  str([(x[0], x[1].get("x-strata-placement"), x[1].get("x-strata-backend")) for x in res5])[:220])

            # the begin() contract directly, no servers involved: a DOWN box past
            # its cooldown admits ONE half-open trial; everyone else gets False
            bu = R.Backend("u", "http://127.0.0.1:1", cfg={})
            bu.state, bu.down_until, bu.trial_open = R.DOWN, 0.0, False
            admits = (bu.begin(), bu.begin(), bu.begin())
            check("begin(): the half-open slot admits exactly one, then blocks until note_* clears it",
                  admits == (True, False, False) and bu.inflight == 1 and bu.trial_open is True,
                  "admits=%s inflight=%s" % (admits, bu.inflight))

            # ---- v1.2.2: status parsing against Strata's REAL schemas -------
            # (the fakes above already serve the real schema with decoys, so a
            # regression that re-promotes a capacity field breaks the tier
            # tests too; these pin the extractor itself, no servers involved)
            ps = R.parse_status
            st_idle = ps(json.dumps({"concurrency": {"serving": 1, "requested": 1},
                                     "activity": {"requests": 0, "in_flight": 0, "last_request_at": None},
                                     "vram": {"reserve_mib": 700, "expert_slots": 1200, "elastic": True}}))
            check("/v1/status idle: load is activity.in_flight=0 -- not capacity, not VRAM MiB",
                  st_idle == {"serving": 0.0, "queued": None}, str(st_idle))
            st_load = ps(json.dumps({"concurrency": {"serving": 4},
                                     "activity": {"requests": 9, "in_flight": 3, "last_request_at": 1},
                                     "last_timings": {"prompt_n": 100, "predicted_ms": 50.2},
                                     "vram": {"reserve_mib": 700, "expert_slots": 1200, "vram_free_mib": 91}}))
            check("/v1/status loaded: serving=3 (requests running + waiting), capacity and MiB ignored",
                  st_load == {"serving": 3.0, "queued": None}, str(st_load))
            st_m = ps(json.dumps({"engine": {"expert_slots": 1200, "max_context": 131072,
                                             "vram": {"reserve_mib": 700}},
                                  "live": {"state": "generating", "queued": 2},
                                  "conversation_cache": {"slots": 8}, "totals": {"requests": 9}}))
            check("/metrics solo: serving from live.state, queued from live.queued (engine section ignored)",
                  st_m == {"serving": 1.0, "queued": 2.0}, str(st_m))
            st_mp = ps(json.dumps({"live": {"state": "generating", "queued": 1, "running": 2,
                                            "parallel": 4, "waiting": 1, "admitting": 1}}))
            check("/metrics parallel: running wins over live.state",
                  st_mp == {"serving": 2.0, "queued": 1.0}, str(st_mp))
            st_cap = ps(json.dumps({"vram": {"reserve_mib": 700, "expert_slots": 1200}}))
            check("a pure-capacity payload parses to nothing, never to 700 \"serving\"",
                  st_cap is None, str(st_cap))
            st_gen = ps(json.dumps({"serving": 1, "queued": 2}))
            check("generic {serving, queued} schemas still work (regex fallback intact)",
                  st_gen == {"serving": 1.0, "queued": 2.0}, str(st_gen))
            st_pr = ps("llamacpp:requests_processing 1\nllamacpp:requests_deferred 2\nllamacpp:model_loaded 1\n")
            check("Prometheus text (llama.cpp names): processing=running, deferred=waiting",
                  st_pr == {"serving": 1.0, "queued": 2.0}, str(st_pr))

            # ---- v1.2.2: the standard key input port (--set-key) ------------
            kdir = tempfile.mkdtemp(prefix="strata-keys-")
            kpath = os.path.join(kdir, "router.keys.json")
            old_gp = R.getpass.getpass
            try:
                R.getpass.getpass = lambda prompt="": "sekret-ka"
                rc = R.set_key({"backends": [{"id": "local", "url": "http://127.0.0.1:1"}]}, "local", None, kpath)
                stored = R._read_keys_file(kpath)    # decrypted view (v1.2.14)
                _rawk = open(kpath, "rb").read()
                _sealed = (not R._dpapi_enabled()) or (b"sekret-ka" not in _rawk and b"dpapi_v1" in _rawk)
                check("--set-key stores the typed key in the keys file, exit 0, key out of the config; "
                      "on Windows the raw file is DPAPI ciphertext with no key bytes in it",
                      rc == 0 and stored.get("local") == "sekret-ka" and _sealed,
                      "rc=%s entries=%s sealed=%s" % (rc, sorted(stored), _sealed))
                cfgk = {"backends": [{"id": "local", "url": "http://127.0.0.1:1",
                                      "backend_api_key": "REPLACE-WITH-THIS-BOX-KEY"}], "keys_file": kpath}
                R.apply_keys(cfgk, None)
                check("a keys-file entry overrides a leftover placeholder (in memory, config never rewritten)",
                      cfgk["backends"][0]["backend_api_key"] == "sekret-ka",
                      cfgk["backends"][0]["backend_api_key"])
                os.environ["STRATA_SMOKE_KEY_ENV"] = "env-kb"
                cfge = {"backends": [{"id": "other", "url": "http://127.0.0.1:1",
                                      "backend_api_key_env": "STRATA_SMOKE_KEY_ENV"}]}
                R.apply_keys(cfge, None)
                check("backend_api_key_env pulls the key from the named variable",
                      cfge["backends"][0]["backend_api_key"] == "env-kb", cfge["backends"][0]["backend_api_key"])

                # v1.2.6 L6 guard: a control-byte key would make http.client
                # raise mid-request with the FULL header value (the key) in the
                # message -- straight into the 502 body, the log and stats.
                # Both input ports must refuse it.
                R.getpass.getpass = lambda prompt="": "bad\nkey"
                rc_ctl = R.set_key({"backends": [{"id": "local", "url": "http://127.0.0.1:1"}]}, "local", None, kpath)
                check("--set-key refuses a key with control bytes (nothing stored)",
                      rc_ctl == 2 and R._read_keys_file(kpath).get("local") == "sekret-ka",
                      "rc=%s" % rc_ctl)
                with open(kpath, "w", encoding="utf-8") as _kf:
                    json.dump({"poison": "bad\r\nkey"}, _kf)
                try:
                    R.apply_keys({"backends": [{"id": "local", "url": "http://127.0.0.1:1"}],
                                  "keys_file": kpath}, None)
                    _refused = False
                except SystemExit as _se:
                    _refused = "control bytes" in str(_se)
                check("a keys-file key with control bytes refuses boot (key would leak into error messages)",
                      _refused)
            finally:
                R.getpass.getpass = old_gp
                os.environ.pop("STRATA_SMOKE_KEY_ENV", None)
                try:
                    os.remove(kpath)
                    os.rmdir(kdir)
                except OSError:
                    pass

            # ---- v1.2.14: DPAPI at rest + presence-gated box extras --------------
            _k14 = tempfile.mkdtemp(prefix="strata-keys14-")
            _p14 = os.path.join(_k14, "router.keys.json")
            with open(_p14, "w", encoding="utf-8") as _f14:
                json.dump({"local": "plain-k14"}, _f14)
            _cfg14 = {"backends": [{"id": "local", "url": "http://127.0.0.1:1"}], "keys_file": _p14}
            R.apply_keys(_cfg14, None)               # boot path: validate, then migrate
            _raw14 = open(_p14, "rb").read()
            _mig14 = ((not R._dpapi_enabled())
                      or (b"dpapi_v1" in _raw14 and b"plain-k14" not in _raw14))
            check("v1.2.14: a validated PLAINTEXT keys file migrates to DPAPI ciphertext at boot "
                  "(same resolved key; no key bytes left in the raw file on Windows)",
                  _cfg14["backends"][0].get("backend_api_key") == "plain-k14" and _mig14,
                  "resolved=%s migrated=%s" % (bool(_cfg14["backends"][0].get("backend_api_key")), _mig14))
            if R._dpapi_enabled():
                _bad14 = os.path.join(_k14, "router.badkeys.json")
                with open(_bad14, "w", encoding="utf-8") as _f14b:
                    json.dump({"dpapi_v1": "AAAA"}, _f14b)
                try:
                    R._read_keys_file(_bad14)
                    _b14 = False
                except SystemExit as _e14:
                    _b14 = "never travel" in str(_e14)
                check("v1.2.14: an unopenable DPAPI blob is fatal and names the copied-file "
                      "failure mode (blobs never travel between users/machines)", _b14)
            _ex14 = R.parse_status(json.dumps({
                "activity": {"in_flight": 2, "requests": 5, "last_request_at": 1700000000},
                "last_timings": {"predicted_per_second": 38.42},
                "uptime_s": 3601,
                "machine": {"gpu": {"name": "X", "util_pct": 74.6}}}))
            check("v1.2.14: Strata /v1/status extras ride along when published (decode tok/s, "
                  "box uptime, gpu util) -- the serving verdict itself is untouched",
                  _ex14 == {"serving": 2, "queued": None, "decode_tok_s": 38.4,
                            "box_uptime_s": 3601, "gpu_util_pct": 75}, str(_ex14))
            _ex14b = R.parse_status(json.dumps({"live": {"queued": 0, "running": 1, "tok_s": 31.7}}))
            check("F6 re-anchor of the v1.2.14 /metrics lock: the box's instant rate lands in its OWN "
                  "slot tok_s_now -- never in decode_tok_s (the setdefault contest that let one slot be "
                  "fed by two time scales is half of F6's death: an average impersonating NOW; this lock "
                  "pinned the impersonation before DV-R29)",
                  _ex14b == {"serving": 1, "queued": 0, "tok_s_now": 31.7}, str(_ex14b))
            _ex14c = R.parse_status(json.dumps({"activity": {"in_flight": 1}}))
            check("v1.2.14: extras are PRESENCE-gated -- a box that publishes nothing changes "
                  "nothing (no fabricated zeros, old output shape)",
                  _ex14c == {"serving": 1, "queued": None}, str(_ex14c))
            # ---- DV-R29/F6: two time scales, two slots. Owner ground truth 2026-12-12: the
            # box publishes a per-second rate (its page's "Decode now"), a per-request
            # average, and a since-boot average; the panel spoke the AVERAGE while busy.
            # Half the death was here -- one slot fed by two scales; the other half is
            # _poll's first-success-wins (locked below at the poll level). ----
            _ex38a = R.parse_status(json.dumps({
                "activity": {"in_flight": 2},
                "last_timings": {"predicted_per_second": 30.0},
                "live": {"queued": 0, "running": 1, "tok_s": 55.0}}))
            check("F6/D1: one payload publishing BOTH scales lands them in TWO slots -- "
                  "decode_tok_s=per-request average, tok_s_now=instant -- neither overwriting "
                  "the other, and the serving verdict untouched",
                  _ex38a.get("decode_tok_s") == 30.0 and _ex38a.get("tok_s_now") == 55.0
                  and _ex38a.get("serving") == 2, str(_ex38a))
            _ex38b = R.parse_status(json.dumps({
                "live": {"queued": 0, "running": 1, "tok_s": 55.0},
                "last_timings": {"predicted_per_second": 30.0},
                "activity": {"in_flight": 2}}))
            check("F6/D1: slot truth is key-ORDER invariant (a merge that depends on dict order "
                  "is a merge the next serializer breaks)", _ex38b == _ex38a, str(_ex38b))
            _st38 = {"calls": []}
            def _get38(be, path):
                _st38["calls"].append(path)
                if path == "/v1/status":
                    return 200, json.dumps({"activity": {"in_flight": 2},
                                            "last_timings": {"predicted_per_second": 30.0}})
                return 200, json.dumps({"live": {"queued": 0, "running": 1, "tok_s": 55.0}})
            _be38 = R.Backend("mergebox", "http://127.0.0.1:9", cfg={})
            _pol38 = R.StatusPoller(R.Pool([_be38], {}),
                                     {"status_paths": ["/v1/status", "/metrics"]})
            _pol38._get = _get38
            _pol38._poll(_be38)
            _rp38 = _be38.snapshot()["reported"] or {}
            check("F6/D2: busy + a primary that carries NO instant rate -- the poll supplements "
                  "the ONE remaining path ONCE and lands BOTH numbers (the average stays the "
                  "average, the instant rate rides its own slot); serving and status_source "
                  "belong to the primary and are untouched",
                  _rp38.get("decode_tok_s") == 30.0 and _rp38.get("tok_s_now") == 55.0
                  and _rp38.get("serving") == 2
                  and _st38["calls"] == ["/v1/status", "/metrics"]
                  and _be38.status_source == "/v1/status",
                  "reported=%r calls=%r" % (_rp38, _st38["calls"]))
            _st38b = {"calls": []}
            def _get38b(be, path):
                _st38b["calls"].append(path)
                if path == "/v1/status":
                    return 200, json.dumps({"activity": {"in_flight": 0},
                                            "last_timings": {"predicted_per_second": 30.0}})
                return 200, json.dumps({"live": {"queued": 0, "running": 1, "tok_s": 55.0}})
            _be38b = R.Backend("idlebox", "http://127.0.0.1:9", cfg={})
            _pol38b = R.StatusPoller(R.Pool([_be38b], {}),
                                      {"status_paths": ["/v1/status", "/metrics"]})
            _pol38b._get = _get38b
            _pol38b._poll(_be38b)
            check("F6/D2 cost law: an IDLE box pays ZERO extra probes -- the per-second slot only "
                  "has screen meaning while something generates; idle boxes keep the old poll budget",
                  _st38b["calls"] == ["/v1/status"]
                  and (_be38b.snapshot()["reported"] or {}).get("tok_s_now") is None,
                  "calls=%r reported=%r" % (_st38b["calls"], _be38b.snapshot()["reported"]))
            _st38c = {"calls": []}
            def _get38c(be, path):
                _st38c["calls"].append(path)
                if path == "/v1/status":
                    return 200, json.dumps({"activity": {"in_flight": 2},
                                            "last_timings": {"predicted_per_second": 30.0}})
                return None, "refused"
            _be38c = R.Backend("blindbox", "http://127.0.0.1:9", cfg={})
            _pol38c = R.StatusPoller(R.Pool([_be38c], {}),
                                      {"status_paths": ["/v1/status", "/metrics"]})
            _pol38c._get = _get38c
            _pol38c._poll(_be38c)
            _rp38c = _be38c.snapshot()["reported"] or {}
            check("F6/D2 fail-closed honesty: a failed supplement leaves the slot ABSENT (rmon's "
                  "blind sentence catches it) and carries ZERO health weight -- the primary's "
                  "verdict stands and no connect-failure debt is booked from the extra hop",
                  _st38c["calls"] == ["/v1/status", "/metrics"]
                  and _rp38c.get("tok_s_now") is None and _rp38c.get("decode_tok_s") == 30.0
                  and _be38c.status_ok and _be38c.connect_failures == 0,
                  "reported=%r ok=%s fails=%s calls=%r"
                  % (_rp38c, _be38c.status_ok, _be38c.connect_failures, _st38c["calls"]))
            _st38d = {"calls": []}
            def _get38d(be, path):
                _st38d["calls"].append(path)
                if path == "/v1/status":
                    return 200, json.dumps({"activity": {"in_flight": 2},
                                            "last_timings": {"predicted_per_second": 30.0}})
                # RAW 1e999 (not json.dumps: that would write the Infinity literal, which the
                # json door already nulls) -- a real float inf sneaks through as a number
                return 200, '{"live": {"queued": 0, "running": 1, "tok_s": 1e999}}'
            _be38d = R.Backend("lyingbox", "http://127.0.0.1:9", cfg={})
            _pol38d = R.StatusPoller(R.Pool([_be38d], {}),
                                      {"status_paths": ["/v1/status", "/metrics"]})
            _pol38d._get = _get38d
            _pol38d._poll(_be38d)
            _rp38d = _be38d.snapshot()["reported"] or {}
            check("F6 last gate travels WITH the supplement: a lying /metrics cannot put an "
                  "infinite 'instant' rate on the wire -- the extra hop obeys the SAME finite "
                  "law as the primary sample (R4-B/F1 family), and the slot stays ABSENT",
                  _st38d["calls"] == ["/v1/status", "/metrics"]
                  and _rp38d.get("tok_s_now") is None and _rp38d.get("decode_tok_s") == 30.0
                  and _be38d.status_ok,
                  "reported=%r ok=%s calls=%r" % (_rp38d, _be38d.status_ok, _st38d["calls"]))
            _st38e = {"calls": []}
            def _get38e(be, path):
                _st38e["calls"].append(path)
                if path in ("/a0", "/v1/status"):
                    return 200, json.dumps({"activity": {"in_flight": 2},
                                            "last_timings": {"predicted_per_second": 30.0}})
                return 200, json.dumps({"live": {"queued": 0, "running": 1, "tok_s": 55.0}})
            _be38e = R.Backend("aritybox", "http://127.0.0.1:9", cfg={})
            _pol38e = R.StatusPoller(R.Pool([_be38e], {}),
                                      {"status_paths": ["/a0", "/v1/status", "/metrics"]})
            _pol38e._get = _get38e
            _pol38e._poll(_be38e)
            _rp38e = _be38e.snapshot()["reported"] or {}
            check("F6/D2 arity: the supplement budget is one best-effort hop per REMAINING status "
                  "path -- that is the published wording's exact bound (the L1 rounds caught the "
                  "'at most ONE' over-claim: a documented 3-path box gets exactly TWO extra probes, "
                  "in path order; the default 2-path config keeps exactly ONE, locked above). "
                  "Primary verdict and status_source untouched; first honest rate wins",
                  _st38e["calls"] == ["/a0", "/v1/status", "/metrics"]
                  and _rp38e.get("tok_s_now") == 55.0 and _rp38e.get("decode_tok_s") == 30.0
                  and _be38e.status_source == "/a0",
                  "reported=%r calls=%r src=%r" % (_rp38e, _st38e["calls"], _be38e.status_source))
            _st38h = {"calls": []}
            def _get38h(be, path):
                _st38h["calls"].append(path)
                if path == "/a0":
                    return 404, ""      # tried and answered THIS tick -- a closed case
                if path == "/v1/status":
                    return 200, json.dumps({"activity": {"in_flight": 2},
                                            "last_timings": {"predicted_per_second": 30.0}})
                return 200, json.dumps({"live": {"queued": 0, "running": 1, "tok_s": 55.0}})
            _be38h = R.Backend("deadfirstbox", "http://127.0.0.1:9", cfg={})
            _pol38h = R.StatusPoller(R.Pool([_be38h], {}),
                                      {"status_paths": ["/a0", "/v1/status", "/metrics"]})
            _pol38h._get = _get38h
            _pol38h._poll(_be38h)
            _rp38h = _be38h.snapshot()["reported"] or {}
            check("F6/D2 no-reprobe: the hop walks only the paths NOT YET TRIED this tick -- "
                  "a path that already answered 404/timeout/garbage gets no permanent second "
                  "visit every busy tick (L2/F2-1: re-probing the dead first path paid 3 calls "
                  "per tick and doubled the serial timeout; after the fix the box pays EXACTLY "
                  "the rejected full-concurrent model's traffic -- never more). The primary "
                  "verdict/status_source and the 404's alive-proof (note_success) are untouched",
                  _st38h["calls"] == ["/a0", "/v1/status", "/metrics"]
                  and _rp38h.get("tok_s_now") == 55.0 and _rp38h.get("decode_tok_s") == 30.0
                  and _be38h.status_source == "/v1/status" and _be38h.status_ok,
                  "calls=%r reported=%r src=%r ok=%s"
                  % (_st38h["calls"], _rp38h, _be38h.status_source, _be38h.status_ok))
            _st38i = {"calls": []}
            def _get38i(be, path):
                _st38i["calls"].append(path)
                if path == "/v1/status":
                    return 200, json.dumps({"activity": {"in_flight": -5}})
                if path == "/metrics":
                    return 200, "strata_live_running -1\n"
                return 404, ""
            _be38i = R.Backend("negloadbox", "http://127.0.0.1:9", cfg={})
            _pol38i = R.StatusPoller(R.Pool([_be38i], {}),
                                      {"status_paths": ["/v1/status", "/metrics"]})
            _pol38i._get = _get38i
            _pol38i._poll(_be38i)
            check("F6/D2 negative load is a lie, not a number: negative serving/queued on EITHER "
                  "parse door (JSON and prometheus) rejects the WHOLE sample (R4-B/F1 family -- "
                  "the non-finite gate's sign sibling; L2/P4: a truthy -5 believed busy also "
                  "buys a probe every tick). Only the neutral skeleton survives -- no load "
                  "value believed, no slot, honest verdict",
                  not any(v is not None for v
                          in (_be38i.snapshot()["reported"] or {}).values())
                  and _st38i["calls"] == ["/v1/status", "/metrics"]
                  and not _be38i.status_ok,
                  "reported=%r calls=%r ok=%s"
                  % (_be38i.snapshot()["reported"], _st38i["calls"], _be38i.status_ok))
            _src38 = open(ROUTER, encoding="utf-8").read()
            _ban38 = 'setdefault("' + "decode" + "_tok_s"   # assembled at runtime: this lock
            # must not trip its own ban (CI-2 doctrine), and the ban names the MECHANISM --
            # a slot being back-filled by a second, different-scale source
            check("F6/D6: the setdefault-onto-decode_tok_s shape is banned in router.py -- one "
                  "number slot fed by two time scales is how F6 was born; the ban travels by "
                  "shape, not by memory", _ban38 not in _src38,
                  "found=%r" % (_ban38 in _src38,))
        finally:
            _term(proc4)
            try:
                proc4.wait(timeout=5)
            except Exception:
                proc4.kill()
            c.kill()
            d.kill()

        # F7/A (DV-R30): cur_req_age_s -- the router's OWN stage clock. Stamped at the
        # 0->nonzero inflight edge per box, None once the box empties: prefill needs no
        # box cooperation to stop being a void (owner: every stage must read as a number).
        _fb7 = FakeStrata(9131, "fb7", hold=2.5, serial=True)
        _fb7.start()
        _rp7 = subprocess.Popen(
            [sys.executable, ROUTER,
             "--backend", '{"id":"B7","url":"http://127.0.0.1:9131","priority":0}',
             "--listen", "127.0.0.1", "--port", "9132",
             "--status-interval", "0.3", "--log-level", "WARNING"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            check("F7/A lab router starts", wait_for(lambda: get(9132, "/healthz")[0] == 200, 20))
            _th7 = threading.Thread(target=lambda: call(9132, "/v1/messages", conv("f7a")),
                                    daemon=True)
            _th7.start()
            _ok7 = wait_for(lambda: (stats(9132)["backends"][0].get("cur_req_age_s") or 0) > 0.2, 8)
            _a71 = stats(9132)["backends"][0].get("cur_req_age_s")
            time.sleep(0.9)
            _a72 = stats(9132)["backends"][0].get("cur_req_age_s")
            _th7.join(timeout=20)
            _ok7b = wait_for(lambda: stats(9132)["backends"][0].get("cur_req_age_s") is None, 8)
            check("F7/A cur_req_age_s: >0 while in flight, grows across polls, None once "
                  "the box is empty -- the stage clock is the router's own account, no box "
                  "field required (DV-R30 prefill visibility; negative shapes die at rmon's "
                  "reader, locked monitor-side)",
                  _ok7 and _a71 is not None and _a72 is not None and _a72 > _a71 and _ok7b,
                  "ages=%r->%r empty-ok=%s" % (_a71, _a72, _ok7b))
        finally:
            _term(_rp7)
            try:
                _rp7.wait(timeout=5)
            except Exception:
                _rp7.kill()
            _fb7.kill()

        # atomic placement: a burst of new conversations cannot breach the capped peer
        c2 = FakeStrata(C_PORT, "c", hold=1.2, serial=True)
        d2 = FakeStrata(D_PORT, "d", hold=1.2, serial=True)
        c2.start()
        d2.start()
        proc5 = subprocess.Popen(
            [sys.executable, ROUTER,
             "--backend", '{"id":"E","url":"http://127.0.0.1:%d","priority":0,"max_inflight":1,"require_idle":true}' % C_PORT,
             "--backend", '{"id":"F","url":"http://127.0.0.1:%d","priority":1,"max_inflight":1,"require_idle":true}' % D_PORT,
             "--listen", "127.0.0.1", "--port", str(ROUTER4_PORT),
             "--status-interval", "0.2", "--log-level", "WARNING"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            check("capped-tier router starts", wait_for(lambda: get(ROUTER4_PORT, "/healthz")[0] == 200, 20))

            def tiers5():
                return {x["id"]: x for x in stats(ROUTER4_PORT)["backends"]}

            check("both capped boxes are reporting and accepting",
                  wait_for(lambda: all(tiers5()[i]["accepting"] for i in ("E", "F")), 12))
            bres = []

            def fire_burst(i):
                bres.append(call(ROUTER4_PORT, "/v1/messages", conv("burst-%d" % i)))

            thb = []
            for i in range(6):
                t = threading.Thread(target=fire_burst, args=(i,), daemon=True)
                t.start()
                thb.append(t)
            fmax = 0
            tend = time.monotonic() + 2.5
            while time.monotonic() < tend:
                fmax = max(fmax, tiers5()["F"]["inflight"])
                time.sleep(0.05)
            for t in thb:
                t.join(40)
            check("concurrent first turns cannot breach the capped peer -- gate+reserve are one step",
                  fmax <= 1, "max F inflight observed = %s" % fmax)
            check("the overflow queued instead of failing -- all six conversations completed",
                  len(bres) == 6 and all(x[0] == 200 for x in bres), str([x[0] for x in bres])[:120])
        finally:
            _term(proc5)
            try:
                proc5.wait(timeout=5)
            except Exception:
                proc5.kill()
            c2.kill()
            d2.kill()

        # require_idle with a status endpoint that NEVER answered (wrong borrower
        # key from minute one): the box must fail CLOSED -- unknown is not idle
        b.require_key = "kb"
        a.hold = b.hold = 1.2
        proc6 = subprocess.Popen(
            [sys.executable, ROUTER,
             "--backend", '{"id":"L","url":"http://127.0.0.1:%d","priority":0,"max_inflight":1}' % A_PORT,
             "--backend", '{"id":"R","url":"http://127.0.0.1:%d","priority":1,"max_inflight":1,"require_idle":true,"backend_api_key":"stale-borrower-key"}' % B_PORT,
             "--listen", "127.0.0.1", "--port", str(ROUTER3_PORT),
             "--status-interval", "0.2", "--log-level", "WARNING"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            check("never-reported router starts", wait_for(lambda: get(ROUTER3_PORT, "/healthz")[0] == 200, 20))

            def ks6():
                return {x["id"]: x for x in stats(ROUTER3_PORT)["backends"]}

            t6, r6 = spawn(call, ROUTER3_PORT, "/v1/messages", conv("nr-first"))
            check("primary occupancy visible", wait_for(lambda: ks6()["L"]["inflight"] >= 1, 8))
            st6, h6, _bb6, w6 = call(ROUTER3_PORT, "/v1/messages", conv("nr-second"))
            t6.join(30)
            check("a peer whose status NEVER answered is not borrowed -- queues at home (fail closed)",
                  st6 == 200 and h6.get("x-strata-backend") == "L" and w6 >= 1.2,
                  "status=%s box=%s wall=%s" % (st6, h6.get("x-strata-backend"), w6))
            rr = ks6()["R"]
            check("stats evidence: R never reported, is refusing placements, and stays healthy (rule 4)",
                  rr["reported_age_s"] is None and rr["accepting"] is False
                  and "401" in (rr["status_error"] or "") and rr["state"] == "healthy",
                  json.dumps({k: rr.get(k) for k in ("reported_age_s", "accepting", "status_error", "state")})[:200])
        finally:
            _term(proc6)
            try:
                proc6.wait(timeout=5)
            except Exception:
                proc6.kill()
            a.hold = b.hold = 0.55
            b.require_key = None

        # A1: a status endpoint that CONNECTS then answers LATER than
        # status_timeout is a busy box, not a dead one. It must not count
        # toward DOWN, and later good reports must still land -- the
        # refutation-confirmed top defect (healthy box ejected mid-decode and
        # its warm conversations migrated was the rule-4 breach).
        slow_n = [0]

        class _SlowHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *a2):
                pass

            def do_GET(self):
                slow_n[0] += 1
                if slow_n[0] <= 3:
                    time.sleep(0.45)          # > status_timeout below
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"activity": {"requests": 0, "in_flight": 0}}')

        _srv = ThreadingHTTPServer(("127.0.0.1", 0), _SlowHandler)
        _srv.daemon_threads = True
        _srv.handle_error = lambda *x: None
        threading.Thread(target=_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        _pcfg = {"status_paths": ["/v1/status", "/metrics"], "status_timeout": 0.2,
                 "status_interval": 0.1, "max_connect_failures": 2, "down_backoff": 5.0}
        _be = R.Backend("slowbox", "http://127.0.0.1:%d" % _srv.server_address[1], "", cfg=dict(_pcfg))
        _poller = R.StatusPoller(R.Pool([_be], dict(_pcfg)), dict(_pcfg))
        _poller.start()
        check("A1: connect-then-silent status NEVER counts toward DOWN (rule 4: busy is not dead)",
              wait_for(lambda: slow_n[0] >= 4, 10) and _be.state != R.DOWN and _be.connect_failures == 0,
              "state=%s fails=%s hits=%s err=%s" % (_be.state, _be.connect_failures, slow_n[0], _be.status_error))
        check("A1: the box earns full credit as soon as it answers again (ever_reported)",
              wait_for(lambda: _be.ever_reported, 10), str(_be.status_error))
        _poller.stop_evt.set()
        _srv.shutdown()
        _srv.server_close()

        # O3 (Windows): SO_REUSEADDR lets a SECOND process co-bind a port
        # another is still listening on -- two routers would split traffic
        # silently. With SO_EXCLUSIVEADDRUSE the double start must fail loudly.
        if os.name == "nt":
            _r1 = R.Router(("127.0.0.1", 0), R.Handler)
            _p2 = _r1.server_address[1]
            _second = None
            try:
                try:
                    _second = R.Router(("127.0.0.1", _p2), R.Handler)
                except OSError:
                    _second = False
                check("Windows: a second router cannot silently co-bind the port (SO_EXCLUSIVEADDRUSE)",
                      _second is False, "second bind -> %r" % (_second,))
            finally:
                if _second not in (False, None):
                    _second.server_close()
                _r1.server_close()

        # ================= v1.2.16 -- R4 review fix regressions =================
        # (round-1 findings R4-A/F1 F3 F4 F5 F6 F7, R4-B/F1 F2 F3 F4)
        _mm = stats(ROUTER_PORT)["router"]
        check("v1.2.16: passthrough_gets exists as a ledger terminal",
              "passthrough_gets" in _mm, json.dumps(_mm)[:200])

        _rq0 = _mm["requests"]; _np0 = _mm["new_placements"]; _pg0 = _mm["passthrough_gets"]
        _gm = get(ROUTER_PORT, "/v1/models")[0]      # box may 404; the proxy still ran
        _mm = stats(ROUTER_PORT)["router"]
        check("v1.2.16: keyless GET books passthrough_gets, never new_placements (R4-A/F4)",
              _mm["requests"] == _rq0 + 1 and _mm["passthrough_gets"] == _pg0 + 1
              and _mm["new_placements"] == _np0,
              "GET->%s requests %s->%s new_pl %s->%s passthru %s->%s"
              % (_gm, _rq0, _mm["requests"], _np0, _mm["new_placements"], _pg0, _mm["passthrough_gets"]))
        _tt = sum(_mm.get(k, 0) for k in ("sticky_hits", "new_placements", "migrations",
                                          "pinned", "last_resort", "overflow_placements",
                                          "overflow_rollbacks", "overflow_fizzles",
                                          "overflow_evictions", "operator_cancelled",
                                          "passthrough_gets", "preview_passes"))
        check("v1.2.16: the closed identity holds over all 12 terminals (requests == SUM; preview_passes is 0 with the flag off)",
              _tt == _mm["requests"], "requests=%s terminals=%s" % (_mm["requests"], _tt))

        _pc = {"model": "test-model", "max_tokens": 16,
               "prompt": "R4-A/F3 stable completions prefix " + "filler " * 40,
               "metadata": {"user_id": "r4f3-probe"}}
        _c1 = call(ROUTER_PORT, "/v1/completions", _pc)
        _c2 = call(ROUTER_PORT, "/v1/completions", _pc)
        check("v1.2.16: /v1/completions has affinity -- same prompt homes once then sticks (R4-A/F3)",
              _c1[0] == 200 and _c1[1].get("x-strata-backend") in ("a", "b")
              and _c2[1].get("x-strata-backend") == _c1[1].get("x-strata-backend")
              and _c2[1].get("x-strata-placement") == "sticky",
              "%s/%s then %s/%s" % (_c1[1].get("x-strata-backend"), _c1[1].get("x-strata-placement"),
                                    _c2[1].get("x-strata-backend"), _c2[1].get("x-strata-placement")))

        _lb = R.Backend("unitbox", "http://127.0.0.1:9", "", cfg={})
        _lb.ever_reported = True
        _lb.reported = {"queued": 10.0}
        _lb.status_ts = time.monotonic()
        _sf = _lb.load_score()
        _lb.status_ts = time.monotonic() - 3600.0
        _ss = _lb.load_score()
        _lb.reported = {"queued": -1000000.0}
        _lb.status_ts = time.monotonic()
        _sn = _lb.load_score()
        check("v1.2.16: stale reported load ages out; a lying negative queued cannot buy the pool"
              " (R4-A/F5 + R4-B/F1 clamp)",
              _sf > 500.0 and _ss < 2.0 and _sn < 2.0,
              "fresh=%s stale=%s negative=%s" % (round(_sf, 1), round(_ss, 3), round(_sn, 3)))

        _lb.state = R.HEALTHY
        _ak_ok = _lb.snapshot().get("accepting")
        _lb.state = R.DOWN
        _ak_down = _lb.snapshot().get("accepting")
        check("v1.2.16: a DOWN box no longer claims accepting=true to the monitor (R4-A/F1)",
              _ak_ok is True and _ak_down is False, "healthy=%s down=%s" % (_ak_ok, _ak_down))

        _w = []
        R.walk_ints({"live": {"queued": float("nan"), "running": 1.0}}, (), _w)
        _psn = R.parse_status(b'{"live": {"queued": NaN, "serving": Infinity}}')
        check("v1.2.16: non-finite numbers never walk the tree nor pass the JSON door (R4-B/F1)",
              len(_w) == 1 and not _psn, "walk=%s parse=%r" % (_w, _psn))

        check("v1.2.16: response header values relay C0/DEL-stripped; tab survives (R4-B/F2)",
              R._HDR_VAL_CTL_RE.sub("", "a\x00b\x7fc\td") == "abc\td")

        _p4 = R.Pool([R.Backend("u1", "http://127.0.0.1:9", "", cfg={})], {"sticky_max": 4})
        for _i in range(7):
            _p4._affinity_put("k%d" % _i, "u1", "sticky")
        check("v1.2.16: sticky_max is honored literally -- 4 means 4, oldest evicted first (R4-A/F7)",
              len(_p4.affinity) == 4 and list(_p4.affinity) == ["k3", "k4", "k5", "k6"],
              str(list(_p4.affinity)))

        def _vsm(v):
            c = {"backends": [{"id": "u1", "url": "http://127.0.0.1:9"}]}
            if v is not None:
                c["sticky_max"] = v
            try:
                R.validate_cfg(c, R.make_pool(c), strict=True)
                return True
            except SystemExit:
                return False
        check("v1.2.16: sticky_max < 1 refused at boot; absent or >=1 passes (R4-A/F7)",
              _vsm(None) and _vsm(4) and not _vsm(0) and not _vsm(-5) and not _vsm(0.5),
              "none=%s 4=%s 0=%s -5=%s 0.5=%s" % (_vsm(None), _vsm(4), _vsm(0), _vsm(-5), _vsm(0.5)))

        class _StormCap(logging.Handler):
            def __init__(self):
                logging.Handler.__init__(self, level=logging.DEBUG)
                self.recs = []

            def emit(self, rec):
                self.recs.append(rec)
        _sc = _StormCap()
        R.LOG.addHandler(_sc)
        try:
            _sb = R.Backend("stormbox", "http://127.0.0.1:9", "", cfg={})
            _sb.note_connect_failure("boom", 1, 5.0)      # transition -> WARNING
            _sb.note_connect_failure("boom", 1, 5.0)      # repeats -> debug only
            _sb.note_connect_failure("boom", 1, 5.0)
            _dw = [r.getMessage() for r in _sc.recs if r.levelno >= logging.WARNING
                   and "DOWN" in r.getMessage()]
        finally:
            R.LOG.removeHandler(_sc)
        check("v1.2.16: a dead box logs the DOWN transition once, repeats stay debug (R4-A/F6)",
              len(_dw) == 1, "%d warnings: %s" % (len(_dw), _dw[:2]))

        _kd = tempfile.mkdtemp(prefix="r4keys_")
        try:
            _kp = os.path.join(_kd, "router.keys.json")
            _l1 = R._keys_lock(_kp, timeout=0.4)
            _lkerr = None
            try:
                R._keys_lock(_kp, timeout=0.4)
            except BaseException as _e:
                _lkerr = _e
            R._keys_unlock(_l1)
            _l2 = R._keys_lock(_kp, timeout=0.4)          # released -> re-acquirable
            R._keys_unlock(_l2)
            check("v1.2.16: keys writes hold an exclusive lock; second writer times out, then it frees"
                  " (R4-B/F3)", isinstance(_lkerr, TimeoutError) and _l2 is not None, repr(_lkerr))

            with open(os.path.join(_kd, "router.json"), "w", encoding="utf-8") as _fh:
                _fh.write("{}")
            with open(_kp, "w", encoding="utf-8") as _fh:
                json.dump({"u1": "sk-fake-r4sweep"}, _fh)
            for _stale in ("router.keys.json.new.4242", "router.keys.json.new.99"):
                with open(os.path.join(_kd, _stale), "w", encoding="utf-8") as _fh:
                    _fh.write('{"leftover": "stale temp"}')
            _acfg = {"backends": [{"id": "u1", "url": "http://127.0.0.1:9"}]}
            R.apply_keys(_acfg, os.path.join(_kd, "router.json"))
            check("v1.2.16: boot sweeps stale <keys>.json.new.* temps a hard crash left behind (R4-B/F4)",
                  not [n for n in os.listdir(_kd) if ".new." in n], str(os.listdir(_kd))[:200])
        finally:
            for _n in os.listdir(_kd):
                try:
                    os.unlink(os.path.join(_kd, _n))
                except OSError:
                    pass
            try:
                os.rmdir(_kd)
            except OSError:
                pass

        # ================= v1.2.17 -- R6 review fix regressions =================
        # (round-2 findings: R6-C/P3-1 P3-2 P3-3 + note-1, R6-D/P2)

        # R6-C/P3-1: lying box smuggles NUL inside content-type -- the skip-
        # and-reattach path must sanitize exactly like the relay loop does.
        _fk17 = (a.require_key, b.require_key, a.lie, b.lie)
        a.require_key = b.require_key = None
        a.lie = b.lie = True
        try:
            _c17 = http.client.HTTPConnection("127.0.0.1", ROUTER_PORT, timeout=15.0)
            _c17.request("GET", "/v1/liect")
            _r17 = _c17.getresponse()
            _ct17 = _r17.getheader("content-type")
            _xn17 = _r17.getheader("x-nul")
            _r17.read()
            _c17.close()
        finally:
            a.require_key, b.require_key, a.lie, b.lie = _fk17
        check("v1.2.17: the content-type reattach strips NUL/C0 like the relay loop (R6-C/P3-1)",
              _ct17 == "text/plain; qz=1" and _xn17 == "ab",
              "content-type=%r x-nul=%r" % (_ct17, _xn17))

        _sb2 = R.Backend("scorebox", "http://127.0.0.1:9", "", cfg={})
        _sb2.state = R.HEALTHY
        _sb2.ever_reported = True
        _sb2.reported = {"queued": -1000000.0}
        _sb2.status_ts = time.monotonic()
        _s17_lie = _sb2.snapshot()["score"]
        _sb2.reported = {"queued": 500.0}
        _s17_honest = _sb2.snapshot()["score"]
        _sb2.status_ts = time.monotonic() - 3600.0
        _s17_blind = _sb2.snapshot()["score"]
        check("v1.2.17: snapshot score IS the placement score -- clamp + freshness gate (R6-C/P3-2, R6-D/P3)",
              _s17_lie == 0.0 and _s17_honest == 30000.0 and _s17_blind == 0.0,
              "lie=%s honest=%s blind=%s" % (_s17_lie, _s17_honest, _s17_blind))

        _he_cls = next(_k for _k in R.Router.__mro__[1:] if "handle_error" in _k.__dict__)
        _he_orig = _he_cls.handle_error
        _he_hits = []

        def _he_spy(_self, _request, _client):
            _he_hits.append(type(sys.exc_info()[1]).__name__)
        _he_cls.handle_error = _he_spy
        try:
            _hr17 = R.Router.__new__(R.Router)   # handle_error touches no state
            for _exc17 in (ConnectionAbortedError(10053, "wsa abort"), BrokenPipeError(),
                           ConnectionResetError(), TimeoutError(), ValueError("real fault")):
                try:
                    raise _exc17
                except BaseException:
                    _hr17.handle_error(None, ("127.0.0.1", 1))
        finally:
            _he_cls.handle_error = _he_orig
        check("v1.2.17: WinError-10053 aborts are silenced with the other hang-ups; faults still print (R6-C/P3-3)",
              _he_hits == ["ValueError"], str(_he_hits))

        _f4home = R.Backend("f4home", "http://127.0.0.1:9", "", cfg={})
        _f4alt = R.Backend("f4alt", "http://127.0.0.1:9", "", cfg={})
        _f4pool = R.Pool([_f4home, _f4alt], {})
        _f4alt.begin()                                 # what pick booked on the overflow
        _f4ends = []
        _f4end_real = _f4alt.end
        _f4alt.end = lambda: (_f4ends.append(1), _f4end_real())[1]
        _f4pool._overflow_pending[555] = ("f4lane", "f4home", "f4alt")
        _f4home.state = R.DOWN                         # home died mid-request too
        _f4place_real = _f4pool._place
        _f4pool._place = lambda **_kw: (None, False)   # nowhere to migrate onward to
        try:
            _f4late = _f4pool.overflow_rollback("f4lane", 555, "f4alt", 4096)
        finally:
            _f4pool._place = _f4place_real
        _f4early = _f4pool.overflow_rollback("f4lane", 999, "f4alt", 4096)  # pop miss: plain None,
        # the reservation stays with the caller's finally -- unchanged semantics
        check("v1.2.17: released verdict stops a double end() when rollback finds no box; early-None stays plain None (R6-C note-1)",
              _f4late is not None and _f4late[0] is None and _f4late[2] is False
              and len(_f4ends) == 1 and _f4alt.inflight == 0
              and _f4early is None and len(_f4ends) == 1,
              "late=%r ends=%s inflight=%s early=%r" % (_f4late, len(_f4ends), _f4alt.inflight, _f4early))

        _r5dir = tempfile.mkdtemp(prefix="r6keys_")
        try:
            _r5p = os.path.join(_r5dir, "router.keys.json")
            if os.name == "nt":
                _rp_real = os.replace
                _r5tries = []

                def _flaky_replace(src, dst):
                    _r5tries.append(1)
                    if len(_r5tries) < 3:
                        _err17 = OSError(5, "Access is denied")
                        _err17.winerror = 5
                        raise _err17
                    return _rp_real(src, dst)

                os.replace = _flaky_replace
                try:
                    R._write_keys_file(_r5p, {"u1": "sk-fake-retry"})
                finally:
                    os.replace = _rp_real
                _r5rt, _ = R._read_keys_file2(_r5p)
                check("v1.2.17: keys replace waits out a concurrent reader's WinError-5 window (R6-D/P2)",
                      len(_r5tries) == 3 and _r5rt == {"u1": "sk-fake-retry"},
                      "tries=%s roundtrip=%s" % (len(_r5tries), _r5rt))
            else:
                R._write_keys_file(_r5p, {"u1": "sk-fake-retry"})
                _r5rt, _ = R._read_keys_file2(_r5p)
                check("v1.2.17: keys write path intact off Windows (retry gate is nt-only) (R6-D/P2)",
                      _r5rt == {"u1": "sk-fake-retry"}, str(_r5rt))
        finally:
            for _n in os.listdir(_r5dir):
                try:
                    os.unlink(os.path.join(_r5dir, _n))
                except OSError:
                    pass
            try:
                os.rmdir(_r5dir)
            except OSError:
                pass
        # ---- smart placement C1: scaffold + L0 observation (design v4.1 §2/§9/§13) ----
        print("")
        print("S1) smart scaffold -- config, accumulator, OBS (design v4.1)")
        _sp_be = R.Backend("sp1", "http://127.0.0.1:9", cfg={"max_inflight": 4})
        _sp_be2 = R.Backend("sp2", "http://127.0.0.1:9", cfg={"max_inflight": 4})
        _sp_pool = R.Pool([_sp_be, _sp_be2], {"smart": {"smart_obs": True, "window_n": 1}})
        _sp_off = R.Pool([R.Backend("sp3", "http://127.0.0.1:9", cfg={})], {})
        check("S1: smart counters exist on the ledger, zero at birth (moves are diagnostics only)",
              all(_sp_pool.metrics[k] == 0 for k in
                  ("moves", "homecomings", "preview_passes", "move_gate_locked",
                   "shadow_would_moves", "shadow_loss_moves", "shadow_unresolved")),
              str({k: _sp_pool.metrics.get(k, "ABSENT") for k in ("moves", "preview_passes")}))
        check("S1: flags default ALL off -- a plain cfg runs the estimator nowhere (§9)",
              _sp_off.smart_any is False and _sp_pool.smart_any is True,
              "off=%s on=%s" % (_sp_off.smart_any, _sp_pool.smart_any))
        for _sp_m, _sp_p in (("POST", "/v1/messages"), ("POST", "/v1/messages/count_tokens"),
                             ("GET", "/v1/messages"), ("POST", "/v1/responses")):
            _sp_pool.note_completion(_sp_be, _sp_m, _sp_p, 5.0, None, 200)
        check("S1: class-filtered accumulator counts ONLY POST /v1/messages (§13-14)",
              _sp_be.sm["streams_s"] == 1 and abs(_sp_be.sm["dur_sum_s"] - 5.0) < 1e-9,
              "streams_s=%s dur=%.1f" % (_sp_be.sm.get("streams_s"), _sp_be.sm.get("dur_sum_s", -1)))
        _sp_off.note_completion(_sp_be2, "POST", "/v1/messages", 5.0, None, 200)
        check("S1: all flags OFF -- the accumulator never ticks (byte-silent scaffold)",
              _sp_be2.sm["streams_s"] == 0, "streams_s=%s" % _sp_be2.sm.get("streams_s"))
        _sp_be.ever_reported = True
        _sp_be.reported = {"serving": 0.0, "queued": 0.0}
        _sp_t = time.monotonic() + 100.0
        _sp_be.status_ts = _sp_t - 0.1
        for _i in range(20):
            _sp_be.sm["streams_s"] += 1
            _sp_be.sm["dur_sum_s"] += 300.0
        _sp_be._smart_tick_locked(_sp_pool.sm_cfg, _sp_t)
        check("S1: window T-bar = counter difference; n_min counts FILTERED completions (V3-09①②)",
              _sp_be.sm["t_bar_window"] is not None
              and abs(_sp_be.sm["t_bar_window"] - (5.0 + 20 * 300.0) / 21.0) < 1e-9
              and _sp_be.sm["degraded"] is False,
              "w=%s deg=%s" % (_sp_be.sm["t_bar_window"], _sp_be.sm["degraded"]))
        for _i in range(20):
            _sp_be.sm["streams_s"] += 1
            _sp_be.sm["dur_sum_s"] += 10.0
        _sp_be._smart_tick_locked(_sp_pool.sm_cfg, _sp_t + 1.0)
        for _i in range(20):
            _sp_be.sm["streams_s"] += 1
            _sp_be.sm["dur_sum_s"] += 300.0
        _sp_be.status_ts = _sp_t + 0.9
        _sp_be._smart_tick_locked(_sp_pool.sm_cfg, _sp_t + 1.0)
        check("S1: T̄_used = min(window, 3 x 24h rolling-min base) binds on a spike (V3-05/E3)",
              _sp_be.sm["t_bar_window"] is not None and abs(_sp_be.sm["t_bar_window"] - 300.0) < 1e-6
              and abs(_sp_be.sm["t_bar_used"] - 30.0) < 1e-6 and abs(_sp_be.sm["t_bar_base"] - 10.0) < 1e-6,
              "w=%s used=%s base=%s" % (_sp_be.sm["t_bar_window"], _sp_be.sm["t_bar_used"], _sp_be.sm["t_bar_base"]))
        _sp_be._smart_tick_locked(_sp_pool.sm_cfg, _sp_t + 2.0)
        check("S1: streams_s < n_min -- window None + degraded, T_bar_used = named DEFAULT_T̄ (F4; clamp-exempt E6③)",
              _sp_be.sm["t_bar_window"] is None and _sp_be.sm["degraded"] is True
              and _sp_be.sm["t_bar_used"] == 120.0,
              "w=%s deg=%s used=%s" % (_sp_be.sm["t_bar_window"], _sp_be.sm["degraded"], _sp_be.sm["t_bar_used"]))
        _sp_be.reported = {"serving": 4.0, "queued": 0.0}
        _sp_be.status_ts = _sp_t + 2.9
        _sp_be._smart_tick_locked(_sp_pool.sm_cfg, _sp_t + 3.0)
        _sp_c1 = _sp_be.sm["cong_streak"]
        _sp_be.status_ts = _sp_t + 3.9
        _sp_be._smart_tick_locked(_sp_pool.sm_cfg, _sp_t + 4.0)
        _sp_c2 = _sp_be.sm["cong_streak"]
        _sp_be.status_ts = _sp_t - 2.0          # 6.0s behind the tick clock: stale
        _sp_be._smart_tick_locked(_sp_pool.sm_cfg, _sp_t + 4.0)
        _sp_c3 = _sp_be.sm["cong_streak"]
        _sp_be.reported = {"serving": 0.0, "queued": 0.0}
        _sp_be.status_ts = _sp_t + 3.9
        _sp_be._smart_tick_locked(_sp_pool.sm_cfg, _sp_t + 4.0)
        _sp_c4 = _sp_be.sm["cong_streak"]
        check("S1: cong_streak counts fresh congested polls, FREEZES while stale, resets on idle (V3-09③)",
              (_sp_c1, _sp_c2, _sp_c3, _sp_c4) == (1, 2, 2, 0),
              "steps=%s" % (( _sp_c1, _sp_c2, _sp_c3, _sp_c4),))
        _sp_inf, _sp_req = _sp_be.inflight, _sp_be.stats["requests"]
        _sp_be.ever_reported = True
        _sp_be.status_ts = time.monotonic()
        _sp_be.accepts_placement()
        check("S1: accepts_placement is an un-ticked read -- no inflight++, no request tick (§13-17)",
              _sp_be.inflight == _sp_inf and _sp_be.stats["requests"] == _sp_req,
              "inflight %s->%s requests %s->%s" % (_sp_inf, _sp_be.inflight, _sp_req, _sp_be.stats["requests"]))
        _sp_snap = _sp_be.snapshot()
        check("S1: /stats carries the additive OBS panel incl. F13 failure_pressure proxy",
              all(_sp_snap.get(k, "ABSENT") != "ABSENT" or k == "cap_slots"
                  for k in ("t_bar_window_s", "t_bar_base_s", "t_bar_used_s", "t_bar_degraded",
                            "cong_streak", "failure_pressure"))
              and "cap_slots" in _sp_snap and isinstance(_sp_snap["failure_pressure"], float),
              str({k: _sp_snap.get(k, "ABSENT") for k in ("t_bar_window_s", "cong_streak", "failure_pressure")}))
        _sp_thr = threading.active_count()
        _sp_pool.note_completion(_sp_be, "POST", "/v1/messages", 1.0, None, 200)
        _sp_be._smart_tick_locked(_sp_pool.sm_cfg, time.monotonic())
        check("S1: the scaffold starts ZERO resident threads (S-2)",
              threading.active_count() == _sp_thr,
              "%d -> %d" % (_sp_thr, threading.active_count()))
        _sp_pay = [None] * 10
        _sp_be.sm["tick_n"] = 0                 # cadence is per-backend: count from here
        _sp_be.status_ts = _sp_t + 19.9
        for _i in range(10):
            _sp_pay[_i] = _sp_be._smart_tick_locked(_sp_pool.sm_cfg, _sp_t + 20.0 + _i * 0.001)
        check("S1: an OBS line is prepared exactly once per obs_every_polls tick, never otherwise",
              sum(1 for _p in _sp_pay if _p) == 1 and _sp_pay[-1],
              "emitted at %s" % [i for i, p in enumerate(_sp_pay) if p])
        _sp_pay_off = []
        for _i in range(10):
            _sp_pay_off.append(_sp_be._smart_tick_locked(_sp_off.sm_cfg, time.monotonic()))
        check("S1: smart_obs OFF -- no OBS line is ever prepared (default-off L0 with no exception, §1)",
              not any(_sp_pay_off), str([bool(p) for p in _sp_pay_off].count(True)))
        _sp_pA = R.Pool([R.Backend("mx1", "http://127.0.0.1:9", cfg={})], {"smart": {"smart_place": True}})
        _sp_pbA = R.validate_cfg({"smart": {"smart_place": True}}, _sp_pA, strict=False)
        check("S1: S-1 -- smart_place ON without a declared max_inflight is a named boot refusal",
              any("S-1" in _w for _k, _w in _sp_pbA),
              str(["%s: %s" % (k, w) for k, w in _sp_pbA])[:220])
        _sp_pB = R.Pool([R.Backend("mx2", "http://127.0.0.1:9", cfg={"max_inflight": 2})], {"smart": {}})
        _sp_pbB = R.validate_cfg({"smart": {"smart_obs": True}}, _sp_pB, strict=False)
        check("S1: S-1 does NOT demand mi for obs/shadow/preview -- only place/move do",
              not any("S-1" in _w for _k, _w in _sp_pbB), str(_sp_pbB)[:200])
        _sp_pC = R.Pool([R.Backend("mx3", "http://127.0.0.1:9", cfg={})], {"smart": {"smart_obs": "false"}})
        _sp_pbC = R.validate_cfg({"smart": {"smart_obs": "false"}}, _sp_pC, strict=False)
        check("S1: a string \"false\" flag is refused BY NAME -- the truthy-string trap stays closed",
              any(_k == "smart.smart_obs" for _k, _w in _sp_pbC), str(_sp_pbC)[:200])
        _sp_pD = R.Pool([R.Backend("mx4", "http://127.0.0.1:9", cfg={})], {"smart": {"k_gainn": 3}})
        _sp_pbD = R.validate_cfg({"smart": {"k_gainn": 3}}, _sp_pD, strict=False)
        check("S1: an unknown smart.* knob is not a problem (warn+ignore doctrine) -- never silently trusted",
              not any(_k.startswith("smart") for _k, _w in _sp_pbD), str(_sp_pbD)[:200])
        # ---- smart placement C2: L1 cap_read (design §8 whitelist) ----
        print("")
        print("S2) smart L1 -- cap_slots: one whitelisted key, never a walk (design S8)")
        _cap_ok = '{"activity":{"in_flight":3},"concurrency":{"serving":8}}'
        _cap_junk = [
            ("string digits", '{"concurrency":{"serving":"8"}}'),
            ("bool true -- the truthy family", '{"concurrency":{"serving":true}}'),
            ("zero slots", '{"concurrency":{"serving":0}}'),
            ("negative", '{"concurrency":{"serving":-2}}'),
            ("fractional", '{"concurrency":{"serving":2.5}}'),
            ("NaN literal", '{"concurrency":{"serving":NaN}}'),
            ("Infinity literal", '{"concurrency":{"serving":Infinity}}'),
            ("null", '{"concurrency":{"serving":null}}'),
            ("wrong parent", '{"pools":{"serving":8}}'),
            ("wrong child", '{"concurrency":{"max":8}}'),
            ("flat dotted key is not the path", '{"concurrency.serving":8}'),
            ("body is a list", '[{"concurrency":{"serving":8}}]'),
            ("body not JSON", 'concurrency_serving 8\n'),
            ("serving is an object", '{"concurrency":{"serving":{"now":8}}}'),
            ("past the sane ceiling", '{"concurrency":{"serving":1000001}}'),
        ]
        check("S2: the whitelist key reads to a slot count, integral float included (isolation 2: exact path)",
              R._read_cap_slots(_cap_ok) == 8
              and R._read_cap_slots('{"concurrency":{"serving":8.0}}') == 8,
              str(R._read_cap_slots(_cap_ok)))
        check("S2: no near-miss shape ever reads -- the reader NEVER walks, one path only (§8)",
              all(R._read_cap_slots(_b) is None for _n, _b in _cap_junk),
              str([_n for _n, _b in _cap_junk if R._read_cap_slots(_b) is not None]))
        _cap_pool_off, _cap_be_off = R.Pool([], {}), R.Backend("capoff", "http://127.0.0.1:9", cfg={})
        _cap_pool_on = R.Pool([], {"smart": {"smart_cap_read": True}})
        _cap_be_on = R.Backend("capon", "http://127.0.0.1:9", cfg={})
        check("S2: the cap flag alone arms the scaffold (smart_any True, no behavior layer)",
              _cap_pool_off.smart_any is False and _cap_pool_on.smart_any is True)
        _cap_calls = []
        _cap_real = R._read_cap_slots
        R._read_cap_slots = lambda _b: (_cap_calls.append(1), _cap_real(_b))[1]
        try:
            _cap_pol_off = R.StatusPoller(_cap_pool_off, {})
            _cap_pol_off._get = lambda be, path: (200, _cap_ok)
            _cap_pol_off._poll(_cap_be_off)
            check("S2: flag OFF -- the reader is never invoked and cap_slots stays None (isolation 1)",
                  not _cap_calls and _cap_be_off.cap_slots is None,
                  "calls=%d cap=%s" % (len(_cap_calls), _cap_be_off.cap_slots))
            _cap_pol_on = R.StatusPoller(_cap_pool_on, {})
            _cap_pol_on._get = lambda be, path: (200, _cap_ok)
            _cap_pol_on._poll(_cap_be_on)
            check("S2: flag ON fresh poll -- cap lands AND the load numbers are untouched by the decoy "
                  "(isolation 3: cap feeds ONLY cap_slots)",
                  len(_cap_calls) > 0 and _cap_be_on.cap_slots == 8
                  and _cap_be_on.snapshot()["reported"]["serving"] == 3.0,
                  "cap=%s serving=%s" % (_cap_be_on.cap_slots, _cap_be_on.snapshot()["reported"]["serving"]))
            _cap_pol_on._get = lambda be, path: (None, "refused")
            _cap_pol_on._poll(_cap_be_on)
            check("S2: an unreachable box FREEZES cap_slots -- only fresh commits write it",
                  _cap_be_on.cap_slots == 8, "cap=%s" % _cap_be_on.cap_slots)
            _cap_junk_hits = []
            for _n, _b in _cap_junk:
                _bj = R.Backend("capj", "http://127.0.0.1:9", cfg={})
                _cap_pol_j = R.StatusPoller(_cap_pool_on, {})
                _cap_pol_j._get = lambda be, path, _body=_b: (200, _body)
                _cap_pol_j._poll(_bj)
                if _bj.cap_slots is not None:
                    _cap_junk_hits.append(_n)
            check("S2: a junk-shaped capacity is refused at the write point -- cap_slots stays None",
                  not _cap_junk_hits, str(_cap_junk_hits))
            _bt = R.Backend("capk", "http://127.0.0.1:9", cfg={"max_inflight": 4})
            _bt.cap_slots = 2
            _bt.ever_reported = True
            _bt.reported = {"serving": 2.0, "queued": 0.0}
            _bt.status_ts = time.monotonic()
            _bt._smart_tick_locked(_cap_pool_on.sm_cfg, time.monotonic())
            check("S2: k_b = min(max_inflight, cap_slots) -- the declared cap tightens congestion",
                  _bt.sm["cong_streak"] == 1, "streak=%s" % _bt.sm["cong_streak"])
        finally:
            R._read_cap_slots = _cap_real
        # ---- smart placement C3: affinity origin field (design S13-20) ----
        print("")
        print("S3) affinity origin -- who seated this lane, and does it survive a restamp (S13-20)")
        _ob1 = R.Backend("ob1", "http://127.0.0.1:9", cfg={})
        _ob2 = R.Backend("ob2", "http://127.0.0.1:9", cfg={})
        _opool = R.Pool([_ob1, _ob2], {})
        _opool.affinity["legacy"] = ("ob1", time.monotonic())   # pre-origin 2-form
        check("S3: readers tolerate the legacy 2-form -- _affinity_get reads it and RESTAMPS to 3-form",
              _opool._affinity_get("legacy") == "ob1"
              and len(_opool.affinity["legacy"]) == 3 and _opool.affinity["legacy"][2] == "sticky",
              str(_opool.affinity.get("legacy")))
        check("S3: status() counts in v[0]-form -- a wider value never breaks the monitor feed",
              _opool.status()["affinity_by_backend"].get("ob1") == 1)
        _loud = False
        try:
            _opool._affinity_put("noorigin", "ob1")
        except TypeError:
            _loud = True
        check("S3: _affinity_put has NO origin default -- a missed call site dies LOUD, never defaults",
              _loud and "noorigin" not in _opool.affinity)
        _opool._affinity_put("tr1", "ob2", "transient")
        _opool._affinity_get("tr1")
        check("S3: restamp preserves ANY origin -- transient survives a sticky hit intact",
              _opool.affinity["tr1"][2] == "transient" and _opool.affinity["tr1"][0] == "ob2",
              str(_opool.affinity.get("tr1")))
        _r1 = _opool.pick("lane1", pin="ob1")
        check("S3: the pin seat writes origin=pin",
              _r1[1] == "pinned" and _opool.affinity["lane1"][2] == "pin",
              "%s / %s" % (_r1[1], _opool.affinity["lane1"][2] if len(_opool.affinity["lane1"]) > 2 else "2-FORM"))
        _r2 = _opool.pick("lane1")
        _r3 = _opool.pick("lane1")
        check("S3: two sticky hits restamp the row -- origin STAYS pin (§13-20: hits must not launder an operator pin)",
              _r2[1] == "sticky" and _r3[1] == "sticky" and _opool.affinity["lane1"][2] == "pin",
              "reasons=%s,%s origin=%s" % (_r2[1], _r3[1], _opool.affinity["lane1"][2]))
        _r4 = _opool.pick("lane2")
        check("S3: fresh placement seats origin=sticky",
              _r4[1] == "placed" and _opool.affinity["lane2"][2] == "sticky")
        _od = _opool.status().get("affinity_origin", "ABSENT")
        check("S3: /stats publishes the origin distribution (who owns the table, right now)",
              _od != "ABSENT" and _od.get("pin") == 1 and _od.get("sticky") == 2
              and _od.get("transient") == 1, str(_od))
        # ---- smart placement C4: J engine + window discipline + shadow ledger + release gate ----
        print("")
        print("S4) smart L2 -- J engine + would-move ledger + release gate (design S2/S3/S9/E5/D9/D14)")

        def _jbox(jid, mi=4, tbar=100.0, serving=0.0, cap=None):
            b = R.Backend(jid, "http://127.0.0.1:9", cfg={"max_inflight": mi})
            if cap is not None:
                b.cap_slots = cap
            b.ever_reported = True
            b.reported = {"serving": serving, "queued": 0.0}
            b.status_ts = time.monotonic()
            b.sm["t_bar_used"] = tbar
            b.sm["t_bar_window"] = tbar
            return b

        class _LSpy(R.Backend):
            def load_score(self):
                return _LSpy.scores.get(self.id, 0.0)

        _LSpy.scores = {}
        _jcfg = {"smart": {"smart_shadow": True, "window_n": 1, "kappa_hat": 0.01,
                           "w_cour": 1.0, "k_gain": 2.0, "shadow_cycle_s": 60.0}}
        _jp = R.Pool([], _jcfg)
        check("S4: k_b = min(mi, cap_slots) with honest None when nothing is declared (S2)",
              R._k_b_of(_jbox("jb")) == 4 and R._k_b_of(_jbox("jc", mi=9, cap=2)) == 2
              and R._k_b_of(R.Backend("jx", "http://127.0.0.1:9", cfg={})) is None)
        _pw0 = _jp._j_parts(_jbox("w0", serving=0.0), time.monotonic(), 0, 4.0)
        _pw1 = _jp._j_parts(_jbox("w1", serving=4.0), time.monotonic(), 0, 4.0)
        _pw2 = _jp._j_parts(_jbox("w2", serving=8.0), time.monotonic(), 0, 4.0)
        check("S4: Ŵ = max(0, L-k+[L>=k])/max(1,k) x T̄ -- zero under k_b, +1 entry AT the boundary (S2)",
              _pw0["W"] == 0.0 and abs(_pw1["W"] - 0.25 * 100.0) < 1e-9
              and abs(_pw2["W"] - 1.25 * 100.0) < 1e-9,
              "W=%s/%s/%s" % (_pw0["W"], _pw1["W"], _pw2["W"]))
        _jw = _jbox("jw", serving=2.0)
        _pjw = _jp._j_parts(_jw, time.monotonic(), 8000, 4.0)
        check("S4: J = R̂xŴ + Ĉ + X exactly -- Ĉ=len(body)/4 x κ̂, X = external load x T̄/k (one currency, S2)",
              abs(_pjw["C"] - 20.0) < 1e-9 and abs(_pjw["X"] - 50.0) < 1e-9
              and abs(_pjw["J"] - (4.0 * _pjw["W"] + 20.0 + 50.0)) < 1e-9, str(_pjw))
        _jstale = R.Backend("jstale", "http://127.0.0.1:9", cfg={"max_inflight": 4})
        _jstale.ever_reported = True
        _jstale.reported = {"serving": 2.0, "queued": 0.0}
        _jstale.status_ts = time.monotonic() - 999.0
        _jstale.sm["t_bar_used"] = 50.0
        check("S4: stale feed / no k_b / no T̄ are MISSING inputs -- J says None, never guesses (F1/F5)",
              _jp._j_parts(_jstale, time.monotonic(), 0, 4.0) is None
              and _jp._j_parts(_jbox("jmi", mi=None), time.monotonic(), 0, 4.0) is None)
        _jtie_a, _jtie_b = _jbox("ta"), _jbox("tb", serving=2.0)   # J=20 vs J=70
        _jtie_a.status_ts = _jtie_b.status_ts = time.monotonic()
        _jp0k = R.Pool([], {"smart": {"smart_place": True, "kappa_hat": 0.01, "w_cour": 1.0}})
        _LSpy.scores = {"A": 99.0, "B": 1.0}
        _a = _LSpy("A", "http://127.0.0.1:9", cfg={"max_inflight": 4})
        _a.ever_reported = True; _a.reported = {"serving": 0.0, "queued": 0.0}
        _a.status_ts = time.monotonic(); _a.sm["t_bar_used"] = 100.0; _a.sm["t_bar_window"] = 100.0
        _b = _LSpy("B", "http://127.0.0.1:9", cfg={"max_inflight": 4})
        _b.ever_reported = True; _b.reported = {"serving": 2.0, "queued": 0.0}
        _b.status_ts = time.monotonic(); _b.sm["t_bar_used"] = 100.0; _b.sm["t_bar_window"] = 100.0
        _ord_default = _jp0k._smart_order([_b, _a], time.monotonic(), 8000, 4.0)
        check("S4: k_eps=0 (default) -- J orders outright; only EXACT ties fall to load_score (S3 band head)",
              _ord_default and [x.id for x in _ord_default] == ["A", "B"],
              str([x.id for x in _ord_default] if _ord_default else _ord_default))
        _jp3k = R.Pool([], {"smart": {"smart_place": True, "k_eps": 3.0, "kappa_hat": 0.01, "w_cour": 1.0}})
        _ord_band = _jp3k._smart_order([_a, _b], time.monotonic(), 8000, 4.0)
        check("S4: k_eps relative band -- inside the band load_score orders, NOT raw J and NOT a draw (E6①)",
              _ord_band and [x.id for x in _ord_band] == ["B", "A"],
              str([x.id for x in _ord_band] if _ord_band else _ord_band))
        _ord_degraded = _jp0k._smart_order([_a, _b, _jstale], time.monotonic(), 8000, 4.0)
        check("S4: ONE candidate with missing inputs degrades the WHOLE round to today's order (E6② round-level)",
              _ord_degraded is None)
        _jsu = _LSpy("S", "http://127.0.0.1:9", cfg={"max_inflight": 4})
        _jsu.ever_reported = True; _jsu.reported = {"serving": 0.0, "queued": 0.0}
        _jsu.status_ts = time.monotonic(); _jsu.sm["t_bar_used"] = 1.0; _jsu.sm["t_bar_window"] = 1.0
        _jsu.state = R.SUSPECT
        _ord_susp = _jp3k._smart_order([_a, _b, _jsu], time.monotonic(), 8000, 4.0)
        check("S4: SUSPECT leaves the J candidate face while a HEALTHY remains; all-SUSPECT = today (F11)",
              _ord_susp is not None and all(x.id != "S" for x in _ord_susp)
              and _jp3k._smart_order([_jsu], time.monotonic(), 8000, 4.0) is None,
              str([x.id for x in _ord_susp] if _ord_susp is not None else None))
        # -- window discipline: N ticks per window, the window HOLDS in between (S2/V3-09①) --
        _wp = R.Pool([], {"smart": {"smart_obs": True}})
        _wb = R.Backend("wb", "http://127.0.0.1:9", cfg={})
        _wb.ever_reported = True
        _wb.reported = {"serving": 0.0, "queued": 0.0}
        _wt = time.monotonic() + 5000.0
        _wb.status_ts = _wt
        _wb.sm["streams_s"] = 25
        _wb.sm["dur_sum_s"] = 250.0
        for _i in range(9):
            _wb._smart_tick_locked(_wp.sm_cfg, _wt + 0.001 * _i)
        check("S4: 25 samples but the window diffs on N=10 boundaries only -- before the first boundary "
              "T̄ is None (no opinion yet), so J stays silent and the round falls back honestly",
              _wb.sm["t_bar_window"] is None and _wb.sm["t_bar_used"] is None,
              str((_wb.sm["t_bar_window"], _wb.sm["t_bar_used"])))
        _wb._smart_tick_locked(_wp.sm_cfg, _wt + 0.0095)
        check("S4: tick #10 opens the window -- mean over FILTERED completions",
              _wb.sm["t_bar_window"] is not None and abs(_wb.sm["t_bar_window"] - 10.0) < 1e-9
              and _wb.sm["degraded"] is False and _wb.sm["t_bar_used"] == 10.0,
              str((_wb.sm["t_bar_window"], _wb.sm["t_bar_used"])))
        _wb.sm["streams_s"] += 5
        _wb.sm["dur_sum_s"] += 450.0
        for _i in range(11, 20):
            _wb._smart_tick_locked(_wp.sm_cfg, _wt + 0.001 * _i)
        check("S4: between windows the window HOLDS -- no half-window mean, no flapping (S2)",
              abs(_wb.sm["t_bar_window"] - 10.0) < 1e-9, str(_wb.sm["t_bar_window"]))
        _wb._smart_tick_locked(_wp.sm_cfg, _wt + 0.0195)
        check("S4: next window had only 5 FILTERED samples -- back to DEFAULT_T̄=120 + degraded (F4)",
              _wb.sm["t_bar_window"] is None and _wb.sm["degraded"] is True
              and _wb.sm["t_bar_used"] == 120.0, str((_wb.sm["t_bar_window"], _wb.sm["t_bar_used"])))
        # -- shadow ledger: the mover's WOULD-BE measured on observations only (E5) --
        _sh_home = _jbox("sh", serving=8.0)
        _sh_home.sm["t_bar_used"] = 300.0
        _sh_home.sm["t_bar_window"] = 300.0
        _sh_home.sm["cong_streak"] = 2
        _sh_tgt = _jbox("st", serving=0.0)
        _sh_tgt.sm["t_bar_used"] = 30.0
        _sh_tgt.sm["t_bar_window"] = 30.0
        _shp = R.Pool([_sh_home, _sh_tgt], _jcfg)
        _shp._affinity_put("sl", "sh", "sticky")
        _rs = _shp.pick("sl", body_len=8000)
        check("S4: congested home + idle target + net inequality -- a would-move SAMPLE opens; the lane does NOT move (L2)",
              _rs[1] == "sticky" and _rs[0].id == "sh"
              and _shp.metrics["shadow_would_moves"] == 1 and "sl" in _shp._shadow_open,
              "%s wm=%s open=%s" % (_rs[1], _shp.metrics["shadow_would_moves"], list(_shp._shadow_open)))
        _shp.note_completion(_sh_home, "POST", "/v1/messages", 50.0, "sl", 200)
        _shp.note_completion(_sh_home, "POST", "/v1/messages", 70.0, "sl", 200)
        _shp.note_completion(_sh_home, "POST", "/v1/messages", 9.0, "other-lane", 200)
        _cyc0 = _shp._shadow_bucket
        _shp._shadow_roll((_cyc0 + 1) * 60.0 + 1.0)
        _c = _shp._shadow_cyc[_cyc0]
        check("S4: cycle close settles the sample -- MEDIAN of the lane's real home durations vs raw target window + Ĉ (D14/E5)",
              _c["samples"] == 1 and _c["resolved"] == 1 and _c["loss"] == 0
              and _shp.metrics["shadow_loss_moves"] == 0 and _c["unresolved"] == 0,
              str(_c))
        _sh_home.sm["cong_streak"] = 2
        _sh_home.inflight = 0
        _shp.pick("sl", body_len=8000)
        _shp.note_completion(_sh_home, "POST", "/v1/messages", 10.0, "sl", 200)
        _shp.note_completion(_sh_home, "POST", "/v1/messages", 14.0, "sl", 200)
        _cyc1 = _shp._shadow_bucket
        _shp._shadow_roll((_cyc1 + 1) * 60.0 + 1.0)
        _c2 = _shp._shadow_cyc[_cyc1]
        check("S4: home median 12 < target 30 + Ĉ 20 -- that would-move counts as a LOSS (the gate's currency)",
              _c2["resolved"] == 1 and _c2["loss"] == 1 and _shp.metrics["shadow_loss_moves"] == 1,
              str(_c2))
        _shp._affinity_put("orphan", "sh", "sticky")
        _shp.pick("orphan", body_len=8000)
        _cyc2 = _shp._shadow_bucket
        _shp._shadow_roll((_cyc2 + 1) * 60.0 + 1.0)
        check("S4: a would-move with NO post-decision turn resolves UNRESOLVED -- honest count, never silently dropped (D13)",
              _shp._shadow_cyc[_cyc2]["unresolved"] == 1
              and _shp.metrics["shadow_unresolved"] == 1 and "orphan" not in _shp._shadow_open,
              str(_shp._shadow_cyc[_cyc2]))
        _sh_tgt.sm["t_bar_window"] = None
        _before_wm = _shp.metrics["shadow_would_moves"]
        _sh_home.sm["cong_streak"] = 2
        _sh_home.inflight = 0
        _shp._affinity_put("deg", "sh", "sticky")
        _shp.pick("deg", body_len=8000)
        check("S4: target window below n_min (degraded) -- the sample is EXCLUDED, not guessed around (D9①)",
              _shp.metrics["shadow_would_moves"] == _before_wm and "deg" not in _shp._shadow_open)
        _off_home = _jbox("oh", serving=8.0)
        _off_home.sm["cong_streak"] = 2
        _offp = R.Pool([_off_home, _jbox("ot")], {})
        _offp._affinity_put("ol", "oh", "sticky")
        _offp.pick("ol", body_len=8000)
        check("S4: shadow OFF -- no lane state, no sample, no decision: the ledger stays byte-silent (§9)",
              not _offp._shadow_open and not _offp._lane
              and _offp.metrics["shadow_would_moves"] == 0)
        _st = {"k": None}
        for _i in range(70):
            _st["k"] = _shp._lane_touch("rlane")
        check("S4: R̂ rolls with observed turns, clamped [1,64] with init 4 for unseen lanes (O3 honest)",
              _shp._lane_touch("fresh")["R_hat"] == 4.0 and _st["k"]["turns"] == 70
              and _st["k"]["R_hat"] == 64.0, str(_st["k"]))
        _gp = R.Pool([], {"smart": {"smart_shadow": True, "release_gate_shadow_cycles": 2,
                                    "release_gate_min_would_moves": 20}})
        check("S4: release gate starts CLOSED -- zero completed cycles means zero evidence, and zero samples never ships (E5)",
              _gp._release_gate_open() is False)
        _gp._shadow_done = [{"cycle": 1, "samples": 5, "resolved": 5, "loss": 0, "unresolved": 0},
                            {"cycle": 2, "samples": 12, "resolved": 12, "loss": 0, "unresolved": 0}]
        check("S4: 17 resolved < min_would_moves=20 -- gate STAYS locked (禁空轉)", _gp._release_gate_open() is False)
        _gp._shadow_done[1]["samples"] = _gp._shadow_done[1]["resolved"] = 16
        check("S4: two loss-free cycles and 21 resolved -- gate OPEN (§9 data gate)",
              _gp._release_gate_open() is True)
        _gp._shadow_done[-1]["loss"] = 1
        check("S4: one loss in the last two cycles -- gate closed again (虧搬率 must be ZERO, not low)",
              _gp._release_gate_open() is False)
        del _gp._shadow_done[-1]
        check("S4: fewer than release_gate_shadow_cycles completed cycles -- closed regardless of pool size",
              _gp._release_gate_open() is False)
        _gst = _gp.status()
        check("S4: OBS exposes the gate and the cycle panel to /stats (S11)",
              _gst["release_gate_open"] is False and _gst["shadow_cycles"][-1]["samples"] == 5,
              str(_gst.get("shadow_cycles")))
        # ---- smart placement C5: L3 smart_place -- the placement face walks J ----
        print("")
        print("S5) smart L3 -- placement walks J inside the tier; ties keep today's floor (S3)")

        def _ube(bid, serving=0.0, tbar=100.0, mi=8, cap=None, debt=0, ri=False):
            b = R.Backend(bid, "http://127.0.0.1:9",
                          cfg={"max_inflight": mi, "require_idle": ri})
            b.ever_reported = True
            b.reported = {"serving": serving, "queued": 0.0}
            b.status_ts = time.monotonic()
            b.cap_slots = cap
            b.sm["t_bar_used"] = tbar
            b.sm["t_bar_window"] = tbar
            if debt:
                b._ghost_debt = [time.monotonic() + 60.0] * debt
            return b

        # Identical VISIBLE load on both boxes (reported 4.0, inflight 0) --
        # today's order sees a tie and spreads on the jitter floor. J sees the
        # difference: UA is an 8-slot promise over a 100s window (X=4x100/8=50,
        # J=70); UB declared 4 slots, rides exactly its boundary (W entry term
        # x 1s window), and four ghost debts forgive its courtesy (X=0, J=21).
        _uA, _uB = _ube("UA", serving=4.0), _ube("UB", serving=4.0, tbar=1.0, cap=4, debt=4)
        _upool = R.Pool([_uA, _uB], {"smart": {"smart_place": True, "kappa_hat": 0.01, "w_cour": 1.0}})
        _oA, _oB = _ube("OA", serving=4.0), _ube("OB", serving=4.0, tbar=1.0, cap=4, debt=4)
        _uoff = R.Pool([_oA, _oB], {})
        _upicks, _opicks = [], []
        for _i in range(20):
            for _b in (_uA, _uB, _oA, _oB):
                _b.inflight = 0
            _upicks.append(_upool._place(body_len=8000)[0].id)
            _opicks.append(_uoff._place()[0].id)
        check("S5: smart_place ON -- J reads what load_score cannot see (declared cap, T̄, ghost debt): J=21 beats J=70 every single time",
              set(_upicks) == {"UB"}, str(sorted(set(_upicks))))
        check("S5: OFF, the same pair stays today's tie -- the fan-out floor still spreads on load_score's jitter (no regression)",
              {"OA", "OB"} == set(_opicks), str(sorted(set(_opicks))))
        _udown = _ube("UD", serving=0.0, tbar=1.0)
        _udown.state = R.DOWN
        _ord_down = _upool._smart_order([_udown, _ube("UB2", serving=0.0)], time.monotonic(), 0, 4.0)
        check("S5: a DOWN box sorts LAST in a J round whatever its J says -- the trial stays behind the living",
              [x.id for x in _ord_down] == ["UB2", "UD"], str([x.id for x in _ord_down]))
        _uqA, _uqB = _ube("QA", serving=10.0, mi=2), _ube("QB", serving=2.0, mi=2)
        _uqA.inflight = _uqB.inflight = 2
        _uqp = R.Pool([_uqA, _uqB], {"smart": {"smart_place": True, "kappa_hat": 0.01, "w_cour": 1.0}})
        _q_be, _q_res = _uqp._place(body_len=8000)
        check("S5: queue-anyway fallback queues at the J-cheapest box, not the load_score-earliest (drain face)",
              _q_res is False and _q_be.id == "QB", "%s res=%s" % (_q_be.id, _q_res))
        # -- HTTP: one real boot with the flag ON: spread floor under the J-tie form + S-1's real door --
        _sp_a = FakeStrata(9175, "sa", hold=0.15)
        _sp_b = FakeStrata(9174, "sb", hold=0.15)
        _sp_a.start()
        _sp_b.start()
        with open("smart_place_probe.json", "w") as _ff:
            json.dump({"listen": "127.0.0.1", "port": 9176, "status_interval": 0.2,
                       "backends": [{"id": "sa", "url": "http://127.0.0.1:9175", "max_inflight": 8,
                                     "require_idle": True},
                                    {"id": "sb", "url": "http://127.0.0.1:9174", "max_inflight": 8,
                                     "require_idle": True}],
                       "smart": {"smart_obs": True, "smart_place": True, "n_min": 1}}, _ff)
        with open("smart_s1_probe.json", "w") as _ff:
            json.dump({"listen": "127.0.0.1", "port": 9173,
                       "backends": [{"id": "sa", "url": "http://127.0.0.1:9175", "max_inflight": 8},
                                    {"id": "sb", "url": "http://127.0.0.1:9174"}],
                       "smart": {"smart_place": True}}, _ff)
        _proc_sp = subprocess.Popen([sys.executable, ROUTER, "--config", "smart_place_probe.json",
                                     "--log-level", "WARNING"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        _proc_s1 = subprocess.Popen([sys.executable, ROUTER, "--config", "smart_s1_probe.json"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            check("S5: S-1's real door -- smart_place ON with an undeclared max_inflight dies at boot, non-zero (§13-9)",
                  wait_for(lambda: _proc_s1.poll() is not None, 15)
                  and _proc_s1.returncode not in (0, None),
                  "rc=%s" % _proc_s1.returncode)
            check("S5: a legal smart boot comes up green",
                  wait_for(lambda: get(9176, "/healthz")[0] == 200, 25))
            # warm the boxes so a real T-bar window opens somewhere: sequential
            # lanes on require_idle ties spread by jitter, windows open on the
            # next 10-tick boundary (and honestly decay -- S4 pinned that, the
            # live panel must show the OPENING, racing the decay is the flake)
            for _i in range(4):
                call(9176, "/v1/messages", conv("warm%d" % _i), timeout=30)
            check("S5: the OBS panel is ALIVE on a smart boot -- a real T-bar window opens under traffic (S11)",
                  wait_for(lambda: any(
                      stats(9176)["backends"][i]["t_bar_window_s"] is not None
                      for i in range(2)), 30))
            _sp_codes = []
            for _i in range(8):
                st, _h, _bd, _w = call(9176, "/v1/messages", conv("spread%d" % _i), timeout=60)
                _sp_codes.append(st)
            _st2 = stats(9176)
            _od2 = _st2["router"].get("affinity_origin", {})
            check("S5: fan-out floor under the J-tie form -- 8 same-shape lanes all placed, all homed sticky (§13-15)",
                  all(_c == 200 for _c in _sp_codes) and _od2.get("sticky", 0) >= 8,
                  "codes=%s origins=%s" % (sorted(set(_sp_codes)), _od2))
            check("S5: ON boot reports estimator_mode=J in every box's OBS row",
                  all(b["estimator_mode"] == "J" for b in _st2["backends"]),
                  str([b["estimator_mode"] for b in _st2["backends"]]))
        finally:
            _term(_proc_sp)
            if _proc_s1.poll() is None:
                _term(_proc_s1)
            _sp_a.kill()
            _sp_b.kill()
        # ---- smart placement C6: L4 smart_preview -- a preview passes, it never homes ----
        print("")
        print("S6) smart L4 -- the preview ledger tells the truth (preview_passes, §7)")
        _pvA, _pvB = _ube("VA"), _ube("VB")
        _pvp = R.Pool([_pvA, _pvB], {"smart": {"smart_preview": True}})
        _pvp._affinity_put("lane-a", "VA", "sticky")
        _b, _rs, _res, _tk = _pvp.pick("lane-a", preview=True)
        check("S6: preview at a homed lane routes home, ticks ZERO sticky_hits -- preview_passes pays instead (§7)",
              _rs == "sticky" and _b.id == "VA" and _pvp.metrics["sticky_hits"] == 0
              and _pvp.metrics["preview_passes"] == 1, "%s pv=%s" % (_rs, _pvp.metrics["preview_passes"]))
        _b2, _rs2, _res2, _ = _pvp.pick("lane-fresh", preview=True)
        check("S6: preview finds a box but writes NO home and ticks no new_placements -- 跳寫家",
              _res2 and _pvp._affinity_get("lane-fresh") is None
              and _pvp.metrics["new_placements"] == 0 and _pvp.metrics["preview_passes"] == 2,
              "%s res=%s row=%s" % (_rs2, _res2, _pvp._affinity_get("lane-fresh")))
        _pvA.state = R.DOWN
        _b3, _rs3, _, _ = _pvp.pick("lane-a", preview=True)
        check("S6: preview at a DEAD home exiles nothing -- the lane keeps its row, no drop, no migrations tick",
              _pvA.state == R.DOWN and _pvp._affinity_get("lane-a") == "VA"
              and _pvp.metrics["migrations"] == 0 and _pvp.metrics["preview_passes"] == 3,
              "row=%s mig=%s" % (_pvp._affinity_get("lane-a"), _pvp.metrics["migrations"]))
        _pvo = R.Pool([_ube("HO", serving=1.0, ri=True), _ube("HO2")], {"smart": {"smart_preview": True}})
        _pvo._affinity_put("lane-o", "HO", "sticky")
        _b4, _rs4, _, _tk4 = _pvo.pick("lane-o", preview=True)
        check("S6: a preview NEVER overflows a lane -- no provisional re-home stashed, a token count exiles nobody",
              _tk4 is None and len(_pvo._overflow_pending) == 0 and _pvo._affinity_get("lane-o") == "HO",
              "tk=%s pend=%s" % (_tk4, len(_pvo._overflow_pending)))
        _pvs = R.Pool([_pvsh := _ube("SH", serving=8.0, cap=8), _ube("ST")],
                      {"smart": {"smart_shadow": True, "smart_preview": True, "kappa_hat": 0.01}})
        _pvsh.sm["cong_streak"] = 2
        _pvs._affinity_put("lane-s", "SH", "sticky")
        _pvs.pick("lane-s", preview=True)
        check("S6: a preview is not a conversation turn -- no lane state, no shadow sample on a congested home",
              "lane-s" not in _pvs._lane and not _pvs._shadow_open, str(list(_pvs._lane)))
        _ofo = R.Pool([_ube("OC"), _ube("OD")], {})
        _ofo.pick("off-lane", preview=True)
        check("S6: OFF -- preview is byte-for-byte today's request: home written, new_placements ticked, preview_passes untouched (§13-8)",
              _ofo._affinity_get("off-lane") is not None and _ofo.metrics["new_placements"] == 1
              and _ofo.metrics["preview_passes"] == 0)
        _pv_a = FakeStrata(9171, "pa", hold=0.1)
        _pv_b = FakeStrata(9170, "pb", hold=0.1)
        _pv_a.start()
        _pv_b.start()
        with open("smart_preview_probe.json", "w") as _ff:
            json.dump({"listen": "127.0.0.1", "port": 9172, "status_interval": 0.5,
                       "backends": [{"id": "pa", "url": "http://127.0.0.1:9171"},
                                    {"id": "pb", "url": "http://127.0.0.1:9170"}],
                       "smart": {"smart_preview": True}}, _ff)
        _proc_pv = subprocess.Popen([sys.executable, ROUTER, "--config", "smart_preview_probe.json",
                                     "--log-level", "WARNING"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            check("S6: a legal preview boot comes up green",
                  wait_for(lambda: get(9172, "/healthz")[0] == 200, 25))
            _hm = call(9172, "/v1/messages", conv("pvhome"), timeout=30)
            _hp = call(9172, "/v1/messages/count_tokens", conv("pvhome"), timeout=30)
            check("S6: live preview answers from HOME with byte-identical placement headers (placed/sticky words, no new header)",
                  _hm[0] == 200 and _hp[0] == 200
                  and _hm[1].get("x-strata-placement") == "placed"
                  and _hp[1].get("x-strata-placement") == "sticky"
                  and _hp[1].get("x-strata-backend") == _hm[1].get("x-strata-backend"),
                  "%s/%s @%s/%s" % (_hm[1].get("x-strata-placement"), _hp[1].get("x-strata-placement"),
                                    _hm[1].get("x-strata-backend"), _hp[1].get("x-strata-backend")))
            _f1 = call(9172, "/v1/messages/count_tokens", conv("pvfresh"), timeout=30)
            _f2 = call(9172, "/v1/messages", conv("pvfresh"), timeout=30)
            check("S6: live fresh preview places but homes nothing -- the conversation still PLACES when it arrives",
                  _f1[0] == 200 and _f1[1].get("x-strata-placement") == "placed"
                  and _f2[1].get("x-strata-placement") == "placed",
                  "%s/%s" % (_f1[1].get("x-strata-placement"), _f2[1].get("x-strata-placement")))
            _pr = stats(9172)["router"]
            _psum = sum(_pr.get(k, 0) for k in
                        ("sticky_hits", "new_placements", "migrations", "pinned", "last_resort",
                         "overflow_placements", "overflow_rollbacks", "overflow_fizzles",
                         "overflow_evictions", "operator_cancelled", "passthrough_gets",
                         "preview_passes"))
            check("S6: the closed identity RE-DERIVES with preview_passes as terminal #12 (requests == SUM)",
                  _psum == _pr["requests"] and _pr.get("preview_passes", 0) >= 2,
                  "requests=%s sum=%s pv=%s" % (_pr["requests"], _psum, _pr.get("preview_passes")))
        finally:
            _term(_proc_pv)
            _pv_a.kill()
            _pv_b.kill()
        # ---- smart placement C7: L5 smart_move + smart_transient + the shipping gate ----
        print("")
        print("S7) smart L5 -- the mover exists, but only on evidence (§4/§6/S9)")

        def _mrig(mv=True, **extra):
            cfg = {"smart": dict({"kappa_hat": 0.01, "w_cour": 1.0}, **({"smart_move": True} if mv else {}), **extra)}
            _h = _ube("MH", serving=8.0, cap=8)
            _h.sm["cong_streak"] = 2
            _t = _ube("MT", serving=0.0)
            _p = R.Pool([_h, _t], cfg)
            _p._affinity_put("mk", "MH", "sticky")
            return _p, _h, _t

        def _gate(p):
            for _c in (1, 2):
                p._shadow_done.append({"cycle": _c, "samples": 11, "resolved": 11, "loss": 0, "unresolved": 0})
            return p
        _mp, _mh, _mt = _mrig()
        _st = {"turns": 3, "last_move": float("-inf"), "R_hat": 4.0}
        _mp._smart_move("mk", _mh, 8000, _st)
        check("S7: predicate fires but the shipping gate is CLOSED -- zero evidence, zero moves, and the lock is COUNTED (S9)",
              _mp.metrics["moves"] == 0 and _mp.metrics["move_gate_locked"] == 1
              and _mp._affinity_get("mk") == "MH", "mv=%s lock=%s" % (_mp.metrics["moves"], _mp.metrics["move_gate_locked"]))
        _gate(_mp)
        _mp._smart_move("mk", _mh, 8000, _st)
        _row = _mp.affinity.get("mk")
        check("S7: gate open + all four conditions -- the lane MOVES: origin=smart (auditable), moves booked as diagnostics",
              _mp.metrics["moves"] == 1 and _row[0] == "MT" and _row[2] == "smart",
              str(_row))
        _mp._smart_move("mk", _mh, 8000, _st)
        check("S7: tau_pp_move cooldown (900s) -- a just-moved lane does not ping-pong on the very next turn",
              _mp.metrics["moves"] == 1, "mv=%s" % _mp.metrics["moves"])
        # DV-R24 (CI era): the mover family went red on GitHub-hosted runners and
        # green for years on long-uptime dev boxes -- last_move/box-throttle birth
        # at 0.0 was read as "moved at power-on" because time.monotonic() IS
        # machine uptime. These two locks ban the SHAPE, not the remembered string
        # (S26's own doctrine, applied one file over). The same L1 face that read
        # this diff found the mine one layer deeper: the suite's own self-reads ran
        # on the bare script name, which Python <=3.8 keeps RELATIVE (bpo-20443
        # absolutized it only in 3.9) -- past the load-time chdir that is a
        # FileNotFoundError on the CI 3.8 leg, so every self-read rides _SELF and
        # the bare shape is banned here too. A 0.0 that is never read still lies.
        _np24 = R.Pool([_ube("PN")], {})
        _ns24 = _np24._lane_touch("bootlane")
        check("S7/CI-1: a lane born this second carries NO clock -- 'never moved' is -inf, never the boot epoch (the fresh-VM CI red: at uptime < tau every newborn lane was silently mid-cooldown, mover mv=0 lock=0, homecoming refused)",
              _ns24["last_move"] == float("-inf")
              and time.monotonic() - _ns24["last_move"] > 900.0,
              "born_last_move=%s" % (_ns24["last_move"],))
        _src24 = " ".join(open(ROUTER, encoding="utf-8").read().split())
        _fl24 = " ".join(open(_SELF, encoding="utf-8").read().split())
        _zi24 = str(0)              # assembled at runtime: this lock's own text must not trip it; the 0-prefix covers the bare 0/0.0/0-int spellings OF THE WHITESPACE-NORMALIZED FAMILY -- a deliberate zero-space rewrite dodges (tripwire for the copy-paste family, not a shape proof)
        check("S7/CI-2: boot-epoch clocks are banned by SHAPE in BOTH files -- no lane/box clock may be born or default to a bare 0/0.0 (the 0-prefix covers both) where a fresh machine's uptime could bill a move that never happened; and the suite may never re-open itself by the bare script name, only via _SELF -- <=3.8 keeps __file__ relative (bpo-20443 fixed it only in 3.9) and the load-time chdir would strand it (DV-R24; the same-shape lesson as S26's anchor ban, grown by its L1 face)",
              ('"last_move": ' + _zi24) not in _src24
              and ('"last_move": ' + _zi24) not in _fl24
              and ('get("last_move", ' + _zi24) not in _src24
              and ('get("last_move", ' + _zi24) not in _fl24
              and ("_box_hc.get(old_id, " + _zi24) not in _src24
              and ("_box_hc.get(old_id, " + _zi24) not in _fl24
              and ("open(" + "__file__") not in _fl24,
              "normalized-source scan, fragments assembled")
        _pp, _ph, _pt = _mrig()
        _pp._affinity_put("mk", "MH", "pin")
        _gate(_pp)
        _pp._smart_move("mk", _ph, 8000, {"turns": 3, "last_move": float("-inf"), "R_hat": 4.0})
        check("S7: an origin=pin lane is UNTOUCHABLE by smart_move -- the exemption column does real work (V3-07)",
              _pp.metrics["moves"] == 0 and _pp.affinity.get("mk")[2] == "pin", str(_pp.affinity.get("mk")))
        _tp, _th2, _tt2 = _mrig(mv=True, tau_pp_move=0.001, tau_pp_transient=600.0)
        _tp._affinity_put("mk", "MH", "transient")
        _gate(_tp)
        _tp._smart_move("mk", _th2, 8000, {"turns": 3, "last_move": time.monotonic() - 30, "R_hat": 4.0})
        check("S7: a transient home cools on tau_pp_transient, NOT the move key -- three keys stay independent (§4.3)",
              _tp.metrics["moves"] == 0, "mv=%s" % _tp.metrics["moves"])
        _op = R.Pool([_ube("XA"), _ube("XB")], {"smart": {"smart_transient": True}})
        _op._affinity_put("tk", "XA", "sticky")
        _op._stash_pending(7, ("tk", "XA", "XB"))
        _op.overflow_commit("tk", token=7)
        _trow = _op.affinity.get("tk")
        check("S6/§13-13: transient ON -- the overflow commit homes the lane with origin=transient (commit-then-migrate)",
              _trow[0] == "XB" and _trow[2] == "transient", str(_trow))
        _oq = R.Pool([_ube("YA"), _ube("YB")], {})
        _oq._affinity_put("tk", "YA", "sticky")
        _oq._stash_pending(7, ("tk", "YA", "YB"))
        _oq.overflow_commit("tk", token=7)
        check("S7: OFF -- overflow commit stays today's sticky re-home, origins and terminals byte-unchanged (§13-8)",
              _oq.affinity.get("tk")[2] == "sticky" and _oq.metrics["overflow_placements"] == 1)
        _fp, _fh, _ft = _mrig(mv=False)
        _stf = {"turns": 1, "last_move": float("-inf"), "R_hat": 4.0}
        _fp.pick("mk")
        check("S7: move OFF -- a sticky hit changes nothing the mover would touch: no locks, no moves, lane untouched",
              _fp.metrics["moves"] == 0 and _fp.metrics["move_gate_locked"] == 0
              and "mk" not in _fp._lane and _fp.affinity.get("mk")[2] == "sticky")
        # -- live: gate enforcement and the transient origin, both on a real boot --
        _mv_a, _mv_b = FakeStrata(9157, "ma", hold=0.1), FakeStrata(9156, "mb", hold=0.1)
        _mv_a.start(); _mv_b.start()
        with open("smart_move_probe.json", "w") as _ff:
            json.dump({"listen": "127.0.0.1", "port": 9158, "status_interval": 0.2,
                       "backends": [{"id": "ma", "url": "http://127.0.0.1:9157", "max_inflight": 8},
                                    {"id": "mb", "url": "http://127.0.0.1:9156", "max_inflight": 8}],
                       "smart": {"smart_move": True, "smart_shadow": True}}, _ff)
        _proc_mv = subprocess.Popen([sys.executable, ROUTER, "--config", "smart_move_probe.json",
                                     "--log-level", "WARNING"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            check("S7: a legal move boot comes up green",
                  wait_for(lambda: get(9158, "/healthz")[0] == 200, 25))
            for _i in range(3):
                check("S7: live turn %d answers" % _i, call(9158, "/v1/messages", conv("mlane"), timeout=30)[0] == 200)
            _mr = stats(9158)["router"]
            check("S7: live with the flag ON -- no evidence yet means ZERO moves, the lane never moved, gate reads closed",
                  _mr["moves"] == 0 and _mr["release_gate_open"] is False
                  and _mr["affinity_origin"].get("sticky", 0) >= 1,
                  "mv=%s gate=%s" % (_mr["moves"], _mr["release_gate_open"]))
        finally:
            _term(_proc_mv)
            _mv_a.kill(); _mv_b.kill()
        _t_a, _t_b = FakeStrata(9160, "ta", hold=2.0), FakeStrata(9159, "tb", hold=0.1)
        _t_b.blind = True          # tb born unproven-idle (see config's require_idle)
        _t_a.start(); _t_b.start()
        with open("smart_transient_probe.json", "w") as _ff:
            json.dump({"listen": "127.0.0.1", "port": 9161, "status_interval": 0.2,
                       "backends": [{"id": "ta", "url": "http://127.0.0.1:9160", "max_inflight": 1},
                                    {"id": "tb", "url": "http://127.0.0.1:9159", "max_inflight": 8,
                                     "require_idle": True}],
                       "smart": {"smart_transient": True}, "control_token": "s7ctl"}, _ff)
        _proc_tv = subprocess.Popen([sys.executable, ROUTER, "--config", "smart_transient_probe.json",
                                     "--log-level", "WARNING"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            check("S7: a legal transient boot comes up green",
                  wait_for(lambda: get(9161, "/healthz")[0] == 200, 25))
            # determinism without coin flips: tb is fail-closed until turn 1
            # lands (require_idle + a blind status feed the poller cannot yet
            # prove idle), so ta is the ONLY box that can seat turn 1 -- no
            # pin needed. And none is used: since DV-fix5 the pin law lives
            # at the seat-write itself, and an answered overflow commit may
            # NOT re-home a lane over a pin -- pinning here would have made
            # the arc below test the pre-amendment law. That stress -- the
            # commit door REFUSING over a pin -- is S15's F-1a, where the
            # law actually lives. Turn 2 finds ta's slot held by its own
            # lane -- the cap branches it.
            _w1 = threading.Thread(target=lambda: call(9161, "/v1/messages", conv("tlane"),
                                                        timeout=40))
            _w1.start()
            time.sleep(0.5)              # turn 1 holds ta's only slot
            _t_b.blind = False
            time.sleep(0.4)              # poller proves tb idle twice -- it may take the overflow now
            _t2s, _t2h = call(9161, "/v1/messages", conv("tlane"), timeout=40)[:2]
            _w1.join()
            check("S7: second turn OVERFLOWED the capped home and answered from the peer (§6 commit-then-migrate)",
                  _t2s == 200 and _t2h.get("x-strata-placement") == "overflow"
                  and _t2h.get("x-strata-backend") == "tb",
                  "%s @%s" % (_t2h.get("x-strata-placement"), _t2h.get("x-strata-backend")))
            _tr = stats(9161)["router"]
            check("S7: LIVE origin=transient -- the answered overflow homed the lane and the origin column says so (§13-13)",
                  _tr["affinity_origin"].get("transient", 0) >= 1, str(_tr["affinity_origin"]))
        finally:
            _term(_proc_tv)
            _t_a.kill(); _t_b.kill()
        # ---- smart placement C8: L6 smart_homecoming -- exile is not fate, but proof is the gate ----
        print("")
        print("S8) smart L6 -- the lane walks home only on a two-poll proof (§5)")
        _ho, _hw = _ube("GA"), _ube("GB")
        _hp = R.Pool([_ho, _hw], {"smart": {"smart_homecoming": True}})
        _hp._affinity_put("hk", "GB", "sticky")
        _hp._exiled["hk"] = "GA"
        _ho.sm["empty_streak"] = 2
        _ho.sm["feed_blind"] = False           # a never-polled box is born blind (the sm dict opens with feed_blind True) -- and a blind feed is exactly what D4' refuses
        _hp._homecoming("hk", _hw, {"turns": 2, "last_move": float("-inf"), "R_hat": 4.0})
        check("S8: exiled lane comes home on the two-poll verifiably-empty proof -- origin=smart, homecomings booked",
              _hp.affinity.get("hk")[0] == "GA" and _hp.affinity.get("hk")[2] == "smart"
              and _hp.metrics["homecomings"] == 1, str(_hp.affinity.get("hk")))
        _hp._affinity_put("hk2", "GB", "sticky")
        _hp._exiled["hk2"] = "GA"
        _hp._homecoming("hk2", _hw, {"turns": 2, "last_move": float("-inf"), "R_hat": 4.0})
        check("S8: the per-box 120s throttle holds -- a freed box drains ONE lane, not its queue (§13-5)",
              _hp.metrics["homecomings"] == 1 and _hp.affinity.get("hk2")[0] == "GB")
        _hp2 = R.Pool([_ho2 := _ube("HA"), _ube("HB")], {"smart": {"smart_homecoming": True}})
        _hp2._affinity_put("k1", "HB", "sticky")
        _hp2._exiled["k1"] = "HA"
        _ho2.sm["empty_streak"] = 1
        _ho2.sm["feed_blind"] = False          # unblind so the streak is the ONLY refusing item
        _hp2._homecoming("k1", _hp2.backends[1], {"turns": 2, "last_move": float("-inf"), "R_hat": 4.0})
        check("S8: one empty report is not a proof -- streak<2 keeps the lane put (D4' x2 consecutive)",
              _hp2.metrics["homecomings"] == 0 and _hp2.affinity.get("k1")[0] == "HB")
        _hp3 = R.Pool([_ho3 := _ube("IA"), _ube("IB")], {"smart": {"smart_homecoming": True}})
        _hp3._affinity_put("k2", "IB", "transient")
        _hp3._exiled["k2"] = "IA"
        _ho3.sm["empty_streak"] = 5
        _ho3.sm["feed_blind"] = False          # box fully proven -- only the transient origin may refuse
        _hp3._homecoming("k2", _hp3.backends[1], {"turns": 2, "last_move": float("-inf"), "R_hat": 4.0})
        check("S8: transient homes belong to the MOVER -- homecoming skips them (§5 scope, two mechanisms never stack)",
              _hp3.metrics["homecomings"] == 0 and _hp3.affinity.get("k2")[0] == "IB")
        _hp4 = R.Pool([_ho4 := _ube("JA"), _ube("JB")], {"smart": {"smart_homecoming": True}})
        _hp4._affinity_put("k3", "JB", "sticky")
        _hp4._exiled["k3"] = "JA"
        _ho4.sm["empty_streak"] = 5
        _ho4.sm["feed_blind"] = False          # box fully proven -- only the lane's own cooldown may refuse
        _hp4._homecoming("k3", _hp4.backends[1], {"turns": 2, "last_move": time.monotonic() - 30, "R_hat": 4.0})
        check("S8: a just-moved lane waits out tau_pp_homecoming (900s) even beside a fully proven empty box",
              _hp4.metrics["homecomings"] == 0)
        _of = R.Pool([_ube("KA"), _ube("KB")], {})
        _of._affinity_put("ok", "KB", "sticky")
        _of._exile_note("ok", "KA")
        _of.pick("ok")
        check("S8: OFF -- the machinery is inert: no memory recorded, no decision read, counters byte-silent (§13-8)",
              _of.metrics["homecomings"] == 0 and "ok" not in _of._exiled
              and _of.affinity.get("ok")[0] == "KB")
        # -- live: the whole arc on one real boot -- exiled by cap, home empties, lane walks back
        _hc_a, _hc_b = FakeStrata(9155, "ha", hold=2.0), FakeStrata(9154, "hb", hold=0.1)
        _hc_b.blind = True     # hb fail-closed (require_idle, feed unproven) until the lane sits at ha
        _hc_a.start(); _hc_b.start()
        with open("smart_homecoming_probe.json", "w") as _ff:
            json.dump({"listen": "127.0.0.1", "port": 9153, "status_interval": 0.2,
                       "backends": [{"id": "ha", "url": "http://127.0.0.1:9155", "max_inflight": 1},
                                    {"id": "hb", "url": "http://127.0.0.1:9154", "max_inflight": 8,
                                     "require_idle": True}],
                       "smart": {"smart_homecoming": True}, "control_token": "s8ctl"}, _ff)
        _proc_hc = subprocess.Popen([sys.executable, ROUTER, "--config", "smart_homecoming_probe.json",
                                     "--log-level", "WARNING"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            check("S8: a legal homecoming boot comes up green",
                  wait_for(lambda: get(9153, "/healthz")[0] == 200, 25))
            # seat the lane at ha WITHOUT a pin: hb is fail-closed until
            # turn 1 lands (see config), so turn 1 has exactly one candidate.
            # The pin the pre-DV-fix5 rig used here existed only to seat that
            # first turn -- and the answered overflow's sticky commit then
            # clobbered it, which is the behavior DV-fix5 (correctly) refuses.
            # The arc itself never needed the pin.
            _w = threading.Thread(target=lambda: call(9153, "/v1/messages", conv("hclane"),
                                                       timeout=40))
            _w.start()
            time.sleep(0.5)
            _hc_b.blind = False
            time.sleep(0.4)              # poller proves hb idle twice -- it may take the overflow now
            call(9153, "/v1/messages", conv("hclane"), timeout=40)     # cap-refused: overflow -> hb
            _w.join()                                                  # ha's slot frees here
            time.sleep(2.0)                                            # ha verifiably empty, x2 fresh
            call(9153, "/v1/messages", conv("hclane"), timeout=40)     # the turn the proof fires on
            _t4 = call(9153, "/v1/messages", conv("hclane"), timeout=40)  # the next turn walks home
            _hr = stats(9153)["router"]
            check("S8: LIVE arc -- exiled by cap, home proved empty x2, lane walked home: sticky@ha, counters agree",
                  _t4[0] == 200 and _t4[1].get("x-strata-backend") == "ha"
                  and _hr["homecomings"] >= 1 and _hr["affinity_origin"].get("smart", 0) >= 1,
                  "b4=%s hc=%s o=%s" % (_t4[1].get("x-strata-backend"), _hr["homecomings"],
                                        _hr["affinity_origin"]))
        finally:
            _term(_proc_hc)
            _hc_a.kill(); _hc_b.kill()

        print("")
        print("S9) smart L9 -- the whole-ladder matrix: 128 flag combos close the identity; no dead knobs")
        # Docs-as-code: a knob registered in SMART_NUMS that NO read site ever
        # reads is worse than an unknown knob (unknown ones at least
        # warn-and-ignore). homecoming_lane_s was such a corpse -- the per-lane
        # homecoming ceiling is tau_pp_homecoming, and the table must say so.
        check("S9: no knob is registered that the code never reads (homecoming_lane_s is dead)",
              "homecoming_lane_s" not in R.SMART_NUMS, str(R.SMART_NUMS))
        _ver = subprocess.run([sys.executable, ROUTER, "--version"], capture_output=True,
                              text=True, timeout=30).stdout.strip()
        check("S9: --version speaks the shipped release (the bump is the release note's first line)",
              _ver == "1.2.0", _ver)
        _TERMS = ("sticky_hits", "new_placements", "migrations", "pinned", "last_resort",
                  "overflow_placements", "overflow_rollbacks", "overflow_fizzles",
                  "overflow_evictions", "operator_cancelled", "passthrough_gets",
                  "preview_passes")
        _FL7 = ("smart_cap_read", "smart_shadow", "smart_place",
                "smart_preview", "smart_move", "smart_transient", "smart_homecoming")
        # DV-R8 F-6: homecoming rode bit 5 -- smart_transient's bit -- so the 64
        # masks explored only 32 DISTINCT shapes and the two rungs' solo shapes
        # NEVER RAN. Seven flags now ride seven bits: 128 masks, and the distinct
        # count is itself locked below.
        # 128 combinations of every action flag, each pool fed the SAME traffic:
        # 3 lanes placed then re-visited (sticky), 2 previews (one fat), 1 pin,
        # 1 passthrough. The closed identity is not allowed to care which rungs
        # of the ladder are lit -- requests == SUM(12 terminals) in every combo.
        _bad = None
        _sh9 = set()
        for _mask in range(128):
            _combo = {f: bool(_mask & (1 << _i)) for _i, f in enumerate(_FL7)}
            _sh9.add(frozenset(f for f in _FL7 if _combo[f]))
            _bp = R.Pool([_ube("MA", mi=64), _ube("MB", mi=64)], {"smart": _combo})
            for _r in range(2):
                for _k in ("m0", "m1", "m2"):
                    _bp.pick(_k, body_len=200)
            _bp.pick("m0", preview=True)
            _bp.pick("m1", preview=True, body_len=4096)
            _bp.pick("m2", pin="MA")
            _bp.pick("", passthrough=True)
            _m = _bp.metrics
            _why = None
            if _m["requests"] != sum(_m.get(t, 0) for t in _TERMS):
                _why = "identity: requests=%s sum=%s" % (_m["requests"], sum(_m.get(t, 0) for t in _TERMS))
            elif any(len(v) != 3 or v[2] not in ("pin", "sticky", "smart", "transient")
                     for v in _bp.affinity.values()):
                _why = "affinity rows must be (id, ts, origin) from the named set"
            elif _m["moves"] != 0 or _m["homecomings"] != 0:
                _why = "no combo of this traffic may move or bring home a lane"
            elif not any(_combo[f] for f in ("smart_shadow", "smart_move", "smart_homecoming")) and _bp._lane:
                _why = "lane state was created with no flag that reads lanes lit"
            if _why and _bad is None:
                _bad = "%s: %s" % (_combo, _why)
        check("S9: all 128 flag combinations boot, serve, close the identity and create no rogue state (D9/§13-8; F-6 widened 64->128 when bit 5 proved to serve two flags)",
              _bad is None, str(_bad))
        check("S9/F-6: the matrix truly covers 128 DISTINCT shapes -- transient-solo and homecoming-solo run now (they never did on the shared bit)",
              len(_sh9) == 128, "distinct=%d" % len(_sh9))
        # targeted cross-flag pins: a rung must never SILENTLY depend on another
        _lp = R.Pool([_ube("NA", mi=64), _ube("NB", mi=64)], {"smart": {"smart_place": True}})
        _lp.pick("p0", body_len=200); _lp.pick("p0", body_len=200)
        check("S9: place-alone speaks J on the FLOOR R-hat -- no lane state is born for a currency nobody measures",
              _lp.metrics["new_placements"] >= 1 and len(_lp._lane) == 0,
              "%s lanes=%s" % (_lp.metrics["new_placements"], len(_lp._lane)))
        _lm = R.Pool([_ube("OA", mi=64), _ube("OB", mi=64)], {"smart": {"smart_move": True}})
        _lm.pick("q0", body_len=200); _lm.pick("q0", body_len=200)
        check("S9: move-alone without shadow data never moves and never even reaches the gate (predicate first, gate last)",
              _lm.metrics["moves"] == 0 and _lm.metrics["move_gate_locked"] == 0,
              "mv=%s lock=%s" % (_lm.metrics["moves"], _lm.metrics["move_gate_locked"]))
        # shipping shape: every rung lit at once, one real boot
        _la, _lb = FakeStrata(9145, "la", hold=0.1), FakeStrata(9147, "lb", hold=0.1)
        _la.start(); _lb.start()
        with open("smart_allon_probe.json", "w") as _ff:
            json.dump({"listen": "127.0.0.1", "port": 9146, "status_interval": 0.2,
                       "backends": [{"id": "la", "url": "http://127.0.0.1:9145", "max_inflight": 8},
                                    {"id": "lb", "url": "http://127.0.0.1:9147", "max_inflight": 8}],
                       "smart": {f: True for f in
                                 ("smart_obs", "smart_cap_read", "smart_shadow", "smart_place",
                                  "smart_preview", "smart_move", "smart_transient", "smart_homecoming")}}, _ff)
        _proc_all = subprocess.Popen([sys.executable, ROUTER, "--config", "smart_allon_probe.json",
                                      "--log-level", "WARNING"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            check("S9: the all-on shipping boot comes up green",
                  wait_for(lambda: get(9146, "/healthz")[0] == 200, 25))
            _ar = call(9146, "/v1/messages", conv("allon"), timeout=40)
            _am = stats(9146)["router"]
            check("S9: LIVE all-on -- traffic served, every smart panel column present, identity closed",
                  _ar[0] == 200
                  and all(k in _am for k in ("shadow_cycles", "release_gate_open", "affinity_origin",
                                             "moves", "homecomings", "preview_passes", "move_gate_locked"))
                  and _am["requests"] == sum(_am.get(t, 0) for t in _TERMS),
                  "st=%s cols=%s rq=%s sum=%s" % (_ar[0],
                                                  [k for k in ("shadow_cycles", "release_gate_open", "affinity_origin") if k not in _am],
                                                  _am["requests"], sum(_am.get(t, 0) for t in _TERMS)))
        finally:
            _term(_proc_all)
            _la.kill(); _lb.kill()

        # ---- DV round-1 fix-locks: every check below pins ONE CONFIRMED fidelity-
        # audit finding (adjudication table in the notes dir). Authored against the
        # findings and run RED against the pre-fix router FIRST; crash-finders are
        # captured in a try so ONE run shows ALL the reds, not only the first.
        print("")
        print("S10) smart L10 -- the fix round: red locks on the fidelity audit's confirmed findings (DV round-1)")

        # F1 (P1): _shadow_note_turn unpacked (tgt, _ph, pt) but its log line
        # read ph -- NameError AFTER the booking and INSIDE the sticky branch's
        # try, i.e. it silently skipped homecoming AND the mover on every
        # would-move turn: shadow+move co-lit never moved (the shipping shape).
        _fp, _fh, _ft = _mrig(mv=False, smart_shadow=True)
        try:
            _fp._shadow_note_turn("mk", _fh, 8000, {"turns": 3, "last_move": float("-inf"), "R_hat": 4.0})
            _f1 = "ok"
        except Exception as _e1:
            _f1 = repr(_e1)
        check("S10/F1: the shadow note runs end to end -- ledger booked AND log line bound (no NameError tax on L5/L6 behind the sticky try)",
              _f1 == "ok" and _fp.metrics["shadow_would_moves"] == 1 and "mk" in _fp._shadow_open,
              "f1=%s wm=%s open=%s" % (_f1, _fp.metrics["shadow_would_moves"], list(_fp._shadow_open)))

        # F2 (P1): the OBS branch of _smart_tick_locked read w/base, bound ONLY
        # by the window-boundary branch -- obs_every_polls misaligned with
        # window_n made the first in-between OBS tick raise UnboundLocalError
        # OUTSIDE the poller's try: the poller thread DIED, taking every box's
        # feed with it. The defaults 10/10 are aligned by luck and hid it.
        _ob9 = _ube("OB1")
        _osc = {"smart_obs": True, "obs_every_polls": 5, "window_n": 10}
        _oline = "UNREACHED"
        try:
            for _i in range(5):
                _oline = _ob9._smart_tick_locked(_osc, time.monotonic())
        except Exception as _e2:
            _oline = repr(_e2)
        check("S10/F2: an OBS tick BETWEEN window boundaries speaks -- cadence and window need no common divisor",
              _oline != "UNREACHED" and "OBS box=OB1" in str(_oline) and "Error" not in str(_oline),
              repr(_oline))

        # F3 (P1): note_completion's own docstring promised "every failure
        # never count" -- nothing filtered status. A 500's seconds fed T-bar,
        # T-bar feeds every J and every W: an outage made HOME look expensive,
        # so placement grew FAILURE-ATTRACTING. The legacy stats beside it are
        # untouched (pre-existing production ledger); only the smart feed locks.
        _nb9 = _ube("NC")
        _np9 = R.Pool([_nb9], {"smart": {"smart_obs": True}})
        _t0 = (_nb9.sm["streams_s"], _nb9.sm["dur_sum_s"])
        _lg0 = dict(_nb9.stats)
        _f3 = "ok"
        try:
            _np9.note_completion(_nb9, "POST", "/v1/messages", 30.0, "", 500)
            _np9.note_completion(_nb9, "POST", "/v1/messages", 30.0, "", 503)
            _np9.note_completion(_nb9, "POST", "/v1/messages", 30.0, "", 200)
        except Exception as _e3:
            _f3 = repr(_e3)
        check("S10/F3: the docstring becomes the code -- >=400 feeds the smart T-bar NOTHING, 200 feeds exactly one; the legacy stats beside it untouched",
              _f3 == "ok" and _nb9.sm["streams_s"] == _t0[0] + 1
              and abs(_nb9.sm["dur_sum_s"] - (_t0[1] + 30.0)) < 1e-9 and dict(_nb9.stats) == _lg0,
              "f3=%s sm=%s legacy_moved=%s" % (_f3, (_nb9.sm["streams_s"], _nb9.sm["dur_sum_s"]),
                                               dict(_nb9.stats) != _lg0))

        # F4+F13 (P2): the D4' freshness proof lived only in feed_blind -- and
        # a frozen feed FREEZES the flag at its last value. A dead poller's
        # last word ("empty x2, fresh!") therefore latched forever: lanes would
        # walk home to a box nobody is watching anymore. The door must re-ask
        # the LIVE clock (F4) and the LIVE state table (F13), not the latch.
        _hp5 = R.Pool([_ho5 := _ube("QA"), _ube("QB")], {"smart": {"smart_homecoming": True}})
        _ho5.sm["feed_blind"] = False        # the frozen latch: last poll before the death said FRESH
        _ho5.sm["empty_streak"] = 2
        _hp5._exiled["kq5"] = "QA"
        _ho5.status_ts = time.monotonic() - 60.0   # ...but the clock says the feed died a minute ago
        check("S10/F4: a frozen feed_blind=False is no evidence forever -- the homecoming door re-asks the LIVE clock (a dead poller cannot send lanes home)",
              _hp5._homecoming("kq5", _hp5.by_id["QB"], {"turns": 1, "last_move": float("-inf"), "R_hat": 4.0}) is False)
        _hp6 = R.Pool([_ho6 := _ube("RA"), _ube("RB")], {"smart": {"smart_homecoming": True}})
        _ho6.sm["feed_blind"] = False
        _ho6.sm["empty_streak"] = 2
        _ho6.state = R.SUSPECT               # the poller is alive and says: NOT healthy
        _hp6._exiled["kq6"] = "RA"
        check("S10/F13: a SUSPECT home never receives a lane home -- D4' item one is re-verified live, not remembered",
              _hp6._homecoming("kq6", _hp6.by_id["RB"], {"turns": 1, "last_move": float("-inf"), "R_hat": 4.0}) is False)
        _hp7 = R.Pool([_ho7 := _ube("SA"), _ube("SB")], {"smart": {"smart_homecoming": True}})
        _ho7.sm["feed_blind"] = False        # fixtures unblinded: a polled box with a fresh feed (C8 lesson)
        _ho7.sm["empty_streak"] = 2
        _hp7._exiled["kq7"] = "SA"
        check("S10/F4: the fresh, HEALTHY, verifiably-empty home STILL welcomes the lane -- the new guards prove, they do not veto",
              _hp7._homecoming("kq7", _hp7.by_id["SB"], {"turns": 1, "last_move": float("-inf"), "R_hat": 4.0}) is True)

        # F6 (P2): _lane was capped FIFO, not LRU -- past 20000 lanes the
        # eviction killed the HOTTEST lane's row, voiding its tau cooldown and
        # R-hat history: a busy pool could move the same hot lane twice inside
        # one cooldown window. A lane that just spoke must outlive the cap.
        _lp2 = R.Pool([_ube("LZ")], {})
        for _i in range(19999):
            _lp2._lane_touch("lane%05d" % _i)
        _lp2._lane_touch("lane00000")                  # a TURN for the oldest lane: it is alive
        _lp2._lane_touch("lane20000"); _lp2._lane_touch("lane20001")
        check("S10/F6: a lane that just spoke survives the cap -- eviction is least-RECENTLY-used, not first-born",
              "lane00000" in _lp2._lane and "lane00001" not in _lp2._lane,
              "hot_survives=%s cold=%s len=%s" % ("lane00000" in _lp2._lane,
                                                  "lane00001" not in _lp2._lane, len(_lp2._lane)))

        # F7 (P2): overflow placement is tier-bound -- the step to the next
        # tier is the OPERATOR's priority ladder -- but the mover crossed
        # tiers, silently promoting a lane to a tier no operator priced for
        # it. Tier law: the mover moves WITHIN the home's tier; crossing
        # stays an operator decision (x-strata-pin, priority). Disclosed.
        _t7h = _ube("7H", serving=8.0, cap=8); _t7h.sm["cong_streak"] = 2
        _t7t = _ube("7T", serving=0.0); _t7t.priority = 1
        _t7p = R.Pool([_t7h, _t7t], {"smart": {"smart_move": True, "kappa_hat": 0.01, "w_cour": 1.0}})
        _t7p._affinity_put("mk7", "7H", "sticky")
        _gate(_t7p)                          # the data gate OPEN -- only the tier law may refuse
        _t7p._smart_move("mk7", _t7h, 8000, {"turns": 3, "last_move": float("-inf"), "R_hat": 4.0})
        check("S10/F7: the mover does not cross tiers -- all four conditions true and the gate open, a tier-1-only target still means stand down (predicate first, so the gate never even hears about it)",
              _t7p.metrics["moves"] == 0 and _t7p.metrics["move_gate_locked"] == 0
              and _t7p._affinity_get("mk7") == "7H",
              "mv=%s lock=%s aff=%s" % (_t7p.metrics["moves"], _t7p.metrics["move_gate_locked"],
                                        _t7p._affinity_get("mk7")))

        # F8 (P3): ghost debt was aged by TWO clocks -- J asked "debt newer
        # than THIS instant", the poller prunes "newer than the last status".
        # A debt that settled between polls kept hiding real load from J for a
        # full poll cycle. One clock: the status stamp (the poller's own line).
        _f8b = _ube("F8", serving=6.0, cap=4, tbar=50.0)
        _n8 = time.monotonic()
        _f8b.status_ts = _n8 - 0.2
        _f8b._ghost_debt = [_n8 - 0.1]      # born AFTER the last status: this box HAS been busier than it reports
        _p8 = R.Pool([_f8b], {"smart": {"w_cour": 1.0, "kappa_hat": 0.0}})
        _j8 = _p8._j_parts(_f8b, _n8, 0, 4.0)
        check("S10/F8: ghost debt ages on the STATUS clock -- a debt newer than the last poll still speaks (rep 6.0, one ghost: X=(6-0-1)*50/4=62.5, not the sighted 75)",
              _j8 is not None and abs(_j8["X"] - 62.5) < 1e-9, repr(_j8))

        # F15 (P3): every smart number was float-checked, but five are tick
        # counters and minimums -- the read sites int() them, so window_n=2.7
        # "worked" as 2 while the operator believed 2.7. Int-typed knobs
        # refuse a fraction at boot, BY NAME (the validator never truncates).
        _pr15 = R.validate_cfg({"smart": {"window_n": 2.7}}, R.Pool([], {}), strict=False)
        check("S10/F15: a tick-counter knob refuses a float at boot -- window_n=2.7 would silently run as 2; refuse by name, never truncate at the read site",
              any("window_n" in k for k, _w in _pr15), repr(_pr15))

        # F16 (P3): a sample whose cycle table was trimmed away vanished
        # mid-settle in total silence. 64 weekly buckets is a year -- the trim
        # is a bug path; if it ever bites, the ledger says so OUT LOUD.
        # (Fix is a warning line: nothing observable pre-fix but the silence.)
        _p16 = R.Pool([], {"smart": {"smart_shadow": True}})
        _f16 = "ok"
        try:
            _p16._shadow_settle({"key": "zz", "bucket": 999999, "home": "h", "target": "t",
                                 "c_hat": 0.0, "durs": [1.0]})
        except Exception as _e16:
            _f16 = repr(_e16)
        check("S10/F16: settling a sample whose cycle table is gone is a NAMED loss, never a crash",
              _f16 == "ok", _f16)

        # F5 (P2): the shadow tables were mutated UNLOCKED -- the poller's
        # _shadow_roll raced the request threads' _shadow_note_turn on
        # _shadow_open/_shadow_cyc/_shadow_done, and the poller's call sat
        # outside its try (a racing death was a DEAD POLLER). Discipline: one
        # dedicated shadow lock (pool.lock would deadlock status(), which
        # already holds it), table cores run under it, LOG outside it, the
        # poller's calls land INSIDE its try. A race is a race: pre-fix this
        # stress may or may not catch it (it also collects F1's NameError tax)
        # -- the lock is the fix, this is the regression net.
        import threading as _th
        _shh = _ube("SH1", serving=8.0, cap=8); _shh.sm["cong_streak"] = 2
        _sp5 = R.Pool([_shh, _sht := _ube("ST1")],
                      {"smart": {"kappa_hat": 0.001, "w_cour": 1.0, "shadow_cycle_s": 0.02}})
        _errs5 = []

        def _note5(_lo, _hi):
            for _k in range(_lo, _hi):
                try:
                    _sp5._shadow_note_turn("s5k%05d" % _k, _shh, 8000,
                                           {"turns": 3, "last_move": float("-inf"), "R_hat": 4.0})
                except Exception as _e:
                    _errs5.append(repr(_e))

        def _roll5(_n):
            for _i in range(_n):
                try:
                    _sp5._shadow_roll(time.monotonic())
                    _sp5._release_gate_open()
                except Exception as _e:
                    _errs5.append(repr(_e))
        _old_si = sys.getswitchinterval()
        sys.setswitchinterval(1e-6)
        try:
            _ts5 = [_th.Thread(target=_note5, args=(0, 300)), _th.Thread(target=_note5, args=(300, 600)),
                    _th.Thread(target=_roll5, args=(1200,)), _th.Thread(target=_roll5, args=(1200,))]
            for _t5 in _ts5:
                _t5.start()
            for _t5 in _ts5:
                _t5.join(timeout=180)
        finally:
            sys.setswitchinterval(_old_si)
        check("S10/F5: note_turn x roll x gate under a 1us switch interval and a 20ms shadow cycle -- no thread dies and the ledger keeps no torn state",
              not _errs5, repr(_errs5[:4]))

        # B2 (behavioral face, adopted P3): the sticky-decision catch-all logged
        # swallowed failures at LOG.debug ONLY -- the exact invisibility that
        # hid F1 through three INFO-level rounds (diagnostics ticking while the
        # decision layer died behind the try). The swallow gets witnesses: a
        # NAMED panel counter (diagnostics -- never in the closed identity)
        # and a rate-limited WARNING; serving continues either way.
        _b2 = R.Pool([_b2h := _ube("BH", mi=64), _ube("BT", mi=64)],
                     {"smart": {"smart_shadow": True}})
        _b2._affinity_put("kb2", "BH", "sticky")

        def _b2boom(*a, **k):
            raise RuntimeError("poisoned decision (B2 lock)")
        _b2._shadow_note_turn = _b2boom           # an internal crash at the exact spot F1 died
        _b2.pick("kb2", body_len=200)
        check("S11/B2: a swallowed smart-decision failure books a NAMED counter and the request still serves at home -- the debug-only swallow that hid F1 never gets to be the only witness again",
              _b2.metrics.get("smart_decision_errors") == 1 and _b2.metrics["sticky_hits"] == 1
              and _b2.metrics["requests"] == sum(_b2.metrics.get(t, 0) for t in _TERMS),
              "err=%s sticky=%s rq=%s sum=%s" % (_b2.metrics.get("smart_decision_errors"),
                                                 _b2.metrics["sticky_hits"], _b2.metrics["requests"],
                                                 sum(_b2.metrics.get(t, 0) for t in _TERMS)))

        # ---- DV round-2 (CONVERGENCE round, fidelity face @8a7b070) fix-locks.
        # Red baseline is 28812b8 -- P2-1 and P2-2 sit INSIDE DV-fix1's own F5/F16
        # fix region, so the tree that must burn is the one that contains the fix.
        print("")
        print("S12) smart L12 -- the convergence round: P2/P3 reds the fidelity face confirmed (the fix round itself gets audited and it flinched)")

        # P2-1: note_completion reached into a LIVE sample's durs with no lock --
        # settle's sorted(s["durs"]) races that append and the release gate's own
        # evidence resolves on fewer (or orphaned) durations. Watch-list: the
        # ledger says so only when the shadow lock says so. The sample is seeded
        # by hand (same dict shape) so no predicate happens to hide the defect.
        _w21mh, _w21mt = _ube("MH", serving=8.0, mi=8), _ube("MT")
        _w21 = R.Pool([_w21mh, _w21mt], {"smart": {"smart_shadow": True}})
        _w21viol = []

        class _WatchDurs(list):
            def append(self, x):
                if not _w21._shadow_lock.locked():
                    _w21viol.append("durs append outside the shadow lock")
                list.append(self, x)
        _w21._shadow_open["mk"] = {"key": "mk", "home": "MH", "target": "MT",
                                   "target_raw": None, "c_hat": 0.0, "durs": [], "bucket": 0}
        _w21._shadow_open["mk"]["durs"] = _WatchDurs()
        _w21.note_completion(_w21mh, "POST", "/v1/messages", 3.0, "mk", 200)
        check("S12/P2-1: the ledger really is ONE region -- even the completion path appends its duration under the shadow lock (settle never races a cross-lock write)",
              not _w21viol and len(_w21._shadow_open["mk"]["durs"]) == 1, repr(_w21viol))

        # P2-2: DV-fix1's own F16 warning fired UNDER _shadow_lock -- the first
        # log-under-a-lock the file ever had, breaking its own written doctrine
        # ("nothing logs under it") and the freeze family (blocked console sinks
        # are this operator's OBSERVED history). The fix for logging must not sin.
        _w22 = R.Pool([_ube("WH"), _ube("WT")], {"smart": {"smart_shadow": True, "shadow_cycle_s": 0.02}})
        _w22fire, _w22viol = [], []

        class _LockSpy(logging.Handler):
            def emit(self, rec):
                if "cycle table" in rec.getMessage():
                    _w22fire.append(1)
                    if _w22._shadow_lock.locked():
                        _w22viol.append("named loss logged under the shadow lock")
        _spy22 = _LockSpy(level=logging.WARNING)
        R.LOG.addHandler(_spy22)
        try:
            _w22._shadow_bucket = 0
            _w22._shadow_cyc.clear()
            _w22._shadow_open["k9"] = {"key": "k9", "home": "WH", "target": "WT",
                                       "target_raw": None, "c_hat": 0.0, "durs": [], "bucket": 0}
            _w22._shadow_roll(time.monotonic())     # the crossing settles k9 into a MISSING table
        finally:
            R.LOG.removeHandler(_spy22)
        check("S12/P2-2: the named missing-table loss still speaks -- but OUTSIDE the shadow lock (a warning that freezes the lock freezes every sticky turn behind it)",
              len(_w22fire) >= 1 and not _w22viol, "fires=%s viol=%s" % (_w22fire, _w22viol))

        # P2-3 (disclosure): smart_place ON hides SUSPECT boxes from the placement
        # face while any HEALTHY box is in the round -- pinned design (SUSPECT
        # means unproven-for-first-visit, not dead; drain keeps their tail seat)
        # but the table that discloses the mover's tier law said nothing of this.
        # P2-4 (my own F11 sentence was wrong): lane-state birth belongs to the
        # flags that READ lanes (shadow/move/homecoming sticky branch), never to
        # smart_obs. P3-4: the parity sentence named a stale version (v1.2.16);
        # the pre-smart baseline main@36ef04d speaks 1.2.17.
        _rd = open(os.path.join(os.path.dirname(ROUTER), "README.md"), encoding="utf-8").read()
        _l_place = next(_l for _l in _rd.splitlines() if _l.startswith("| `smart_place`"))
        _l_parity = _rd[_rd.index("empty or absent means"): _rd.index("empty or absent means") + 500]
        check("S12/P2-3: the smart_place row discloses the SUSPECT placement-face exclusion (still in the drain tail, still served when every box is SUSPECT -- but no FIRST visit while a healthy box stands)",
              "SUSPECT" in _l_place, _l_place[:120])
        check("S12/P2-4: the table names lane-state birth truthfully -- the flags that READ lanes (shadow/move/homecoming), never smart_obs",
              "smart_shadow`/`smart_move`/`smart_homecoming" in _l_place and "smart_obs` measures" not in _l_place,
              _l_place[:120])
        check("S12/P3-4: the flag-off claim names the REAL baseline (v1.2.17) and no longer swears wire-parity -- it states the truth DV-R12 F-2 caught it hiding: the DV-fix security laws are law, not ladder features (byte-for-byte is DEAD)",
              "v1.2.17" in _l_parity and "v1.2.16" not in _l_parity
              and "NOT byte-for-byte" in _l_parity and "law, not a ladder feature" in _l_parity,
              _l_parity[:220])

        # P3-2: the gate reads at most 32 completed cycles -- release_gate_shadow_cycles=33
        # would stand at a gate that can never open, in silence. The move-alone row
        # already boasts that this kind of lockout SAYS SO; the boot refuses instead.
        _p32 = R.validate_cfg({"smart": {"release_gate_shadow_cycles": 33}}, R.Pool([], {}), strict=False)
        check("S12/P3-2: release_gate_shadow_cycles above the 32-cycle ledger refuses boot by name -- a knob above the table is a gate that can never open, and silence is not the house answer",
              any("release_gate_shadow_cycles" in k for k, _w in _p32), repr(_p32))

        # P3-3: an overflow that migrates ONWARD (target died AND home raced DOWN)
        # placed with the r_hat floor and C=0 while the same lane's ordinary
        # migration passed both -- one request, two placement rounds, two
        # currencies. Signature red first: the body_len argument does not exist yet.
        _rb = R.Pool([_rbh := _ube("RH"), _ube("RA")], {})
        _rbh.state = R.DOWN
        _rb._overflow_pending["t1"] = ("kr", "RH", "RA")
        _cap33, _realp33 = {}, _rb._place

        def _capw33(*a, **k):
            _cap33.update(k)
            return _realp33(*a, **k)
        _rb._place = _capw33
        _e33 = "ok"
        try:
            _rb.overflow_rollback("kr", "t1", "RA", 4096)
        except Exception as _e:
            _e33 = repr(_e)
        check("S12/P3-3: an overflow's migrate-onward speaks the lane's OWN currency -- body_len AND r_hat reach _place exactly as the normal migration round does",
              _e33 == "ok" and _cap33.get("body_len") == 4096 and "r_hat" in _cap33,
              "%s cap=%s" % (_e33, {k: _cap33.get(k) for k in ("body_len", "r_hat")}))

        # P3-6a: the config door cast numbers but never asked if they were
        # FINITE -- json.load accepts NaN/Infinity literals; status_interval=NaN
        # makes every `> _stale_after()` comparison permanently False: the feed
        # is never stale, the freshness doctrine dies silently at boot.
        _p36 = R.validate_cfg({"status_interval": float("nan"), "down_backoff": float("inf")},
                              R.Pool([], {}), strict=False)
        check("S12/P3-6a: non-finite numbers never pass the CONFIG door either -- status_interval=NaN would make every box's feed forever fresh (the same invariant v1.2.16 nailed for relayed values)",
              any("status_interval" in k for k, _w in _p36) and any("down_backoff" in k for k, _w in _p36),
              repr(_p36))

        # P3-6b (legacy, same freeze family): _stash_pending's 4096-cap eviction
        # warning fired UNDER pool.lock (caller holds it). The counter books
        # inside the lock; the WARNING waits for the next request's pick.
        _pd = R.Pool([_ube("PH", mi=64), _ube("PT", mi=64)], {})
        _6bfires, _6bviol = [], []

        class _Cap6b(logging.Handler):
            def emit(self, rec):
                if "4096 cap" in rec.getMessage():
                    _6bfires.append(1)
                    if _pd.lock.locked():
                        _6bviol.append("eviction warning logged under pool.lock")
        _spy6b = _Cap6b(level=logging.WARNING)
        R.LOG.addHandler(_spy6b)
        try:
            with _pd.lock:
                for _i in range(4097):
                    _pd._stash_pending(("t", _i), ("k6b", "PH", "PT"))
            _pd.pick("k6b", body_len=10)      # the next request drains the deferred warning
        finally:
            R.LOG.removeHandler(_spy6b)
        check("S12/P3-6b: the legacy 4096-cap eviction warning speaks OUTSIDE pool.lock too (deferred to the next request) -- the never-log-under-the-lock rule admits no legacy exemption",
              _pd.metrics["overflow_evictions"] == 1 and len(_6bfires) >= 1 and not _6bviol,
              "evict=%s fires=%s viol=%s" % (_pd.metrics["overflow_evictions"], _6bfires, _6bviol))

        # F-B1 (behavioral face 2): a pin that MISSES on a preview must name
        # the preview consequence -- "falling back to normal placement" would
        # promise a home write that a preview contractually cannot perform.
        _pf = R.Pool([_ube("PA", ri=True), _ube("PB")], {"smart": {"smart_preview": True}})
        _pa = _pf.by_id["PA"]
        _pa.ext_streak = 2          # the require_idle gate's real "busy" door
        _pfcap = []

        class _PinSpy(logging.Handler):
            def emit(self, rec):
                if "unavailable" in rec.getMessage():
                    _pfcap.append(rec.getMessage())
        _spyfb = _PinSpy(level=logging.WARNING)
        R.LOG.addHandler(_spyfb)
        try:
            _pf.pick("pl1", pin="PA", body_len=10, preview=True)
        finally:
            R.LOG.removeHandler(_spyfb)
        check("S13/F-B1: a pin that misses on a PREVIEW names the consequence -- the lane stays homeless BY CONTRACT and the operator's steer says so out loud, never silently degraded into a plain preview's \"placed\"",
              _pf.metrics["pin_misses"] == 1 and _pf.metrics["preview_passes"] == 1
              and _pf._affinity_get("pl1") is None
              and any("preview" in m.lower() for m in _pfcap),
              "miss=%s pv=%s home=%s warns=%s" % (_pf.metrics["pin_misses"], _pf.metrics["preview_passes"],
                                                  _pf._affinity_get("pl1"), _pfcap))

        # ---- Convergence-round-2 fix-locks (fidelity face ab3c84c6620753c3a @d520015:
        # 3 P2 + 3 P3, all personally reproduced). Red baseline d520015 -- F-A and
        # F-D are twin-door/plumbing faces OF DV-fix3's own region.
        print("")
        print("S14) smart L14 -- convergence round 2: the ONE law's twin doors, the guard that must live at the PUT, and the storm law that was advertised but never booked")

        # F-A: DV-fix3 fixed the TOP-LEVEL finite door and left the per-backend
        # twin type-checking only -- NaN is a float, passes, and silently mutes
        # every freshness gate for that box (age > NaN and age <= NaN are both
        # False: stale-refusal dead, feed_blind never latches, homecoming's live
        # re-ask always passes). status_interval=0 may not whisper `or 1.0` either.
        _fa_pool = R.Pool([_ube("BX", ri=True)], {})
        _fa_pool.backends[0].cfg["status_interval"] = float("nan")
        _fa = R.validate_cfg({"status_interval": 0}, _fa_pool, strict=False)
        check("S14/F-A: the finite law admits no per-backend twin-door -- status_interval=NaN on ONE box would assassinate that box's require_idle blind-refusal, feed_blind latch, and homecoming live re-ask FOREVER and silently; <=0 may not re-default by `or` either",
              any("status_interval" in str(k) for k, _w in _fa)
              and any(str(k).endswith(".status_interval") for k, _w in _fa),
              repr(_fa))

        # F-B: the mover checked the operator's seat at DECISION time and wrote
        # it UNCHECKED -- with the gate's _shadow_lock queue in between, a pin
        # landing inside that window was clobbered with origin=smart, making
        # the operator's seat movable FOREVER (one overwrite, lifetime effect).
        _bh, _bt = _ube("MH", serving=8.0, mi=8), _ube("MT")
        _bh.sm["cong_streak"] = 2
        _bp = R.Pool([_bh, _bt], {"smart": {"smart_move": True, "smart_shadow": True}})
        _bp._affinity_put("mk", "MH", "sticky")
        _mk = _bp._lane_touch("mk")
        _bp._shadow_done.extend(
            [{"cycle": _i, "samples": 11, "resolved": 11, "loss": 0, "unresolved": 0} for _i in (1, 2)])

        def _gate_lands_pin():
            _bp._affinity_put("mk", "MH", "pin")      # operator pins mid-window
            return True
        _bp._release_gate_open = _gate_lands_pin      # (behind the gate queue's wait)
        _berr = "ok"
        try:
            _bp._smart_move("mk", _bh, 8000, _mk)
        except Exception as _e:
            _berr = repr(_e)
        with _bp.lock:
            _seat = _bp.affinity.get("mk")
        check("S14/F-B: an operator pin landing inside the mover's decision window WINS -- V3-07 is enforced AT THE PUT (re-asked under the same lock that writes), and a superseded move books nothing",
              _berr == "ok" and _seat and len(_seat) > 2 and _seat[2] == "pin"
              and _bp.metrics["moves"] == 0,
              "%s seat=%s moves=%s" % (_berr, _seat and _seat[2:], _bp.metrics["moves"]))

        _gb = R.Pool([_ube("GA"), _ube("GB")], {})
        _gb._affinity_put("gp", "GA", "pin")
        _gb._affinity_put("gs", "GA", "sticky")
        _gt = "?"
        try:
            _r1 = _gb._affinity_put_smart("gp", "GB")     # must refuse: operator seat
            _r2 = _gb._affinity_put_smart("gs", "GB")     # must land: smart-owned seat
            with _gb.lock:
                _gt = (_r1 is False and _gb.affinity["gp"][0] == "GA" and _gb.affinity["gp"][2] == "pin"
                       and _r2 is True and _gb.affinity["gs"][2] == "smart")
        except Exception as _e:
            _gt = repr(_e)
        check("S14/F-B2: the guarded re-seat put -- pin seats are untouchable AT THE PUT (the decision-time check was the half the file enforced; the write was the half that lied)",
              _gt is True, _gt)

        # F-C: the homecoming box throttle read its clock, did a pool.lock
        # hand-off (the put), THEN stamped -- N exiled lanes of one freed box
        # all passed the check before anyone stamped: README's "ONE lane per
        # window, never its queue" was advertised but never booked.
        _hb = _ube("HB", serving=0.0)
        _hb.sm["empty_streak"] = 2
        _hb.sm["feed_blind"] = False
        _cb = _ube("CB", serving=1.0)
        _hp = R.Pool([_hb, _cb], {"smart": {"smart_homecoming": True}})
        _hp._exiled["la"] = "HB"
        _hp._exiled["lb"] = "HB"
        _hp._affinity_put("la", "CB", "sticky")
        _hp._affinity_put("lb", "CB", "sticky")
        _sa, _sb = _hp._lane_touch("la"), _hp._lane_touch("lb")
        _real_put14 = _hp._affinity_put
        _bar14 = threading.Barrier(2)

        def _slowed_put(*a, **k):
            try:
                _bar14.wait(5.0)
            except threading.BrokenBarrierError:
                pass
            return _real_put14(*a, **k)
        _hp._affinity_put = _slowed_put    # patch AFTER setup (setup through a
        # barrier would age the feed and the F4 live re-ask would CORRECTLY refuse --
        # that fixture mistake burned a fake RED here once; the re-ask works)
        _hb.status_ts = time.monotonic()
        _hout = {}

        def _hc_run(_nm, _st):
            try:
                _hout[_nm] = _hp._homecoming(_nm, _cb, _st)
            except Exception as _e:
                _hout[_nm] = repr(_e)
        _t1 = threading.Thread(target=_hc_run, args=("la", _sa))
        _t2 = threading.Thread(target=_hc_run, args=("lb", _sb))
        _t1.start(); _t2.start(); _t1.join(15); _t2.join(15)
        check("S14/F-C: the homecoming box throttle is a LAW -- check+stamp+re-home+book land as ONE pool.lock region, so a freed box takes back exactly ONE lane per window even when its whole exile queue turns at the same instant",
              _hp.metrics["homecomings"] == 1 and _hout.get("la") is not None and _hout.get("lb") is not None,
              "hc=%s outs=%s" % (_hp.metrics["homecomings"], _hout))

        # F-D: DV-fix3's deferred-warning drain raced itself -- truthiness
        # check, then pop(0), from two populations (poller + every sticky
        # thread): the loser's pop hit an empty list. On the sticky side that
        # IndexError killed the turn's homecoming+mover behind the B2 swallow.
        _dp = R.Pool([_ube("DA"), _ube("DB")], {"smart": {"smart_shadow": True}})
        _dv_in, _dv_rel = threading.Event(), threading.Event()
        _EvilList = type("_EvilList", (list,), {
            "pop": lambda self, _i=0: (
                (setattr(self, "_first", False), _dv_in.set(), _dv_rel.wait(5.0))
                if getattr(self, "_first", True) else None,
                list.pop(self, _i))[1]})

        _dp._settle_warn = _EvilList(["SHADOW: race witness"])
        _dp._settle_warn._first = True
        _draised = []

        def _drain_a():
            try:
                _dp._shadow_drain_warn()
            except Exception as _e:
                _draised.append(repr(_e))
        _dta = threading.Thread(target=_drain_a)
        _dta.start()
        _dv_in.wait(5.0)
        try:
            _dp._shadow_drain_warn()      # opponent passes the check, pops first
        except Exception as _e:
            _draised.append("B:" + repr(_e))
        _dv_rel.set()
        _dta.join(15)
        check("S14/F-D: the deferred-warning drain cannot race itself -- the swap is atomic under the shadow lock and the LOG lands outside it, so the warning plumbing itself can never kill a turn's decisions",
              not _draised, _draised)

        # F-E: a cap eviction stealing THIS lane between get and move_to_end
        # turned _lane_touch into a KeyError -- the whole smart decision block
        # died for a ledger wobble (the P3-1 decline covered counter inflation;
        # this crash-out variant is a different animal).
        _ep = R.Pool([_ube("EA"), _ube("EB")], {"smart": {"smart_place": True}})
        _ep._lane_touch("el")
        _EvilLane = type("_EvilLane", (type(_ep._lane),), {
            "move_to_end": lambda self, k, last=True: (self.pop(k, None),
                                                       getattr(super(type(self), self), "move_to_end")(k, last))[1]})
        _ep._lane = _EvilLane(_ep._lane)
        _eerr, _eres = "ok", None
        try:
            _eres = _ep._lane_touch("el")
        except Exception as _e:
            _eerr = repr(_e)
        check("S14/F-E: a cap eviction stealing the lane mid-touch re-seats it fresh instead of raising -- the decision layer never dies over the ledger's own bookkeeping",
              _eerr == "ok" and _eres is not None and _eres.get("turns") == 1,
              "%s st=%s" % (_eerr, _eres))

        _src14 = open(os.path.join(os.path.dirname(ROUTER), "router.py"), encoding="utf-8").read()
        check("S14/F-F: the boot comment tells the truth -- DEFAULTS['smart'] is EMPTY by design and every read site re-defaults inline (the validator's refuse-0-by-name law is what keeps `or X` honest); 'carries the merged defaults' was the lie",
              "carries the merged defaults" not in _src14 and R.DEFAULTS["smart"] == {},
              "DEFAULTS smart=%r" % (R.DEFAULTS["smart"],))
    finally:
        _term(proc)
        try:
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except OSError:
                pass
        for bx2 in (a, b):
            try:
                bx2.kill()
            except Exception:
                pass

    # ---- S15 (DV-R3): the law at every door, not just the door it stood in --
    # Convergence round 3's harvest, all personally reproduced: V3-07 was
    # enforced at the MOVER's put (DV-fix4) but the affinity table has FOUR
    # other seat-writers (overflow commit, migration, fresh placement, last
    # resort) and a pin landing inside any of their windows was still clobbered
    # -- so the law moves into the shared writer itself and every door, now
    # and future, inherits it. The per-lane tau clock gets the same treatment
    # F-C gave the box throttle: re-ask AND stamp inside the put. Plus the
    # exile table's unguarded cap-eviction crash, the dead per-backend
    # status_timeout door, the falsy-trap law's own siblings, homecoming's
    # half-applied transient re-ask, and three doc sentences that lied.
    # RED baseline: f437d32 (the tree CONTAINING DV-fix4 -- F-2's lane-clock
    # twin and F-1's sibling doors are DV-fix4's own shape). RED log:
    # strata-review-notes/ws-v1219-DV-R3-s15-RED-f437d32.log (12/12 burned,
    # every signature incriminating its finding).
    def _ube15(bid, serving=0.0, mi=8, state=None, tbar=100.0):
        b15 = R.Backend(bid, "http://127.0.0.1:9", cfg={"max_inflight": mi})
        b15.ever_reported = True
        b15.reported = {"serving": serving, "queued": 0.0}
        b15.status_ts = time.monotonic()
        b15.sm["t_bar_used"] = tbar
        b15.sm["t_bar_window"] = tbar
        if state is not None:
            b15.state = state
        return b15

    # F-1a: the overflow-commit door -- a pin landing after the token popped
    _p15a = R.Pool([_ube15("HA15"), _ube15("AA15"), _ube15("PP15")], {})
    _p15a._affinity_put("ck15", "HA15", "sticky")
    with _p15a.lock:
        _p15a._overflow_token += 1
        _tok15 = _p15a._overflow_token
        _p15a._stash_pending(_tok15, ("ck15", "HA15", "AA15"))
    _oput15 = _p15a._affinity_put
    _f15 = [True]
    def _cw_put15(key, bid, origin):
        if _f15[0] and origin != "pin":
            _f15[0] = False
            _oput15(key, "PP15", "pin")     # operator pins after the pop
        return _oput15(key, bid, origin)
    _p15a._affinity_put = _cw_put15
    _p15a.overflow_commit("ck15", _tok15)
    _p15a._affinity_put = _oput15
    with _p15a.lock:
        _o15a = _p15a.affinity.get("ck15")
    check("S15/F-1a: the overflow-commit door re-asks the seat owner at the WRITE -- 'a late first byte from an older overflow will not move the lane back' (README) holds in BOTH orderings, and the commit's overflow_placements booking stands",
          bool(_o15a) and len(_o15a) > 2 and _o15a[2] == "pin" and _o15a[0] == "PP15"
          and _p15a.metrics["overflow_placements"] == 1,
          "seat=%s ops=%s" % (_o15a and _o15a[2:], _p15a.metrics["overflow_placements"]))

    # F-1b: the migration door -- pin to a LIVE box mid-migration
    _p15b = R.Pool([_ube15("HD15", state=R.DOWN), _ube15("AC15"), _ube15("PC15")], {})
    _p15b._affinity_put("mk15", "HD15", "sticky")
    _odrop15 = _p15b._affinity_drop_backend
    def _drop_pin15(bid):
        n15 = _odrop15(bid)
        _p15b._affinity_put("mk15", "PC15", "pin")   # pinned mid-migration
        return n15
    _p15b._affinity_drop_backend = _drop_pin15
    _pk15 = _p15b.pick("mk15")
    _p15b._affinity_drop_backend = _odrop15
    with _p15b.lock:
        _o15b = _p15b.affinity.get("mk15")
    check("S15/F-1b: the migration door re-asks the seat owner at the WRITE -- a pin to a live box landing between the drop and the sticky put survives (the dead home is gone; the live operator seat is not migration's to overwrite); migrations booking stands",
          bool(_o15b) and len(_o15b) > 2 and _o15b[2] == "pin" and _o15b[0] == "PC15"
          and _p15b.metrics["migrations"] == 1,
          "seat=%s mig=%s pick=%s" % (_o15b and _o15b[2:], _p15b.metrics["migrations"], _pk15[1]))

    # F-1c: the law at the shared primitive -- every door inherits
    _p15c = R.Pool([_ube15("UA15"), _ube15("UB15")], {})
    _p15c._affinity_put("up15", "UA15", "pin")
    _p15c._affinity_put("up15", "UB15", "sticky")          # must write NOTHING
    with _p15c.lock:
        _o15c = _p15c.affinity.get("up15")
    check("S15/F-1c: ONE law at the shared writer -- _affinity_put itself refuses to clobber an operator's pin from ANY non-pin origin, so the four doors AND every future call site inherit V3-07 at the put (pin writes stay legal by definition; the mover's guarded variant delegates here)",
          bool(_o15c) and _o15c[0] == "UA15" and _o15c[2] == "pin",
          "seat=%s" % (_o15c and _o15c[2:],))

    # F-2: two concurrent same-lane turns -- one move, never a ping-pong
    _p15m = R.Pool([_ube15("MH15", serving=8.0), _ube15("MT15")],
                   {"smart": {"smart_move": True}})
    _p15m._affinity_put("mk15m", "MH15", "sticky")
    _p15m.by_id["MH15"].sm["cong_streak"] = 2              # predicate really fires
    _st15 = _p15m._lane_touch("mk15m")
    _p15m._shadow_done.extend(
        [{"cycle": i, "samples": 11, "resolved": 11, "loss": 0, "unresolved": 0}
         for i in (1, 2)])
    _bar15 = threading.Barrier(2)
    def _gate15():
        try:
            _bar15.wait(5.0)      # both threads pass the pre-lock tau read first
        except threading.BrokenBarrierError:
            pass
        return True
    _p15m._release_gate_open = _gate15
    def _mv15():
        try:
            _p15m._smart_move("mk15m", _p15m.by_id["MH15"], 8000, _st15)
        except Exception:
            pass
    _t15a = threading.Thread(target=_mv15)
    _t15b = threading.Thread(target=_mv15)
    _t15a.start(); _t15b.start(); _t15a.join(15); _t15b.join(15)
    check("S15/F-2: the per-lane tau cooldown is a LAW at the put -- two concurrent same-lane turns (the README's own expected overlap: an SDK retry while the turn is in flight) produce ONE move; re-ask AND stamp live inside the put's lock region (F-C made the BOX throttle atomic; the LANE clock was its unguarded twin)",
          _p15m.metrics["moves"] == 1,
          "moves=%s" % _p15m.metrics["moves"],)

    # F-3: the exile table's cap eviction may not crash a handler thread
    _xp15 = R.Pool([_ube15("XA15"), _ube15("XB15")], {"smart": {"smart_homecoming": True}})
    _ein15, _erel15 = threading.Event(), threading.Event()
    class _EvilExile15(dict):
        def pop(self, key, *d):
            if not hasattr(self, "_armed") or self._armed:
                self._armed = False
                _ein15.set()                  # "I evaluated next(iter())..."
                _erel15.wait(5.0)             # "...opponent pops THIS key first"
            return dict.pop(self, key, *d)
    _xp15._exiled = _EvilExile15({("k%04d" % i): "h" for i in range(4096)})
    _xerr15 = ["ok"]
    def _exa15():
        try:
            _xp15._exile_note("zA15", "h")
        except Exception as e15:
            _xerr15[0] = repr(e15)
    _t15x = threading.Thread(target=_exa15)
    _t15x.start()
    _landed15 = _ein15.wait(1.5)
    if _landed15:
        _xp15._exile_note("zB15", "h")        # opponent steals the very key
    _erel15.set()
    _t15x.join(15)
    check("S15/F-3: the exile table runs its cap eviction as ONE locked region with a crash-proof pop -- two threads settling at the 4096 cap may not raise KeyError INTO the request handler (overflow_commit runs before send_response: a raise there resets a connection whose box HAD answered)",
          _xerr15[0] == "ok" and len(_xp15._exiled) <= 4096,
          "%s len=%d raced=%s" % (_xerr15[0], len(_xp15._exiled), _landed15))

    # F-4: a knob in _KNOWN_BE_KEYS must have a per-backend READ SITE
    _b415 = R.Backend("B415", "http://127.0.0.1:9", cfg={"status_timeout": 0})
    _p415 = R.Pool([_b415], {})
    _pr415 = R.validate_cfg({"backends": [{"id": "B415", "url": "http://127.0.0.1:9",
                                           "status_timeout": 0}]}, _p415, strict=False)
    check("S15/F-4: no dead knob behind a lying door -- per-backend status_timeout has ZERO per-backend read sites (the only read is the poller's GLOBAL cfg), so it may not sit in _KNOWN_BE_KEYS claiming 'READ from the per-backend merge' and draw a refusal quoting a read site that does not exist (C9's dead-knob doctrine, generalized past SMART_NUMS)",
          "status_timeout" not in R._KNOWN_BE_KEYS
          and not any(str(k).endswith(".status_timeout") for k, _w in _pr415),
          "in_keys=%s probs=%s" % ("status_timeout" in R._KNOWN_BE_KEYS, repr(_pr415)[:110]))

    # F-7: the falsy/negative law extends to the doors that share its family
    _p715 = R.Pool([R.Backend("B715", "http://127.0.0.1:9", cfg={"max_inflight": -1})], {})
    _pr715 = R.validate_cfg({"max_body_mb": 0, "connect_timeout": -1.0,
                             "read_timeout": -1.0, "down_backoff": 0}, _p715, strict=False)
    _n715 = [str(k) for k, _w in _pr715]
    check("S15/F-7: the falsy/negative law the status_interval door codified covers its siblings -- max_body_mb=0 (`or 512`), down_backoff=0 (`or 20.0`), negative connect_timeout (its ValueError lands on a healthy box's failure ledger via _proxy's catch -- rule-4 laundering), negative read_timeout (settimeout(-1) is swallowed by open_connection's except-pass: parked streams die at connect_timeout under the never-cut README section), negative per-backend max_inflight (silently UNLIMITED) -- all refuse boot BY NAME",
          any("max_body_mb" in k for k in _n715) and any("connect_timeout" in k for k in _n715)
          and any("read_timeout" in k for k in _n715) and any("down_backoff" in k for k in _n715)
          and any(k.endswith(".max_inflight") for k in _n715),
          repr(_n715))

    # F-9: the evidence snapshot is a snapshot
    _s915 = R.Pool([_ube15("SA15")], {"smart": {"smart_shadow": True}})
    _c915 = {"cycle": 1, "samples": 5, "resolved": 5, "loss": 0, "unresolved": 0}
    _s915._shadow_done.append(_c915)
    _o915 = _s915.status()
    if _o915.get("shadow_cycles"):
        _o915["shadow_cycles"][0]["resolved"] += 100
    check("S15/F-9: status()'s evidence snapshot is a snapshot -- json.dumps reads those dicts AFTER the locks release, so the rows handed out may not be the live cycle objects the settle path mutates (F5's snapshot-under-its-own-lock is half-true while the snapshot shares mutable rows)",
          _c915["resolved"] == 5,
          "live row resolved=%s" % _c915["resolved"],)

    # F-10: homecoming's put re-asks BOTH seats the pre-check stands down for
    _hb15 = _ube15("HB15"); _hb15.sm["empty_streak"] = 2; _hb15.sm["feed_blind"] = False
    _cb15 = _ube15("CB15", serving=1.0)
    _hp15 = R.Pool([_hb15, _cb15], {"smart": {"smart_homecoming": True}})
    _hp15._exiled["la15"] = "HB15"
    _hp15._affinity_put("la15", "CB15", "sticky")
    def _sa15():
        _hp15._affinity_put("la15", "HA15", "transient")   # homes mid-window
        return 5.0
    _hb15._stale_after = _sa15                             # fires in the re-ask window
    _hp15._homecoming("la15", _cb15, _hp15._lane_touch("la15"))
    with _hp15.lock:
        _o1015 = _hp15.affinity.get("la15")
    check("S15/F-10: homecoming's put-time re-ask covers BOTH seats it stands down for at the pre-check -- a transient landing inside the decision window (transient homes belong to the MOVER, the docstring's own law) is not re-keyed to smart: nobody may steal a lane's cooldown currency (tau_pp_transient -> tau_pp_move) in a race",
          bool(_o1015) and _o1015[2] == "transient" and _hp15.metrics["homecomings"] == 0,
          "seat=%s hc=%s" % (_o1015 and _o1015[2:], _hp15.metrics["homecomings"]))

    # F-5/F-6/F-8: the doc's law sentences tell the truth
    _rd15 = open(os.path.join(os.path.dirname(ROUTER), "README.md"), encoding="utf-8").read()
    _fl15 = " ".join(_rd15.split())        # line-wrap must not hide prose from text locks
    _i15 = _rd15.find("every knob, one table")   # the heading, not its mentions
    _ld15 = _rd15[_i15:][:5500]
    check("S15/F-5: the ladder intro's number law names its own exception -- 'finite and > 0' while shipped k_eps is 0 BY DESIGN (the tolerance knob; the validator checks it >= 0 only)",
          "k_eps" in _ld15[:900] or "tolerance" in _ld15[:900],
          _ld15[:120].replace("\n", " "))
    check("S15/F-6: the pin down-cooldown caution describes a shape the code allows -- try_place REFUSES a pin inside the cooldown (trial_open or monotonic() < down_until); the trial is consumed by a pin whose box's backoff has EXPIRED, not by one 'in its down-cooldown'",
          "in its down-cooldown may consume" not in _fl15, "")
    check("S15/F-8: the S-1 boot law (smart_place/smart_move refuse boot unless EVERY box declares max_inflight) is disclosed where operators read the ladder's boot laws, not only inside the validator",
          "max_inflight" in _ld15[:1200], "")

    # ---- S16: DV-R4's harvest (fidelity F-1..F-8d + Q1's witness door).
    # Zero-port, in-process -- same law the probe burned 20/20 RED against
    # 0b4e215 with (the 21st is a design CONTROL, truth-witness by design).
    print("")
    print("S16) DV-R4 config-door laws, the table-row tau, the bypass witness")

    def _base16(**over):
        _c = {"listen": "127.0.0.1", "port": 9298,
              "backends": [{"id": "B1", "url": "http://127.0.0.1:1", "max_inflight": 8},
                           {"id": "B2", "url": "http://127.0.0.1:2", "max_inflight": 8}]}
        _c.update(over)
        return _c

    def _probs16(_c, _k):
        # strict=False: strict IS the boot door and it raises SystemExit
        # (locked as its own check below); here we want the problems list.
        return [p for p in R.validate_cfg(_c, R.make_pool(_c), strict=False) if p[0] == _k]

    # F-1: the SMART_INT doctrine, extended -- read sites int()-TRUNCATE
    _pr = _probs16(_base16(max_body_mb=0.5), "max_body_mb")
    check("S16/F-1: validator refuses fractional max_body_mb (0.5 passes the door then int(0.5 or 512) makes the body cap ZERO bytes at the read site -- every request with a non-empty body 413s)",
          bool(_pr), "problems=%s" % (_pr,))
    _sx16 = None
    try:
        _c16s = _base16(max_body_mb=0.5)
        R.validate_cfg(_c16s, R.make_pool(_c16s))   # strict default: the boot door
    except SystemExit as _e16:
        _sx16 = str(_e16)
    check("S16/F-1: the strict boot door DIES on it (SystemExit, not a returned hint)",
          _sx16 is not None, "raised=%r" % (_sx16,))

    # F-2: max_connect_failures joins the >0 family; sticky_ttl negatives
    for _v16, _tag16 in ((0, "0 whispers through `or 3` as the default"),
                         (0.5, "0.5 truncates to 0 -- a hair trigger"),
                         (-1, "-1 is a hair trigger through the `or` (truthy)")):
        _pr = _probs16(_base16(max_connect_failures=_v16), "max_connect_failures")
        check("S16/F-2: validator refuses max_connect_failures=%r (%s)" % (_v16, _tag16),
              bool(_pr), "problems=%s" % (_pr,))
    _pr = _probs16(_base16(sticky_ttl=-1), "sticky_ttl")
    check("S16/F-2: validator refuses sticky_ttl=-1 (silently becomes the 0 never-expire mode -- the second face landed on this half independently)",
          bool(_pr), "problems=%s" % (_pr,))
    _cp16 = R.make_pool(_base16())
    _cb16 = _cp16.backends[0]
    _cb16.note_connect_failure("probe-x", 0, 20.0)
    check("S16/F-2 CONTROL: note_connect_failure(max_fails=0) drops a HEALTHY box on ONE failure (design control -- the witness of why the door must refuse 0)",
          _cb16.state == R.DOWN, "state=%r" % (_cb16.state,))

    # F-3: port gets a real law; bind speaks BEFORE it claims
    for _v16, _tag16 in ((8088.5, "silent truncation to 8088 -- straight onto a production port"),
                         (0, "an ephemeral bind while the log names port 0"),
                         (70000, "the bind dies AFTER the listening INFO (OS-O lying-listening family)")):
        _pr = _probs16(_base16(port=_v16), "port")
        check("S16/F-3: validator refuses port=%r (%s)" % (_v16, _tag16), bool(_pr), "problems=%s" % (_pr,))
    _src16 = open(ROUTER, encoding="utf-8").read()
    _b16, _l16 = _src16.index("httpd = Router(("), _src16.index('LOG.info(\n        "listening on')
    check("S16/F-3: the bind happens BEFORE the listening INFO -- if the bind fails, nothing was claimed and no sentence lied",
          _b16 < _l16,
          "bind@%d listening@%d" % (_src16[:_b16].count("\n") + 1, _src16[:_l16].count("\n") + 1))

    # F-4: the tau law consults the TABLE ROW under the lock, not the
    # caller's possibly-orphan st (_lane_touch is lock-free by design).
    _c4 = _base16(smart={"smart_move": True, "tau_pp_move": 100})
    _p4 = R.make_pool(_c4)
    _p4.sm_cfg["tau_pp_move"] = 100.0
    _row4 = _p4._lane_touch("laneX")
    _ok14 = _p4._affinity_put_smart("laneX", "B1", _row4, 1000.0)
    _orp4 = {"turns": 1, "last_move": float("-inf"), "R_hat": 4.0}   # stale object, double-create shape
    _ok24 = _p4._affinity_put_smart("laneX", "B2", _orp4, 1001.0)
    check("S16/F-4: an orphan st cannot bypass the lane tau -- the law reads the TABLE row (a move stamped at 1000 stands), not the object the caller captured before queuing",
          _ok14 and not _ok24 and _p4.affinity["laneX"][0] == "B1",
          "ok1=%s ok2=%s seat=%s" % (_ok14, _ok24, _p4.affinity.get("laneX")))
    _row4y = _p4._lane_touch("laneY")
    _orp4y = dict(_row4y)                      # same content, NOT the table object
    _oky4 = _p4._affinity_put_smart("laneY", "B1", _orp4y, 2000.0)
    check("S16/F-4: the tau stamp lands on the TABLE row (a stale caller's accepted move still books its clock where the next decision will read it)",
          _oky4 and _row4y.get("last_move") == 2000.0,
          "ok=%s table.last_move=%s orphan.last_move=%s" % (_oky4, _row4y.get("last_move"), _orp4y.get("last_move")))

    # F-5: rollback's queue-at-home is a gate-bypass admission like the two
    # siblings that book the witness; the metric's purpose is never-invisible.
    _p5 = R.make_pool(_base16())
    _seen16 = []
    _p5._note_gate_bypass = lambda _be: _seen16.append(_be.id)
    with _p5.lock:                             # doctrine: caller holds the lock (its docstring says so)
        _p5._stash_pending(1, ("laneZ", "B1", "B2"))
    _p5.backends[1].begin()                    # balance the alt.end() the rollback runs
    _res16 = _p5.overflow_rollback("laneZ", 1, "B2", 10)
    check("S16/F-5: overflow-rollback's queue-at-home books the gate_bypass witness -- the one sibling shape that admitted a require_idle home turn invisibly (the helper is self-gating, so the call is unconditional)",
          _res16[0] is _p5.backends[0] and _seen16 == ["B1"],
          "verdict=%s bypass_seen=%s" % (_res16[1:2], _seen16))

    # Q1 (the behavioral face's open question, confirmed and adopted):
    # _move_candidate filtered None windows at DECISION, but a poller
    # boundary tick (the tick_n % window_n branch) may flip THIS target's window to None before
    # booking -- None+number in settle is the TypeError that kills cycle
    # resolution and silently re-locks the gate. The booking region reads
    # the clock once under the shadow lock and drops a dead window by
    # name: nothing booked, nothing to settle, nothing lost quietly.
    _p17 = R.make_pool(_base16(smart={"smart_shadow": True, "smart_move": True}))
    _t17 = _p17.backends[1]
    _p17._move_candidate = lambda _h, _bl, _rh: (_t17, {"W": 1.0}, {"W": 0.5, "C": 0.1})
    _t17.sm["t_bar_window"] = None      # the poller tick lands between decision and booking
    _m017 = _p17.metrics["shadow_would_moves"]
    _p17._shadow_note_turn("laneQ1", _p17.backends[0], 100, _p17._lane_touch("laneQ1"))
    check("S16/Q1: a target window that flipped to None between decision and booking drops the would-move sample -- nothing is booked for the settle path to TypeError over (a dead sample silently re-locks the gate: the decision-ledger-loses-nothing family)",
          _p17.metrics["shadow_would_moves"] == _m017 and "laneQ1" not in _p17._shadow_open,
          "delta=%s open=%s" % (_p17.metrics["shadow_would_moves"] - _m017, list(_p17._shadow_open)))

    # Text locks (flat form + enumeration-segment anchors -- lesson #6; the
    # F-8a lock here IS that lesson's re-proof: a global-phrase anchor once
    # passed pre-fix against an unrelated refusal paragraph).
    check("S16/F-6: the counter guide no longer credits new_placements with bodyless GETs (S27's census lock keeps the counter sentence honest about WHAT it counts)",
          "`new_placements` count every forwarded request" not in _fl15,
          "stale half still in the counter guide")
    check("S16/F-7: the Tests line is not a stale 210 (the run's footer prints the live count)",
          "210 checks" not in _fl15, "still 210")
    check("S16/F-9: the --no-expose-affinity row names the RESPONSE-HEADERS surface (not 'status views')",
          "hide the per-request x-strata-" in _fl15, "still points at 'status views'")
    _seg16 = _fl15.split("Tiering keys (", 1)
    _seg16 = _seg16[1].split(") live per backend", 1)[0] if len(_seg16) > 1 else "<no tiering-keys line>"
    check("S16/F-8a: the tiering-keys ENUMERATION itself grants per-backend status_interval (locked to the enumeration segment, not any mention)",
          "status_interval" in _seg16, "enumeration is: %r" % (_seg16,))
    check("S16/F-8b: the tier table documents max_inflight 0 as closed-for-business (drain shape; rule 2's queue door stays unconditional)",
          "closed-for-business" in _fl15, "mode only lived in a router comment")
    check("S16/F-8c: the affinity-source table documents the inbound x-strata-affinity lane key (never forwarded upstream)",
          "inbound `x-strata-affinity` header" in _fl15, "header only shown on the response side")
    _flat16 = " ".join(_src16.split())
    check("S16/F-8d: probe_model is a real top-level default (the unknown-knob warning loop told the truth again -- --probe was honored while the config name booted as IGNORED)",
          '"probe_model": "probe"' in _flat16, "top-level probe_model boots as 'IGNORED'")

    # ---- S17: DV-R5's harvest (fidelity F-1..F-6 + behavioral B-1). 16
    # laws burned RED against the frozen tree @7233056; the B-1 pair burned
    # RED against the extracted baseline copy (delta 0/0 while the WARNING
    # fired); the 4 controls are GREEN by design -- witnesses of the WHY.
    print("")
    print("S17) DV-R5: bool/null/spec doors, the numeric sentinel, log-out-of-lock scan, the poller witness")

    def _probs17(_c):
        return R.validate_cfg(_c, R.make_pool(_c), strict=False)

    # F-1: the non-bool law reaches its unguarded siblings -- one is SECURITY
    _b17a = dict(_base16()["backends"][0], tls_insecure="false")
    _b17b = dict(_base16()["backends"][1], tls_insecure=False)
    _pr = [p for p in _probs17(dict(_base16(), backends=[_b17a, _b17b])) if "tls_insecure" in p[0]]
    check("S17/F-1: validator refuses backend tls_insecure='false' (the string is truthy at open_connection -- cert verification for that box silently OFF, a security default inverted by a plausible spelling; the file already spoke this law at two other doors)",
          bool(_pr), "problems=%s" % (_pr,))
    _pr = [p for p in _probs17(_base16(expose_affinity="false")) if p[0] == "expose_affinity"]
    check("S17/F-1: validator refuses expose_affinity='false' (the x-strata-* headers stay ON while the operator believes --no-expose-affinity engaged)",
          bool(_pr), "problems=%s" % (_pr,))
    check("S17/F-1 CONTROL: bool('false') is True -- the witness of WHY (design control; truth on every tree)",
          bool("false"), "")

    # F-2: the house rule as a source lock -- DV-fix6's own Q1 guard had
    # broken it, caught next round by a blind face's scan.
    _l17 = open(ROUTER, encoding="utf-8").read().splitlines()
    def _logs_in17(_lk):
        _hits = []
        for _i, _ln in enumerate(_l17):
            _st = _ln.lstrip()
            if _st.startswith("with ") and _lk + ":" in _st.replace(" ", ""):
                _ind = len(_ln) - len(_ln.lstrip())
                for _j in range(_i + 1, len(_l17)):
                    _cur = _l17[_j]
                    if not _cur.strip():
                        continue
                    if len(_cur) - len(_cur.lstrip()) <= _ind:
                        break
                    if "LOG." in _cur and "(" in _cur:
                        _hits.append((_j + 1, _cur.strip()[:60]))
        return _hits
    _h17s = _logs_in17("self._shadow_lock")
    check("S17/F-2: zero LOG calls inside any 'with self._shadow_lock' region (a blocked console sink freezes every sticky turn's shadow path -- the scar this file named for itself; DV-fix6's Q1 DEBUG line was the violation)",
          not _h17s, "hits=%s" % (_h17s,))
    _h17p = _logs_in17("self.lock")
    check("S17/F-2: zero LOG calls inside any 'with self.lock' region (same law, pool.lock -- defense lock, GREEN at baseline by design: it guards the future, not the past)",
          not _h17p, "hits=%s" % (_h17p,))

    # F-3: the never-time-out sentinel is NUMERIC, not string membership
    for _v17, _tag17 in (("0.0", 'the door floats "0.0" through (finite, >=0), then settimeout(0.0) made every socket NON-BLOCKING: every request a 502 with ghost debt'),
                         (" 0 ", 'padded string " 0 "'),
                         ("0.00", 'string "0.00"')):
        check("S17/F-3: resolve_read_timeout(%r) is None -- %s" % (_v17, _tag17),
              R.resolve_read_timeout(_v17) is None, "got=%r" % (R.resolve_read_timeout(_v17),))
    check("S17/F-3: real 0.0 -> None and 3600.0 -> 3600.0 (the helper may not move the documented spellings)",
          R.resolve_read_timeout(0.0) is None and R.resolve_read_timeout(3600.0) == 3600.0,
          "0.0->%r 3600.0->%r" % (R.resolve_read_timeout(0.0), R.resolve_read_timeout(3600.0)))

    # F-4: an explicit null is a VALUE -- it overrides a merged default and
    # the numeric doors used to skip None outright.
    for _k17, _tag17 in (("port", "int(None) died by raw traceback at the bind, not by named refusal"),
                         ("sticky_ttl", "silently the 0 never-expire mode, replacing the documented default 21600"),
                         ("read_timeout", "silently never-time-out, replacing the documented default 3600"),
                         ("expose_affinity", "headers hidden against the documented default true")):
        _cfg17n = _base16(**{_k17: None})
        _pr = [p for p in _probs17(_cfg17n) if p[0] == _k17]
        check("S17/F-4: validator refuses explicit null for %s -- %s (to take a default, REMOVE the key)" % (_k17, _tag17),
              bool(_pr), "problems=%s" % (_pr,))
    _cfg17n2 = _base16()
    _cfg17n2["backends"][0]["max_inflight"] = None
    _pr = [p for p in _probs17(_cfg17n2) if "max_inflight" in p[0]]
    check("S17/F-4: validator refuses explicit null in a backend spec too (it overrides the merged global by the same mechanism)",
          bool(_pr), "problems=%s" % (_pr,))
    check("S17/F-4 CONTROL: an ABSENT key still means the default (design control; must stay true)",
          not _probs17(_base16()), "problems=%s" % (_probs17(_base16()),))

    # F-5: our own DV-fix6 sentence lied about what per-backend
    # status_interval does -- locked against re-drift in BOTH directions.
    _seg17 = _fl15.split("Tiering keys (", 1)
    _seg17 = _seg17[1].split(") live per backend", 1)[0] if len(_seg17) > 1 else "<no tiering-keys line>"
    check("S17/F-5: the enumeration no longer claims per-backend status_interval overrides the POLL RATE (cadence is the global knob only; the per-backend read is the stale-window -- DV-fix6's own fix sentence was the lie, caught by the next round)",
          "queue-poll-rate" not in _seg17, "enumeration is: %r" % (_seg17,))
    check("S17/F-5: the enumeration names what it really overrides (freshness until stale) and that the poll rate stays global",
          "stale" in _seg17 and "global" in _seg17, "enumeration is: %r" % (_seg17,))

    # F-6: make_pool runs BEFORE validate_cfg -- bad shapes die NAMED here.
    def _spec_die17(_specs):
        try:
            R.make_pool({"listen": "127.0.0.1", "port": 9298, "backends": _specs})
            return None
        except SystemExit as _e:
            return str(_e)
        except Exception as _e:
            return "%s: %s" % (type(_e).__name__, _e)
    _d17 = _spec_die17([{"id": "a"}])
    check("S17/F-6: a backend spec without url dies NAMED (no KeyError traceback before the doors even run -- the startup-refuses doctrine, enforced at the door that precedes them)",
          _d17 is not None and "url" in _d17 and "Error" not in _d17, "died: %s" % (_d17,))
    _d17 = _spec_die17([["a", "http://127.0.0.1:1"]])
    check("S17/F-6: a non-dict/non-string spec dies NAMED (no AttributeError at spec.items())",
          _d17 is not None and "Error" not in _d17, "died: %s" % (_d17,))
    _d17 = _spec_die17(["http://127.0.0.1:1"])
    check("S17/F-6 CONTROL: the documented string spec form keeps working (design control; must stay true)",
          _d17 is None, "died: %s" % (_d17,))

    # B-1: poller-side smart crashes book the witness -- in-process poller,
    # zero ports; the status_error row the tick used to leave behind is
    # overwritten by the next successful poll, so the counter is the witness.
    _c18 = _base16(status_interval=0.2, smart={"smart_shadow": True})
    _p18 = R.make_pool(_c18)
    def _boom18r(*_a, **_k):
        raise RuntimeError("poison roll (S17/B-1)")
    _p18._shadow_roll = _boom18r
    _m18 = _p18.metrics["smart_decision_errors"]
    _pol18 = R.StatusPoller(_p18, _c18)
    _pol18.start()
    time.sleep(1.2)
    _pol18.stop_evt.set()
    _pol18.join(5)
    check("S17/B-1a: a poller ledger-roll crash books smart_decision_errors (baseline: the named WARNING fired while the counter froze at its old number -- panel-blindness the README's 'never silent' forbids)",
          _p18.metrics["smart_decision_errors"] - _m18 >= 1,
          "delta=%s" % (_p18.metrics["smart_decision_errors"] - _m18,))
    _p19 = R.make_pool(_base16(status_interval=0.2, smart={"smart_shadow": True}))
    def _boom19t(*_a, **_k):
        raise RuntimeError("poison tick (S17/B-1)")
    for _b19 in _p19.backends:
        _b19._smart_tick_locked = _boom19t
    _m19 = _p19.metrics["smart_decision_errors"]
    _pol19 = R.StatusPoller(_p19, _c18)
    _pol19.start()
    time.sleep(1.2)
    _pol19.stop_evt.set()
    _pol19.join(5)
    check("S17/B-1b: a per-box smart-tick crash books it too (its status_error row is OVERWRITTEN by the next successful poll -- a persistent crash was invisible; the counter is the only durable witness)",
          _p19.metrics["smart_decision_errors"] - _m19 >= 1,
          "delta=%s" % (_p19.metrics["smart_decision_errors"] - _m19,))

    # ---- S18 (DV-R6): the v1.2.12 drain law reaches the capacity/protocol
    # doors (R6b-FR-1, P2); the ledger-roll WARNING shares the shared limiter
    # (R6a-F2); four README sentences were made true (R6a-F1/F3/F4, R6b-P3).
    # RED witnesses against clean f9ed0c4 (pre-fix tree, verified clean):
    # delayed-reader live rig -- named 413 arrived 0/10 (WinError 10053 aborts,
    # the rebinding control 10/10) [fr1_adjudicate_f9ed0c4.log]; roll WARNING
    # unlimited -- 2 in 5s [r6_adjudicate2 run]. The lesson the behavioral
    # face handed the program: an IMMEDIATE reader hides this whole bug class,
    # so every refusal lock below DELAYS the read.
    import socket as _sk18
    with open("s18_drain_probe.json", "w") as _ff18:
        json.dump({"listen": "127.0.0.1", "port": 9162, "status_interval": 0.5,
                   "max_body_mb": 1,
                   "backends": [{"id": "s18a", "url": "http://127.0.0.1:1"}]}, _ff18)
    _proc18 = subprocess.Popen([sys.executable, ROUTER, "--config", "s18_drain_probe.json",
                                "--log-level", "WARNING"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    def _raw_refuse18(host_hdr, delay=0.3):
        # raw send 1.2 MB, sit on our hands, THEN read: pre-fix, Windows
        # RST-flushes the refusal on close-with-unread-body
        try:
            _s18 = _sk18.create_connection(("127.0.0.1", 9162), timeout=5)
            _bd = b"x" * 1_200_000
            _s18.sendall(("POST /v1/messages HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n"
                          "Content-Type: application/json\r\n\r\n" % (host_hdr, len(_bd))).encode() + _bd)
            time.sleep(delay)
            _dt = b""
            try:
                while len(_dt) < 4096:
                    _c18 = _s18.recv(65536)
                    if not _c18:
                        break
                    _dt += _c18
            except OSError:
                pass    # reset/abort arrives IN PLACE of the refusal -- that IS the pre-fix shape
            _s18.close()
            return _dt
        except OSError:
            return b""
    try:
        _up18 = wait_for(lambda: get(9162, "/healthz")[0] == 200, 25)
        _d18 = _raw_refuse18("127.0.0.1:9162") if _up18 else b""
        check("S18/FR-1: the NAMED 413 reaches a reader who delayed 0.3s (the capacity door now drains before refusing; pre-fix this was 0/10 named -- the refusal was RST-eaten on our own platform)",
              b"413" in _d18 and b"max_body_mb" in _d18, repr(_d18[:60]))
        _d18c = _raw_refuse18("example.com") if _up18 else b""
        check("S18/FR-1 control: the rebinding 403 still reaches the SAME delayed reader (the door the law always lived at -- proves the rig measures the refusal, not the luck)",
              b"403" in _d18c and b"rebinding" in _d18c, repr(_d18c[:60]))
    finally:
        _term(_proc18)
    _w18 = []
    class _Cap18(logging.Handler):
        def emit(self, rec):
            try:
                if "shadow roll failed" in rec.getMessage():
                    _w18.append(time.monotonic())
            except Exception:
                pass
    _h18 = _Cap18()
    _lg18 = logging.getLogger("strata-router")
    _lg18.addHandler(_h18)
    try:
        _c18b = _base16(status_interval=0.2, smart={"smart_shadow": True})
        _p18b = R.make_pool(_c18b)
        def _boom18b(*a, **k):
            raise RuntimeError("poison roll (S18/F-2)")
        _p18b._shadow_roll = _boom18b
        _m18b = _p18b.metrics["smart_decision_errors"]
        _pol18 = R.StatusPoller(_p18b, _c18b)
        _pol18.start()
        # the poll cycle measures ~2.5-3s here (status polls + wait); WAIT for a
        # second booking instead of fixed-sleeping (rig lesson, DV-fix8 run 1:
        # a 3s window saw ONE cycle and could not witness "every cycle"). The
        # window stays far under the 60s limiter, so the warning cap holds.
        _ok18c = wait_for(lambda: _p18b.metrics["smart_decision_errors"] - _m18b >= 2, 25)
        _pol18.stop_evt.set()
        _pol18.join(5)
    finally:
        _lg18.removeHandler(_h18)
    _d18b = _p18b.metrics["smart_decision_errors"] - _m18b
    check("S18/F-2: a ledger roll that fails every cycle books the counter EVERY cycle (the limiter must never gate the witness)",
          _d18b >= 2, "delta=%s" % _d18b)
    check("S18/F-2: but the WARNING now shares the 60s limiter with sticky/tick -- a fail-every-cycle storm logged at most ONE WARNING in the window (pre-fix: one per cycle; the README's sentence was false for this door)",
          len(_w18) <= 1, "warnings=%d" % len(_w18))
    check("S18/F-1: the counter guide names the keyless-EMPTY-POST exception (the bare 'only' was falsifiable by a scanner's bodyless POST)",
          "a keyless EMPTY POST is not a monitor" in _fl15)
    check("S18/F-3: the v1.2.14 block tells the truth (top-level number = global cadence; an overridden box must NOT use it as the blind-window base) and the old never-hardcodes lie is gone",
          "do NOT treat this number as a blind-window base" in _fl15
          and "never hardcodes a wrong one" not in _fl15)
    check("S18/F-4: the preview row discloses the idle-clock restamp (a warm seat, not a new home)",
          "restamps its idle-TTL clock" in _fl15)
    check("S18/P3: the lying-box bullet tells the real mechanism (content-length is DROPPED and HTTP/1.1 re-framed chunked -- completeness forged) and the byte-passthrough sentence is gone",
          "is forwarded as-is (byte passthrough)" not in _fl15
          and "re-frames HTTP/1.1 callers as chunked" in _fl15)
    check("S18/FR-1 law: the drain law is documented as UNIFORM across capacity/protocol refusals, with the delayed-reader probe lesson",
          "that drain law is UNIFORM" in _fl15)

    # ---- S19 (DV-R7 full round, first with the L2 red team): the drain law
    # goes TOTAL. L1b-F1 (P2): three escapes of _drain_body (bad CL, negative
    # CL, count-stop with undeclared bytes queued) returned WITHOUT discarding
    # -- entry-door refusals were RST-eaten (adjudication measured 0/10 delayed
    # arrival on every leaky shape, controls 10/10). N-1 (P2, L2): the GET/HEAD
    # chunked close branch ate the SUCCESSFUL 200 (0/10 at 1.2 MB, 2/10 even
    # immediate). R7a-F1: the empty chunk-size door was the last door DV-fix8
    # missed. N-5 (L2 hazard catch) bounds the fix: a keep-alive door's pending
    # bytes are a legitimately PIPELINED request -- only doors that close drain,
    # and the two guards below pin that contract. R7a-F2/F3 + R7b-F2 + N-2 ride
    # along. RED witnesses: r7/r7b/L2 adjudication logs vs clean 2cfa770 + the
    # text burns (ws-v1219-DV-R9-RED-texts.log).
    _BODY19 = b"x" * 1_200_000
    _CHK19 = b"".join(b"10000\r\n" + b"Q" * 65536 + b"\r\n" for _ in range(18)) + b"0\r\n\r\n"
    _CHK1K19 = b"400\r\n" + b"q" * 1024 + b"\r\n0\r\n\r\n"
    with open("s19_drain_total.json", "w") as _ff19:
        json.dump({"listen": "127.0.0.1", "port": 9163, "status_interval": 0.5,
                   "max_body_mb": 1,
                   "backends": [{"id": "s19a", "url": "http://127.0.0.1:9164"}]}, _ff19)
    _fake19 = FakeStrata(9164, "s19a")
    _fake19.start()
    _proc19 = subprocess.Popen([sys.executable, ROUTER, "--config", "s19_drain_total.json",
                                "--log-level", "WARNING"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    def _raw19(head, body=b"", delay=0.3, read=8.0, timed=False):
        # threaded send: a 1.2 MB sendall would block once the kernel buffer
        # fills WHILE the server is idle (face lesson), so it rides its own
        # thread and we simply DELAY the read (delayed-reader doctrine).
        try:
            _s19 = socket.create_connection(("127.0.0.1", 9163), timeout=5)
        except OSError:
            return (b"", 99.0) if timed else b""
        _t019 = time.monotonic()
        try:
            # the headers/body blank line belongs to the SENDER (rig lesson,
            # run 1: without it the body's first CRLF became the terminator
            # and every big-shape probe framed an illegal request -- the
            # engine refused the GARBAGE, not the shape under test)
            _th19 = threading.Thread(target=_s19.sendall, args=(head + b"\r\n" + body,), daemon=True)
            _th19.start()
            if delay:
                time.sleep(delay)
            _s19.settimeout(read)
            _d19 = b""
            try:
                while len(_d19) < 8192:
                    _g19 = _s19.recv(65536)
                    if not _g19:
                        break
                    _d19 += _g19
            except (socket.timeout, OSError):
                pass
            _th19.join(8)
            return (_d19, time.monotonic() - _t019) if timed else _d19
        finally:
            _s19.close()
    _HOST19 = "Host: 127.0.0.1:9163\r\n"
    _BAD19 = "Host: example.com\r\n"
    try:
        _up19 = wait_for(lambda: get(9163, "/healthz")[0] == 200, 25)
        _p19 = ("POST /v1/messages HTTP/1.1\r\n" + _HOST19 +
                "Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n").encode()
        _d19 = _raw19(_p19, b"\r\n" + _CHK19) if _up19 else b""
        check("S19/R7a-F1: the empty chunk-size refusal DRAINS like every sibling -- the named 400 arrives at a delayed reader mid-stream (the last door DV-fix8's sweep missed; 0/10 pre-fix)",
              b"400" in _d19 and b"hunk" in _d19, repr(_d19[:60]))
        _d19 = _raw19(_p19, b"ZZZZ\r\n" + _CHK19) if _up19 else b""
        check("S19/R7a-F1 control: the bad-hex chunk-size twin (which always drained) reaches the SAME delayed reader -- the rig measures delivery, not luck",
              b"400" in _d19, repr(_d19[:60]))
        for _shape, _hdr in (
                ("negative CL", "Content-Length: -5\r\n"),
                ("garbage CL", "Content-Length: abc\r\n"),
                ("under-declared CL", "Content-Length: 1000\r\n")):
            _d19 = _raw19(("POST /v1/messages HTTP/1.1\r\n" + _BAD19 + _hdr).encode(), _BODY19) if _up19 else b""
            check("S19/L1b-F1: the rebinding 403 survives a %s with 1.2 MB still queued (the drain helper's escape returned WITHOUT discarding; measured 0/10 named arrivals pre-fix)" % _shape,
                  b"403" in _d19 and b"rebinding" in _d19, repr(_d19[:60]))
        _d19, _dt19 = _raw19(("POST /v1/messages HTTP/1.1\r\n" + _BAD19 +
                              "Content-Length: 700000\r\n").encode(), b"x" * 700_000,
                             timed=True) if _up19 else (b"", 99.0)
        check("S19/L1b-F1 control: an HONEST 700 KB count pays NO quiet deadline (the count consumes it, the pending check is negative on an idle socket) -- named AND fast",
              b"403" in _d19 and _dt19 < 1.5, "named=%s dt=%.2fs" % (b"403" in _d19, _dt19))
        _s19p = socket.create_connection(("127.0.0.1", 9163), timeout=10)
        _s19p.settimeout(10.0)
        _pipe19 = b""
        try:
            _bd19 = json.dumps({"model": "m", "max_tokens": 1,
                                "messages": [{"role": "user", "content": "s19 pipe"}]}).encode()
            _req19 = ("POST /v1/messages HTTP/1.1\r\n" + _HOST19 +
                      "Content-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(_bd19)).encode() + _bd19
            _s19p.sendall(_req19 + _req19)          # BOTH at once: pipelined
            while _pipe19.count(b"HTTP/1.1") < 2:
                _g19 = _s19p.recv(65536)
                if not _g19:
                    break
                _pipe19 += _g19
        except (socket.timeout, OSError):
            pass
        finally:
            _s19p.close()
        check("S19/N-5 guard: pipelining stays supported -- two requests one write, BOTH answered (the fix must never drain a door that keeps the connection open -- the red team's hazard catch)",
              _pipe19.count(b"HTTP/1.1 200") >= 2, repr(_pipe19[:40]) + " n=%d" % _pipe19.count(b"HTTP/1.1 200"))
        _t019 = time.monotonic()
        _hz19 = get(9163, "/healthz") if _up19 else (0,)
        _hd19 = time.monotonic() - _t019
        check("S19/N-5 guard 2: a plain healthz costs NO quiet deadline (the close-conditioned pending check never fires here) -- %.2fs" % _hd19,
              _hz19[0] == 200 and _hd19 < 1.0, "dt=%.2fs" % _hd19)
        _g19h = ("GET /healthz HTTP/1.1\r\n" + _HOST19 + "Transfer-Encoding: chunked\r\n").encode()
        _d19 = _raw19(_g19h, _CHK19) if _up19 else b""
        check("S19/N-1: a chunked GET to /healthz with 1.2 MB in flight STILL delivers its 200 (the close branch used to RST-eat the SUCCESSFUL answer -- 0/10 delayed, 2/10 even immediate)",
              b"200" in _d19, repr(_d19[:60]))
        _d19 = _raw19(("HEAD /v1/messages HTTP/1.1\r\n" + _HOST19 +
                       "Transfer-Encoding: chunked\r\n").encode(), _CHK19) if _up19 else b""
        check("S19/N-1: the chunked HEAD twin -- the status line ARRIVES (a HEAD has no body to lose, yet its ANSWER was being eaten)",
              b"HTTP/1.1" in _d19, repr(_d19[:60]))
        _d19 = _raw19(_g19h, _CHK1K19) if _up19 else b""
        check("S19/N-1 control: a 1 KB chunked GET still answers (the drain is bounded by the quiet deadline, not by the size)",
              b"200" in _d19, repr(_d19[:60]))

        def _turn19(body, lane=None):
            _c19 = http.client.HTTPConnection("127.0.0.1", 9163, timeout=15)
            _h19 = {"content-type": "application/json", "host": "127.0.0.1:9163"}
            if lane:
                _h19["x-strata-affinity"] = lane
            _c19.request("POST", "/v1/messages", body=body, headers=_h19)
            _r19 = _c19.getresponse()
            _r19.read()
            _pl19 = (_r19.getheader("x-strata-placement") or "").lower()
            _c19.close()
            return _r19.status, _pl19
        _st19, _pl19a = _turn19(b"", lane="s19-empty-lane") if _up19 else (0, "")
        _st19, _pl19b = _turn19(b"", lane="s19-empty-lane") if _up19 else (0, "")
        check("S19/N-2: the documented lane channel works BODYLESS too -- an empty POST carrying x-strata-affinity gets its placement header and the lane HOLDS (the `if body else None` short-circuit silenced it; header-first rule documented, so the channel must live)",
              _pl19a and "stic" in _pl19b, "t1=%r t2=%r" % (_pl19a[:20], _pl19b[:20]))
        _st19, _pl19n = _turn19(b"") if _up19 else (0, "")
        check("S19/N-2 shape guard: a KEYLESS empty POST still opens no lane (affinity_key_of returns None for neither-header-nor-body -- the monitor exception stays true)",
              _st19 == 200 and not _pl19n, "st=%s pl=%r" % (_st19, _pl19n[:20]))
        _bd19t = json.dumps({"model": "m", "messages":
                             [{"role": "user", "content": "s19 lane sequence probe"}]}).encode()
        _st19, _pl19t1 = _turn19(_bd19t, lane="s19-body-lane") if _up19 else (0, "")
        _st19, _pl19t2 = _turn19(_bd19t, lane="s19-body-lane") if _up19 else (0, "")
        check("S19/N-2 guard: the with-body path is byte-for-byte unchanged (placed, then sticky on the same lane)",
              _pl19t1 and "stic" not in _pl19t1 and "stic" in _pl19t2,
              "t1=%r t2=%r" % (_pl19t1[:20], _pl19t2[:20]))
    finally:
        _term(_proc19)
        _fake19.kill()

    _pg19, _pm19 = R._probe_get, R._probe_messages
    _io19 = __import__("io")
    try:
        R._probe_get = lambda be, path: (200, "{}")
        R._probe_messages = lambda be, path: (404 if be.id == "s19dead" else 200, "")
        def _run_probe19(cfg19):
            _so19 = sys.stdout
            sys.stdout = _io19.StringIO()
            try:
                return R.probe(cfg19)
            finally:
                sys.stdout = _so19
        _rc19 = _run_probe19({"listen": "127.0.0.1", "port": 1, "backends": [
            {"id": "s19dead", "url": "http://127.0.0.1:1"},
            {"id": "s19ok", "url": "http://127.0.0.1:1"}]}) if True else None
        check("S19/R7a-F2: a dead box followed by a healthy one STILL exits nonzero (the old reset line erased the verdict -- the gate CI and boot scripts trust)",
              _rc19 != 0, "rc=%s" % _rc19)
        _rc19 = _run_probe19({"listen": "127.0.0.1", "port": 1, "backends": [
            {"id": "s19ok", "url": "http://127.0.0.1:1"}]})
        check("S19/R7a-F2 control: all boxes answering exits 0", _rc19 == 0, "rc=%s" % _rc19)
    finally:
        R._probe_get, R._probe_messages = _pg19, _pm19

    _kpf19, _rk219 = R._keys_path_for, R._read_keys_file2
    try:
        R._keys_path_for = lambda cfg, cp, must_exist=True: "s19-sidecar.json"
        R._read_keys_file2 = lambda p: ({"s19a": "  ", "global": "G-KEY-S19"}, True)
        _cfg19k = {"backends": [{"id": "s19a", "url": "http://127.0.0.1:1",
                                 "backend_api_key_env": "S19_NO_SUCH_ENV_VAR"}]}
        assert "S19_NO_SUCH_ENV_VAR" not in os.environ
        _ex19 = None
        try:
            R.apply_keys(_cfg19k, "s19cfg.json")
        except SystemExit as e:
            _ex19 = str(e)
        check("S19/R7a-F3: a WHITESPACE keys-file entry meets the env fail-loud door exactly like an empty one (pre-fix it was 'truthy': it skipped the env door AND the global fallback and silently dropped the key)",
              _ex19 is not None and "S19_NO_SUCH_ENV_VAR" in _ex19, repr(_ex19[:80]))
        _cfg19l = {"backends": [{"id": "s19a", "url": "http://127.0.0.1:1"}]}
        R.apply_keys(_cfg19l, "s19cfg.json")
        check("S19/R7a-F3: and with no env door to knock on, the whitespace entry falls THROUGH to the global key (every door in apply_keys speaks the one _usable_key law)",
              _cfg19l["backends"][0].get("backend_api_key") == "G-KEY-S19",
              repr(_cfg19l["backends"][0].get("backend_api_key")))
    finally:
        R._keys_path_for, R._read_keys_file2 = _kpf19, _rk219

    for _badp19, _want, _off in ((-1, b"must be 1..65535, got -1", b"0 would bind"),
                                 (0, b"0 would bind an ephemeral port", None)):
        with open("s19_port%d.json" % _badp19, "w") as _fp19:
            json.dump({"listen": "127.0.0.1", "port": _badp19,
                       "backends": [{"id": "s19a", "url": "http://127.0.0.1:1"}]}, _fp19)
        _pp19 = subprocess.Popen([sys.executable, ROUTER, "--config", "s19_port%d.json" % _badp19],
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        _po19 = _pp19.communicate(timeout=30)[0]
        check("S19/L1b-F2: port=%s refuses with ITS OWN reason%s" % (_badp19, " and NOT 0's story" if _off else ""),
              _want in _po19 and (_off is None or _off not in _po19), repr(_po19[-160:]))

    check("S19/doc: the README tells the drain law is TOTAL -- every closing door, every helper escape, the GET/HEAD chunked close named, and the keep-alive carve-out stated",
          "GET/HEAD chunked close" in _fl15 and "legitimately pipelined request" in _fl15)
    check("S19/doc: the probe paragraph publishes the exit-code contract (a dead box is never erased by a later healthy one; DV-R16: the sentence now says the truth -- unhealthy answers count as failures)",
          "failed to answer HEALTHILY" in _fl15 and "has answered, but not healthily" in _fl15)

    print("")
    print("S20) DV-R8: the stdlib dispatch face via ONE send_error choke point (13th same-shape family), the last two live post-buffer doors, the dead doors deleted, the id law unified")
    # Round-8 harvest (two blind faces + L2 red team; EVERY row reproduced by the
    # council): the stdlib 501 dispatch door (L1b P2-1) and the malformed-line 400
    # door (red team (a)) RST-ate their own refusals -- measured 0/10 at clean
    # 48b8777 (ws-v1219-DV-R8-P21-48b8777.log, ws-v1219-DV-R8-L2adjudicate-48b8777.log).
    # pin-403 + unparseable-502 (F-3) were the closing doors that never learned the
    # drain law; the rewrite-400 "door" proved DEAD (all three shapes forward 200 --
    # deleted with its dead sibling, the unreachable post-chunk 413). The fix shape
    # is DUAL CHOKE POINT: send_error covers the whole 400/414/501/505 family, the
    # two live doors drain flag-first, and NO fourth per-door law is allowed.
    # Damage needs all three axes now: a METHOD whose door closes, a DELAYED reader,
    # and bytes still IN FLIGHT (L2(b): a small complete pending answers clean -- the
    # controls below prove it every run).
    _H20 = "Host: 127.0.0.1:9165\r\n"
    _BIG20 = b"x" * 1_200_000
    _l20 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    _l20.bind(("127.0.0.1", 9166))          # plain socket: no reuse, single listener (ghost-box doctrine)
    _l20.listen(8)
    _run20 = [True]
    def _box20():
        while _run20[0]:
            try:
                _c20, _ = _l20.accept()
            except OSError:
                return
            try:
                _c20.settimeout(5)
                _hd20 = b""
                while b"\r\n\r\n" not in _hd20:
                    _g = _c20.recv(4096)
                    if not _g:
                        break
                    _hd20 += _g
                if not _hd20:
                    continue
                _ln20 = _hd20.split(b"\r\n", 1)[0].decode("latin-1", "replace")
                _parts = _ln20.split(" ")
                _pth20 = _parts[1] if len(_parts) > 2 else "/"
                _cl20 = 0
                _low20 = _hd20.lower()
                _i0 = _low20.find(b"content-length:")
                if _i0 >= 0:
                    _cl20 = int(_low20[_i0 + 15:].split(b"\r\n", 1)[0].strip() or 0)
                _have20 = len(_hd20.split(b"\r\n\r\n", 1)[1])
                while _have20 < _cl20:
                    _g = _c20.recv(65536)
                    if not _g:
                        break
                    _have20 += len(_g)
                if "up12" in _pth20:
                    _c20.sendall(b"XYZ 200 this is not HTTP\r\n\r\n")     # unparseable on purpose (L1a F-3 door)
                elif "count" in _pth20:
                    _e = b'{"error":{"message":"not served"}}'
                    _c20.sendall(b"HTTP/1.1 404 Not Found\r\ncontent-length: %d\r\n\r\n" % len(_e) + _e)
                elif _ln20.startswith("GET"):
                    _j = json.dumps({"activity": {"in_flight": 0}, "state": "ready"}).encode()
                    _c20.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: %d\r\n\r\n" % len(_j) + _j)
                else:
                    _j = json.dumps({"id": "s20", "content": [{"type": "text", "text": "ok"}],
                                     "usage": {"input_tokens": 10, "output_tokens": 5}}).encode()
                    _c20.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: %d\r\n\r\n" % len(_j) + _j)
            except Exception:
                pass
            finally:
                try:
                    _c20.close()
                except OSError:
                    pass
    threading.Thread(target=_box20, daemon=True).start()
    with open("s20_choke.json", "w") as _ff20:
        # control_token MUST be set for the pin door to exist: an unset control
        # surface is open, _control_ok() answers True, and a pin to an unknown
        # backend id just rides pick as a pin-miss 200. (Port lesson, ledger #6:
        # the adjudication rigs set this and the suite port forgot it -- the
        # first suite-form RED run burned 0/6 for the WRONG reason. Engine
        # correct, rig wrong, caught by the control row's impossible 8.3s.)
        json.dump({"listen": "127.0.0.1", "port": 9165, "status_interval": 0.5, "max_body_mb": 1,
                   "control_token": "s20-fake-control-token",
                   "rewrite_model": {"m": "n"},
                   "backends": [{"id": "s20a", "url": "http://127.0.0.1:9166"}]}, _ff20)
    _proc20 = subprocess.Popen([sys.executable, ROUTER, "--config", "s20_choke.json", "--log-level", "WARNING"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    def _raw20(head, body=b"", delay=0.3, read=8.0):
        try:
            _s20 = socket.create_connection(("127.0.0.1", 9165), timeout=5)
        except OSError:
            return b"", 99.0
        _t020 = time.monotonic()
        try:
            _th20 = threading.Thread(target=_s20.sendall, args=(head + b"\r\n" + body,), daemon=True)
            _th20.start()
            if delay:
                time.sleep(delay)
            _s20.settimeout(read)
            _d20 = b""
            try:
                while len(_d20) < 8192:
                    _g20 = _s20.recv(65536)
                    if not _g20:
                        break
                    _d20 += _g20
            except (socket.timeout, OSError):
                pass
            _th20.join(8)
            return _d20, time.monotonic() - _t020
        finally:
            _s20.close()
    def _arr20(head, body, markers, n=6, delay=0.3):
        _ok20 = 0
        _dts = []
        for _ in range(n):
            _d20, _t20b = _raw20(head, body, delay=delay)
            # DV-R10 (L1b-F-1 re-anchor): byte markers alone were the blindfold --
            # the stdlib's UNFRAMED HTML page contains the code digits, so these
            # locks passed with no status line at all. A refusal counts only when
            # it arrives FRAMED (first line starts with HTTP/1.).
            if _d20.startswith(b"HTTP/1.") and all(m in _d20 for m in markers):
                _ok20 += 1
            _dts.append(round(_t20b, 2))
        return _ok20, _dts
    try:
        _up20 = wait_for(lambda: get(9165, "/healthz")[0] == 200, 25)
        _ok20, _dts20 = _arr20(("TRACE /v1/messages HTTP/1.1\r\n" + _H20 + "Content-Length: 1200000\r\n").encode(),
                               _BIG20, [b"501"]) if _up20 else (0, [])
        check("S20/L1b-P2-1: the stdlib 501 dispatch door DRAINS first -- TRACE with 1.2 MB in flight still delivers its named 501 (measured 0/10 pre-fix: the door closed over unread bytes and RST-flushed its own answer -- the 11th same-shape lesion)",
              _ok20 == 6, "delivered=%d/6 dts=%s" % (_ok20, _dts20[:3]))
        _ok20, _dts20 = _arr20(("TRACE /v1/messages HTTP/1.1\r\n" + _H20).encode(),
                               b"", [b"501"], n=3) if _up20 else (0, [])
        check("S20/P2-1 control: 501 from a bodyless TRACE answers named AND fast (nothing pending -- the pending check is zero-cost on an idle socket; pending bytes are the ONLY axis that differs from the row above)",
              _ok20 == 3 and max(_dts20) < 1.5 if _up20 else False, "delivered=%d/3 dts=%s" % (_ok20, _dts20))
        _ok20, _dts20 = _arr20(("TRACE /v1/messages HTTP/1.1\r\n" + _H20 + "Content-Length: 10\r\n").encode(),
                               b"0123456789", [b"501"], n=3) if _up20 else (0, [])
        check("S20/P2-1 law witness (GREEN-run catch, engine-correct ledger): a DECLARED body meets the same law as surplus -- pending at a closing door, the 501 pays the honest ~2s drain and STILL arrives (the first control row demanded speed here and was retired -- the engine was right)",
              _ok20 == 3, "delivered=%d/3 dts=%s" % (_ok20, _dts20))
        _ok20, _dts20 = _arr20(("GARBAGE\r\nHost: 127.0.0.1:9165\r\nContent-Length: 1200000\r\n").encode(),
                               _BIG20, [b"400", b"request syntax"]) if _up20 else (0, [])
        check("S20/L2(a): the malformed-request-line 400 door -- the SECOND stdlib-family door -- also delivers after draining (measured 0/10 pre-fix; the 13th same-shape lesion; send_error is now where this whole family learns the law)",
              _ok20 == 6, "delivered=%d/6 dts=%s" % (_ok20, _dts20[:3]))
        _ok20, _dts20 = _arr20(b"GARBAGE\r\n", b"", [b"400"], n=3, delay=0.05) if _up20 else (0, [])
        check("S20/L2(a) control: the same bare malformed line with nothing queued reaches the SAME reader (the rig measures delivery, not luck)",
              _ok20 == 3, "delivered=%d/3 dts=%s" % (_ok20, _dts20))
        _ok20, _dts20 = _arr20(b"A" * 70000 + b" HTTP/1.1\r\n" + _H20.encode(), b"", [b"414"], n=2, delay=0.1) if _up20 else (0, [])
        check("S20/L2(a): the 414 too-long-line sibling rides the SAME choke point -- its refusal arrives (a closing door pays its honest ~2s when bytes sit unread; speed belongs to the controls, not the refusals)",
              _ok20 == 2, "delivered=%d/2 dts=%s" % (_ok20, _dts20))
        _PIN20 = ("POST /v1/messages HTTP/1.1\r\n" + _H20 +
                  "Content-Type: application/json\r\nContent-Length: 10\r\nx-strata-pin: s20-pin\r\n").encode()
        _ok20, _dts20 = _arr20(_PIN20, b"0123456789" + _BIG20, [b"403", b"pin refused"]) if _up20 else (0, [])
        check("S20/F-3: the pin-403 door (post-buffer, closing) drains like the entry doors -- the named refusal survives the 1.2 MB still in flight (measured 0/10 pre-fix; the damage window is the lying CL's surplus, arriving AFTER the body was buffered)",
              _ok20 == 6, "delivered=%d/6 dts=%s" % (_ok20, _dts20[:3]))
        _ok20, _dts20 = _arr20(_PIN20, b"0123456789", [b"403", b"pin refused"], n=3) if _up20 else (0, [])
        check("S20/F-3 control: pin-403 with the body fully consumed answers named AND fast -- pending is the ONLY difference from the row above",
              _ok20 == 3 and max(_dts20) < 1.5 if _up20 else False, "delivered=%d/3 dts=%s" % (_ok20, _dts20))
        _UNP20 = ("POST /v1/up12 HTTP/1.1\r\n" + _H20 +
                  "Content-Type: application/json\r\nContent-Length: 10\r\n").encode()
        _ok20, _dts20 = _arr20(_UNP20, b"0123456789" + _BIG20, [b"502", b"could not parse"]) if _up20 else (0, [])
        check("S20/F-3: the unparseable-box 502 door drains too (the red team measured this window as a race -- drain-before-write makes it deterministic)",
              _ok20 == 6, "delivered=%d/6 dts=%s" % (_ok20, _dts20[:3]))
        _ok20, _dts20 = _arr20(_UNP20, b"0123456789", [b"502", b"could not parse"], n=3) if _up20 else (0, [])
        check("S20/F-3 control: unparseable-502 with nothing pending answers named AND fast",
              _ok20 == 3 and max(_dts20) < 1.5 if _up20 else False, "delivered=%d/3 dts=%s" % (_ok20, _dts20))
        _st20a = _st20b = _st20c = 0
        try:
            _bd20 = json.dumps({"model": "m", "max_tokens": 1,
                                "messages": [{"role": "user", "content": "s20 rewrite"}]}).encode()
            for _i20x, _bdx in ((0, _bd20),
                                (1, b'{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"\\ud800"}]}'),
                                (2, b'{"model":"m","max_tokens":1,"a":' + b"[" * 400 + b"]" * 400 + b"}")):
                _c20x = http.client.HTTPConnection("127.0.0.1", 9165, timeout=15)
                _c20x.request("POST", "/v1/messages", body=_bdx,
                              headers={"host": "127.0.0.1:9165", "content-type": "application/json"})
                _r20x = _c20x.getresponse()
                _r20x.read()
                if _i20x == 0:
                    _st20a = _r20x.status
                elif _i20x == 1:
                    _st20b = _r20x.status
                else:
                    _st20c = _r20x.status
                _c20x.close()
        except Exception:
            pass
        check("S20/L2-regrade: the rewrite-400 'door' is DEAD proven -- normal rewrite, lone-surrogate escape and 400-deep nesting ALL forward (a body the parser accepts survives ensure_ascii re-encoding; the except branch is unreachable and now deleted)",
              (_st20a, _st20b, _st20c) == (200, 200, 200), "st=%s" % ((_st20a, _st20b, _st20c),))
        _c20 = http.client.HTTPConnection("127.0.0.1", 9165, timeout=15)
        _cl20h = _tk20h = None
        _clean20 = False
        try:
            _c20.request("HEAD", "/v1/messages/count_tokens", headers={"host": "127.0.0.1:9165"})
            _r20 = _c20.getresponse()
            _bd20r = _r20.read()
            _cl20h, _tk20h = _r20.getheader("content-length"), _r20.getheader("x-strata-input-tokens")
            try:
                _c20.request("GET", "/healthz", headers={"host": "127.0.0.1:9165"})
                _r20b = _c20.getresponse()
                _r20b.read()
                _clean20 = _r20b.status == 200
            except Exception:
                _clean20 = False     # BadStatusLine('{') was the pre-fix witness (L2 + council, live)
        except Exception:
            pass
        finally:
            _c20.close()
        check("S20/F-4(L2-upgraded P2): a compliant HEAD client that reads its headers and NOTHING ELSE gets a clean next response on the SAME connection (the rescue body used to poison the next status line -- BadStatusLine('{') measured)",
              _clean20 and len(_bd20r) == 0, "clean=%s body=%dB" % (_clean20, len(_bd20r)))
        check("S20/F-4 witness: the HEAD rescue answers header-only -- content-length: 0 and the synthesized count travels in x-strata-input-tokens (the face rule: HEAD carries no body, ever)",
              _cl20h == "0" and _tk20h is not None, "cl=%r tok=%r" % (_cl20h, _tk20h))
    finally:
        _term(_proc20)
        _run20[0] = False
        try:
            _l20.close()
        except OSError:
            pass

    _src20 = open(ROUTER, encoding="utf-8").read()
    _flat20 = " ".join(_src20.split())
    check("S20/choke: the whole stdlib refusal family learns the law in ONE place -- send_error is overridden, flag-first, and drains through the shared primitive (S21 moved the law one level DOWN when the per-door peek became the lesion; still no fourth per-door drain site anywhere)",
          "def send_error" in _src20
          and "_close_drain" in _src20[_src20.index("def send_error"):_src20.index("def send_error") + 1900])
    check("S20/F-3: the DEAD rewrite-400 door is deleted, not patched -- its named refusal text is gone from the source (the body edit now either rewrites or forwards verbatim; a dead door is a liability magnet)",
          "model rewrite failed" not in _src20)
    check("S20/F-8: the unreachable post-chunk 413 branch is gone too (pre-deduction makes body <= limit by construction; DV-fix9 deleted a dead probe rc, this round deletes its siblings -- dead code is where the next blind face burns its round)",
          _flat20.count("if len(body) > limit") == 0)
    import logging as _lg20
    _recs20 = []
    class _Cap20(_lg20.Handler):
        def emit(self, rec):
            try:
                _recs20.append(rec.getMessage())
            except Exception:
                pass
    _lp20 = _lg20.getLogger("strata-router")
    _cap20 = _Cap20()
    _lp20.addHandler(_cap20)
    try:
        _cfg20 = {"listen": "127.0.0.1", "port": 1,
                  "backends": [{"id": "s20a", "url": "http://127.0.0.1:9"}],
                  "require_idle": True, "priority": 5, "max_inflight": 9}
        _pl20 = R.make_pool(_cfg20)
        _n020 = len(_recs20)
        R.validate_cfg(_cfg20, _pl20, strict=False)
        _w20 = [m for m in _recs20[_n020:] if any(k in m for k in ("require_idle", "priority", "max_inflight")) and "typo" not in m]
        _lied20 = [m for m in _w20 if "IGNORED" in m]
        _honest20 = [m for m in _w20 if "EVERY backend" in m]
        check("S20/F-1: top-level priority/max_inflight/require_idle finally warn the TRUTH ('applied as a DEFAULT to EVERY backend') -- the log that said IGNORED while make_pool merged them into every box lied like the old probe_model line (R4-F8d kin, same lesion)",
              len(_honest20) == 3 and not _lied20 and _pl20.backends[0].require_idle is True,
              str([m[:80] for m in _w20][:3]))
    finally:
        _lp20.removeHandler(_cap20)
    check("S20/F-1 doctrine: the merged-read trio is a NAMED set beside the reader it mirrors (Backend.__init__ reads them; the warning set and the read sites cannot drift silently)",
          "_MERGED_READ_KEYS" in _src20 and '("priority", "max_inflight", "require_idle")' in _flat20)
    _kpf20, _rk220, _gp20 = R._keys_path_for, R._read_keys_file2, R.getpass.getpass
    try:
        R._keys_path_for = lambda cfg, cp, must_exist=True: "s20-sidecar.json"
        R._read_keys_file2 = lambda p: ({"box1": "BOX1-KEY-S20"}, True)
        _cs20 = {"backends": ["http://127.0.0.1:9"]}
        R.apply_keys(_cs20, "s20cfg.json")
        _pf20 = R.make_pool(_cs20)
        check("S20/F-2: an auto-id box finally SPEAKS to the keys chain -- a sidecar entry for 'box1' lands on the box the boot log NAMES box1 (pre-fix: a false 'typo?' warning on the real id AND the key silently never applied)",
              _pf20.backends[0].api_key == "BOX1-KEY-S20", repr(_pf20.backends[0].api_key))
        _cd20 = {"backends": [{"url": "http://127.0.0.1:9"}]}
        _io20 = __import__("io")
        _so20 = sys.stdout
        sys.stdout = _io20.StringIO()
        try:
            R.getpass.getpass = lambda p="": "GHOST-KEY-S20"
            _rc20 = R.set_key(_cd20, "None", "s20cfg.json", "s20-sidecar.json")
            _out20 = sys.stdout.getvalue()
        finally:
            sys.stdout = _so20
        check("S20/F-2 (L2-c): the ghost id dies -- 'None' (the str(spec.get('id')) artifact) is REFUSED with the REAL configured ids named, instead of a silent rc=0 'stored' entry that could never be installed -- the quietest dead key the program has caught",
              _rc20 != 0 and "box1" in _out20, "rc=%s out=%r" % (_rc20, _out20[:90]))
        check("S20/F-2 doctrine: the id law lives in ONE helper -- make_pool, apply_keys (known set AND apply loop) and set_key all speak _backend_ids (thirteenth lesson: the law moves INTO the shared primitive)",
              _flat20.count("_backend_ids") >= 5, "mentions=%d" % _flat20.count("_backend_ids"))
    finally:
        R._keys_path_for, R._read_keys_file2, R.getpass.getpass = _kpf20, _rk220, _gp20
    check("S20/F-5: the broken-blob message stops pointing at a locked door -- it says DELETE the file FIRST, then --set-key (the instructed fix used to be gated out by apply_keys re-reading the same broken file)",
          "Delete the file, then retype the keys with --set-key" in _src20)
    check("S20/F-7: the three drifting line-number anchors are gone -- the comments now name the SYMBOLS they mean (line numbers rot, symbols survive refactors; the freshness gate cited load_state_ok AS load_score)",
          ":377-380" not in _flat20 and ":1561" not in _flat20 and ":2336" not in _flat20)
    check("S20/doc: the README drain law is now ENUMERATION-PROOF -- every door that closes learns it, INCLUDING the stdlib send_error path, and the keep-alive carve-out still stands (a paragraph you can enumerate past is a paragraph that will be enumerated past)",
          "including the stdlib send_error path" in _fl15 and "GET/HEAD chunked close" in _fl15
          and "legitimately pipelined request" in _fl15)

    print("")
    print("S21) DV-R9: the drain law at ARRIVAL TIME -- one quiet window (14th same-shape lesion, the first INSIDE the mechanism), the wildcard-listen family named, listen normalized at ONE source, HTTP/0.9 framing, shape deaths at the NAMED doors")
    # Round-9 harvest (L1a2 fidelity + L1b behavioral + L2 red team; the council
    # reproduced EVERY row at 401ea0a): the peek-gated drain was a door-time
    # SNAPSHOT -- bytes released 0.2-0.5 s after the request were not "pending",
    # the door closed over them, and the Windows close-with-unread-data RST ate
    # the refusal just written (0/10 named arrivals, four shapes --
    # ws-v1219-DV-R9-council-r9c2_variants-401ea0a.log). DV-fix11 moved the law
    # one level DEEPER: _close_drain at all six closing sites (peek TRUE: the
    # full 2.0 s deadline, as today; peek EMPTY: ONE 0.4 s quiet window -- late
    # arrivals inside the window are discarded too; bytes later than the window
    # are the documented bound, waiting past it would be a thread-starvation
    # door). Also this section: wildcard listens (0.0.0.0/0/*) refuse boot BY
    # NAME (F-9a/N-3 -- self-lockout + a gaierror death, and two error texts
    # used to PRESCRIBE it), listen strip+lower written back ONCE for
    # validator+bind+guard (N-4/N-5), HTTP/0.9 gets close-delimited framing
    # (N-2), and non-list backends die at make_pool's NAMED door instead of
    # apply_keys' promotion loop (B-9a -- a DV-fix10 regression, the program's
    # second fix-introduced lesion).
    _H21 = b"Host: 127.0.0.1:9167\r\n"
    _SURP21 = b"GET /late HTTP/1.1\r\n" + _H21 + b"\r\n"
    _l21 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    _l21.bind(("127.0.0.1", 9168))          # plain socket, no reuse, single listener
    _l21.listen(8)
    _run21 = [True]
    def _box21():
        while _run21[0]:
            try:
                _c21b, _ = _l21.accept()
            except OSError:
                return
            try:
                _c21b.settimeout(5)
                _hd21b = b""
                while b"\r\n\r\n" not in _hd21b:
                    _g21b = _c21b.recv(4096)
                    if not _g21b:
                        break
                    _hd21b += _g21b
                if not _hd21b:
                    continue
                _ln21b = _hd21b.split(b"\r\n", 1)[0].decode("latin-1", "replace")
                _pth21b = _ln21b.split(" ")[1] if len(_ln21b.split(" ")) > 2 else "/"
                _cl21b = 0
                _low21b = _hd21b.lower()
                _i21b = _low21b.find(b"content-length:")
                if _i21b >= 0:
                    _cl21b = int(_low21b[_i21b + 15:].split(b"\r\n", 1)[0].strip() or 0)
                _have21b = len(_hd21b.split(b"\r\n\r\n", 1)[1])
                while _have21b < _cl21b:
                    _g21b = _c21b.recv(65536)
                    if not _g21b:
                        break
                    _have21b += len(_g21b)
                if "up12" in _pth21b:
                    _c21b.sendall(b"XYZ 200 this is not HTTP\r\n\r\n")     # unparseable on purpose
                elif _ln21b.startswith("GET"):
                    _j21b = json.dumps({"activity": {"in_flight": 0}, "state": "ready"}).encode()
                    _c21b.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: %d\r\n\r\n" % len(_j21b) + _j21b)
                else:
                    _j21b = json.dumps({"id": "s21", "content": [{"type": "text", "text": "ok"}],
                                        "usage": {"input_tokens": 10, "output_tokens": 5}}).encode()
                    _c21b.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: %d\r\n\r\n" % len(_j21b) + _j21b)
            except Exception:
                pass
            finally:
                try:
                    _c21b.close()
                except OSError:
                    pass
    threading.Thread(target=_box21, daemon=True).start()
    with open("s21_late.json", "w") as _ff21:
        # control_token MUST be set (lesson #6): an open control surface answers
        # _control_ok() True and the pin door -- the row under test -- never fires.
        json.dump({"listen": "127.0.0.1", "port": 9167, "status_interval": 0.5,
                   "control_token": "s21-fake-control-token",
                   "backends": [{"id": "s21a", "url": "http://127.0.0.1:9168"}]}, _ff21)
    _proc21 = subprocess.Popen([sys.executable, ROUTER, "--config", "s21_late.json", "--log-level", "WARNING"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    def _late21(head, body=b"", late=None, read=8.0, reader=0.0):
        """Send head+body; `late` = bytes released 0.3 s AFTER the request --
        the STILL-ARRIVING axis a peek at door time cannot see. `reader` = the
        client starts reading only this many seconds after the LAST byte it
        sends: on the baseline the refusal sits in the buffer, then the late
        surplus draws a RST that DISCARDS it (r9c2 V3: the deterministic loss);
        after the fix nothing is discarded, so reader timing stops mattering.
        (got, secs)."""
        try:
            _s21 = socket.create_connection(("127.0.0.1", 9167), timeout=5)
        except OSError:
            return b"", 99.0
        _t021 = time.monotonic()
        _d21 = b""
        try:
            _s21.sendall(head + body)
            if late is not None:
                time.sleep(0.3)
                try:
                    _s21.sendall(late)
                except OSError:
                    pass      # peer closed before the bytes landed -- THAT is the lesion
            if reader:
                time.sleep(reader)
            _s21.settimeout(read)
            while len(_d21) < 8192:
                try:
                    _g21 = _s21.recv(65536)
                except (socket.timeout, OSError):
                    break
                if not _g21:
                    break
                _d21 += _g21
        finally:
            _s21.close()
        return _d21, time.monotonic() - _t021
    def _arr21(head, body, late, markers, n=10, reader=0.0):
        _okc21, _dts21 = 0, []
        for _ in range(n):
            _d21, _t21b = _late21(head, body, late, reader=reader)
            if _d21.startswith(b"HTTP/1.") and all(m in _d21 for m in markers):  # DV-R10 framing re-anchor (see S20/_arr20)
                _okc21 += 1
            _dts21.append(round(_t21b, 2))
        return _okc21, _dts21
    def _hz21(port):
        try:
            return get(port, "/healthz")[0] == 200
        except Exception:
            return False
    _PINB21 = b'{"m":"x","n":1}'          # the CL is len(), NEVER hand-typed: the first draft
                                          # declared 13 for this 15-byte body and every "honest"
                                          # row silently became a lying-CL shape -- the rig burned
                                          # ITSELF (lesson #6 turned on my own harness, logged)
    _PIN21 = (b"POST /v1/chat/completions HTTP/1.1\r\n" + _H21 +
              b"x-strata-pin: s21a\r\ncontent-type: application/json\r\ncontent-length: %d\r\n\r\n" % len(_PINB21))
    _PINLIE21 = (b"POST /v1/chat/completions HTTP/1.1\r\n" + _H21 +
                 b"x-strata-pin: s21a\r\ncontent-type: application/json\r\ncontent-length: 10\r\n\r\n")
    _FOO21 = b"FOOBAR /v1/chat/completions HTTP/1.1\r\n" + _H21 + b"\r\n"
    _BAD21 = b"GARBAGE\r\n"
    _UNP21 = (b"POST /up12 HTTP/1.1\r\n" + _H21 +
              b"content-type: application/json\r\ncontent-length: %d\r\n\r\n" % len(_PINB21))
    try:
        _up21 = wait_for(lambda: _hz21(9167), 25)
        _d21, _t21 = _late21(_PIN21, _PINB21) if _up21 else (b"", 99.0)
        check("S21/N-1 control: pin-403 with NOTHING arriving late answers named and inside budget -- a door reaching _close_drain with nothing pending pays ONE 0.4 s quiet window (by design; DV-fix22 widened this label to every closing door, and DV-fix23 re-teaches it under the mechanism discriminant: doors that WAIT FOR BYTES pay the full deadline instead -- THE PRICE OF A CLOSING DOOR; the 'error paths only, hot paths never call it' half was F-1's false claim, and the every-closing-door-pays-a-window widening was NEW-1's)",
              b"403" in _d21 and b"pin refused" in _d21 and _t21 < 1.5, "t=%.2fs head=%r" % (_t21, _d21[:40]))
        _ok21, _dts21 = _arr21(_PIN21, _PINB21, _SURP21, [b"403", b"pin refused"], reader=0.7) if _up21 else (0, [])
        check("S21/L2 N-1: pin-403 meets a surplus released 0.3 s LATE and the refusal STILL arrives 10/10 -- pre-fix the peek said 'nothing pending' at door time, the door closed over the arriving bytes, the RST ate the refusal (0/10 four shapes: the 14th same-shape lesion and the FIRST one inside the drain mechanism itself)",
              _ok21 == 10, "delivered=%d/10 dts=%s" % (_ok21, _dts21[:3]))
        _ok21, _dts21 = _arr21(_PINLIE21, b"0123456789", b"LYING-CL-REST-OF-BODY", [b"403", b"pin refused"]) if _up21 else (0, [])
        check("S21/N-1 (V2 shape): the under-declared CL whose REMAINDER arrives late -- _drain_body's count-stop escape window-discards it too (r9c2: this shape 0/10 WinError 10053 pre-fix)",
              _ok21 == 10, "delivered=%d/10 dts=%s" % (_ok21, _dts21[:3]))
        _ok21, _dts21 = _arr21(_FOO21, b"", _SURP21, [b"501", b"Unsupported"]) if _up21 else (0, [])
        check("S21/N-1 (send_error family): FOOBAR 501 with a late surplus -- the stdlib dispatch face rides the SAME shared primitive (DV-fix10 taught the family the drain law AT send_error; DV-fix11 moved the law one level down into _close_drain, so no door -- stdlib or own -- can keep a stale mechanism)",
              _ok21 == 10, "delivered=%d/10 dts=%s" % (_ok21, _dts21[:3]))
        _ok21, _dts21 = _arr21(_BAD21, b"", _SURP21, [b"400"]) if _up21 else (0, [])
        check("S21/N-1 (malformed-line 400): a bad request line + late surplus -- the malformed-line door (DV-fix10's 13th catch) is arrival-proof now",
              _ok21 == 10, "delivered=%d/10 dts=%s" % (_ok21, _dts21[:3]))
        _ok21, _dts21 = _arr21(_UNP21, _PINB21, _SURP21, [b"502", b"could not parse"], reader=0.7) if _up21 else (0, [])
        check("S21/N-1 (unp-502 twin): unparseable-box 502 with a late surplus -- the DV-R8 race door is deterministic now (the red team measured it as 2/10 A RACE at fix9; late surplus makes a peek-gate lose every time)",
              _ok21 == 10, "delivered=%d/10 dts=%s" % (_ok21, _dts21[:3]))
        _mx21 = 0.0
        _hz21s = 0
        for _ in range(8):
            _t021h = time.monotonic()
            try:
                _hz21s = get(9167, "/healthz")[0]
            except Exception:
                _hz21s = 0
            _mx21 = max(_mx21, time.monotonic() - _t021h)
        check("S21/N-1 guard: 8 plain /healthz pay NOTHING to the window -- keep-alive paths never call _close_drain (the quiet window lives ONLY on closing doors; the hot-path law re-pinned on the new primitive)",
              _hz21s == 200 and _mx21 < 1.0, "max=%.2fs" % _mx21)
        _raw21m = b""
        if _up21:
            try:
                _s21m = socket.create_connection(("127.0.0.1", 9167), timeout=8)
                _s21m.sendall(b"GET /v1/models\r\n" + _H21 + b"\r\n")
                try:
                    while True:
                        _g21m = _s21m.recv(65536)
                        if not _g21m:
                            break
                        _raw21m += _g21m
                except OSError:
                    pass
                _s21m.close()
            except OSError:
                pass
        check("S21/L2 N-2: a two-word HTTP/0.9 request line gets its body VERBATIM -- the stdlib's DEFAULT request_version got chunk framing printed AS content (hex sizes + the 0-CRLF-CRLF trailer); close-delimited is the only framing a 0.9 caller knows",
              _raw21m.startswith(b"{") and b"\r\n0\r\n\r\n" not in _raw21m and b"transfer-encoding" not in _raw21m.lower(),
              repr(_raw21m[:60]))
        if _up21:
            _c21m = http.client.HTTPConnection("127.0.0.1", 9167, timeout=8)
            _c21m.request("GET", "/v1/models", headers={"host": "127.0.0.1:9167"})
            _r21m = _c21m.getresponse()
            _r21m.read()
            _te21m = (_r21m.getheader("transfer-encoding") or "").lower()
            _c21m.close()
        else:
            _te21m = ""
        check("S21/N-2 control: the SAME path under HTTP/1.1 keeps chunked framing (the gate closes around the archaic twins only -- the modern relay is untouched)",
              "chunked" in _te21m, repr(_te21m))
        # ---- boot family: every death NAMED, no raw tracebacks (all die BEFORE any bind) ----
        def _boot21(_nm21, _cfg21, _argv21=()):
            _p21 = "s21_boot_%s.json" % _nm21
            with open(_p21, "w") as _f21:
                json.dump(_cfg21, _f21)
            _r21 = subprocess.run([sys.executable, ROUTER, "--config", _p21, "--log-level", "WARNING"] + list(_argv21),
                                  capture_output=True, text=True, timeout=30)
            return _r21.returncode, (_r21.stderr or "") + (_r21.stdout or "")
        _base21 = {"listen": "127.0.0.1", "port": 9169, "backends": [{"id": "s21b", "url": "http://127.0.0.1:9"}]}
        for _lw21, _nm21 in (("0", "w0"), ("*", "wstar")):
            _rc21, _out21 = _boot21(_nm21, dict(_base21, listen=_lw21))
            check("S21/L2 N-3: boot with listen=%r dies NAMED (WILDCARD text, NO traceback) -- baseline let it through the validator and died at the bind as a raw gaierror: the wildcard family's second death" % _lw21,
                  _rc21 not in (0, None) and "Traceback" not in _out21 and "WILDCARD" in _out21,
                  "rc=%s %s" % (_rc21, _out21[:100]))
        _b9res21 = {}
        for _bsh21, _nmb21 in (({"A": "http://x"}, "dict"), ("http://x", "str"), (123, "int"), (True, "bool"), (1.5, "float")):
            _rc21, _out21 = _boot21("be" + _nmb21, dict(_base21, backends=_bsh21))
            _b9res21[_nmb21] = (_rc21, "Traceback" in _out21,
                                ("must be a LIST" in _out21) or ("no backends" in _out21))
        check("S21/L1b B-9a: EVERY non-list backends shape (dict/str/int/bool/float) dies at make_pool's NAMED door with NO traceback -- apply_keys' promotion loop (DV-fix10's F-2 limb; the program's SECOND fix-introduced lesion) no longer runs ahead of the door (baseline: dict 'dictionary changed size', str 'item assignment', int/bool/float 'not iterable' -- all bare tracebacks)",
              all(rc != 0 and tb is False and named for rc, tb, named in _b9res21.values()), repr(_b9res21))
        _rc21, _out21 = _boot21("argvj", _base21, _argv21=("--backend", "{oops"))
        check("S21/B-9a family sweep: --backend with broken JSON dies NAMED ('did not parse') -- baseline raised a bare JSONDecodeError (the L2 sweep's 6th shape)",
              _rc21 not in (0, None) and "Traceback" not in _out21 and "did not parse" in _out21,
              "rc=%s %s" % (_rc21, _out21[:100]))
        with open("s21_norm.json", "w") as _f21:
            json.dump({"listen": " 127.0.0.1 ", "port": 9169, "status_interval": 5,
                       "backends": ["http://127.0.0.1:9168"]}, _f21)
        _pn21 = subprocess.Popen([sys.executable, ROUTER, "--config", "s21_norm.json", "--log-level", "WARNING"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            check("S21/N-4 end-to-end: listen ' 127.0.0.1 ' BOOTS and serves on the NORMALIZED string (baseline: raw gaierror traceback at the bind -- one value, three read-sites, three fates; now ONE normalized truth reaches the real bind)",
                  wait_for(lambda: _hz21(9169), 20), "healthz on 9169")
        finally:
            _term(_pn21)
        with open("s21_sl.json", "w") as _f21:
            json.dump({"listen": "127.0.0.1", "port": 9170, "status_interval": 5,
                       "backends": ["http://127.0.0.1:9168"]}, _f21)
        _ps21 = subprocess.Popen([sys.executable, ROUTER, "--config", "s21_sl.json", "--log-level", "WARNING"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            check("S21/B-9a control: string-list backends STILL boot clean and serve (the shape guard skips NON-lists only -- DV-fix10's promotion law must not regress in the other direction)",
                  wait_for(lambda: _hz21(9170), 20), "healthz on 9170")
        finally:
            _term(_ps21)
    finally:
        _run21[0] = False
        _term(_proc21)
        try:
            _l21.close()
        except OSError:
            pass
    _src21 = open(ROUTER, encoding="utf-8").read()
    _flat21 = " ".join(_src21.split())
    check("S21/N-1 doctrine: the closing-door drain lives in ONE deeper primitive -- _close_drain (peek TRUE: full deadline; peek EMPTY: one quiet window) -- six closing sites call it, and the peek-as-door-GATE is ILLEGAL text now ('if self._pending_now():' appears nowhere; the mechanism itself was the lesion: the law moves one level DOWN)",
          "def _close_drain" in _src21 and _flat21.count("self._close_drain()") >= 6
          and "if self._pending_now():" not in _flat21,
          "calls=%d" % _flat21.count("self._close_drain()"))
    check("S21/N-4: listen is normalized ONCE and WRITTEN BACK ('cfg[\"listen\"] = _ln = _ln_norm') -- validator, bind AND guard share one string, the same one-truth doctrine DV-fix10 put on backend ids",
          'cfg["listen"] = _ln = _ln_norm' in _src21)
    check("S21/F-9a: the config doors that PRESCRIBED the self-lockout are gone -- no error text may advise 'write \"0.0.0.0\"' again (with the guard, that value 403-locks the whole world, loopback included)",
          '"0.0.0.0" deliberately' not in _src21 and "serve all interfaces" not in _src21)
    check("S21/N-2: the chunk gate names BOTH archaic versions -- the stdlib's default request_version is HTTP/0.9, and '!= HTTP/1.0' alone framed a caller that knows no framing at all",
          '("HTTP/1.0", "HTTP/0.9")' in _src21)
    import logging as _lg21
    _recs21 = []
    class _Cap21(_lg21.Handler):
        def emit(self, rec):
            try:
                _recs21.append(rec.getMessage())
            except Exception:
                pass
    _lp21 = _lg21.getLogger("strata-router")
    _cap21 = _Cap21()
    _lp21.addHandler(_cap21)
    def _v21(_ln21):
        _c21 = dict(R.DEFAULTS)
        _c21["listen"] = _ln21
        _c21["backends"] = [{"id": "s21v", "url": "http://127.0.0.1:9", "priority": 0}]
        _n021 = len(_recs21)
        _p21 = R.validate_cfg(_c21, R.make_pool(_c21), strict=False)
        return _c21, _p21, _recs21[_n021:]
    try:
        _w21res = {}
        for _lwv21 in ("0.0.0.0", "0", "*", " 0.0.0.0 "):
            _c21, _p21, _ww21 = _v21(_lwv21)
            _w21res[_lwv21] = sum(1 for _f21, _t21 in _p21 if _f21 == "listen" and "WILDCARD" in _t21)
        check("S21/F-9a+N-3: the wildcard family -- 0.0.0.0, 0, *, and whitespace spellings (normalized FIRST so they cannot sneak past) -- is REFUSED BY NAME at the config door (nobody sends Host: 0.0.0.0, loopback included: binding everything while the guard admits only that literal is a self-lockout)",
              all(v == 1 for v in _w21res.values()), repr(_w21res))
        _c21, _p21, _ww21 = _v21(" 127.0.0.1 ")
        check("S21/N-4: ' 127.0.0.1 ' comes back NORMALIZED and problem-free (baseline: silent validator + passing stripping guard + gaierror at the raw bind)",
              _c21["listen"] == "127.0.0.1" and not _p21, "listen=%r n=%d" % (_c21["listen"], len(_p21)))
        _c21, _p21, _ww21 = _v21("Localhost")
        _false21 = [m for m in _ww21 if "Firewall this port" in m or "admits ONLY" in m]
        check("S21/N-5: 'Localhost' earns NO warning and normalizes to 'localhost' -- the loopback test now reads the SAME normalized string the guard does, so a WARNING can never again call loopback off-loopback (baseline fired BOTH sentences false)",
              _c21["listen"] == "localhost" and not _false21,
              "listen=%r warns=%r" % (_c21["listen"], [m[:40] for m in _false21]))
        _c21, _p21, _ww21 = _v21("192.0.2.55")
        check("S21/N-5 control re-anchored (DV-R11 C-4): an honest off-loopback listen is NOT called a wildcard -- AND validate_cfg no longer speaks the firewall sermon at all: it deferred to AFTER the bind (r11a measured it printing 'Firewall this port' for a port that would never exist -- R4-F3's bind-first doctrine covers words). S23 polices WHERE the sermon now fires.",
              _c21["listen"] == "192.0.2.55" and not any("Firewall this port" in m for m in _ww21)
              and not any("WILDCARD" in _t21 for _f21, _t21 in _p21),
              repr(_p21)[:120])
    finally:
        _lp21.removeHandler(_cap21)
    check("S21/doc: the README drain law states its BOUND -- STILL-ARRIVING bytes are discarded inside ONE quiet window, nothing waits past it (a guarantee whose boundary is unstated is a guarantee that gets over-promised), and the guard paragraph now says why listen must name ONE exact address",
          "one quiet window" in _fl15 and "STILL ARRIVING" in _fl15 and "403-locked out" in _fl15)

    print("")
    print("S22) DV-R10: bounded waits at the SINGLE blocking operation (15th same-shape lesion -- the law must live INSIDE the read, not between reads), the 413 door flag-FIRST, every dispatch refusal FRAMED, every bind death NAMED")
    # Round-10 harvest (L1a fidelity + L1b behavioral + L2 red team; the council
    # reproduced EVERY row at 5a2741d -- ws-v1219-DV-R10-council-r10a/r10b/r10c
    # archives): _drain_body's honest-CL count loop and both drain primitives
    # checked their deadline only BETWEEN blocking rfile.read(65536) calls -- a
    # BufferedReader accumulates until 65536 bytes / EOF / one raw gap LONGER
    # than the socket timeout, so a sender trickling faster than the gap keeps
    # a "bounded" door pinned past every deadline (R10-F-1/F-2: the 15th
    # same-shape lesion and the SECOND one inside the mechanism; the law moves
    # one level DOWN again -- INTO the read loop, per operation, where every
    # _drain_body call site and all six closing sites inherit (DV-R17 S27
    # counts them by AST -- prose carries no number that can rot)). The 413 door
    # was the family's ONLY flag-LAST door (R10-F-3): an under-delivered giant
    # CL pinned it silent for 30s while its own comment promised a bounded
    # named 413. Five stdlib dispatch doors fired while request_version was
    # still the class default 'HTTP/0.9' -- the stdlib then SUPPRESSES the
    # status line (R10-P4/P6: raw HTML, no framing; the suite's byte-marker
    # locks ate the DOCTYPE's code digits and called it delivered -- re-anchored
    # to framing locks in _arr20/_arr21). And the wildcard family's inet_aton
    # shorthands ("0.0", "00", "0x0") strolled past the exact-tuple door and
    # died at the bind as a raw gaierror traceback (R10-P5).
    _H22 = b"Host: 127.0.0.1:9171\r\n"
    _lb22 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    _lb22.bind(("127.0.0.1", 9172))          # plain socket, no reuse, single listener
    _lb22.listen(8)
    _run22 = [True]
    def _box22():
        while _run22[0]:
            try:
                _c22b, _ = _lb22.accept()
            except OSError:
                return
            try:
                _c22b.settimeout(5)
                _hd22b = b""
                while b"\r\n\r\n" not in _hd22b:
                    _g22b = _c22b.recv(4096)
                    if not _g22b:
                        break
                    _hd22b += _g22b
                if not _hd22b:
                    continue
                _ln22b = _hd22b.split(b"\r\n", 1)[0].decode("latin-1", "replace")
                if _ln22b.startswith("GET"):
                    _j22b = json.dumps({"activity": {"in_flight": 0}, "state": "ready"}).encode()
                    _c22b.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: %d\r\n\r\n" % len(_j22b) + _j22b)
                else:
                    _j22b = json.dumps({"id": "s22", "content": [{"type": "text", "text": "ok"}],
                                        "usage": {"input_tokens": 10, "output_tokens": 5}}).encode()
                    _c22b.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: %d\r\n\r\n" % len(_j22b) + _j22b)
            except Exception:
                pass
            finally:
                try:
                    _c22b.close()
                except OSError:
                    pass
    threading.Thread(target=_box22, daemon=True).start()
    with open("s22_live.json", "w") as _ff22:
        # control_token MUST be set (lesson #6): an open control surface answers
        # _control_ok() True and the pin door -- the row under test -- never fires.
        json.dump({"listen": "127.0.0.1", "port": 9171, "status_interval": 0.5,
                   "control_token": "s22-fake-control-token", "max_body_mb": 1,
                   "backends": [{"id": "s22a", "url": "http://127.0.0.1:9172"}]}, _ff22)
    _proc22 = subprocess.Popen([sys.executable, ROUTER, "--config", "s22_live.json", "--log-level", "WARNING"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    def _probe22(raw, hold=6.0, halfclose=False):
        try:
            _s22 = socket.create_connection(("127.0.0.1", 9171), timeout=5)
        except OSError:
            return b"", 99.0
        _s22.sendall(raw)
        if halfclose:
            try:
                _s22.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        _s22.settimeout(hold)
        _got22 = b""
        _t022 = time.monotonic()
        # Read to EOF/timeout, NOT to the blank line: the markers this section
        # polices ("pin refused", "max_body_mb", "OPTIONS") live in the BODY,
        # and a header-only break silently made the honest-door control row
        # read as a failure in the RED burn (lesson #6 again -- rig wrong,
        # engine right). Every door probed here closes after answering, so EOF
        # arrives with the response and the timing stays honest.
        try:
            while len(_got22) < 8192:
                _g22 = _s22.recv(65536)
                if not _g22:
                    break
                _got22 += _g22
        except Exception:
            pass
        _secs22 = round(time.monotonic() - _t022, 2)
        try:
            _s22.close()
        except OSError:
            pass
        return _got22, _secs22
    def _drip22(head, ndrip=12, gap=0.3, hold=6.0):
        """Send `head`, then TRICKLE one byte every `gap` s -- each byte faster
        than any quiet window could expire. A door whose deadline is checked
        only BETWEEN blocking read(65536) calls never regains control (the
        reader accumulates toward 65536); the door pinned, the refusal never
        written (r10a T2/T3: STILL BLOCKED past 6 s)."""
        try:
            _s22d = socket.create_connection(("127.0.0.1", 9171), timeout=5)
        except OSError:
            return b"", 99.0
        _s22d.sendall(head)
        _stop22 = [False]
        def _dr22():
            for _ in range(ndrip):
                if _stop22[0]:
                    return
                try:
                    _s22d.sendall(b"x")
                except OSError:
                    return
                _wt22 = 0.0
                while _wt22 < gap and not _stop22[0]:
                    time.sleep(0.05)
                    _wt22 += 0.05
        threading.Thread(target=_dr22, daemon=True).start()
        _s22d.settimeout(hold)
        _got22d = b""
        _t022d = time.monotonic()
        try:
            while len(_got22d) < 8192:        # to EOF -- body markers (see _probe22)
                _g22d = _s22d.recv(65536)
                if not _g22d:
                    break
                _got22d += _g22d
        except Exception:
            pass
        _secs22d = round(time.monotonic() - _t022d, 2)
        _stop22[0] = True
        try:
            _s22d.close()
        except OSError:
            pass
        return _got22d, _secs22d
    def _hz22():
        try:
            return get(9171, "/healthz")[0] == 200
        except Exception:
            return False
    try:
        _up22 = wait_for(_hz22, 25)
        # ---- R10-F-1: the honest-CL count loop is a refusal door's longest
        # step -- declared-but-undelivered bytes pinned the thread and the
        # named answer was never written (every call site inherits; S27 counts
        # them by AST). ----
        _d22o, _t22o = _probe22(b"OPTIONS /v1/messages HTTP/1.1\r\n" + _H22 +
                                b"content-length: 1000000\r\n\r\nab") if _up22 else (b"", 99.0)
        check("S22/R10-F-1: OPTIONS with a giant HONEST declared body it never delivers: the named 405 arrives anyway -- the count loop's per-iteration deadline bounds the wait (baseline: the door blocked in rfile.read() forever, 405 never written, one pinned thread per stalled sender)",
              b"405" in _d22o and b"OPTIONS" in _d22o and _t22o <= 3.5, "t=%.2fs head=%r" % (_t22o, _d22o[:40]))
        _d22g, _t22g = _probe22(b"POST /v1/messages HTTP/1.1\r\n" + _H22 +
                                b"content-type: application/json\r\ncontent-length: 2000000000\r\n\r\nab") if _up22 else (b"", 99.0)
        check("S22/R10-F-3+F-1: the 413 capacity door meets an under-delivered giant CL and STILL answers named within the bound -- flag-FIRST (the family's last flag-LAST door; its own comment promised this) plus the bounded count loop (baseline: SILENT 30s while read_timeout sat unused on the box side)",
              b"413" in _d22g and b"max_body_mb" in _d22g and _t22g <= 3.5, "t=%.2fs head=%r" % (_t22g, _d22g[:40]))
        _d22t, _t22t = _drip22(b"POST /v1/chat/completions HTTP/1.1\r\nHost: evil.invalid\r\n" +
                               b"content-type: application/json\r\ncontent-length: 50\r\n\r\n0123456789") if _up22 else (b"", 99.0)
        check("S22/R10-F-2: the rebinding-403 door (the family's shape: it refuses BEFORE reading any body) meets a trickle (1 byte / 0.3 s) and still answers named at the deadline -- the law lives INSIDE the read loop now (read1 + per-op deadline), not between blocking read(65536) calls the trickle never lets return (baseline: accumulation pinned past 6 s, refusal never written)",
              b"403" in _d22t and b"rebinding guard" in _d22t and _t22t <= 3.5, "t=%.2fs head=%r" % (_t22t, _d22t[:40]))
        _d22x, _t22x = _drip22(b"@@@ bad request line\r\n") if _up22 else (b"", 99.0)
        check("S22/R10-F-2+P4: a malformed request line + trickle -- the send_error face rides the SAME bounded primitive and its answer arrives FRAMED (baseline: silent accumulation AND no status line -- the two round-10 lesions meet on one door)",
              _d22x.startswith(b"HTTP/1.") and b"400" in _d22x and _t22x <= 3.5, "t=%.2fs head=%r" % (_t22x, _d22x[:40]))
        _d22h, _t22h = _probe22(b"POST /v1/messages HTTP/1.1\r\n" + _H22 +
                                b"content-type: application/json\r\ncontent-length: 2000000000\r\n\r\nab", halfclose=True) if _up22 else (b"", 99.0)
        check("S22/R10-F-1 control: the SAME giant CL with an IMMEDIATE half-close releases at EOF -- bounded waiting must not slow the client that closes on its own (the EOF-release law from DV-R10's non-regression list)",
              b"413" in _d22h and _t22h < 1.5, "t=%.2fs head=%r" % (_t22h, _d22h[:40]))
        _d22p, _t22p = _probe22(b"POST /v1/chat/completions HTTP/1.1\r\nHost: evil.invalid\r\n" +
                                b"content-type: application/json\r\ncontent-length: 10\r\n\r\n0123456789") if _up22 else (b"", 99.0)
        check("S22/F-2 control: the SAME rebinding door with a FULLY delivered body still pays EXACTLY one quiet window (<=1.5 s; escape-3 _close_drain on the count-stop) -- the per-operation rewrite must not slow the fast path it re-armed",
              b"403" in _d22p and b"rebinding guard" in _d22p and _t22p < 1.5, "t=%.2fs" % _t22p)
        # ---- R10-P4/P6: five stdlib dispatch doors fired while request_version
        # was still the class default 'HTTP/0.9' -- the stdlib then suppresses
        # the status line and every header; only raw HTML arrived (http.client
        # callers ate a BadStatusLine). Framing is part of a refusal. ----
        for _nm4, _raw4, _code4 in (
                ("malformed-line 400", b"@@@ bad request line\r\n", b"400"),
                ("HTTP/2.0 505", b"GET / HTTP/2.0\r\n\r\n", b"505"),
                ("one-word 400", b"GARBAGE\r\n", b"400"),
                ("two-word POST 400", b"POST /v1/chat/completions\r\n", b"400")):
            _d22f, _t22f = _probe22(_raw4, hold=6.0) if _up22 else (b"", 99.0)
            check("S22/R10-P4: the %s door arrives FRAMED -- first line starts with HTTP/1. and names the code (baseline: raw HTML with NO status line: five dispatch doors fired while request_version was still the stdlib default 'HTTP/0.9'; the suite's byte markers ate the DOCTYPE's digits -- same blindfold, re-anchored; N-2's untouched twin, one round later)" % _nm4,
                  _d22f.startswith(b"HTTP/1.") and _code4 in _d22f.split(b"\r\n", 1)[0], "t=%.2fs first=%r" % (_t22f, _d22f.split(b"\r\n", 1)[0][:44]))
        _d22fc, _ = _probe22(b"FOOBAR /v1/chat/completions HTTP/1.1\r\n" + _H22 + b"\r\n") if _up22 else (b"", 99.0)
        check("S22/P4 control: FOOBAR 501 was already framed (the version is assigned before the 501 door) -- the compensation must change nothing that already speaks",
              _d22fc.startswith(b"HTTP/1.") and b"501" in _d22fc.split(b"\r\n", 1)[0], repr(_d22fc[:40]))
        _d22fv, _ = _probe22(b"GET /foo bar HTTP/1.1\r\n\r\n") if _up22 else (b"", 99.0)
        check("S22/P4 control (the red team's bivalence): a FOUR-word line carrying a valid version token was already framed (the door reads the version tail) -- compensation is for the DEFAULT only, not for every weird shape",
              _d22fv.startswith(b"HTTP/1."), repr(_d22fv[:40]))
        _raw22m = b""
        if _up22:
            try:
                _s22m = socket.create_connection(("127.0.0.1", 9171), timeout=8)
                _s22m.sendall(b"GET /v1/models\r\n\r\n")
                _s22m.settimeout(6)
                try:
                    while True:
                        _g22m = _s22m.recv(65536)
                        if not _g22m:
                            break
                        _raw22m += _g22m
                        if len(_raw22m) > 65536:
                            break
                except Exception:
                    pass
                _s22m.close()
            except OSError:
                pass
        check("S22/P4 re-anchored (DV-R11 F-2+F-1): the two-word GET with NO Host -- the shape round 10's own log measured answering BARE -- now arrives FRAMED and NAMED (it dies at the rebinding guard, and a refusal is owed a status line). The old lock asserted 'VERBATIM 0.9 body' on this request: it never reached the documented relay law -- the bare 403 body happened to satisfy all three of its markers. Lesson #6's suite cousin: a lock that polices the wrong door is a blindfold with a green tick.",
              _raw22m.startswith(b"HTTP/1.") and b"403" in _raw22m.split(b"\r\n", 1)[0]
              and b"rebinding guard" in _raw22m,
              repr(_raw22m[:40]))
        # ---- R10-P5: the wildcard family beyond the exact tuple -- the law is
        # whatever inet_aton resolves (glibc semantics: "0.0", "00", "0x0" all
        # parse to INADDR_ANY); values that resolve nowhere die NAMED at bind. ----
        def _boot22(_nm22b, _cfg22b, _argv22b=()):
            _p22b = "s22_boot_%s.json" % _nm22b
            with open(_p22b, "w") as _f22b:
                json.dump(_cfg22b, _f22b)
            _r22b = subprocess.run([sys.executable, ROUTER, "--config", _p22b, "--log-level", "WARNING"] + list(_argv22b),
                                   capture_output=True, text=True, timeout=30)
            return _r22b.returncode, (_r22b.stderr or "") + (_r22b.stdout or "")
        _base22b = {"listen": "127.0.0.1", "port": 9173, "backends": [{"id": "s22b", "url": "http://127.0.0.1:9"}]}
        for _lw22b, _nmb in (("nope.invalid.suptest", "gai"), ("0.", "zero0dot")):
            _rc22b, _out22b = _boot22(_nmb, dict(_base22b, listen=_lw22b))
            check("S22/R10-P5: boot with listen=%r dies NAMED with NO traceback -- an unresolvable listen is a boot death, not an unhandled gaierror the operator reads as a crash (baseline: raw gaierror traceback from the bind)" % _lw22b,
                  _rc22b not in (0, None) and "Traceback" not in _out22b and "refusing boot" in _out22b,
                  "rc=%s %s" % (_rc22b, _out22b[:110]))
        _rc22b, _out22b = _boot22("zero0", dict(_base22b, listen="0.0"))
        check("S22/R10-P5: listen='0.0' -- an inet_aton shorthand of INADDR_ANY -- refuses boot BY NAME (WILDCARD): the exact-tuple door let it past while glibc rules say it binds EVERY interface (the file's own comment; Linux: the F-9a self-lockout outside the refused spellings). The wildcard law is now whatever inet_aton resolves to 0.0.0.0, not three hand-typed strings",
              _rc22b not in (0, None) and "Traceback" not in _out22b and "WILDCARD" in _out22b,
              "rc=%s %s" % (_rc22b, _out22b[:110]))
        def _v22(_ln22v):
            _c22v = dict(R.DEFAULTS)
            _c22v["listen"] = _ln22v
            _c22v["backends"] = [{"id": "s22v", "url": "http://127.0.0.1:9", "priority": 0}]
            return _c22v, R.validate_cfg(_c22v, R.make_pool(_c22v), strict=False)
        _w22res = {}
        for _lw22v in ("0.0", "0.0.0", "00", "0x0"):
            _c22v, _p22v = _v22(_lw22v)
            _w22res[_lw22v] = sum(1 for _f22v, _t22v in _p22v if _f22v == "listen" and "WILDCARD" in _t22v)
        check("S22/R10-P5 (config door, in-process): every inet_aton shorthand of INADDR_ANY ('0.0', '0.0.0', '00', '0x0') is refused with the SAME WILDCARD sermon the exact tuple gets -- one law, one message, normalized string in, inet_aton semantics applied (baseline: ZERO refusals, warning-only, then the raw bind death)",
              all(v == 1 for v in _w22res.values()), repr(_w22res))
        _c22v, _p22v = _v22("0.0.0.1")
        check("S22/P5 control: 0.0.0.1 is NOT a wildcard (inet_aton lands off INADDR_ANY) -- the law resolves, it does not blacklist by shape-prefix; the honest off-loopback sermon still applies",
              not any("WILDCARD" in _t22v for _f22v, _t22v in _p22v), repr(_p22v)[:120])
        _mx22 = 0.0
        _hz22s = 0
        for _ in range(8):
            _t022h = time.monotonic()
            try:
                _hz22s = get(9171, "/healthz")[0]
            except Exception:
                _hz22s = 0
            _mx22 = max(_mx22, time.monotonic() - _t022h)
        check("S22/guard: 8 plain /healthz pay NOTHING to the per-operation deadline -- the bounded-read rewrite touches closing paths only (hot-path law re-pinned on the new primitive, S21 lineage)",
              _hz22s == 200 and _mx22 < 1.0, "max=%.2fs" % _mx22)
    finally:
        _run22[0] = False
        _term(_proc22)
        try:
            _lb22.close()
        except OSError:
            pass
    _src22 = open(ROUTER, encoding="utf-8").read()
    _flat22 = " ".join(_src22.split())
    check("S22/R10-F-2 doctrine: no blocking accumulation read survives in this file -- 'self.rfile.read(65536)' appears NOWHERE and the bounded primitives read1() per operation (the deadline must be checkable: the 15th same-shape lesion put the law BETWEEN reads the trickle never let return; this time it lives INSIDE the loop, where all six closing sites and every _drain_body call site inherit -- S27 counts the call sites by AST)",
          "self.rfile.read(65536)" not in _src22 and _src22.count("read1(") >= 3,
          "read(65536)=%d read1=%d" % (_src22.count("self.rfile.read(65536)"), _src22.count("read1(")))
    _db22 = _src22[_src22.find("def _drain_body"):][:3200]
    check("S22/R10-F-1 law: the honest-CL count loop carries its OWN deadline (a monotonic clock around the read with per-op arm) -- the declared length is a NUMBER TO STOP AT, not a promise the door must honor waiting on (every call site inherits this one loop)",
          "monotonic" in _db22, _db22[:60])
    _lim22 = _flat22[_flat22.find("if n > limit:"):][:1500]   # the door's comment grew two doctrines; the window must still SEE the flag line (run-1 GREEN miss was this anchor, not the engine)
    check("S22/R10-F-3 ordering law: the 413 capacity door is flag-FIRST like every sibling -- close_connection BEFORE _drain_body, so the drain knows at its first line this door is closing (it was the family's last flag-LAST door, and the only door whose helper branch read a stale flag)",
          "self.close_connection = True" in _lim22 and _lim22.find("self.close_connection = True") < _lim22.find("self._drain_body()"),
          repr(_lim22[:120]))
    _se22 = _src22[_src22.find("def send_error"):_src22.find("def _json(self")]   # slice to the next method -- "def _json" alone hits _json_or_none (a longer name than the needle; green-2/3 miss was this anchor; baseline carries NEITHER token in either slice, so the RED verdict stands either way)
    check("S22/R10-P4 choke law: the send_error override compensates for the stdlib's ARCHAIC DEFAULT -- while request_version is still 'HTTP/0.9' and the request line is no true two-word GET, the refusal is forced through HTTP/1.1 framing (the chunk gate has owned this default since DV-fix11; its untouched OUT-framing twin, one round later)",
          "request_version" in _se22 and "HTTP/1.1" in _se22, _se22[:60])
    check("S22/R10-P3 dead weight: POST_PATHS (zero loads since v4.1) no longer BINDS -- a constant with a lying comment is a future bug's invitation (AST census: Store@128 only); the deletion leaves a tombstone that may name what died",
          "POST_PATHS =" not in _src22 and '"POST_PATHS"' not in _src22, "")
    check("S22/doc: the README's matrix sentence tells the truth -- the flag matrix is 128-combination since DV-fix9 (S9 mask range and locks say so); a doc that cites yesterday's count teaches readers to distrust the next one",
          "64-combination" not in _fl15 and "128-combination" in _fl15, "")
    check("S22/doc: the wildcard promise in the README is the law the door keeps -- every spelling inet_aton resolves to INADDR_ANY refuses boot BY NAME, not the hand-typed trio's 'any spelling' of itself",
          "any spelling of" not in _fl15 and "inet_aton" in _fl15, "")
    check("S22/doc: the framing guarantee is STATED -- every refusal arrives framed (a real status line): what round 10 measured as five doors answering in bare HTML is now a written contract the locks police",
          "every refusal arrives framed" in _fl15, "")

    print("")
    print("S23) DV-R11: one framing law at BOTH refusal faces (16th same-shape lesion -- _json answered the same caller BARE one door from a framed 505), the handler's ONE close-tail (17th same-shape lesion -- a perfect door could still RST-eat its OWN delivered refusal, and the success 200, from a caller trickling while not yet reading), the delivery boundary stated, the sermon after the bind")
    # Round-11 harvest (L1a fidelity + L1b behavioral + L2 red team; the council
    # reproduced EVERY row -- ws-v1219-DV-R11-council-r11a/r11b archives): the
    # round-10 framing compensation lived ONLY in the send_error override while
    # the router's own _json primitive (~20 doors) stayed bare under HTTP/0.9
    # (r11a BARE@0.40 x3 vs FRAMED@2.01). Ruling A': one UNCONDITIONAL law at
    # both faces; the 0.9 close-delimited law governs relayed bodies only (the
    # relay never passes a refusal writer -- rows below keep it VERBATIM). And
    # the drain law's final mile: at the deadline close, a caller still
    # trickling and not yet reading lost the ANSWER to the Windows RST --
    # reader timing was the determining variable (8/8 EATEN read-later vs 8/8
    # FRAMED read-now, five doors including the dispatch 400 and the success
    # 200). One close-tail at handle()'s exit: flush, FIN first, bounded drain
    # to EOF. The shape no server can save (dribble past every window, read
    # only afterwards) is now README law, not a silent promise.
    _H23 = b"Host: 127.0.0.1:9174\r\n"
    _lb23 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    _lb23.bind(("127.0.0.1", 9175))          # plain socket, no reuse, single listener
    _lb23.listen(8)
    _run23 = [True]
    def _box23():
        while _run23[0]:
            try:
                _c23b, _ = _lb23.accept()
            except OSError:
                return
            try:
                _c23b.settimeout(5)
                _hd23b = b""
                while b"\r\n\r\n" not in _hd23b:
                    _g23b = _c23b.recv(4096)
                    if not _g23b:
                        break
                    _hd23b += _g23b
                if not _hd23b:
                    continue
                _ln23b = _hd23b.split(b"\r\n", 1)[0].decode("latin-1", "replace")
                if _ln23b.startswith("GET"):
                    _j23b = json.dumps({"object": "list", "data": ["s23box-marker"]}).encode()
                else:
                    _j23b = json.dumps({"id": "s23", "content": [{"type": "text", "text": "ok"}],
                                        "usage": {"input_tokens": 10, "output_tokens": 5}}).encode()
                _c23b.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: %d\r\n\r\n" % len(_j23b) + _j23b)
            except Exception:
                pass
            finally:
                try:
                    _c23b.close()
                except OSError:
                    pass
    threading.Thread(target=_box23, daemon=True).start()
    with open("s23_live.json", "w") as _ff23:
        json.dump({"listen": "127.0.0.1", "port": 9174, "status_interval": 0.5,
                   "control_token": "s23-fake-control-token", "max_body_mb": 1,
                   "backends": [{"id": "s23a", "url": "http://127.0.0.1:9175"}]}, _ff23)
    _proc23 = subprocess.Popen([sys.executable, ROUTER, "--config", "s23_live.json", "--log-level", "WARNING"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    def _probe23(raw, hold=6.0, halfclose=False):
        try:
            _s23p = socket.create_connection(("127.0.0.1", 9174), timeout=5)
        except OSError:
            return b"", 99.0
        _s23p.sendall(raw)
        if halfclose:
            try:
                _s23p.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        _s23p.settimeout(hold)
        _got23p = b""
        _t023p = time.monotonic()
        try:                                    # read to EOF -- body markers
            while len(_got23p) < 8192:
                _g23p = _s23p.recv(65536)
                if not _g23p:
                    break
                _got23p += _g23p
        except Exception:
            pass
        _secs23p = round(time.monotonic() - _t023p, 2)
        try:
            _s23p.close()
        except OSError:
            pass
        return _got23p, _secs23p
    def _drip23_late(head, prefix=b"", stop_at=2.3, read_at=2.55, hold=4.0):
        """DV-R11 C-1 shape: trickle 1 byte / 0.3 s, the writer STOPS at
        stop_at (just AFTER the router's deadline -- the band that used to
        race; close-tail absorbs it), the client only STARTS READING at
        read_at. Pre-fix the deadline close RST-ate the already-written
        answer (8/8 per door in council r11a/r11b)."""
        try:
            _s23l = socket.create_connection(("127.0.0.1", 9174), timeout=hold + 2)
        except OSError:
            return b"", 99.0, None
        _t023l = time.monotonic()
        _st23l = [False]
        def _w23l():
            _s23l.sendall(head + prefix)
            while not _st23l[0] and time.monotonic() - _t023l < stop_at:
                try:
                    _s23l.sendall(b"x")
                except OSError:
                    return
                _w23lt = 0.0
                while _w23lt < 0.3 and not _st23l[0]:
                    time.sleep(0.05)
                    _w23lt += 0.05
        threading.Thread(target=_w23l, daemon=True).start()
        _got23l = b""
        _t23first = None
        try:
            time.sleep(read_at)
            _s23l.settimeout(hold)
            while True:
                _g23l = _s23l.recv(65536)
                if not _g23l:
                    break
                if _t23first is None:
                    _t23first = round(time.monotonic() - _t023l, 2)
                _got23l += _g23l
        except Exception:
            pass
        _secs23l = round(time.monotonic() - _t023l, 2)
        _st23l[0] = True
        try:
            _s23l.close()
        except OSError:
            pass
        return _got23l, _secs23l, _t23first
    def _drip23_live(head, prefix=b"", cap=3.6):
        """control shape: the reader is LIVE from t=0 -- this is what saved
        the answer in round 11's head-to-head; the close-tail must keep it
        saved at every door."""
        try:
            _s23v = socket.create_connection(("127.0.0.1", 9174), timeout=cap + 2)
        except OSError:
            return b"", 99.0
        _t023v = time.monotonic()
        _st23v = [False]
        def _w23v():
            _s23v.sendall(head + prefix)
            while not _st23v[0]:
                try:
                    _s23v.sendall(b"x")
                except OSError:
                    return
                time.sleep(0.3)
        threading.Thread(target=_w23v, daemon=True).start()
        _got23v = b""
        try:
            _s23v.settimeout(0.2)
            while time.monotonic() - _t023v < cap:
                try:
                    _g23v = _s23v.recv(65536)
                except socket.timeout:
                    continue
                if not _g23v:
                    break
                _got23v += _g23v
                if b"\r\n\r\n" in _got23v:
                    break
        except Exception:
            pass
        _secs23v = round(time.monotonic() - _t023v, 2)
        _st23v[0] = True
        try:
            _s23v.close()
        except OSError:
            pass
        return _got23v, _secs23v
    def _hz23():
        try:
            return get(9174, "/healthz")[0] == 200
        except Exception:
            return False
    try:
        _up23 = wait_for(_hz23, 25)
        _d23f1, _ = _probe23(b"GET /nope HTTP/0.9\r\n" + _H23 + b"\r\n") if _up23 else (b"", 99.0)
        check("S23/F-1: an EXPLICIT HTTP/0.9 caller's 404 arrives FRAMED -- one unconditional law at BOTH refusal faces (baseline r11a: this exact request got a BARE body at 0.40 s from _json while its sibling 505 stood framed: the round-10 compensation taught one door and left the router's own ~20-door refusal primitive untaught -- the 16th same-shape lesion)",
              _d23f1.startswith(b"HTTP/1.") and b"404" in _d23f1.split(b"\r\n", 1)[0] and b"no route" in _d23f1,
              repr(_d23f1[:44]))
        _d23f2, _ = _probe23(b"OPTIONS /v1/messages HTTP/0.9\r\n" + _H23 + b"\r\n") if _up23 else (b"", 99.0)
        check("S23/F-1: the 405 face too -- explicit-0.9 meets a framed named refusal (the OPTIONS door never had the compensation)",
              _d23f2.startswith(b"HTTP/1.") and b"405" in _d23f2.split(b"\r\n", 1)[0] and b"OPTIONS/CORS" in _d23f2,
              repr(_d23f2[:44]))
        _d23f3, _ = _probe23(b"GET /v1/models HTTP/0.9\r\nHost: evil.invalid\r\n\r\n") if _up23 else (b"", 99.0)
        check("S23/F-1: the guard family under explicit 0.9: rebinding 403 FRAMED and NAMED (a caller owed a status line whatever version it spoke)",
              _d23f3.startswith(b"HTTP/1.") and b"403" in _d23f3.split(b"\r\n", 1)[0] and b"rebinding guard" in _d23f3,
              repr(_d23f3[:44]))
        _raw23v = b""
        if _up23:
            try:
                _s23v0 = socket.create_connection(("127.0.0.1", 9174), timeout=8)
                _s23v0.sendall(b"GET /v1/models\r\n" + _H23 + b"\r\n")
                _s23v0.settimeout(6)
                try:
                    while True:
                        _g23v0 = _s23v0.recv(65536)
                        if not _g23v0:
                            break
                        _raw23v += _g23v0
                except Exception:
                    pass
                _s23v0.close()
            except OSError:
                pass
        check("S23/F-1 control: the two-word GET + Host STILL gets its body VERBATIM -- the 0.9 close-delimited law lives where it always lived: the RELAY, which never passes a refusal writer (the exemption died here was ONLY ever owed to refusals; S21 lineage, the council's LAW row reproduced)",
              _raw23v.startswith(b"{") and b"s23box-marker" in _raw23v and b"\r\n0\r\n\r\n" not in _raw23v,
              repr(_raw23v[:50]))
        _raw23v09 = b""
        if _up23:
            try:
                _s23v1 = socket.create_connection(("127.0.0.1", 9174), timeout=8)
                _s23v1.sendall(b"GET /v1/models HTTP/0.9\r\n" + _H23 + b"\r\n")
                _s23v1.settimeout(6)
                try:
                    while True:
                        _g23v1 = _s23v1.recv(65536)
                        if not _g23v1:
                            break
                        _raw23v09 += _g23v1
                except Exception:
                    pass
                _s23v1.close()
            except OSError:
                pass
        check("S23/F-1 control: explicit-0.9 + Host relay VERBATIM too -- framing was forced at the refusal faces, NEVER at the body path",
              _raw23v09.startswith(b"{") and b"s23box-marker" in _raw23v09 and not _raw23v09.startswith(b"HTTP/1."),
              repr(_raw23v09[:50]))
        _mx23 = 0.0
        _hz23s = 0
        for _ in range(8):
            _t023h = time.monotonic()
            try:
                _hz23s = get(9174, "/healthz")[0]
            except Exception:
                _hz23s = 0
            _mx23 = max(_mx23, time.monotonic() - _t023h)
        check("S23/guard: 8 plain /healthz pay NOTHING to the close-tail -- FIN-first means a closing door's honest client sees EOF EARLIER, and keep-alive never reaches the tail between requests (N-5 hot-path law, S21/S22 lineage)",
              _hz23s == 200 and _mx23 < 1.0, "max=%.2fs" % _mx23)
        _d23t1, _t23t1, _f23t1 = _drip23_late(b"@@@ bad request line\r\n") if _up23 else (b"", 99.0, None)
        check("S23/C-1: dispatch-400 + trickle stopping JUST after the deadline (2.3 s), reader not started until 2.55 s: the 400 ARRIVES framed (baseline council r11b: 8/8 EATEN -- the deadline close RST-discarded the caller's unread buffer, and this stdlib door is NOT immune; the close-tail's FIN-first + bounded drain is what absorbs the late bytes)",
              _d23t1.startswith(b"HTTP/1.") and b"400" in _d23t1.split(b"\r\n", 1)[0] and _t23t1 <= 4.0,
              "t=%.2fs first=%r" % (_t23t1, _d23t1.split(b"\r\n", 1)[0][:44]))
        _d23t2, _t23t2 = _drip23_live(b"@@@ bad request line\r\n") if _up23 else (b"", 99.0)
        check("S23/C-1 control: the same door with a LIVE reader answers at the bound -- read-now was round 11's saving variable and stays green (8/8 FRAMED @2.00 in r11b)",
              _d23t2.startswith(b"HTTP/1.") and b"400" in _d23t2.split(b"\r\n", 1)[0] and _t23t2 <= 3.0,
              "t=%.2fs first=%r" % (_t23t2, _d23t2.split(b"\r\n", 1)[0][:44]))
        _d23t3, _t23t3, _f23t3 = _drip23_late(b"GET /healthz HTTP/1.1\r\n" + _H23 +
                                              b"transfer-encoding: chunked\r\n\r\n",
                                              prefix=b"3\r\nabc\r\n") if _up23 else (b"", 99.0, None)
        check("S23/C-1+L2: a SUCCESS 200 is owed the SAME protection -- GET+chunked, trickle stops at 2.3, reader wakes at 2.55: the 200 ARRIVES (baseline r11b: 8/8 EATEN -- this falsifies the round-9 README sentence 'neither a refusal nor an answer is ever eaten', which DV-fix13 replaces with the stated delivery boundary)",
              _d23t3.startswith(b"HTTP/1.") and b"200" in _d23t3.split(b"\r\n", 1)[0] and _t23t3 <= 4.0,
              "t=%.2fs first=%r" % (_t23t3, _d23t3.split(b"\r\n", 1)[0][:44]))
        _d23t4, _t23t4 = _drip23_live(b"GET /healthz HTTP/1.1\r\n" + _H23 +
                                      b"transfer-encoding: chunked\r\n\r\n",
                                      prefix=b"3\r\nabc\r\n") if _up23 else (b"", 99.0)
        check("S23/C-1 control: chunked GET success with a LIVE reader answers named (N-1's original law, now also tail-guarded)",
              _d23t4.startswith(b"HTTP/1.") and b"200" in _d23t4.split(b"\r\n", 1)[0] and _t23t4 <= 3.0,
              "t=%.2fs" % _t23t4)
        _d23c1, _t23c1 = _probe23(b"POST /v1/chat/completions HTTP/1.1\r\nHost: evil.invalid\r\n" +
                                  b"content-type: application/json\r\ncontent-length: 10\r\n\r\n0123456789") if _up23 else (b"", 99.0)
        check("S23/control: the honest fast door is NOT slower with the tail -- rebinding-403 fully delivered still pays EXACTLY one quiet window (<1.5 s; the tail runs AFTER the answer and honest clients read from the FIN)",
              b"403" in _d23c1 and b"rebinding guard" in _d23c1 and _t23c1 < 1.5, "t=%.2fs" % _t23c1)
        _d23c2, _t23c2 = _probe23(b"POST /v1/messages HTTP/1.1\r\n" + _H23 +
                                  b"content-type: application/json\r\ncontent-length: 2000000000\r\n\r\nab",
                                  halfclose=True) if _up23 else (b"", 99.0)
        check("S23/control: the giant-CL half-close still releases at EOF (<1.5 s) -- the close-tail must never slow the caller who closes on its own",
              b"413" in _d23c2 and _t23c2 < 1.5, "t=%.2fs" % _t23c2)
        _boot23_base = {"listen": "127.0.0.1", "port": 9176, "status_interval": 5,
                        "backends": [{"id": "s23b", "url": "http://127.0.0.1:9"}]}
        def _boot23(_nm23, _cfg23, _secs23=2.0, _until23=None):
            _p23 = "s23_boot_%s.json" % _nm23
            _e23 = "s23_boot_%s.err" % _nm23
            with open(_p23, "w") as _f23:
                json.dump(_cfg23, _f23)
            with open(_e23, "wb") as _fe23:
                _t023 = time.time()
                _pr23 = subprocess.Popen([sys.executable, ROUTER, "--config", _p23, "--log-level", "WARNING"],
                                         stdout=subprocess.DEVNULL, stderr=_fe23)
                _tm23 = None
                _al23 = True
                while True:
                    if _pr23.poll() is not None:
                        _al23 = False
                        break
                    if _until23 is not None:
                        try:
                            with open(_e23, "rb") as _fp23:
                                if _until23 in _fp23.read():
                                    _tm23 = time.time() - _t023
                                    break
                        except OSError:
                            pass
                    if time.time() - _t023 >= _secs23:
                        break
                    time.sleep(0.1)
                if _al23:
                    _pr23.terminate()
                    try:
                        _pr23.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        _pr23.kill()
                        _pr23.wait(timeout=10)
                else:
                    _pr23.wait(timeout=10)
            with open(_e23, "rb") as _fr23:
                return (0 if _al23 else _pr23.returncode), _fr23.read().decode("utf-8", "replace"), _tm23
        _rc23g, _out23g, _ = _boot23("gai", dict(_boot23_base, listen="nope.s23.invalid"))
        check("S23/C-4: an unresolvable listen dies NAMED and is NOT preached at -- the firewall sermon now speaks only where the port EXISTS (baseline r11a: 'Firewall this port' printed BEFORE the named death, advice for a port that never came up)",
              _rc23g not in (0, None) and "could not be resolved" in _out23g and "Firewall this port" not in _out23g,
              "rc=%s %s" % (_rc23g, _out23g[:110]))
        _c4_ok = _bindable23("127.0.0.2")
        _rc23w, _out23w, _tm23w = _boot23("fire", dict(_boot23_base, listen="127.0.0.2"),
                                          _secs23=8.0, _until23=b"Firewall this port")
        if _c4_ok:
            check("S23/C-4 control: an off-loopback listen that BINDS (127.0.0.2 -- bindable, outside the loopback triple) still gets its FULL sermon, now spoken after the bind -- normalization must never mute the truth",
                  _rc23w == 0 and "NOT one of the three names" in _out23w and "Firewall this port" in _out23w and "127.0.0.2" in _out23w,
                  "rc=%s t=%s %s" % (_rc23w, _tm23w, _out23w[:110]))
        else:
            check("S23/C-4 premise gate (BSD loopback): this OS refuses the 127.0.0.2 bind -- the booter dies NAMED and gets NO sermon for a port that never came up (DV-R31 second closing case; the sermon-after-bind law rides the Windows/Linux legs)",
                  _rc23w not in (0, None) and "Errno" in _out23w and "assign" in _out23w.lower()
                  and "Firewall this port" not in _out23w,
                  "rc=%s %s" % (_rc23w, _out23w[-160:]))
        # DV-R13, found BY THIS SUITE'S GREEN RUN (lesson #6 ran its full course:
        # rig suspected first, then DBG markers + phase timing, then faulthandler
        # named it): Python 3.13's HTTPServer.server_bind ends with
        #     self.server_name = socket.getfqdn(host)
        # and on Windows the reverse lookup of a bindable-but-nameless address
        # -- 127.0.0.2 here, the DOCUMENTED tailnet listen in production --
        # stalls ~5 s (measured 4.96 s, twice) with the socket BOUND but NOT
        # YET LISTENING (server_activate comes after). The clock law below is
        # the lock: baseline refuses at t=3.0 s; the bypass serves in <1 s.
        _pt23t = "s23_boot_timing.json"
        _et23t = "s23_boot_timing.err"
        with open(_pt23t, "w") as _f23t:
            json.dump(dict(_boot23_base, listen="127.0.0.2"), _f23t)
        _t023t = time.time()
        _srv23t = None
        with open(_et23t, "wb") as _fe23t:
            _pr23t = subprocess.Popen([sys.executable, ROUTER, "--config", _pt23t, "--log-level", "WARNING"],
                                      stdout=subprocess.DEVNULL, stderr=_fe23t)
            try:
                while time.time() - _t023t < 3.0:
                    if _pr23t.poll() is not None:
                        break
                    try:
                        _cx23t = socket.create_connection(("127.0.0.2", 9176), timeout=0.5)
                        _cx23t.close()
                        _srv23t = time.time() - _t023t
                        break
                    except OSError:
                        time.sleep(0.1)
            finally:
                if _pr23t.poll() is None:
                    _pr23t.terminate()
                    try:
                        _pr23t.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        _pr23t.kill()
                        _pr23t.wait(timeout=10)
        if _c4_ok:
            check("S23/boot-time (DV-R13 -- the lesion THIS suite's own GREEN run caught): a bindable nameless listen is SERVING within 3.0 s of spawn -- HTTPServer.server_bind's socket.getfqdn(host) stalls ~5 s on Windows for an address with no name (faulthandler: socket.py:807 getfqdn <- http/server.py:138; measured 4.96 s x2), leaving the socket bound but un-listening while the boot says NOTHING; the bypass sets server_name from the ONE truth already in hand (the listen IP itself -- the router never reads server_name). Bind-first doctrine keeps its promise about clocks too, on the documented tailnet path",
                  _srv23t is not None, "serving_at=%s" % _srv23t)
        else:
            with open(_et23t, "rb") as _fe23b:
                _bt23txt = _fe23b.read().decode("utf-8", "replace")
            check("S23/boot-time premise gate (BSD loopback): this OS refuses the 127.0.0.2 bind -- serving never arrives AND the death is NAMED with an assign error (DV-R31 second closing case; the 3.0 s clock law rides the legs where the premise binds)",
                  _srv23t is None and "Errno" in _bt23txt and "assign" in _bt23txt.lower(),
                  "serving_at=%s %s" % (_srv23t, _bt23txt[-160:]))
        _rc23lh, _out23lh, _ = _boot23("lochi", dict(_boot23_base, listen="Localhost", port=9177))
        check("S23/C-4 control: 'Localhost' binds and earns NO sermon -- N-5's normalization truth rode the move intact (the loopback triple reads the ONE normalized source)",
              _rc23lh == 0 and "Firewall this port" not in _out23lh,
              "rc=%s %s" % (_rc23lh, _out23lh[:110]))
    finally:
        _run23[0] = False
        _term(_proc23)
        try:
            _lb23.close()
        except OSError:
            pass
    _src23 = open(ROUTER, encoding="utf-8").read()
    def _win23(a23, b23):
        _i23 = _src23.find(a23)
        _j23 = _src23.find(b23, _i23 + 1) if _i23 >= 0 else -1
        return _src23[_i23:_j23] if _i23 >= 0 and _j23 > _i23 else ""
    check("S23/C-1 doctrine: the close tail is ONE site -- exactly one shutdown(socket.SHUT_WR in the file (the tail's FIN-first), and handle()'s finally is its only caller; per-door close tails are the illegal shape this program has now measured sixteen times",
          _src23.count("shutdown(socket.SHUT_WR") == 1
          and _src23.count("self._close_tail()") == 1
          and "def _close_tail(self" in _src23,
          "n_shutwr=%d n_call=%d" % (_src23.count("shutdown(socket.SHUT_WR"), _src23.count("self._close_tail()")))
    check("S23/C-1 choke law: the tail hangs off the handler's ONE exit -- handle() overridden with the tail in a finally, so every door, method and stdlib path inherits (the send_error precedent, one level DOWN again: the law now owns the close itself)",
          "self._close_tail()" in _win23("def handle(self):", "def _drain_body"))
    check("S23/F-1 law: the two-word-GET exemption is DEAD TEXT -- the file carries no _w09 shape predicate anywhere; framing at the refusal faces is UNCONDITIONAL (the 0.9 law's true home -- the relay -- is locked VERBATIM above)",
          "_w09" not in _src23)
    check("S23/F-1 control: the send_error face still forces framing while request_version is the stdlib default 0.9 (round 10's law, minus its dead exemption)",
          'self.request_version = "HTTP/1.1"' in _win23("def send_error", "def _json"))
    check("S23/F-1 choke law: _json -- the router's OWN refusal primitive, ~20 doors -- carries the SAME unconditional force (baseline: twenty doors bare at 0.40 s while one sister door stood framed: a law enumerated door by door is a law the next door forgets)",
          'self.request_version = "HTTP/1.1"' in _win23("def _json(self", "def _route_path"))
    check("S23/F-3: _probe_get closes its connection in a FINALLY (baseline: close() inside the try -- a throw after open_connection skipped it and leaked the connection)",
          "finally:" in _win23("def _probe_get", "def _probe_messages")
          and "conn.close()" in _win23("def _probe_get", "def _probe_messages"))
    check("S23/F-3: _probe_messages rides the same close-in-finally law",
          "finally:" in _win23("def _probe_messages", "\n# config")
          and "conn.close()" in _win23("def _probe_messages", "\n# config"))
    check("S23/doc: the framing promise is now UNIVERSAL at the refusal faces -- 'whatever version the caller spoke', and the 0.9 close-delimited law is stated for what it governs: the relayed body",
          "governs what it always governed" in _fl15, "")
    check("S23/doc: the delivery boundary is STATED -- the shape no server can save (dribble past every window, read only afterwards) is written as the OS limit it is, not silently promised away (the round-9 'never eaten' absolute was the over-promise this sentence replaces)",
          "beyond any server's reach" in _fl15, "")
    check("S23/doc: the chunked waiting laws are on the record -- a chunked body at a closing door drains to EOF-or-deadline (the bound IS the deadline), and an at-cap chunk size passes the strict door with its fill waiting on the caller's own read pace (C-2/C-3: measured SILENT 9 s and 2.0-vs-0.4 s in r11a)",
          "chunked carries no number to stop at" in _fl15
          and "its fill waiting on the caller's own read pace" in _fl15, "")

    print("S24) DV-R12: the relay's framing gate reads the STATUS too (18th same-shape lesion, 4th in the framing family -- no-body statuses arrived chunk-framed, and a compliant keep-alive caller parsed the terminator -- or a smuggled 205 body -- as the NEXT status line; and the drop is DECLARED: r14a measured a silent 205 stranding http.client in read-to-EOF), x-strata-* is spoken HERE only (N-R1), --prob is the PARSED probe (F-1), the byte-for-byte era is closed (F-2)")
    _S24_BOX, _S24_RTR, _S24_BOX2, _S24_RTR2, _S24_PBE = 9188, 9189, 9190, 9191, 9192
    _MODE24 = {"m": "204"}

    def _box24(sock24, stop24):
        while not stop24.is_set():
            try:
                c24, _ = sock24.accept()
            except OSError:
                return
            def _svc24(c24=c24):
                try:
                    c24.settimeout(3)
                    buf24 = b""
                    while b"\r\n\r\n" not in buf24:
                        b24 = c24.recv(4096)
                        if not b24:
                            break
                        buf24 += b24
                    m24 = _MODE24["m"]
                    if m24 == "204":
                        c24.sendall(b"HTTP/1.1 204 No Content\r\nx-box: 1\r\n\r\n")
                    elif m24 == "304plain":
                        c24.sendall(b"HTTP/1.1 304 Not Modified\r\nx-box: 1\r\n\r\n")
                    elif m24 == "304ct":
                        c24.sendall(b"HTTP/1.1 304 Not Modified\r\ncontent-type: application/json\r\n"
                                    b"content-length: 5\r\n\r\nHIDDEN")
                    elif m24 == "205cl0":
                        c24.sendall(b"HTTP/1.1 205 Reset Content\r\ncontent-length: 0\r\n\r\n")
                    elif m24 == "205cl6":
                        c24.sendall(b"HTTP/1.1 205 Reset Content\r\ncontent-length: 6\r\n\r\nSNEAKY")
                    elif m24 == "forged":
                        c24.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 9\r\n"
                                    b"x-strata-backend: EVILBOX\r\nx-strata-affinity: forged\r\n\r\n{\"ok\": 1}")
                    time.sleep(0.1)
                    c24.close()
                except OSError:
                    try:
                        c24.close()
                    except OSError:
                        pass
            threading.Thread(target=_svc24, daemon=True).start()

    def _raw24(port24, path24, pipelined24=False):
        s24 = socket.create_connection(("127.0.0.1", port24), timeout=5)
        req24 = ("GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n" % path24).encode()
        if pipelined24:
            req24 += b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        s24.sendall(req24)
        s24.settimeout(4)
        dat24 = b""
        try:
            while True:
                b24 = s24.recv(65536)
                if not b24:
                    break
                dat24 += b24
        except OSError:
            pass
        s24.close()
        return dat24

    def _seq24(port24, path24):
        # THE compliant method (r12c3's lesson, on the record): drive http.client
        # through its own state machine -- a raw sendall past it just raises
        # ResponseNotReady and proves nothing. Full read, THEN the next request.
        hc24 = http.client.HTTPConnection("127.0.0.1", port24, timeout=2.5)
        try:
            hc24.request("GET", path24, headers={"Host": "127.0.0.1"})
            r124 = hc24.getresponse()
            b124 = r124.read()
            hc24.request("GET", "/healthz", headers={"Host": "127.0.0.1"})
            r224 = hc24.getresponse()
            r224.read()
            return r124.status, b124, r224.status
        except Exception as e24:
            return None, repr(e24), None
        finally:
            hc24.close()

    def _cfg24(name24, port24, box24):
        with open(name24, "w") as f24:
            json.dump({"listen": "127.0.0.1", "port": port24, "status_interval": 5,
                       "backends": [{"id": "s24b", "url": "http://127.0.0.1:%d" % box24}]}, f24)

    def _boot24(name24, port24, box24):
        _cfg24(name24, port24, box24)
        pr24 = subprocess.Popen([sys.executable, ROUTER, "--config", name24, "--log-level", "ERROR"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _try24 in range(40):
            try:
                if get(port24, "/healthz")[0] == 200:
                    return pr24
            except Exception:
                pass
            time.sleep(0.2)
        return pr24

    _fb24 = socket.socket()
    _fb24.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    _fb24.bind(("127.0.0.1", _S24_BOX))
    _fb24.listen(8)
    _st24 = threading.Event()
    threading.Thread(target=_box24, args=(_fb24, _st24), daemon=True).start()
    _p24 = _boot24("s24_lab.json", _S24_RTR, _S24_BOX)
    try:
        _NOSHAPES24 = ("204", "304plain", "304ct", "205cl0", "205cl6")
        _bad24 = []
        for _m24 in _NOSHAPES24:
            _MODE24["m"] = _m24
            time.sleep(0.25)
            _d24 = _raw24(_S24_RTR, "/v1/x", pipelined24=True)
            _h24 = _d24.split(b"\r\n\r\n", 1)[0].lower()
            _after24 = _d24.split(b"\r\n\r\n", 1)[-1]
            _n24 = _after24.find(b"HTTP/1.1 200")
            _between24 = _after24[:_n24] if _n24 >= 0 else _after24[:60]
            if b"transfer-encoding" in _h24 or _between24 != b"":
                _bad24.append("%s: te=%s between=%r" % (_m24, b"transfer-encoding" in _h24, _between24[:24]))
        check("S24/CL-1: a no-body status relays UNFRAMED in all five box shapes -- no transfer-encoding, and ZERO bytes between its header block and the pipelined follow-on's status line (the baseline raw matrix: te=True 5/5, `0\\r\\n\\r\\n` or `6\\r\\nSNEAKY` riding as the next response's head)",
              not _bad24, "; ".join(_bad24))
        _MODE24["m"] = "205cl6"
        time.sleep(0.25)
        _d24 = _raw24(_S24_RTR, "/v1/x")
        _h24 = _d24.split(b"\r\n\r\n", 1)[0].lower()
        check("S24/r14a: the 205 drop is DECLARED -- content-length: 0 on the wire and the box's body gone; a SILENT 205 is not the answer either (it is not on the no-content list: r14a measured http.client blocking in read-to-EOF for 1.5 s on a bare one -- the drop must be announced in the ONE framing every client obeys)",
              b"content-length: 0" in _h24 and b"SNEAKY" not in _d24,
              "hdrs=%r sneaky=%s" % (_h24[:160], b"SNEAKY" in _d24))
        _bad24 = []
        for _m24 in _NOSHAPES24:
            _MODE24["m"] = _m24
            time.sleep(0.25)
            _st124, _bd24, _st224 = _seq24(_S24_RTR, "/v1/x")
            if not (_st124 in (204, 304, 205) and _bd24 == b"" and _st224 == 200):
                _bad24.append("%s: %s/%r/%s" % (_m24, _st124, _bd24 if isinstance(_bd24, bytes) else _bd24[:40], _st224))
        check("S24/r14a: the compliant sequential client survives all five shapes -- status relayed, read() lands on EMPTY, and the next request on the SAME connection answers 200 (the strict-client r12c method, now driven through http.client's own state machine)",
              not _bad24, "; ".join(_bad24))
        _bad24 = []
        for _m24 in ("204", "304ct"):
            _MODE24["m"] = _m24
            time.sleep(0.25)
            _h24 = _raw24(_S24_RTR, "/v1/x").split(b"\r\n\r\n", 1)[0].lower()
            for _forbid24 in (b"content-type", b"content-length", b"transfer-encoding"):
                if _forbid24 in _h24:
                    _bad24.append("%s carries %s" % (_m24, _forbid24.decode()))
        check("S24/two-cells law: the empty-line-terminated statuses assert NOTHING -- no CL, no TE, and not even the rebuilt content-type the box lied about (9110 15.4.5; the framing gate's sister cell is taught in the same breath -- the same-day-sister lesson, this time in the relay)",
              not _bad24, "; ".join(_bad24))
        _MODE24["m"] = "205cl6"
        time.sleep(0.25)
        _bo24 = stats(_S24_RTR)["backends"][0]["stats"].get("bytes_out", 0)
        for _i24 in range(3):
            _raw24(_S24_RTR, "/v1/x")
        _bo24b = stats(_S24_RTR)["backends"][0]["stats"].get("bytes_out", 0)
        check("S24/F-3-made-law: bytes_out is STRICTLY forwarded -- a lying box's discarded 205 body books ZERO bytes (the discard runs before the count now; the HEAD path stayed honest only because 3.13 length-zeros it, and a law may not depend on the client library)",
              _bo24b - _bo24 == 0, "delta=%d" % (_bo24b - _bo24))
        _fb24b = socket.socket()
        _fb24b.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        _fb24b.bind(("127.0.0.1", _S24_BOX2))
        _fb24b.listen(8)
        _st24b = threading.Event()
        _MODE24["m"] = "forged"
        threading.Thread(target=_box24, args=(_fb24b, _st24b), daemon=True).start()
        _p24b = _boot24("s24_xstrata.json", _S24_RTR2, _S24_BOX2)
        try:
            _low24 = _raw24(_S24_RTR2, "/v1/f").lower()
            check("S24/N-R1: a box FORGING x-strata-* response headers reaches no caller -- EVILBOX and 'forged' are gone, and the ONE x-strata-backend on the wire is this router's own truth (the request lane always stripped the prefix; the response lane's sister cell was untaught -- the channel the README points operators at stays one-voice)",
                  b"evilbox" not in _low24 and b"x-strata-affinity" not in _low24
                  and _low24.count(b"x-strata-backend") == 1 and b"x-strata-backend: s24b" in _low24,
                  "n_backend=%d evil=%s aff=%s" % (_low24.count(b"x-strata-backend"),
                                                   b"evilbox" in _low24, b"x-strata-affinity" in _low24))
        finally:
            _term(_p24b)
            _st24b.set()
            try:
                _fb24b.close()
            except OSError:
                pass
        _S24_PBX = 9186   # a LIVE house box for the probe row: measured --prob against
                          # a dead backend runs the full timeout dance (rc=1 at 12.8 s) --
                          # the row must exercise the probe PATH, not the probe's patience
        _pbx24 = FakeStrata(_S24_PBX, "s24probebox")
        _pbx24.start()
        try:
            _cfg24("s24_probe.json", _S24_PBE, _S24_PBX)
            _pp24 = subprocess.Popen([sys.executable, ROUTER, "--config", "s24_probe.json", "--prob"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            _gone24 = wait_for(lambda: _pp24.poll() is not None, 12)
            _served24 = False
            try:
                _s24p = socket.create_connection(("127.0.0.1", _S24_PBE), timeout=1.0)
                _s24p.close()
                _served24 = True
            except OSError:
                pass
            if _pp24.poll() is None:
                _term(_pp24)
            check("S24/F-1: --prob is a PROBE -- argparse's abbreviation parses AND the PARSED value governs: the process ends and the port never serves (baseline: the exact-string argv scan missed the abbreviation and silently booted a serving server while the operator watched for a probe report)",
                  _gone24 and not _served24, "exited=%s served=%s" % (_gone24, _served24))
        finally:
            _pbx24.kill()
        _rdn24 = " ".join(_rd.split())
        check("S24/doc: the no-body relay law is on the record -- smuggling refused, the 205 drop DECLARED, and the ladder-off truth stated without the dead byte-for-byte oath (the security laws are law, not ladder features)",
              "smuggle a body through a no-body status" in _rdn24
              and "the drop must be declared" in _rdn24
              and "NOT byte-for-byte" in _rdn24, "")
        check("S24/doc: x-strata-* is declared ONE-VOICE -- in both directions, every x-strata header a caller reads 'was spoken here'",
              "a caller reads was spoken here" in _rdn24, "")
    finally:
        _term(_p24)
        _st24.set()
        try:
            _fb24.close()
        except OSError:
            pass

    # ================= S36: endpoint-death reassignment laws (DV-R28) =========
    # Characterization/REGRESSION locks sealed by the round's live battery
    # (evidence dir strata-v120-r28/battery_failover.py: 12/12 GREEN against
    # the UNMODIFIED tree 70e1656, log battery_failover_run5_seal.txt). The
    # owner's failover directive is MET by the mechanisms that ship today, so
    # these locks land GREEN by design -- the charter books that honestly;
    # there is no fix here to be red-first against. What they pin is the LAW
    # the battery measured, in-process, zero ports, zero threads (":9" is the
    # house discard port, never bound).
    import json as _j36

    def _kb36(uid=None, first="ONE", hdr=None):
        _o = {"model": "m", "messages": [{"role": "user", "content": first}]}
        if uid is not None:
            _o["metadata"] = {"user_id": uid}
        return _j36.dumps(_o).encode()

    _k36a = R.affinity_key_of("/v1/messages", _kb36("same", "ONE"), {})
    _k36b = R.affinity_key_of("/v1/messages", _kb36("same", "ONE"), {})
    _k36c = R.affinity_key_of("/v1/messages", _kb36("same", "TWO"), {})
    check("S36/K1: affinity is TWO-LEVEL -- scope + lane(hash of the stable prompt prefix): the same conversation's turns share one key, and ONE different first turn is a DIFFERENT lane -- the separation that keeps one Claude Code session's parallel subagents from piling onto one box while the second box idles (the production observation the law answers); this exact shape error cost the round's own probe battery a false miss",
          _k36a == _k36b and _k36a != _k36c, "%r vs %r / %r" % (_k36a[:14], _k36b[:14], _k36c[:14]))
    _k36w = R.affinity_key_of("/v1/messages", _kb36("   ", "ONE"), {})
    _k36n = R.affinity_key_of("/v1/messages", _kb36(None, "ONE"), {})
    check("S36/K2: a whitespace-only metadata.user_id is ABSENT, not a scope -- the key equals the no-user_id key for the same first turn (pre-1.2.12 semantics kept: three spaces count as nobody home)",
          _k36w == _k36n, "%r vs %r" % (_k36w, _k36n))
    _k36i = R.affinity_key_of("/v1/messages", _kb36(1, "ONE"), {})
    _k36s = R.affinity_key_of("/v1/messages", _kb36("1", "ONE"), {})
    check("S36/K3: int 1 and string \"1\" user_ids are DIFFERENT scopes -- str() flattening once aliased five distinct sessions into one lane (stress P2); _dump keeps the JSON type",
          _k36i != _k36s, "%r vs %r" % (_k36i[:14], _k36s[:14]))
    _k36h1 = R.affinity_key_of("/v1/messages", _kb36("same", "ONE"), {"x-strata-affinity": "hh"})
    _k36h2 = R.affinity_key_of("/v1/messages", _kb36("other", "TWO"), {"x-strata-affinity": "hh"})
    check("S36/K4: an x-strata-affinity header IS the whole scope, body-independent -- one header over two different bodies is ONE lane (the explicit pin / debugging door)",
          _k36h1 == _k36h2 and _k36h1.startswith("hdr:"), "%r vs %r" % (_k36h1[:16], _k36h2[:16]))

    _j36be = R.Backend("j36", "http://127.0.0.1:9", "", cfg={})
    _j36base = _j36be._score_locked()
    _j36samples = [_j36be.load_score() for _ in range(200)]
    check("S36/J1: load_score = the monitor's own _score_locked + random.random() 'jitter spreads ties' -- an idle box's base is stable across calls and every sample lands inside [base, base+1) with more than one distinct value: the spread is real, and too small to outvote any load",
          _j36be._score_locked() == _j36base and all(_j36base <= v < _j36base + 1.0 for v in _j36samples)
          and len(set(_j36samples)) > 1,
          "base=%r span=%.6f distinct=%d" % (_j36base, max(_j36samples) - min(_j36samples), len(set(_j36samples))))
    _j36x = R.Backend("j36x", "http://127.0.0.1:9", "", cfg={})
    _j36y = R.Backend("j36y", "http://127.0.0.1:9", "", cfg={})
    _j36y.begin()
    _j36pair = all(_j36x.load_score() < _j36y.load_score() for _ in range(50))
    check("S36/J2: the weights make steering arithmetic, not luck -- inflight weighs 1000 (queued 60, serving-over-one 45, DOWN +1e9) against a jitter under 1, so a box carrying ONE in-flight request can NEVER out-sort an idle peer's tie-break: fresh lanes steer away from busy boxes by construction",
          _j36pair, "50 pairs, x idle vs y inflight=1")

    _m36A = R.Backend("a36", "http://127.0.0.1:9", "", cfg={})
    _m36B = R.Backend("b36", "http://127.0.0.1:9", "", cfg={})
    _m36pool = R.Pool([_m36A, _m36B], {})
    _m36be, _m36why, _m36res, _ = _m36pool.pick("k36lane", pin="a36")
    _m36A.state = R.DOWN
    _m36A.down_until = time.monotonic() + 60.0
    _m36mig0 = _m36pool.metrics["migrations"]
    _m36be2, _m36why2, _m36res2, _ = _m36pool.pick("k36lane")
    check("S36/M1: a lane whose HOME went DOWN migrates, it never fails -- the next pick answers 'migrated' reserved on the live peer, migrations++ and the dead home's migrations_from++ book the move, and the lane's affinity is re-homed (the migration log's own 'one cold prompt re-read expected' cost)",
          _m36why2 == "migrated" and _m36res2 and _m36be2.id == "b36"
          and _m36pool.metrics["migrations"] == _m36mig0 + 1
          and _m36A.stats["migrations_from"] == 1
          and _m36pool._affinity_get("k36lane") == "b36",
          "why=%r id=%s mig=%s from=%s home=%r" % (_m36why2, _m36be2.id, _m36pool.metrics["migrations"], _m36A.stats["migrations_from"], _m36pool._affinity_get("k36lane")))
    _m36be3, _m36why3, _, _ = _m36pool.pick("k36lane")
    check("S36/M2: no ping-pong -- the turn after a migration reads 'sticky' on the new home while the exile note remembers the dead origin for the homecoming law; the corpse never takes the lane back by chance",
          _m36why3 == "sticky" and _m36be3.id == "b36",
          "why=%r id=%s" % (_m36why3, _m36be3.id))
    _m36fresh = [_m36pool.pick("k36new%d" % _n36) for _n36 in range(6)]
    check("S36/M3: new conversations avoid the DOWN box entirely -- every fresh key lands 'placed' on the live peer while the corpse sits in its down-cooldown (the half-open trial belongs to recovery, no new lane queues behind a dead box)",
          all(w == "placed" and r and b.id == "b36" for b, w, r, _t in _m36fresh),
          str([(b.id, w) for b, w, _, _t in _m36fresh]))
    _m36pm0 = _m36pool.metrics["pin_misses"]
    _m36be4, _m36why4, _m36res4, _ = _m36pool.pick("k36pinned2", pin="a36")
    check("S36/M4: a pin to a DOWN box degrades, never dies -- pin_misses++ and the turn gets normal placement reserved on a live box: '200 over stubbornness', an operator pin cannot force a 502 or a stall",
          _m36why4 == "placed" and _m36res4 and _m36be4.id == "b36"
          and _m36pool.metrics["pin_misses"] == _m36pm0 + 1,
          "why=%r id=%s misses=%s" % (_m36why4, _m36be4.id, _m36pool.metrics["pin_misses"]))
    _m36dA = R.Backend("d36a", "http://127.0.0.1:9", "", cfg={})
    _m36dB = R.Backend("d36b", "http://127.0.0.1:9", "", cfg={})
    _m36dpool = R.Pool([_m36dA, _m36dB], {})
    for _b36d in (_m36dA, _m36dB):
        _b36d.state = R.DOWN
        _b36d.down_until = time.monotonic() + 60.0
    _m36lr0 = _m36dpool.metrics["last_resort"]
    _m36bel, _m36whyl, _m36resl, _ = _m36dpool.pick("k36alldead")
    check("S36/M5: with EVERY box cooling down the answer is the named last-resort forward -- reason 'last_resort', unreserved, counter++: the one door that forwards into a cooldown box, and it speaks its name (stress Q2/F2 lineage; the battery's own e2e proof is sealed in battery_failover_run5_seal.txt)",
          _m36whyl == "last_resort" and not _m36resl
          and _m36dpool.metrics["last_resort"] == _m36lr0 + 1,
          "why=%r res=%s n=%s" % (_m36whyl, _m36resl, _m36dpool.metrics["last_resort"]))

    print("S37) DV-R28/F4 re-anchor: the LIVE leg speaks BYTE RATE ONLY -- the relay counts forwarded bytes PER CHUNK into live_bytes_total and the poller's heartbeat converts the window delta into live_bytes_s (bytes/s). The old live_tok_s (bytes/4 dressed as tok/s) is BANNED BY THE OWNER'S RULING after production measured a 61x overstatement (1603 vs 26.2): on Claude-shaped SSE every event carries a 100-250-byte JSON envelope around 1-2 tokens, so wire-bytes/4 is not a token rate -- tok/s claims belong to the box's own measurement (reported.tok_s), which the router only relays. Freshness law unchanged (silence past max(3*status_interval, 5s) -> None, never a frozen number). Additive /stats fields only: the dispatch-gate contract is re-checked HERE on the post-F4 face (C1), ground truth locks ride G1/G2, and the pre/post digest-parity fixture rides outside the suite (strata-v120-r28/stats_dump_pre_f3.json)")
    _b37i = R.Backend("u37", "http://127.0.0.1:9", "", cfg={})
    _sn37i = _b37i.snapshot()
    check("S37/U1: a newborn box states the live leg in BOTH places -- live_bytes_total == 0 and live_bytes_s IS NONE (not 0.0: nothing is generating right now; the chunk clock rides the _CLOCK_NEVER sentinel so the freshness gate speaks from birth), and the snapshot carries live_bytes + live_bytes_s ALWAYS with live_tok_s GONE from both the object and the snapshot -- the cap_slots additive doctrine plus the F4 name ban (a lying field name must not survive under any alias)",
          getattr(_b37i, "live_bytes_total", None) == 0
          and "live_bytes_s" in _b37i.__dict__ and _b37i.live_bytes_s is None
          and "live_tok_s" not in _b37i.__dict__
          and _b37i.live_chunk_t == float("-inf")
          and _sn37i.get("live_bytes") == 0 and "live_bytes_s" in _sn37i
          and "live_tok_s" not in _sn37i,
          "init=%r/%r/%r snapshot=%r/%r" % (
              getattr(_b37i, "live_bytes_total", None),
              getattr(_b37i, "live_bytes_s", "ABSENT"),
              getattr(_b37i, "live_chunk_t", "ABSENT"),
              _sn37i.get("live_bytes"), _sn37i.get("live_bytes_s", "ABSENT")))
    _b37u = R.Backend("u37b", "http://127.0.0.1:9", "", cfg={})
    try:
        with _b37u.lock:
            _b37u._live_prev_total = 0
            _b37u._live_prev_t = 100.0
            _b37u.live_bytes_total = 4000
            _b37u.live_chunk_t = 100.9
            _b37u._live_tick_locked(101.0)
            _tv37a = _b37u.live_bytes_s
            _b37u._live_tick_locked(102.0)
            _tv37b = _b37u.live_bytes_s
            _b37u._live_tick_locked(200.0)
            _tv37c = _b37u.live_bytes_s
    except AttributeError:
        _tv37a = _tv37b = _tv37c = "ABSENT"
    check("S37/U2: the tick converts at the PLAIN byte rate and lets FRESHNESS speak -- 4000 forwarded bytes in a 1.0s window = 4000.0 bytes/s (F4: NOT 1000.0 -- the /4 that created the 61x was removed at the source); the next window with no new chunk reads an honest 0.0 while still fresh (a pause between chunks is not blindness); silence past max(3*status_interval, 5s) goes None -- _score_locked's freshness law reused, because a frozen number is a lie about now",
          _tv37a == 4000.0 and _tv37b == 0.0 and _tv37c is None,
          "1s=%r 2s=%r stale=%r" % (_tv37a, _tv37b, _tv37c))
    _L37_RTR, _L37_BOX = 9128, 9129   # 2026-12-08 census: the free gap; explicit ports, proven free below before spawn (S25 lab rule)
    _p37r = None
    _box37 = None
    try:
        for _pp37 in (_L37_RTR, _L37_BOX):
            _sk37 = socket.socket()
            try:
                _sk37.bind(("127.0.0.1", _pp37))
            finally:
                _sk37.close()
        _srv37 = {"n": 0}

        class _H37(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path.startswith("/v1/status"):
                    # F4: the lab box DECLARES its own generation rate in the REAL
                    # llama.cpp/Strata shape (last_timings.predicted_per_second) --
                    # the ground-truth leg the router must relay untouched as
                    # `reported.decode_tok_s`; G1 measures the wire-vs-declared ratio honestly.
                    _bj37 = json.dumps({"serving": _srv37["n"], "queued": 0,
                                        "last_timings": {"predicted_per_second": 20.0}}).encode()
                    self.send_response(200)
                    self.send_header("content-type", "application/json")
                    self.send_header("content-length", str(len(_bj37)))
                    self.end_headers()
                    self.wfile.write(_bj37)
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self):
                _n37 = int(self.headers.get("content-length") or 0)
                self.rfile.read(_n37)
                _srv37["n"] += 1
                try:
                    self.send_response(200)
                    self.send_header("content-type", "text/event-stream")
                    self.end_headers()
                    try:
                        for _i37 in range(40):
                            self.wfile.write(b'data: {"i": %d, "pad": "%s"}\n\n' % (_i37, b"p" * 140))
                            self.wfile.flush()
                            time.sleep(0.15)
                    except OSError:
                        pass
                finally:
                    _srv37["n"] -= 1

        _box37 = ThreadingHTTPServer(("127.0.0.1", _L37_BOX), _H37)
        threading.Thread(target=_box37.serve_forever, daemon=True).start()
        with open("s37_cfg.json", "w") as _f37c:
            json.dump({"listen": "127.0.0.1", "port": _L37_RTR,
                       "status_interval": 0.4,
                       "backends": [{"id": "L37", "url": "http://127.0.0.1:%d" % _L37_BOX}]},
                      _f37c)
        _err37 = "s37_err.txt"
        with open(_err37, "wb") as _ef37:
            _p37r = subprocess.Popen(
                [sys.executable, ROUTER, "--config", "s37_cfg.json", "--log-level", "WARNING"],
                stdout=_ef37, stderr=_ef37)
            _up37 = False
            _t37u = time.monotonic()
            while time.monotonic() - _t37u < 15:
                try:
                    socket.create_connection(("127.0.0.1", _L37_RTR), timeout=1).close()
                    _up37 = True
                    break
                except OSError:
                    time.sleep(0.2)

        def _bx37():
            for _bx in stats(_L37_RTR)["backends"]:
                if _bx["id"] == "L37":
                    return _bx
            return {}

        _e37a = _bx37()
        check("S37/E1: before any request the lab box reads live_bytes_s NONE and live_bytes 0 -- an idle box publishes BLIND-by-doctrine, never a 0.0 dressed as measurement (the negative half of the owner requirement: whatever number arrives must be about RIGHT NOW)",
              _up37 and _e37a.get("live_bytes_s") is None and _e37a.get("live_bytes") == 0,
              "up=%s live_bytes_s=%r live_bytes=%r" % (
                  _up37, _e37a.get("live_bytes_s", "ABSENT"), _e37a.get("live_bytes", "ABSENT")))

        _got37 = {}

        def _stream37():
            try:
                _got37["r"] = call(_L37_RTR, "/v1/messages",
                                   {"model": "lab",
                                    "messages": [{"role": "user", "content": "s37 live stream"}]},
                                   timeout=30.0)
            except Exception as _e37t:
                _got37["r"] = ("EXC", repr(_e37t))

        _th37 = threading.Thread(target=_stream37)
        _th37.start()
        _tv37 = None
        _gt37 = {}
        _t37e2 = time.monotonic()
        while time.monotonic() - _t37e2 < 8.0:
            _v37 = _bx37().get("live_bytes_s")
            if _v37 is not None and 500.0 <= _v37 <= 2500.0:
                _tv37 = _v37
                _gt37 = _bx37()
                break
            time.sleep(0.2)
        _mid37 = _th37.is_alive()
        check("S37/E2: MID-STREAM, before the batch ends, /stats answers live_bytes_s inside the lab's OWN wire band [500,2500] B/s while the stream thread is still open -- F4 ground truth: the lab streams 167-byte frames every 0.15s (~1113 B/s), so the byte-rate reading MUST land in this band; the old bytes/4-as-tok/s reading (~278) mathematically cannot, which retires the owner-rejected 61x caliber by measurement, not by wording",
              _tv37 is not None and _mid37,
              "live_bytes_s=%s stream_open=%s t=%.2fs" % (_tv37, _mid37, time.monotonic() - _t37e2))
        _lb37a = _bx37().get("live_bytes", -1)
        time.sleep(1.0)
        _lb37b = _bx37().get("live_bytes", -1)
        check("S37/E3: two /stats reads 1s apart, WHILE the stream thread is still open, show live_bytes strictly MOVING (delta > 0) -- the per-chunk accounting is what the estimate divides; a batch-end-only counter cannot pass this row mid-stream",
              _th37.is_alive() and _lb37a > 0 and _lb37b > _lb37a,
              "live_bytes %r -> %r open=%s" % (_lb37a, _lb37b, _th37.is_alive()))
        _th37.join(timeout=30.0)
        _t37e4 = time.monotonic()
        _gone37 = None
        while time.monotonic() - _t37e4 < 18.0:
            if _bx37().get("live_bytes_s", 0.0) is None:
                _gone37 = time.monotonic() - _t37e4
                break
            time.sleep(0.3)
        _fin37 = _got37.get("r", (None,))[0]
        check("S37/E4: after the stream completes (status 200) the number DECAYS TO NONE within the freshness horizon (max(3*status_interval, 5s) silence + poller granularity; deadline 18s) -- the live leg goes blind ON SCHEDULE instead of freezing at its last measurement, and the stream itself was served end-to-end",
              _gone37 is not None and _fin37 == 200,
              "decay_t=%s final_status=%r" % (
                  None if _gone37 is None else round(_gone37, 2), _fin37))
        _st37 = stats(_L37_RTR)
        _bc37 = _bx37()
        check("S37/C1: the dispatch-gate contract survives the landing -- every field the owner-side dispatch_precheck._digest names (router.overflow_pending int; per box accepting bool / state str / inflight int / reported.serving+queued present) is present and typed on this LIVE post-F3 surface, and the two live-leg fields joined the snapshot additively without touching any of them (the pre/post fixture parity re-runs at ship against stats_dump_pre_f3.json; the digest itself is the owner's file and re-runs there via RPRE_FIXTURE)",
              isinstance(_st37.get("version"), str)
              and isinstance(_st37.get("router"), dict)
              and isinstance(_st37["router"].get("overflow_pending"), int)
              and isinstance(_bc37.get("accepting"), bool)
              and isinstance(_bc37.get("state"), str)
              and isinstance(_bc37.get("inflight"), int)
              and isinstance(_bc37.get("reported"), dict)
              and all(_k37 in _bc37["reported"] for _k37 in ("serving", "queued"))
              and "live_bytes" in _bc37 and "live_bytes_s" in _bc37,
              "missing=%r" % ([_k37 for _k37 in ("live_bytes", "live_bytes_s") if _k37 not in _bc37],))
        # F4 ground-truth rows: the two rate channels must be DISTINCT numbers about
        # different units -- the box's declared tok_s relayed untouched, and the wire
        # byte rate measured on the SAME live window. If a future edit re-divides by 4
        # "for convenience", G1's band or ratio breaks on its own, without a wording check.
        _g1_ok = False
        _g1_why = ""
        try:
            _rt37 = (_gt37.get("reported") or {}).get("decode_tok_s")
            _bw37 = _gt37.get("live_bytes_s")
            _ratio37 = (_bw37 / _rt37) if (_rt37 and _bw37) else None
            _g1_ok = (_rt37 == 20.0 and _bw37 is not None and 500.0 <= _bw37 <= 2500.0
                      and _ratio37 is not None and 10.0 <= _ratio37 <= 200.0)
            _g1_why = "reported.decode_tok_s=%r live_bytes_s=%r ratio=%r" % (_rt37, _bw37, _ratio37)
        except Exception as _e37g:
            _g1_why = repr(_e37g)
        check("S37/G1: the box's OWN declared rate arrives RELAYED UNTOUCHED (reported.decode_tok_s == 20.0, the lab's last_timings declaration; decode_tok_s is the relay's OWN pre-F4 contract name -- rmon reads it, and this lock cites the contract, not an invention) while the live byte rate sits in the wire band, and the wire/tok ratio lands in [10,200] B/token -- proof the two channels measure DIFFERENT units; bytes/4-as-tok/s would force the ratio toward ~1/4x... it would make live_bytes_s == 278 and fail the band outright (the 61x caliber cannot return by accident)",
              _g1_ok, _g1_why)
        check("S37/G2: the field name live_tok_s is DEAD in the wire body -- json of the whole /stats snapshot contains the token zero times (ban by shape at the export surface; a lying name kept 'for compatibility' is how a retired caliber walks back in)",
              "live_tok_s" not in json.dumps(_st37, default=str),
              "found=%r" % ("live_tok_s" in json.dumps(_st37, default=str),))
    except Exception as _e37:
        check("S37/lab: the live-leg lab built and ran (any death lands HERE with its repr -- never a silent skip; the rows above show what they reached)",
              False, repr(_e37))
    finally:
        if _p37r is not None:
            _p37r.terminate()
            try:
                _p37r.wait(timeout=10)
            except subprocess.TimeoutExpired:
                _p37r.kill()
                _p37r.wait()
        if _box37 is not None:
            try:
                _box37.shutdown()
                _box37.server_close()
            except Exception:
                pass

    print("S25) DV-R13: the x-strata-* prefix law sits at the ONE request-side egress (A1 -- un-enumerated names, incl. a forged x-strata-input-tokens, used to forward verbatim), the malformed header-line SWALLOWERS die NAMED before the stdlib parse can eat the headers behind them (A2; r15_foldsig + r15sig2 drew the line at measured damage: ugly-but-parsed names like 'x(bad:' keep forwarding), the count-preview token rides the expose gate (A5), all SEVEN drain doors flag FIRST (A6), the read-timeout truth in help and README (A4), the Tests line is lexical now (A3), plus the round-14 lab rule: explicit ports, proven free before spawn")
    _S25_BOX, _S25_RTR = 9121, 9120          # A1 prefix law (live)
    _S25_FBOX, _S25_FRTR = 9123, 9122        # A2 fold lab: the box must see ZERO
    _S25_EBOX, _S25_ERTR = 9125, 9124        # A5 expose-OFF lab (count-preview rescue)
    _SEEN25 = {}
    _SEEN25_LOCK = threading.Lock()

    def _box25(sock25, tag25, stop25):
        while not stop25.is_set():
            try:
                c25, _ = sock25.accept()
            except OSError:
                return
            def _svc25(c25=c25):
                try:
                    c25.settimeout(3)
                    buf25 = b""
                    while b"\r\n\r\n" not in buf25:
                        b25 = c25.recv(4096)
                        if not b25:
                            break
                        buf25 += b25
                    head25 = buf25.split(b"\r\n\r\n", 1)[0]
                    lines25 = head25.split(b"\r\n")
                    words25 = lines25[0].split()
                    path25 = words25[1].decode("latin-1") if len(words25) > 1 else "?"
                    # r15flane (rig lesson #6, the ENGINE was right TWICE):
                    # answer only AFTER the declared body is fully read. The
                    # router writes headers and body as separate packets; an
                    # early close leaves arrived-but-unread bytes, and Windows
                    # answers that close with an RST -- the router then names
                    # the death honestly (backend_timeout, "no first byte",
                    # stays healthy). A box that closes early is the box.
                    cl25 = 0
                    for h25 in lines25[1:]:
                        n25, _, v25 = h25.partition(b":")
                        if n25.strip().lower() == b"content-length":
                            try:
                                cl25 = int(v25.strip())
                            except ValueError:
                                cl25 = 0
                    have25 = len(buf25) - len(head25) - 4
                    while have25 < cl25:
                        b25 = c25.recv(4096)
                        if not b25:
                            break
                        have25 += len(b25)
                    if path25 not in ("/v1/status", "/metrics"):
                        # the router's own poller is not traffic: locks below
                        # count API requests, and a 5 s poll must not race them
                        with _SEEN25_LOCK:
                            _SEEN25.setdefault(tag25, []).append(
                                (path25, [l.decode("latin-1") for l in lines25[1:]]))
                    if "count_tokens" in path25:
                        c25.sendall(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n"
                                    b"connection: close\r\n\r\n")
                    else:
                        c25.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n"
                                    b"content-length: 2\r\nconnection: close\r\n\r\n{}")
                except OSError:
                    pass
                try:
                    c25.close()
                except OSError:
                    pass
            threading.Thread(target=_svc25, daemon=True).start()

    def _labsock25():
        """The round-14 lab rule, era-gated (DV-R31): plain bind on Windows;
        on POSIX the socket carries SO_REUSEADDR. The class it honestly
        answers: a graceful close of THIS suite's own lab lane parks
        TIME_WAIT on the fixed port (S28 serves traffic on 9195/9196, S29
        then proves it free), and on POSIX a plain bind against that memory
        raises EADDRINUSE -- SO_REUSEADDR dissolves the memory while still
        REFUSING a live listener, the prove-free teeth intact. Windows keeps
        the plain shape: there SO_REUSEADDR lets bind succeed over live
        listeners (a hijacking probe would lie), and a plain bind rides over
        TIME_WAIT natively (measured, every green Windows burn of this exact
        S28->S29 sequence). WHAT THIS DOOR IS NOT: the fix for the sealed
        WSL deaths -- only v5/v6 died with this door already SET (v2/v3/v4
        died at the bare bind before the door existed; the traceback line
        numbers 7281-vs-7298 say which run met which shape), and the door
        being SET changed nothing (v5 died anyway). The v6b DBGPORT
        capture caught the real occupier: a live LISTEN, the section's own
        listener kept alive by a thread parked in accept() past its close.
        That class is answered by _retire25 (shutdown wakes the park) and
        locked by witness P3; the thirteen TIME_WAIT rows in the same
        capture are what this door is for."""
        s25 = socket.socket()
        if os.name != "nt":
            s25.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        return s25

    def _free25(p25):
        s25 = _labsock25()         # prove the port free BEFORE any spawn
        try:
            s25.bind(("127.0.0.1", p25))
        finally:
            s25.close()

    def _retire25(l25):
        """Release a lab listener for good (DV-R31): shutdown() FIRST, close()
        after. The sealed forensics (v6b DBGPORT line): a listener whose
        daemon accept-loop is PARKED in accept() SURVIVES a plain close() on
        POSIX -- the parked syscall holds the socket, and the socket holds
        its bound port (state 0A at the next section's probe, while a
        post-mortem ss sees nothing, because the port really does die with
        the process). shutdown() wakes the park; then close() releases. On
        Windows a plain close of a listener measurably does release (every
        green burn rode it), but the wake-then-close ritual is what the
        WHOLE house must use once one era proves the short form a lie."""
        try:
            l25.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            l25.close()
        except OSError:
            pass

    def _listen25(p25):
        s25 = _labsock25()
        s25.bind(("127.0.0.1", p25))
        s25.listen(8)
        return s25

    def _cfg25(name25, port25, box25, extra25=None):
        cfg25 = {"listen": "127.0.0.1", "port": port25, "status_interval": 5,
                 "backends": [{"id": "s25b", "url": "http://127.0.0.1:%d" % box25}]}
        if extra25:
            cfg25.update(extra25)
        with open(name25, "w") as f25:
            json.dump(cfg25, f25)

    def _boot25(name25, port25, box25, extra25=None):
        _cfg25(name25, port25, box25, extra25)
        pr25 = subprocess.Popen([sys.executable, ROUTER, "--config", name25,
                                 "--log-level", "ERROR"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _try25 in range(40):
            try:
                if get(port25, "/healthz")[0] == 200:
                    return pr25
            except Exception:
                pass
            time.sleep(0.5)
        return pr25

    def _read25(sock25, timeout25=8):
        # Response-aware read (r15flane): a keep-alive relayed 200 sends NO
        # FIN, so a read-to-EOF loop burns the whole timeout for bytes that
        # arrived instantly. Stop when the message is complete: headers,
        # then content-length bytes of body. No length to stop at (or EOF
        # first) keeps the old to-EOF semantics.
        sock25.settimeout(timeout25)
        dat25 = b""
        try:
            while b"\r\n\r\n" not in dat25:
                g25 = sock25.recv(65536)
                if not g25:
                    return dat25
                dat25 += g25
            head25, body25 = dat25.split(b"\r\n\r\n", 1)
            want25 = None
            for h25 in head25.split(b"\r\n")[1:]:
                n25, _, v25 = h25.partition(b":")
                if n25.strip().lower() == b"content-length":
                    try:
                        want25 = int(v25.strip())
                    except ValueError:
                        want25 = None
            if want25 is None:
                while True:
                    g25 = sock25.recv(65536)
                    if not g25:
                        break
                    dat25 += g25
                return dat25
            while len(body25) < want25:
                g25 = sock25.recv(65536)
                if not g25:
                    break
                dat25 += g25
                body25 = dat25.split(b"\r\n\r\n", 1)[1]
        except OSError:
            pass
        return dat25

    def _raw25(extra25, body25=b"x" * 95, junkfirst25=False, delay25=0.3):
        # Delayed reader per the probe methodology (a refusal must ARRIVE, not
        # just be written). The swallower line goes mid-block (Host survives,
        # the headers behind it die) or first (everything behind it dies).
        s25 = socket.create_connection(("127.0.0.1", _S25_FRTR), timeout=8)
        try:
            if junkfirst25:
                req25 = (b"POST /v1/messages HTTP/1.1\r\n" + extra25 +
                         (b"Host: 127.0.0.1:%d\r\ncontent-type: application/json\r\n"
                          b"content-length: %d\r\n\r\n" % (_S25_FRTR, len(body25))) + body25)
            else:
                req25 = ((b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n" % _S25_FRTR)
                         + extra25 +
                         (b"content-type: application/json\r\ncontent-length: %d\r\n\r\n"
                          % len(body25)) + body25)
            s25.sendall(req25)
            time.sleep(delay25)
            return _read25(s25)
        finally:
            try:
                s25.close()
            except OSError:
                pass

    def _safe_send25(sock25, blob25):
        try:
            sock25.sendall(blob25)
        except OSError:
            pass

    _occ25 = []
    for _pp25 in (_S25_RTR, _S25_BOX, _S25_FRTR, _S25_FBOX, _S25_ERTR, _S25_EBOX):
        try:
            _free25(_pp25)
        except OSError:
            _occ25.append(_pp25)
    check("S25/lab (round-14 rule): every lab port pinned explicitly and PROVEN FREE before spawn -- the L1b incident (a port-less config reached the 8088 default) dies by atomic bind assertion, never by production contact",
          not _occ25, "occupied: %r" % (_occ25,))
    _st25 = threading.Event()
    _ls25a = _listen25(_S25_BOX)
    _ls25f = _listen25(_S25_FBOX)
    _ls25e = _listen25(_S25_EBOX)
    for _tag25, _ls25 in (("a", _ls25a), ("f", _ls25f), ("e", _ls25e)):
        threading.Thread(target=_box25, args=(_ls25, _tag25, _st25), daemon=True).start()
    _p25a = _boot25("s25_prefix.json", _S25_RTR, _S25_BOX)
    _p25f = _boot25("s25_fold.json", _S25_FRTR, _S25_FBOX)
    _p25e = _boot25("s25_expose.json", _S25_ERTR, _S25_EBOX, {"expose_affinity": False})
    try:
        # ---- A1: the prefix law at the single request-side egress ----------
        _body25p = json.dumps({"model": "test-model",
                               "messages": [{"role": "user", "content": "s25prefix"}]}).encode()
        _sa25 = socket.create_connection(("127.0.0.1", _S25_RTR), timeout=8)
        _sa25.sendall(((b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                        b"content-type: application/json\r\n"
                        b"x-strata-input-tokens: 99999\r\n"
                        b"x-strata-zzz: r15-marker\r\nx-strata-debug: r15-marker2\r\n"
                        b"content-length: %d\r\n\r\n") % (_S25_RTR, len(_body25p))))
        _sa25.sendall(_body25p)
        _da25 = _read25(_sa25)
        _sa25.close()
        time.sleep(0.2)
        with _SEEN25_LOCK:
            _seen_a25 = list(_SEEN25.get("a", []))
        _hdrs_a25 = _seen_a25[-1][1] if _seen_a25 else []
        _xs25 = [h for h in _hdrs_a25 if h.split(":")[0].strip().lower().startswith("x-strata")]
        _mk25 = [h for h in _hdrs_a25 if "r15-marker" in h]
        check("S25/A1: an UN-ENUMERATED x-strata-* name reaches no box -- the prefix law at the ONE egress covers the fifth name, a forged x-strata-input-tokens, and every spelling yet unthought (baseline: four enumerated names stripped, everything else forwarded VERBATIM)",
              not _xs25 and not _mk25, "x-strata at box: %r markers: %r" % (_xs25, _mk25))
        check("S25/A1 control: the stripped request still forwards -- 200 to the caller, exactly one POST at the box (the prefix law STRIPS, it does not refuse)",
              _da25.startswith(b"HTTP/1.1 200") and [p for p, _h in _seen_a25] == ["/v1/messages"],
              "resp=%r paths=%r" % (_da25[:40], [p for p, _h in _seen_a25]))

        # ---- A2: the header-line swallowers die named, BEFORE the box ------
        _shapes25 = [
            ("no colon", b"JUNKLINE-R15\r\n", False),
            ("space in the name", b"bad name: r15\r\n", False),
            ("tab in the name", b"x\ty: r15\r\n", False),
            ("non-ASCII name", b"\xffbad: r15\r\n", False),
            ("empty name", b": r15\r\n", False),
            ("bare CR inside the value", b"x-junk: r15\rZ\r\n", False),
            ("bare CR at the line end", b"x-a: r15\r\r\n", False),
            ("swallower FIRST (everything behind it dies)", b"JUNKFIRST\r\n", True),
        ]
        _shape_bad25 = []
        for _nm25, _ln25, _jf25 in _shapes25:
            _d25 = _raw25(_ln25, junkfirst25=_jf25)
            if not (_d25.startswith(b"HTTP/1.1 400") and b"malformed header line" in _d25):
                _shape_bad25.append("%s: %r" % (_nm25, _d25[:240]))
        check("S25/A2: the eight refused shapes -- seven measured swallowers plus the fail-closed empty-name row -- die at the NAMED framed 400 before the stdlib parse can eat the headers behind them (baseline: a swallowed content-length forwarded the declared body as ZERO behind a 200; junk-first paid the 403 rebinding door instead of a named header death)",
              not _shape_bad25, "; ".join(_shape_bad25))
        _s25b = socket.create_connection(("127.0.0.1", _S25_FRTR), timeout=10)
        threading.Thread(target=_safe_send25,
                         args=(_s25b, (b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                                       b"bad name: r15\r\ncontent-type: application/json\r\n"
                                       b"content-length: 1200000\r\n\r\n" % _S25_FRTR)
                               + b"y" * 1200000), daemon=True).start()
        time.sleep(0.35)
        _d25b = _read25(_s25b)
        _s25b.close()
        check("S25/A2: a swallowed declared body never rides -- the door DRAINS under its bounded deadline and the named 400 reaches the DELAYED reader over a live socket (1.2 MB still in flight: the probe methodology -- delay AND size)",
              _d25b.startswith(b"HTTP/1.1 400") and b"malformed header line" in _d25b,
              repr(_d25b[:240]))
        with _SEEN25_LOCK:
            _n_f25 = len(_SEEN25.get("f", []))
        check("S25/A2: every swallow shape refused BEFORE the box -- the fold lab's box served ZERO requests (the family's damage ends at the parse, not at the lane)",
              _n_f25 == 0, "box saw %d" % _n_f25)
        for _cnm25, _cl25 in (("paren-name (the suite's own Q2/F4 forwarding law: non-token but PARSED -- the door must not over-reject)",
                               b"x(bad: smuggled\r\nx-good-marker: keep\r\n"),
                              ("colon-in-name ('bad' parses as the name)", b"bad:name: r15\r\n"),
                              ("obs-fold continuation (r15_foldsig: folds, chain survives)",
                               b"x-a: r15\r\n folded-continuation\r\n"),
                              ("tab inside the VALUE", b"x-junk:\tr15\r\n")):
            _dc25 = _raw25(_cl25)
            check("S25/A2 control: %s keeps its plain 200 -- the door's reject set is drawn at MEASURED damage, not at the token line" % _cnm25,
                  _dc25.startswith(b"HTTP/1.1 200"), repr(_dc25[:240]))
        with _SEEN25_LOCK:
            _all_f25 = [(p, hs) for p, hs in _SEEN25.get("f", [])]
        _paren25 = [hs for _p, hs in _all_f25 if any("x-good-marker" in h for h in hs)]
        check("S25/A2 control: the paren-name request reached the box WITHOUT the junk name and WITH the marker header -- the exit-side token law (v1.2.13) still does this job; the door adds only the swallow refusal",
              len(_paren25) == 1 and not any("(" in h.split(":")[0]
                                             for _p, hs in _all_f25 for h in hs),
              "paren reqs=%d names=%r" % (len(_paren25),
                                          [h.split(":")[0][:20] for _p, hs in _all_f25 for h in hs][:10]))

        # ---- A5: the count-preview token rides the expose gate -------------
        _se25 = socket.create_connection(("127.0.0.1", _S25_ERTR), timeout=8)
        _se25.sendall(b"HEAD /v1/messages/count_tokens HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                      b"content-type: application/json\r\n\r\n" % _S25_ERTR)
        time.sleep(0.3)
        _de25 = _read25(_se25)
        _se25.close()
        _he25 = _de25.split(b"\r\n\r\n", 1)[0].lower()
        check("S25/A5: expose_affinity OFF -- the count-preview HEAD rescue answers 200+content-length:0 with NO x-strata-* on the wire (baseline leaked x-strata-input-tokens outside the gate -- README's general prefix promise said otherwise; the gate HIDES, the S20/F-4 witness still locks the header PRESENT by default)",
              _de25.startswith(b"HTTP/1.1 200") and b"content-length: 0" in _he25
              and b"x-strata" not in _he25,
              repr(_he25[:120]))
        _se25b = socket.create_connection(("127.0.0.1", _S25_ERTR), timeout=8)
        _be25 = json.dumps({"model": "test-model",
                            "messages": [{"role": "user", "content": "s25e"}]}).encode()
        _se25b.sendall(((b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                         b"content-type: application/json\r\n"
                         b"content-length: %d\r\n\r\n") % (_S25_ERTR, len(_be25))))
        _se25b.sendall(_be25)
        _de25b = _read25(_se25b)
        _se25b.close()
        time.sleep(0.2)
        with _SEEN25_LOCK:
            _seen_e25 = [p for p, _h in _SEEN25.get("e", [])]
        check("S25/A5 control: the gated router keeps serving -- the follow-on POST forwards (box saw count_tokens + POST) and its response still carries ZERO x-strata-* (gating the rescue emission did not disturb the trio's own gate)",
              _de25b.startswith(b"HTTP/1.1 200")
              and _seen_e25 == ["/v1/messages/count_tokens", "/v1/messages"]
              and b"x-strata" not in _de25b.split(b"\r\n\r\n", 1)[0].lower(),
              "resp=%r paths=%r" % (_de25b[:40], _seen_e25))

        # ---- A6 / A1 / A4: source and doc anchors --------------------------
        _src25 = open(ROUTER, encoding="utf-8").read()
        _order_bad25 = []
        for _msg25 in ("chunked body ended before the final chunk", "bad chunk framing",
                       "too many trailer headers", "body over max_body_mb",
                       "chunk data not terminated by CRLF", "bad content-length"):
            _p25 = _src25.find(_msg25)
            while _p25 != -1:
                _w25 = _src25[max(0, _p25 - 900):_p25]
                _f25 = _w25.rfind("close_connection = True")
                # the door's drain may be ANY of the three bounded primitives
                # (the 413 capacity door drains via _drain_body, not here)
                _d25x = max(_w25.rfind("_quiet_finish("), _w25.rfind("_drain_body("),
                            _w25.rfind("_close_drain("))
                if not (_f25 != -1 and _d25x != -1 and _f25 < _d25x):
                    _order_bad25.append(_msg25)
                _p25 = _src25.find(_msg25, _p25 + 1)
        check("S25/A6: ALL SEVEN drain doors flag FIRST -- source-order anchor at each door's own message (the flag-LAST family was SEVEN, not five; the wire was always identical, but a comment that lies by EXCITING the next door to skip the law IS the defect)",
              not _order_bad25, "flag-LAST at: %r" % (_order_bad25,))
        check("S25/A6: the family census is SEVEN and every door carries its marker -- 5x 'DV-R15 A6: flag FIRST (family law)' + 2x the bad-CL siblings' '# flag FIRST like every sibling' (the doctrine comment QUOTES that phrase, so the anchor counts the comment form), whose sentence is now finally TRUE of its family",
              _src25.count("DV-R15 A6: flag FIRST (family law)") == 5
              and _src25.count("# flag FIRST like every sibling") == 2,
              "markers=%d/%d" % (_src25.count("DV-R15 A6: flag FIRST (family law)"),
                                 _src25.count("# flag FIRST like every sibling")))
        check("S25/A1: the dead anchor is gone -- INBOUND_STRIP may never reappear in the source, comment or otherwise (a name for a law that was never enforced is worse than no name: it READS like cover)",
              "INBOUND_STRIP" not in _src25, "the symbol is back")
        _rt25 = _src25.split('"--read-timeout"', 1)
        _rtseg25 = _rt25[1][:500] if len(_rt25) > 1 else "<no flag>"
        check("S25/A4: --read-timeout's own help tells the truth -- cap semantics and the named 502, never the old 'never time out a queued request' (the README table and the help are one voice now)",
              "backend_timeout" in _rtseg25 and "never time out a queued request" not in _rtseg25,
              repr(_rtseg25[:120]))
        _rdn25 = " ".join(_rd.split())
        check("S25/A4: the README read-timeout sentence states the bound -- 'never cancels a queued request' is gone, the named 502 backend_timeout took its place",
              "never cancels a queued request" not in _rdn25
              and "named 502 `backend_timeout`" in _rdn25, "")
        check("S25/A5: the README --no-expose-affinity row names the count-preview token -- the general promise now ENUMERATES it, because the gate now covers it",
              "count-preview `-input-tokens`" in _rdn25, "")
        check("S25/A2: the README states the swallow-door law -- named 400 for lines that eat their successors, the honest boundary (ugly-but-parsed names keep forwarding), and since DV-R16 the one fail-closed exception (the empty name drops ALONE yet dies named)",
              "swallow it AND every header" in _rdn25
              and "the door refuses the measured swallowers plus that one named exception" in _rdn25
              and "the EMPTY-name line" in _rdn25, "")
        check("S25/A7: the HEAD asymmetry is on the record -- readouts answer GET, the HEAD leg has no path filter: the path NAME travels, the numbers never do",
              "The HEAD leg has no path filter" in _rdn25, "")
        check("S25/A8: the drain bound cross-references its accepted-path mirror -- a deliberate boundary says which documented decision covers the other side",
              "DV-R15 A8 cross-ref" in _rdn25, "")

        # ---- A6 wire controls: the reorder is wire-invisible (delays) ------
        _sw25 = socket.create_connection(("127.0.0.1", _S25_FRTR), timeout=10)
        _sw25.sendall(b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                      b"content-length: -7\r\ncontent-type: application/json\r\n\r\n" % _S25_FRTR)
        threading.Thread(target=_safe_send25, args=(_sw25, b"z" * 120000), daemon=True).start()
        time.sleep(0.3)
        _dw25 = _read25(_sw25)
        _sw25.close()
        check("S25/A6 wire: the bad-CL door (the family's flag-LAST twins) still lands its named refusal on a DELAYED reader with 120 KB queued -- flag order is wire-invisible, exactly as L2 proved two ways",
              _dw25.startswith(b"HTTP/1.1 400") and b"bad content-length" in _dw25,
              repr(_dw25[:240]))
        _sw25c = socket.create_connection(("127.0.0.1", _S25_FRTR), timeout=10)
        # the declared chunk must be COMPLETE: EOF inside chunk data fails the
        # strict-CRLF check (the next probe's door), not this one. EOF where a
        # CHUNK SIZE belongs is the "before the final chunk" door. (r15flane
        # read: my first version fed 2 of 5 declared bytes -- two probes, one
        # door, one lying label.)
        _sw25c.sendall(b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                       b"content-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n5\r\nabcde\r\n" % _S25_FRTR)
        time.sleep(0.3)
        try:
            _sw25c.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        _dw25c = _read25(_sw25c)
        _sw25c.close()
        check("S25/A6 wire: the chunk-truncated door answers a delayed reader after half-close (flag-FIRST reorder; behavior byte-law unchanged since S19)",
              _dw25c.startswith(b"HTTP/1.1 400") and b"ended before the final chunk" in _dw25c,
              repr(_dw25c[:240]))
        _sw25t = socket.create_connection(("127.0.0.1", _S25_FRTR), timeout=10)
        _sw25t.sendall((b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                        b"content-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n0\r\n" % _S25_FRTR)
                       + b"".join(b"x-t%d: v\r\n" % _i25t for _i25t in range(70)) + b"\r\n")
        time.sleep(0.3)
        _dw25t = _read25(_sw25t)
        _sw25t.close()
        check("S25/A6 wire: the trailer-flood door answers a delayed reader (65-line ceiling, this probe sends 70)",
              _dw25t.startswith(b"HTTP/1.1 400") and b"too many trailer headers" in _dw25t,
              repr(_dw25t[:240]))
        _sw25k = socket.create_connection(("127.0.0.1", _S25_FRTR), timeout=10)
        _sw25k.sendall(b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                       b"content-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabcXY" % _S25_FRTR)
        time.sleep(0.3)
        try:
            _sw25k.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        _dw25k = _read25(_sw25k)
        _sw25k.close()
        check("S25/A6 wire: the strict-CRLF door answers a delayed reader over in-flight junk (XY where CRLF was owed)",
              _dw25k.startswith(b"HTTP/1.1 400") and b"not terminated by CRLF" in _dw25k,
              repr(_dw25k[:240]))

        # ---- S26: the DV-R16 harvest (convergence round 14): the flag-first
        # tail closed, the reject-set law told whole, dead anchors buried --
        # and the anchor SHAPE banned in both files, not three remembered
        # strings (the suite carrying the same lesion one file over: NEW-1).
        _src26 = open(ROUTER, encoding="utf-8").read()
        _f26 = " ".join(_src26.split())
        _self26 = open(_SELF, encoding="utf-8").read()
        _f26r = " ".join(_rd.split())

        def _paren_anchor_hits(_t):
            _hits, _i = [], _t.find("(:")
            while _i != -1:
                _j = _i + 2
                while _j < len(_t) and _t[_j].isdigit():
                    _j += 1
                if _j > _i + 2:
                    _hits.append(_t[_i:_j])
                _i = _t.find("(:", _i + 2)
            return _hits

        def _router_colon_hits(_t):
            _hits, _i = [], _t.find("router :")
            while _i != -1:
                _j = _i + 8
                while _j < len(_t) and _t[_j].isdigit():
                    _j += 1
                if _j > _i + 8:
                    _hits.append(_t[_i:_j])
                _i = _t.find("router :", _i + 8)
            return _hits

        check("S26/F-a1: the flag-first family is TWELVE for twelve -- no _quiet_finish site in router.py sets the flag after the drain (the four drain escapes joined the family; DV-R15 A6's 'fix is the reorder' doctrine, applied to its own tail)",
              "self._quiet_finish()\n                self.close_connection = True" not in _src26
              and "self._quiet_finish()\n            self.close_connection = True" not in _src26
              and "self._quiet_finish()           # N-1 (red team): drain BEFORE closing" not in _src26,
              "a flag-LAST _quiet_finish site survives")
        check("S26/F-a1 census: the census comment tells the repaired truth (twelve sites, the tail closed) -- a comment that lies by EXCITING the next door to skip the law is the defect this file itself books (flat-source anchors must not straddle a comment wrap: the dry run caught this predicate's own first version on the # token)",
              "DV-R16 closed the family's TAIL" in _f26 and "sets the flag first and the sentence is finally" in _f26
              and "true literally (S26 locks the shape)" in _f26,
              "the census sentence still claims what the file did not keep")
        check("S26/F-a2 law: the reject-set sentences tell the WHOLE law -- the measured-swallowers boundary PLUS the named fail-closed exception; 'refuses exactly the measured swallowers' and the empty-name-as-harmless-example framing are both dead",
              "refuses exactly the measured swallowers" not in _f26
              and "PLUS the empty name, which drops ALONE" in _f26
              and "MEASURED SWALLOWERS PLUS ONE fail-closed exception" in _f26
              and "; an empty name drops ALONE)." not in _f26,
              "the door's law text still under-describes its own reject set")
        check("S26/F-a2 message: the caller-facing 400 no longer promises 'every header behind it' for a shape measured to drop ALONE -- the message names both damages honestly (swallow OR zero-validity name)",
              "the inbound stdlib parse drops that line and every header behind it" not in _f26
              and "or carries a zero-validity name" in _f26,
              "the 400 text still overclaims the swallow for the empty-name row")
        check("S26/F-a3+a4: no numeric (:NNN anchor survives in router.py -- symbols are the anchor, line numbers rot (the file's own doctrine, now SUITE-ENFORCED as the shape, not as three remembered strings)",
              not _paren_anchor_hits(_src26),
              "dead-shape anchors found: %r" % (_paren_anchor_hits(_src26),))
        check("S26/NEW-1: the suite buries its own dead anchors and bans the shape in ITSELF -- (:NNN and router-colon-NNN may not name a site in smoke_test.py either (L2 found the lesion one file over: two pointers, each off by about ten lines)",
              not _paren_anchor_hits(_self26) and not _router_colon_hits(_self26),
              "(: hits %r; router: hits %r" % (_paren_anchor_hits(_self26), _router_colon_hits(_self26)))
        check("S26/F-a5: the --probe truth is stated everywhere it is used -- README and the run agree that an unhealthy answer (401: path exists, request refused) counts as NOT answered healthily (rc=1 stays, only the sentence lied)",
              "failed to answer HEALTHILY" in _f26r and "answered on no Messages path" not in _f26r
              and "no Anthropic Messages path answered HEALTHILY" in _f26,
              "probe wording still splits the verdict and the exit code into two stories")
        check("S26/shape: the empty-name BEHAVIOR stays fail-closed as DV-R14 decided -- S25/A2's locked refusal row and the named phrase are the lock; DV-R16 fixed the four sentences around it, not the door",
              b'("empty name", b": r15' in open(_SELF, "rb").read(),
              "the locked refusal row vanished from the suite")

        # ---- S27: the harvest of DV-R17 (round 15's confirmation round). The
        # relay's framing gate had no 1xx cell: http.client's begin() skips
        # ONLY a 100 Continue, so a box's 102/103 arrived AT the gate as the
        # response -- the caller was served the informational re-framed
        # (chunked + `0\r\n\r\n` + x-strata headers) and the box's REAL answer
        # was silently dropped behind it (council r15c2 live: caller served
        # the 103, the body never arrived -- a whole turn lost). The law sits
        # ONE point upstream of the gate: the box lane absorbs informationals
        # whole (_FinalResponse, set at open_connection -- relay, poller and
        # probe all build their box connections there) and relays EXACTLY ONE
        # final response per request. The census rows are the same round's
        # L1a-C3: the old call-site sentence remembered NINE and lagged the tree
        # by two (DV-R15's entry doors each added one and the suite stayed
        # GREEN) -- prose carries no number now, and the one sentence that
        # does is COUNTED against the AST, itself included.
        print("S27) DV-R17: a box's `1xx` dies at the box lane's ONE point (19th same-shape lesion, 5th in the framing family); the call-site census is COUNTED by AST, not remembered")
        _S27_BOX, _S27_RTR = 9197, 9198
        _free25(_S27_BOX)                   # round-14 lab rule: prove free first
        _free25(_S27_RTR)
        _MODE27 = {"m": "final"}

        def _svc27(c27):
            try:
                c27.settimeout(8)
                buf27 = b""
                while b"\r\n\r\n" not in buf27:
                    g27 = c27.recv(4096)
                    if not g27:
                        return
                    buf27 += g27
                head27, _, rest27 = buf27.partition(b"\r\n\r\n")
                cl27 = 0
                for ln27 in head27.split(b"\r\n")[1:]:
                    if ln27.lower().startswith(b"content-length:"):
                        cl27 = int(ln27.split(b":", 1)[1])
                have27 = len(rest27)
                while have27 < cl27:        # Windows wire law: drain the declared
                    g27 = c27.recv(65536)   # body BEFORE answering (close-with-
                    if not g27:             # unread = RST, and the RST eats the
                        break               # evidence, not the lesion)
                    have27 += len(g27)
                m27 = _MODE27["m"]
                if m27 == "eh":
                    c27.sendall(b"HTTP/1.1 103 Early Hints\r\n"
                                b"link: </s.css>; rel=preload; as=style\r\n\r\n")
                    time.sleep(0.25)
                elif m27 == "chain":
                    c27.sendall(b"HTTP/1.1 102 Processing\r\n\r\n")
                    time.sleep(0.15)
                    c27.sendall(b"HTTP/1.1 103 Early Hints\r\n\r\n")
                    time.sleep(0.15)
                elif m27 == "cont":
                    c27.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                    time.sleep(0.25)
                elif m27 == "dying":
                    c27.sendall(b"HTTP/1.1 102 Processing\r\n\r\n")
                    time.sleep(0.25)
                    return                  # silent box: an informational, then nothing
                c27.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n"
                            b"content-length: 8\r\nconnection: close\r\n\r\n{\"ok\":1}")
            except OSError:
                pass
            finally:
                try:
                    c27.close()
                except OSError:
                    pass

        def _box27(sock27):
            while True:
                try:
                    c27, _ = sock27.accept()
                except OSError:
                    return
                threading.Thread(target=_svc27, args=(c27,), daemon=True).start()

        def _probe27():
            s27 = socket.create_connection(("127.0.0.1", _S27_RTR), timeout=8)
            s27.sendall(b"POST /v1/messages HTTP/1.1\r\nhost: 127.0.0.1\r\n"
                        b"content-length: 5\r\n\r\nzzzzz")
            s27.settimeout(12)
            t027 = time.monotonic()
            got27 = b""
            tf27 = None
            try:
                while True:
                    g27 = s27.recv(65536)
                    if not g27:
                        break
                    if tf27 is None:
                        tf27 = time.monotonic() - t027
                    got27 += g27
            except OSError:
                pass
            s27.close()
            # TTFB, not EOF, is the bound: a refusal the relay GENERATES arrives
            # framed and the connection may then lawfully keep-alive -- reading
            # to EOF would measure the caller's patience, not the door's bound
            # (the first GREEN run proved it: the 502 was there at 0.3 s, this
            # rig's read-to-EOF waited 12.27 s for a close that never came).
            return got27, (tf27 if tf27 is not None else time.monotonic() - t027)

        _ls27 = _listen25(_S27_BOX)
        threading.Thread(target=_box27, args=(_ls27,), daemon=True).start()
        _cfg25("smoke-1xx.json", _S27_RTR, _S27_BOX, {"status_interval": 300})
        _p27 = subprocess.Popen([sys.executable, ROUTER, "--config", "smoke-1xx.json",
                                 "--log-level", "ERROR"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_for(lambda: get(_S27_RTR, "/healthz")[0] == 200, 25)
            _MODE27["m"] = "eh"
            _d27, _t27 = _probe27()
            check("S27/NEW-1: a box that answers `103 Early Hints` THEN its real 200 -- the caller sees EXACTLY ONE response, the 200 with its true body; the informational died absorbed at the box lane (baseline r15c2 live: the caller was served the 103 re-framed with chunked + a zero-chunk terminator, and the answer never arrived -- one whole turn lost, and for 1xx-skipping parsers the terminator becomes the next status line)",
                  _d27.split(b"\r\n", 1)[0].startswith(b"HTTP/1.1 200")
                  and b'{"ok":1}' in _d27
                  and b" 103 " not in _d27 and b"link:" not in _d27,
                  "first=%r n=%d ttfb=%.2fs" % (_d27.split(b"\r\n", 1)[0][:46], len(_d27), _t27))
            _MODE27["m"] = "chain"
            _d27, _t27 = _probe27()
            check("S27/NEW-1 chain: `102` then `103` then the 200 -- absorbed REPEATEDLY, a while-loop law not a one-shot special case (the family is 1xx, not 103: L2's sister hunt found the 102 row the L1 claim named for neither)",
                  _d27.split(b"\r\n", 1)[0].startswith(b"HTTP/1.1 200")
                  and b'{"ok":1}' in _d27
                  and b" 102 " not in _d27 and b" 103 " not in _d27,
                  "first=%r n=%d ttfb=%.2fs" % (_d27.split(b"\r\n", 1)[0][:46], len(_d27), _t27))
            _MODE27["m"] = "cont"
            _d27, _t27 = _probe27()
            check("S27/100 control: `100 Continue` then the 200 still lands -- http.client already skipped it upstream and the absorb left that path ALONE (green on BOTH trees: the witness that the fix's blast radius stopped at the informationals nobody skipped)",
                  _d27.split(b"\r\n", 1)[0].startswith(b"HTTP/1.1 200")
                  and b'{"ok":1}' in _d27,
                  "first=%r n=%d ttfb=%.2fs" % (_d27.split(b"\r\n", 1)[0][:46], len(_d27), _t27))
            _MODE27["m"] = "dying"
            _d27, _t27 = _probe27()
            check("S27/NEW-1 dying: a box that sends `102` and then NOTHING -- the caller gets the named 502, bounded by ARRIVAL (TTFB): absorbing an informational never fabricates a final and never hangs; the connection may then keep-alive lawfully, so the bound is when the answer lands, not when the socket dies (baseline: the caller was served the 102 as if it WERE the answer)",
                  _d27.split(b"\r\n", 1)[0].startswith(b"HTTP/1.1 502") and _t27 < 8.0,
                  "first=%r ttfb=%.2fs" % (_d27.split(b"\r\n", 1)[0][:46], _t27))
            _MODE27["m"] = "final"
            _d27, _t27 = _probe27()
            check("S27/plain control: a box that sends no informational at all still lands one 200 with its body -- rig sanity and the shared witness on both trees",
                  _d27.split(b"\r\n", 1)[0].startswith(b"HTTP/1.1 200")
                  and b'{"ok":1}' in _d27,
                  "first=%r n=%d ttfb=%.2fs" % (_d27.split(b"\r\n", 1)[0][:46], len(_d27), _t27))
        finally:
            _term(_p27)
            _retire25(_ls27)
        _src27 = open(ROUTER, encoding="utf-8").read()
        _own27 = open(_SELF, encoding="utf-8").read()
        _n27 = sum(1 for _nd27 in ast.walk(ast.parse(_src27))
                   if isinstance(_nd27, ast.Call) and isinstance(_nd27.func, ast.Attribute)
                   and _nd27.func.attr == "_drain_body"
                   and isinstance(_nd27.func.value, ast.Name)
                   and _nd27.func.value.id == "self")
        _w27 = _src27.split(" call sites inherit")
        _word27 = _w27[0].split()[-1] if len(_w27) == 2 else "?"
        check("S27/census: the inherit sentence's number IS the tree -- AST counts every `self._drain_body` call site and the sentence must agree (DV-R15's entry doors silently moved the census nine to eleven while the suite ran GREEN over both; a number remembered is a number that rots -- DV-R16 NEW-1 was an anchor, this is its numeric twin, so the number is COUNTED, sentence included)",
              len(_w27) == 2
              and {"SIX": 6, "SEVEN": 7, "EIGHT": 8, "NINE": 9, "TEN": 10,
                   "ELEVEN": 11, "TWELVE": 12, "THIRTEEN": 13,
                   "FOURTEEN": 14, "FIFTEEN": 15}.get(_word27.upper()) == _n27,
              "sentence=%r AST=%d" % (_word27, _n27))
        _nine27, _nine27b = "ni" + "ne call sites", "ni" + "ne _drain_body"   # built, not literal: the
        check("S27/census sweep: no prose QUOTES a _drain_body call-site count anywhere -- the stale nine is dead in both files, and the ONE inherit sentence is policed by the row above (the number-free wording is the law; the AST row catches it if the wording grows a number back; the pattern is BUILT here because a literal would live in the very file it sweeps -- the quine lesson the dry run caught before the burn)",   # sweep scans smoke itself
              _nine27 not in _src27.lower() and _nine27b not in _src27.lower()
              and _nine27 not in _own27.lower() and _nine27b not in _own27.lower(),
              "a remembered nine survived the sweep")
        _ck27 = _src27.count("conn.response_class = _FinalResponse")
        check("S27/choke: the absorb law lives at ONE point -- open_connection sets the box lane's response class exactly once, the class exists, and the framing gate's comment names the upstream point (the program's choke-point doctrine: a law kept in one place cannot rot in eight others -- DV-R10/R13/R15 precedent)",
              _ck27 == 1 and "class _FinalResponse" in _src27
              and "No 1xx ever reaches this gate" in _src27,
              "assignments=%d class=%r gate-sentence=%r"
              % (_ck27, "class _FinalResponse" in _src27,
                 "No 1xx ever reaches this gate" in _src27))
        _rd27 = " ".join(open(os.path.join(HERE, "README.md"), encoding="utf-8").read().split())
        check("S27/doc: the three DV-R17 sentences are on the record -- the relay law states the 1xx cell (absorbed whole, ONE final relayed), the requests sentence says RESERVED (spread-of-demand, not a delivery log), and the changelog's +borrow carries its gate-closed condition (L1a-C1/C2: claims the reader could not reconstruct from the code)",
              "the box lane absorbs it whole and relays EXACTLY ONE final response per request" in _rd27
              and "counts every request a box is RESERVED for" in _rd27
              and "gate was ACTUALLY closed books as placed+borrow" in _rd27,
              "relay-law=%r reserved=%r borrow=%r"
              % ("the box lane absorbs it whole and relays EXACTLY ONE final response per request" in _rd27,
                 "counts every request a box is RESERVED for" in _rd27,
                 "gate was ACTUALLY closed books as placed+borrow" in _rd27))

        # ---- S28: DV-R18 -- the framing gate's LENGTH axis (round 16, L1b-C1;
        # the 20th same-shape lesion, 6th in the framing family). A keep-alive
        # box final whose body length cannot be decoded (`0x21`, `-3`, or none
        # at all with no chunking) is a body the stdlib reads until close and
        # this relay can never bound: r16c2 measured the caller held an OPEN
        # stream for the whole read_timeout (default 3600 s) and a compliant
        # parser saw only IncompleteRead. The refusal is ONE raise at the parse
        # -- inside _FinalResponse.begin(), where LineTooLong/InvalidURL have
        # always died -- so it lands on the EXISTING named door (the DV-R8 F-3
        # unparseable-502) and every box lane inherits. Declared-close framing
        # (1.0 / Connection: close) stays lawfully close-delimited; a VALID
        # length that lies about arrival stays the documented bounded wait --
        # round-16 NEW-2 measured those shapes and RE-GRADED them there:
        # refusing them would execute SSE.
        print("S28) DV-R18: a keep-alive box final with no decodable body length dies at the parse into the SAME named door (20th same-shape lesion, 6th in the framing family; DV-R17 normalized the status axis of this gate, this round normalizes the length axis)")
        _S28_BOX, _S28_RTR = 9195, 9196
        _free25(_S28_BOX)                   # round-14 lab rule: prove free first
        _free25(_S28_RTR)
        _MODE28 = {"m": "final"}

        def _svc28(c28):                    # full keep-alive service: the box
            try:                            # answers request after request on
                c28.settimeout(8)           # its lanes -- no lab-side phantom
                while True:                 # may masquerade as a lesion
                    buf28 = b""
                    while b"\r\n\r\n" not in buf28:
                        g28 = c28.recv(4096)
                        if not g28:
                            return
                        buf28 += g28
                    head28, _, rest28 = buf28.partition(b"\r\n\r\n")
                    cl28 = 0
                    for ln28 in head28.split(b"\r\n")[1:]:
                        if ln28.lower().startswith(b"content-length:"):
                            cl28 = int(ln28.split(b":", 1)[1])
                    have28 = len(rest28)
                    while have28 < cl28:    # Windows wire law: drain the declared
                        g28 = c28.recv(65536)   # body BEFORE answering
                        if not g28:
                            break
                        have28 += len(g28)
                    m28 = _MODE28["m"]
                    if m28 == "equivfull":
                        c28.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n"
                                    b"content-length: 0x21\r\n\r\n" + b"x" * 33)
                        time.sleep(4.0)
                    elif m28 == "negcl":
                        c28.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n"
                                    b"content-length: -3\r\n\r\nabc")
                        time.sleep(4.0)
                    elif m28 == "noframe":
                        c28.sendall(b"HTTP/1.1 200 OK\r\nx-note: none\r\n\r\n")
                        time.sleep(4.0)
                    elif m28 == "junk205":  # the declared-drop door's own twin:
                        c28.sendall(b"HTTP/1.1 205 Reset Content\r\n"
                                    b"content-length: 0x21\r\n\r\n" + b"y" * 8)
                        time.sleep(4.0)     # a 205 whose junk CL starves even
                    elif m28 == "closevar":  # the same lie, then FIN: what the
                        c28.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n"
                                    b"content-length: 0x21\r\n\r\n" + b"x" * 33)
                        return              # gate judges is what was DECLARED
                    elif m28 == "dupcl":    # decodable first value -> untouched
                        c28.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n"
                                    b"content-length: 2\r\ncontent-length: 9\r\n\r\nhe")
                        time.sleep(4.0)
                    elif m28 == "lyingcl":  # VALID length that lies about
                        c28.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n"
                                    b"content-length: 1000\r\n\r\nabc")   # arrival:
                        time.sleep(4.0)     # documented bounded wait, NOT refused
                    elif m28 == "deadchunk":
                        c28.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n"
                                    b"transfer-encoding: chunked\r\n\r\n")
                        time.sleep(4.0)     # open chunk stream: legal streaming
                    elif m28 == "h10":      # declared close (1.0 default): the
                        c28.sendall(b"HTTP/1.0 200 OK\r\ncontent-type: text/plain\r\n\r\nhi")
                        return              # close-delimited promise, untouched
                    else:                   # final: the house answer
                        c28.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n"
                                    b"content-length: 8\r\nconnection: close\r\n\r\n{\"ok\":1}")
                        return
            except OSError:
                pass
            finally:
                try:
                    c28.close()
                except OSError:
                    pass

        def _box28(sock28):
            while True:
                try:
                    c28, _ = sock28.accept()
                except OSError:
                    return
                _acc28.append(c28)
                threading.Thread(target=_svc28, args=(c28,), daemon=True).start()

        _acc28 = []         # every leg this lab box accepted -- owned here

        def _probe28(method="POST"):
            s28 = socket.create_connection(("127.0.0.1", _S28_RTR), timeout=8)
            s28.sendall(("%s /v1/messages HTTP/1.1\r\nhost: 127.0.0.1\r\n"
                         "content-length: 5\r\n\r\nzzzzz" % method).encode())
            t028 = time.monotonic()
            got28 = b""
            tf28 = None
            s28.settimeout(3.0)             # past the lab cap 2.0: an early
            try:                            # completion proves "no more bytes"
                while True:                 # without measuring patience (TTFB
                    g28 = s28.recv(65536)   # is the bound, the S27 lesson)
                    if not g28:
                        break
                    if tf28 is None:
                        tf28 = time.monotonic() - t028
                    got28 += g28
            except OSError:
                pass
            s28.close()
            return got28, (tf28 if tf28 is not None else time.monotonic() - t028)

        _ls28 = _listen25(_S28_BOX)
        threading.Thread(target=_box28, args=(_ls28,), daemon=True).start()
        _cfg25("smoke-undrainable.json", _S28_RTR, _S28_BOX,
               {"status_interval": 300, "read_timeout": 2.0})
        _p28 = subprocess.Popen([sys.executable, ROUTER, "--config", "smoke-undrainable.json",
                                 "--log-level", "ERROR"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_for(lambda: get(_S28_RTR, "/healthz")[0] == 200, 25)
            _MODE28["m"] = "equivfull"
            _d28, _t28 = _probe28()
            check("S28/equivfull: a keep-alive box final with `content-length: 0x21` -- int() fails and the stdlib SILENTLY switches the body to read-until-close (r16c3 probe: on the shipping 3.13.3 this shape and `-3` both become length=None), so the read1 loop would wait the whole read_timeout for a FIN the box's own keep-alive claim forbids; the caller now gets the NAMED 502 (the F-3 door: could not parse, backend_protocol_error), bounded by ARRIVAL (r16c2 baseline: an OPEN stream, no terminator, an hour of patience, then IncompleteRead with no cause)",
                  _d28.split(b"\r\n", 1)[0].startswith(b"HTTP/1.1 502")
                  and b"could not parse" in _d28 and b"backend_protocol_error" in _d28
                  and _t28 < 2.6,
                  "first=%r ttfb=%.2fs" % (_d28.split(b"\r\n", 1)[0][:46], _t28))
            _MODE28["m"] = "negcl"
            _d28, _t28 = _probe28()
            check("S28/negcl: `content-length: -3` -- the stdlib's own comment reads 'ignore nonsensical negative lengths' and drops to read-until-close; this gate names it (the request lane has refused the same token family by name since DV-R15 -- the asymmetry r16c3 measured is now history on both sides)",
                  _d28.split(b"\r\n", 1)[0].startswith(b"HTTP/1.1 502")
                  and b"could not parse" in _d28 and _t28 < 2.6,
                  "first=%r ttfb=%.2fs" % (_d28.split(b"\r\n", 1)[0][:46], _t28))
            _MODE28["m"] = "noframe"
            _d28, _t28 = _probe28()
            check("S28/noframe: NO content-length, NO transfer-encoding, keep-alive claimed -- RFC 9112 6.3 calls that framing invalid on a persistent lane and the README names the door before the lesion: an unparseable box answer is refused, closing, NAMED (r16c2 baseline: zero body bytes, stream open at every bound measured)",
                  _d28.split(b"\r\n", 1)[0].startswith(b"HTTP/1.1 502")
                  and b"could not parse" in _d28 and _t28 < 2.6,
                  "first=%r ttfb=%.2fs" % (_d28.split(b"\r\n", 1)[0][:46], _t28))
            _MODE28["m"] = "junk205"
            _d28, _t28 = _probe28()
            check("S28/junk205: the declared-drop door's OWN twin -- a `205` whose junk CL starves even the DECLARED body-drop's drain (DV-R14 declared the drop; nobody framed the case where the drop cannot finish draining); the refusal fires at the parse, before any caller opens",
                  _d28.split(b"\r\n", 1)[0].startswith(b"HTTP/1.1 502")
                  and b"could not parse" in _d28 and _t28 < 2.6,
                  "first=%r ttfb=%.2fs" % (_d28.split(b"\r\n", 1)[0][:46], _t28))
            _MODE28["m"] = "closevar"
            _d28, _t28 = _probe28()
            check("S28/closevar: the moved boundary, STATED -- the same lie followed by a quiet FIN: the header DECLARED keep-alive, and the router cannot know which box it is about to wait for; close-delimited framing is only lawfully RELIED ON when the box declares it (1.0 or Connection: close -- the next row guards that), so shape-trust starts from what was DECLARED and this shape is refused too (fail-closed by shape, the 101 doctrine). Baseline GREEN-to-RED reversal: this row's old clean 200 was a coin-flip on box behavior the router could not verify",
                  _d28.split(b"\r\n", 1)[0].startswith(b"HTTP/1.1 502")
                  and b"could not parse" in _d28 and _t28 < 2.6,
                  "first=%r ttfb=%.2fs" % (_d28.split(b"\r\n", 1)[0][:46], _t28))
            _MODE28["m"] = "dupcl"
            _d28, _t28 = _probe28()
            check("S28/dupcl boundary: `content-length: 2` then `9` -- the FIRST value decodes, so the gate does NOT fire and the turn completes with its real terminator (green on BOTH trees; the family boundary the faces measured twice)",
                  _d28.split(b"\r\n", 1)[0].startswith(b"HTTP/1.1 200")
                  and b"\r\nhe\r\n0\r\n\r\n" in _d28,
                  "first=%r n=%d ttfb=%.2fs" % (_d28.split(b"\r\n", 1)[0][:46], len(_d28), _t28))
            _MODE28["m"] = "lyingcl"
            _d28, _t28 = _probe28()
            check("S28/lyingcl boundary (round-16 NEW-2's honest residue): a VALID length that lies about arrival (promises 1000, sends 3, keeps the lane alive) is NOT this door's family -- refusing it would execute SSE; it stays the documented bounded wait and the caller keeps a VISIBLE truncation (no terminator; a compliant parser raises). Refusing THIS shape is the fix that would re-grow the disease",
                  _d28.split(b"\r\n", 1)[0].startswith(b"HTTP/1.1 200")
                  and b"3\r\nabc\r\n" in _d28 and b"0\r\n\r\n" not in _d28
                  and _t28 < 1.5,
                  "first=%r n=%d ttfb=%.2fs" % (_d28.split(b"\r\n", 1)[0][:46], len(_d28), _t28))
            _MODE28["m"] = "deadchunk"
            _d28, _t28 = _probe28()
            check("S28/deadchunk boundary (NEW-2 twin): TE:chunked whose final zero-chunk never arrives -- an OPEN chunk stream is legal streaming (SSE lives in exactly this shape); the gate does NOT fire, and the death at the cap is the visible unterminated stream the README already promises ('the caller sees the unterminated stream')",
                  _d28.split(b"\r\n", 1)[0].startswith(b"HTTP/1.1 200")
                  and b"transfer-encoding: chunked" in _d28
                  and b"0\r\n\r\n" not in _d28 and _t28 < 1.5,
                  "first=%r n=%d ttfb=%.2fs" % (_d28.split(b"\r\n", 1)[0][:46], len(_d28), _t28))
            _MODE28["m"] = "h10"
            _d28, _t28 = _probe28()
            check("S28/h10 boundary: an HTTP/1.0 final with no length DECLARES its close (the version says so) -- close-delimited framing is lawfully promised there and the gate leaves it ALONE: the body lands whole and the turn ends at once, no wait-for-FIN stranding (caller-side framing stays the relay's own law -- a 1.1 caller gets its chunk terminator; the RED burn caught this rig asserting the wrong wire side and the row now asserts what the boundary claims: arrival, completion, bound -- green on both trees; the guard that the fix does not eat the documented close-delimited law)",
                  _d28.split(b"\r\n", 1)[0].startswith(b"HTTP/1.1 200")
                  and b"hi" in _d28 and _t28 < 1.5,
                  "first=%r n=%d ttfb=%.2fs" % (_d28.split(b"\r\n", 1)[0][:46], len(_d28), _t28))
            _MODE28["m"] = "noframe"
            _d28, _t28 = _probe28("HEAD")
            check("S28/HEAD boundary: a HEAD caller is never stranded -- the stdlib zeros the length for HEAD and the gate's belt-and-braces exclusion keeps the clean CL:0 answer (r16c3 W11: clean at 0.001s on the baseline; it stays exactly that -- the door refuses BOX framing lies, not caller methods that promised no body)",
                  _d28.split(b"\r\n", 1)[0].startswith(b"HTTP/1.1 200")
                  and b"content-length: 0" in _d28 and _t28 < 1.5,
                  "first=%r ttfb=%.2fs" % (_d28.split(b"\r\n", 1)[0][:46], _t28))
            _MODE28["m"] = "final"
            _d28, _t28 = _probe28()
            _h28 = get(_S28_RTR, "/healthz")[0]
            check("S28/lane survives: after every lie and every refusal the box lane and the caller lane are CLEAN -- the next true answer lands whole and healthz answers (the DV-R12/R14 between-responses poison class, guarded per round; a refusal that poisons the lane is a second lesion)",
                  _d28.split(b"\r\n", 1)[0].startswith(b"HTTP/1.1 200")
                  and b'{"ok":1}' in _d28 and _h28 == 200,
                  "first=%r healthz=%d ttfb=%.2fs" % (_d28.split(b"\r\n", 1)[0][:46], _h28, _t28))
        finally:
            _term(_p28)
            _retire25(_ls28)
            for _c28 in _acc28:             # hygiene: the documented 4.0s
                try:                        # wait shapes CAN still hold a
                    _c28.close()            # leg at section end (the v6b
                except OSError:             # capture found only closed legs
                    pass                    # -- thirteen TIME_WAIT rows, the
                                            # P2 class; P3 keeps the open-leg
                                            # race from ever growing teeth)
        _sites28, _keys28 = 0, set()
        for _nd28 in ast.walk(ast.parse(_src27)):
            if (isinstance(_nd28, ast.BoolOp) and isinstance(_nd28.op, ast.Or)
                    and len(_nd28.values) == 2):
                _l28 = _nd28.values[0]
                if (isinstance(_l28, ast.Call) and isinstance(_l28.func, ast.Attribute)
                        and _l28.func.attr == "get"
                        and ((isinstance(_l28.func.value, ast.Name)
                              and _l28.func.value.id == "sm")
                             or (isinstance(_l28.func.value, ast.Attribute)
                                 and _l28.func.value.attr == "sm_cfg"))
                        and len(_l28.args) == 1):
                    _r28 = _nd28.values[1]
                    if (isinstance(_r28, ast.Constant)
                            and isinstance(_r28.value, (int, float))
                            and not isinstance(_r28.value, bool)):
                        _k28 = _l28.args[0]
                        if isinstance(_k28, ast.Constant) and isinstance(_k28.value, str):
                            _got28 = [_k28.value]
                        elif isinstance(_k28, ast.IfExp):
                            _got28 = [_b.value for _b in (_k28.body, _k28.orelse)
                                      if isinstance(_b, ast.Constant)
                                      and isinstance(_b.value, str)]
                        else:
                            _got28 = []
                        if _got28:
                            _sites28 += 1
                            _keys28.update(_got28)
        check("S28/F-F: the smart-knob re-default census is a LAW, not a remembered number -- every knob in SMART_NUMS is covered by an inline `or` read site AND the site-word carries no count (the F-F comment's '24 sites' was wrong AT BIRTH -- face counted 25, birth commit 23, three independent AST rules agree the sentence matched nothing; DV-R17's census law generalized: the lock COUNTS coverage, the comment keeps no number to rot)",
              set(R.SMART_NUMS) <= _keys28
              and not any(_seg28.rstrip()[-1:].isdigit()
                          for _seg28 in _src27.split(" sit" + "es")[:-1]),
              "sites=%d knobs=%d uncovered=%r" % (_sites28, len(R.SMART_NUMS),
                                                  sorted(set(R.SMART_NUMS) - _keys28)))
        _uf28 = _src27.count("unparseable box framing")
        check("S28/choke: the length-axis refusal is ONE raise into the door that already exists -- the parse-stage message anchor appears exactly once (the raise must ride begin(): the named F-3 door only recognizes parse-stage failures, and begin() is also where the poller and probe lanes inherit the law), the gate comment names the axis, and both lanes name the shared door (r16c3 W15/W17a-c: the request lane's named 400s made the old asymmetry measured history)",
              _uf28 == 1 and "the length axis" in _src27
              and "the SAME named door" in _src27,
              "raises=%d axis=%r door=%r" % (_uf28, "the length axis" in _src27,
                                             "the SAME named door" in _src27))
        check("S28/doc: the record states both faces of the lie -- the framing law gained its length-axis cell (an undecodable body length on a declared-keep-alive final, refused by name before the caller is opened; declared close untouched) and the trust list says what each liar ACTUALLY gets: the framing liar never reaches a caller, the lawfully-framed liar gets a visible truncation at read_timeout, never a forged terminator (L2 NEW-2's RE-GRADE is the sentence's spine)",
              "refused by name before the caller is opened" in _rd27
              and "never a forged terminator" in _rd27,
              "framing-law=%r trust-list=%r"
              % ("refused by name before the caller is opened" in _rd27,
                 "never a forged terminator" in _rd27))

        # ---- S29 (DV-R19): the harvest of convergence round 2 (A-C1/N-3/B-C4
        # truthfulness, B-C3/N-2 naming, B-C1/B-C2/N-1 wording, A-C2 table) --
        # every sentence a refusal speaks must describe the death that actually
        # died; the router asserts only what it can see.
        print("S29) DV-R19: the 502 sentences tell the truth about WHICH death died -- shape-selective text at the ONE stall branch (the absorb loop carries the fact that a 1xx arrived); the DV-R18 door stops asserting the unobservable opposite of its own retry-doctrine; a duplicate inbound content-length dies NAMED (the reject-set family's last first-wins member); a missing Host is named missing, not 'foreign', on EVERY version; the boot line names the box lane it bounds (A-C1 r17c2/r17c3b: the old text narrated a 0.00s 'timeout' that never ran -- while the SAME sentence is TRUE on a real 2.52s stall and must survive for it; N-3: 1xx deaths ate that false text too; B-C4: an ANSWERING box provably received the request -- r17c3's 20s-sleep box and L2's full=True receipts make 'not still running' unprovable; B-C3/N-2 r17c3: 5+7 and 5+zz both passed first-wins silent while zz+5 died only because the FIRST value was the bad one))")
        _S29_BOX, _S29_RTR = 9195, 9196
        _free25(_S29_BOX)
        _free25(_S29_RTR)
        _MODE29 = {"m": "final"}

        def _svc29(c29):                    # full keep-alive box, mode per
            try:                            # request (the S28 pattern)
                c29.settimeout(8)
                while True:
                    buf29 = b""
                    while b"\r\n\r\n" not in buf29:
                        g29 = c29.recv(4096)
                        if not g29:
                            return
                        buf29 += g29
                    head29, _, rest29 = buf29.partition(b"\r\n\r\n")
                    cl29 = 0
                    for ln29 in head29.split(b"\r\n")[1:]:
                        if ln29.lower().startswith(b"content-length:"):
                            cl29 = int(ln29.split(b":", 1)[1])
                    have29 = len(rest29)
                    while have29 < cl29:    # drain the declared body FIRST
                        g29 = c29.recv(65536)
                        if not g29:
                            break
                        have29 += len(g29)
                    m29 = _MODE29["m"]
                    if m29 == "keof":
                        return              # read it, answered nothing, FIN
                    if m29 == "102eof":
                        c29.sendall(b"HTTP/1.1 102 Processing\r\nx: y\r\n\r\n")
                        return              # began, then died
                    if m29 == "101close":
                        c29.sendall(b"HTTP/1.1 101 Switching Protocols\r\n"
                                    b"connection: close\r\n\r\n")
                        return
                    if m29 == "102hold":
                        c29.sendall(b"HTTP/1.1 102 Processing\r\nx: y\r\n\r\n")
                        time.sleep(6.0)     # informational, then silence
                        continue
                    if m29 == "hold":
                        time.sleep(6.0)     # silence on an open lane: the REAL timeout
                        continue
                    if m29 == "noframe":    # the DV-R18 door's own shape
                        c29.sendall(b"HTTP/1.1 200 OK\r\nx-note: none\r\n\r\n")
                        time.sleep(4.0)
                        continue
                    c29.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n"
                                b"content-length: 8\r\nconnection: close\r\n\r\n{\"ok\":1}")
                    return
            except OSError:
                pass
            finally:
                try:
                    c29.close()
                except OSError:
                    pass

        def _box29(sock29):
            while True:
                try:
                    c29, _ = sock29.accept()
                except OSError:
                    return
                threading.Thread(target=_svc29, args=(c29,), daemon=True).start()

        def _probe29(data29):
            s29 = socket.create_connection(("127.0.0.1", _S29_RTR), timeout=8)
            s29.sendall(data29)
            t029 = time.monotonic()
            got29 = b""
            tf29 = None
            s29.settimeout(3.0)             # TTFB is the bound (the S27 lesson),
            try:                            # never waiting for a keep-alive FIN
                while True:
                    g29 = s29.recv(65536)
                    if not g29:
                        break
                    if tf29 is None:
                        tf29 = time.monotonic() - t029
                    got29 += g29
            except OSError:
                pass
            s29.close()
            return got29, (tf29 if tf29 is not None else time.monotonic() - t029)

        _TURN29 = (b"POST /v1/messages HTTP/1.1\r\nhost: 127.0.0.1\r\n"
                   b"content-length: 5\r\n\r\nzzzzz")

        def _row29(label, law, mode29, want, data29=None, tlo=None, thi=2.6):
            _MODE29["m"] = mode29
            _d29, _t29 = _probe29(data29 or _TURN29)
            _ok29 = want(_d29)
            if tlo is not None:
                _ok29 = _ok29 and _t29 > tlo
            _ok29 = _ok29 and _t29 < thi
            check(label + ": " + law, _ok29,
                  "first=%r ttfb=%.2fs body=%r"
                  % (_d29.split(b"\r\n", 1)[0][:40], _t29, _d29[-260:]))

        _ls29 = _listen25(_S29_BOX)
        threading.Thread(target=_box29, args=(_ls29,), daemon=True).start()
        _p29 = _boot25("smoke-honesty.json", _S29_RTR, _S29_BOX,
                       {"status_interval": 300, "read_timeout": 2.0})
        try:
            _row29(
                "S29/keof",
                "a box that read the request and closed the lane with ZERO bytes is told as a CLOSED LANE ('then closed the connection before any final answer'), not as a timeout -- r17c2 measured the old text arriving at 0.00s while the router's OWN log said 'no first byte after 0.00s', and README:242 binds the timeout wording to real --read-timeout exceeds with advice ('raise it') that is inert on a closed lane; the honest retry tail stays",
                "keof",
                lambda d: d.startswith(b"HTTP/1.1 502")
                and b"closed the connection before any final answer" in d
                and b"did not start answering" not in d
                and b"may still complete there" in d)
            _row29(
                "S29/102eof",
                "an informational 102 that arrived and then died tells the truth: an ANSWER of shape 1xx arrived -- the same 289 bytes as the zero-byte death used to be one sentence for two different deaths (N-3), and 'did not start answering' was contradicted by the 102 on the wire",
                "102eof",
                lambda d: d.startswith(b"HTTP/1.1 502")
                and b"answered with an informational status, then closed the connection before the final answer" in d
                and b"did not start answering" not in d)
            _row29(
                "S29/101close",
                "the same honest sentence for the 101 death (holding #1's r17 erratum: these deaths land on this face, not the parse face -- the face is honest now too)",
                "101close",
                lambda d: d.startswith(b"HTTP/1.1 502")
                and b"answered with an informational status, then closed the connection before the final answer" in d)
            _row29(
                "S29/102hold",
                "informational, then silence until the clock runs out: the timeout IS real now but 'did not start answering' still contradicts the 102 -- the fourth true shape ('sent no final response within the read timeout'), bounded by ARRIVAL",
                "102hold",
                lambda d: d.startswith(b"HTTP/1.1 502")
                and b"began answering (informational status) but sent no final response within the read timeout" in d
                and b"did not start answering" not in d,
                tlo=1.6)
            _row29(
                "S29/truetmo boundary (the honest face of the OLD sentence)",
                "the genuine queue stall -- silence with no 1xx for the whole read_timeout -- KEEPS the exact old wording byte for byte (r17c3b proved it TRUE on this shape at 2.52s; a fix that deleted a true sentence to fix a false one would be the same disease wearing the cure's face)",
                "hold",
                lambda d: d.startswith(b"HTTP/1.1 502")
                and b"accepted the request but did not start answering within the read timeout" in d
                and b"may still complete there" in d,
                tlo=1.6)
            _row29(
                "S29/door-sentence",
                "the DV-R18 door (behavior unchanged: named, bounded, before the caller opens) no longer asserts the unobservable: an ANSWERING box provably received the request -- council r17c1's box was ALIVE mid-request 20 s after the lane closed, L2's receipt said full=True bodylen=97 -- and the router's own platform-fact doc admits unwatched boxes run to completion; the text now mirrors the family's honest doctrine (may still be running -- retrying can duplicate the turn)",
                "noframe",
                lambda d: d.startswith(b"HTTP/1.1 502")
                and b"could not parse" in d
                and b"the box received the request and may still be running it" in d
                and b"not still running" not in d)
            _MODE29["m"] = "final"
            _row29(
                "S29/dupcl-conflict",
                "inbound duplicate CONFLICTING content-length ('5' then '7', body 5) -- the last first-wins member of the entry reject-set family (every other framing adversary dies named: hostile chunk sizes, space-in-name, bare CR, negative CL): RFC 7230 3.3.3 says a recipient cannot pick a winner, so neither does this router (r17c3: 200 silent at 0.003s before the door; the box lane was always re-derived, so the gap was naming, never desync)",
                "final",
                lambda d: d.startswith(b"HTTP/1.1 400")
                and b"duplicate content-length refused" in d,
                data29=b"POST /v1/messages HTTP/1.1\r\nhost: 127.0.0.1\r\n"
                       b"content-length: 5\r\ncontent-length: 7\r\n\r\nzzzzz")
            _row29(
                "S29/dupcl-garbage",
                "the SECOND value may be garbage ('5' then 'zz') -- the bad-CL family only audited the first value, so int('zz') on line two was never reached (N-2, r17c3: silent 200); the named door audits EVERY declared length when there is more than one",
                "final",
                lambda d: d.startswith(b"HTTP/1.1 400")
                and b"duplicate content-length refused" in d,
                data29=b"POST /v1/messages HTTP/1.1\r\nhost: 127.0.0.1\r\n"
                       b"content-length: 5\r\ncontent-length: zz\r\n\r\nzzzzz")
            _row29(
                "S29/dupcl-identical boundary",
                "the RFC's own tolerance stays: the same length declared twice ('5' and '5') is not a conflict -- it passes and the turn completes (a door that fires on agreement would refuse well-behaved clients for the RFC's own non-error; green on BOTH trees)",
                "final",
                lambda d: d.startswith(b"HTTP/1.1 200") and b'{"ok":1}' in d,
                data29=b"POST /v1/messages HTTP/1.1\r\nhost: 127.0.0.1\r\n"
                       b"content-length: 5\r\ncontent-length: 5\r\n\r\nzzzzz")
            _row29(
                "S29/nohost11",
                "HTTP/1.1 without a Host header is refused as what it is: a MISSING Host (RFC 7230 wants 400 for the missing one, and calling an empty string 'foreign' narrates a peer that never appeared -- the defense itself is sound: framed, bounded, arriving)",
                "final",
                lambda d: d.startswith(b"HTTP/1.1 403")
                and b"missing Host refused" in d
                and b"foreign Host ''" not in d,
                data29=b"POST /v1/messages HTTP/1.1\r\ncontent-length: 5\r\n\r\nzzzzz")
            _row29(
                "S29/nohost10 (N-1)",
                "HTTP/1.0 may LAWFULLY omit Host -- the old text called even that legitimate request's empty Host 'foreign'; the defense (a guard that cannot see a Host cannot check rebinding, fail-closed named) is exactly what the honest wording now states",
                "final",
                lambda d: d.startswith(b"HTTP/1.1 403") and b"missing Host refused" in d,
                data29=b"POST /v1/messages HTTP/1.0\r\ncontent-length: 5\r\n\r\nzzzzz")
            _row29(
                "S29/foreign boundary",
                "a TRUE foreign Host keeps the exact old sentence -- the fix renames only the empty case (green on BOTH trees; the wording surgery cuts just the '' shape)",
                "final",
                lambda d: d.startswith(b"HTTP/1.1 403")
                and b"foreign Host 'evil.example' refused" in d,
                data29=b"POST /v1/messages HTTP/1.1\r\nhost: evil.example\r\n"
                       b"content-length: 5\r\n\r\nzzzzz")
            _d29, _t29 = _probe29(_TURN29)
            _h29 = get(_S29_RTR, "/healthz")[0]
            check("S29/lane survives: after four honest deaths, one named 400 family and two renamed 403s the next true answer lands whole and healthz answers (a truthfulness fix that poisoned a lane would be the program's oldest lesson in new clothes)",
                  _d29.startswith(b"HTTP/1.1 200") and b'{"ok":1}' in _d29 and _h29 == 200,
                  "first=%r healthz=%d" % (_d29.split(b"\r\n", 1)[0][:40], _h29))
        finally:
            _term(_p29)
            _retire25(_ls29)
        check("S29/bootlabel: the boot line names the lane it bounds -- the old 'client read timeout' printed the BOX-response cap under a caller-side name (B-C1: r17c1/c3b proved the same number IS the box cap, 502@2.515s, while caller stalls run 12+ s uncapped exactly as the README's trust model documents)",
              "box lane read timeout" in _src27 and "client read timeout" not in _src27,
              "new=%r old=%r" % ("box lane read timeout" in _src27,
                                 "client read timeout" in _src27))
        _dup29 = _src27.count("duplicate content-length refused")
        check("S29/dupdoor: the duplicate-CL refusal is ONE raise at the ONE parse choke every method already crosses (DV-R17's upstream-point doctrine: the malformed-header-line family proved where the only honest gate for inbound framing lives; a second door elsewhere would re-grow the drift)",
              _dup29 == 1, "raises=%d" % _dup29)
        check("S29/doc: the record carries all four sentences, the completed wildcard table and the missing-Host cell -- the footer number above, the README:129 row now listing `0.0` beside its five siblings (A-C2: the table listed five spellings while the prose and the boot battery listed six), and the rebinding paragraph naming the empty-Host case the guard always refused but never spelled out",
              "`0.0.0.0`/`0`/`0.0`/`00`/`0x0`/`*`" in _rd27
              and "missing Host refused" in _rd27
              and "closed the connection before any final answer" in _rd27
              and "may still be running it" in _rd27,
              "wildcard=%r nohost=%r closed=%r door=%r"
              % ("`0.0.0.0`/`0`/`0.0`/`00`/`0x0`/`*`" in _rd27,
                 "missing Host refused" in _rd27,
                 "closed the connection before any final answer" in _rd27,
                 "may still be running it" in _rd27))

        # ---- S30 (DV-R20): the harvest of convergence round 3 (round 18) --
        # the whole harvest is WORDS and ONE line of DISPLAY, zero wiring.
        # A-C1 (re-graded P4): the guard admits THREE literal names, not the
        # 127/8 family -- an operator who read "a loopback name" as the family
        # and sends Host: 127.0.0.2 to a loopback-bound router eats a wall of
        # 403s labeled foreign (fail-closed: over-refusal, never under).
        # B-C1: the observability trio has an un-written carve-out -- affinity
        # and placement ride only bodies that yield an affinity key.
        # B-C2: "token-checked in both directions" over-promises a symmetric
        # filter: on the response leg an unparseable name kills the WHOLE
        # answer named at the parse; the per-header backstop never runs.
        # B-C3: a duplicate content-length on a RESPONSE is whitewashed at the
        # strip -- both declared lengths die, zero trace, while the request
        # door names the same crime. B-C4: the GET whitelist is real law the
        # README never spelled -- anything unlisted dies locally named.
        # N-1 (red team's catch of the council's own DV-fix19 debt): the
        # stress-round paragraph claims EVERY closing door is enumerated while
        # the duplicate-content-length door scored ZERO grep hits here.
        # N-2: the 403 displayed its OWN port-split truncation (Host: ::1 was
        # reported as '::') -- the quote now carries the raw header value.
        print("S30) DV-R20: eight honesty locks on this harvest -- five README sentences told precisely, one README omission closed by name, one display line quoted from the wire, one zero-wiring self-lock (lanefree: the DV-R19 anchors the harvest must not have touched still stand at exactly their counts; DV-R20 P4-B, re-fixed by DV-fix22: the old decomposition counted the stressround row twice and summed to nine -- a number fixed with a broken decomposition beside it is still a number that lies)")
        check("S30/loopback: the loopback law told as what the guard IS (A-C1: 'a loopback name' narrates the 127/8 family; the door is three literal names, and 127.0.0.2 at a loopback listen is a named foreign refusal -- wording that can send an operator the wrong way, the grade the council settled)",
              "exactly three literal names" in _rd
              and "The 127/8 FAMILY is not admitted" in _rd,
              "three=%r fam=%r" % ("exactly three literal names" in _rd,
                                   "The 127/8 FAMILY is not admitted" in _rd))
        check("S30/trio: the header trio's keyability carve-out written at last (B-C1: keyless or key-less-yielding bodies get x-strata-backend alone; the ledger has carried this carve-out since R6a-F1 while the header sentence stayed unconditional)",
              "only when the request is KEYABLE" in _rd,
              "keyable=%r" % ("only when the request is KEYABLE" in _rd))
        check("S30/tokencheck: the token-checked sentence told per-leg (B-C2: request-side dies NAMED at the entry parse; response-side there is no per-header filter to reach -- the parse of the box's answer dies first, whole, named, NOTHING relayed; the symmetric wording implied a runner that is a backstop behind a wall)",
              "the enforcement is asymmetric" in _rd
              and "token-checked in both directions of the relay; a" not in _rd,
              "asym=%r old=%r" % ("the enforcement is asymmetric" in _rd,
                                  "token-checked in both directions of the relay; a" in _rd))
        check("S30/dupresp: the response-leg duplicate content-length named as whitewash (B-C3 runtime: caller saw clean chunked, NEITHER declared value, the trust-class paragraph documented forged endings but not the declarations that never even make it to a judgment)",
              "quieter clothes" in _rd,
              "dupresp=%r" % ("quieter clothes" in _rd))
        check("S30/getwl: the GET whitelist spelled out (B-C4: admitted by name -- GET_PATHS, the /v1/ prefix, the /models suffix; everything else dies locally as a named no-route-for-GET and the box never sees it; three faces burned on this 404 while probing other lanes)",
              "admitted BY NAME" in _rd and "no route for GET" in _rd,
              "wl=%r named=%r" % ("admitted BY NAME" in _rd,
                                  "no route for GET" in _rd))
        check("S30/stressround (N-1): the stress-round enumeration names the duplicate-content-length door it always enforced -- named on the wire, locked in S29, absent from the one wall that claims the list is complete (the council's own DV-fix19 debt, booked by the red team)",
              "the rebinding 403s and the duplicate-content-length 400" in _rd,
              "enum=%r" % ("the rebinding 403s and the duplicate-content-length 400" in _rd))
        check("S30/display: the 403 quotes the RAW Host value, not its port-split truncation (N-2, sharpened by the pre-fix rehearsal: 'Host: ::1' displayed as ':' -- two truncations deep from what the wire actually said; the split value still picks WHICH refusal, only the quotation changes)",
              '"strata-router: foreign Host %r refused (rebinding guard)" % raw_host' in _src27
              and '"strata-router: foreign Host %r refused (rebinding guard)" % host}' not in _src27,
              "raw=%r old=%r" % ('"strata-router: foreign Host %r refused (rebinding guard)" % raw_host' in _src27,
                                 '"strata-router: foreign Host %r refused (rebinding guard)" % host}' in _src27))
        check("S30/lanefree: DV-fix20 changed NO wiring -- the display line and six README sentences are the whole harvest, so the anchors the harvest must not have touched still stand at their DV-R19 counts (a wording round that moved an engine count lied about being a wording round)",
              _src27.count("duplicate content-length refused") == 1
              and _src27.count("missing Host refused") == 1
              and "_saw_1xx" in _src27
              and _src27.count("unparseable box framing") == 1,
              "dup=%d nohost=%d saw1xx=%r frame=%d"
              % (_src27.count("duplicate content-length refused"),
                 _src27.count("missing Host refused"), "_saw_1xx" in _src27,
                 _src27.count("unparseable box framing")))

        # ---- S31 (DV-R21): the harvest of convergence round 4 (round 19) --
        # again ALL WORDS, plus the doors' first PARSE tightening: a value
        # that NAMES a foreign host must never be READ into the loopback set.
        # A-F1 (the program's first WORDING REGRESSION): DV-fix20's own
        # KEYABLE sentence claimed only the body yields a key -- the header
        # channel keys all by itself (the live empty-body+header-pin trio
        # rode the full trio; the feature table below already said so).
        # A-F2: the GET sentence's two quantifiers -- the ops readouts answer
        # BEFORE the whitelist runs, and the /v1/ prefix is a road: a GET to
        # a POST-only path under it really reaches a box. A-F3+B-F1 (one
        # adopted position law): on the response leg the bad-name fate is
        # POSITIONAL -- junk before the framing declaration swallows it and
        # THIS router's framing gate raises the named 502 (stdlib never
        # raises on a bad name); declaration first survives with the junk
        # silently absent; an empty-name line loses only itself. B-F2: the
        # 403 quote is the raw value STRIPPED AND LOWERED (the wire's case
        # is not preserved; the DV-fix20 commit's "verbatim" is booked as
        # its own erratum). B-F3: the boot sermon said a 127.0.0.2 bind
        # "is NOT loopback" -- it IS, by address; it fires because it is
        # outside the guard's three names. NEW-1: Host: and Origin:
        # values shaped localhost:9999@evil.example were READ as
        # "localhost" by the port-split and the authority regex --
        # userinfo is illegal in a Host authority (RFC 7230 5.4), and a
        # door that must guess which half is the host now refuses, named,
        # fail-closed, at the ONE point before either comparison.
        print("S31) DV-R21: five truth sentences and the two userinfo doors -- the KEYABLE sentence grew its header door, the GET quantifiers told true, the response-leg sentence rewritten as the position law it really is (four shapes, four fates, the killer is our gate), the 403 quote's case-fold told, the boot sermon speaks the guard's view not the family -- plus both doors refusing userinfo NAMED before any comparison, with controls proving the bracketed IPv6 rows, the foreign 403 and the lane ride untouched")
        _sm31 = open(_SELF, encoding="utf-8").read()
        check("S31/keyable2: the KEYABLE sentence carries BOTH doors (A-F1: DV-fix20's own wording regression -- 'whose body could yield an affinity key' contradicted the commit's own feature table, and the live empty-body+header-pin trio rode affinity+placement all the way; interrogate every key-producing branch before adopting a discriminator, and now a LOCK does)",
              "KEYABLE has" in _rd and "TWO doors" in _rd
              and "KEYABLE with an empty body" in _rd,
              "doors=%r empty=%r" % ("TWO doors" in _rd,
                                     "KEYABLE with an empty body" in _rd))
        check("S31/getwl2: the GET whitelist's two quantifiers told true (A-F2: /healthz and /__router/stats answer locally BEFORE the whitelist runs -- they never die as 404; and the /v1/ prefix is a road -- GET /v1/messages really reaches a box, so 'a box's POST-only path included' was false for exactly the API's own path)",
              "the prefix is a road" in _rd
              and "BEFORE the whitelist runs" in _rd
              and "POST-only path included" not in _rd,
              "road=%r before=%r old=%r" % ("the prefix is a road" in _rd,
                                            "BEFORE the whitelist runs" in _rd,
                                            "POST-only path included" in _rd))
        check("S31/poslaw: the response-leg sentence rewritten as the position law (A-F3+B-F1: the fate depends on WHERE the bad name sits against the framing declaration; stdlib eats the line and its tail but NEVER raises -- the named 502 is this router's OWN framing gate raising on the swallowed-length shape; declaration-ahead survives with the junk silently absent; an empty-name line drops only itself)",
              "on the response leg it is POSITIONAL" in _rd
              and "Four shapes, four fates" in _rd
              and "stdlib never raises on a bad name" in _rd
              and "kills the box's whole answer at the stdlib parse" not in _rd,
              "pos=%r fates=%r stdlib=%r old=%r"
              % ("on the response leg it is POSITIONAL" in _rd,
                 "Four shapes, four fates" in _rd,
                 "stdlib never raises on a bad name" in _rd,
                 "kills the box's whole answer at the stdlib parse" in _rd))
        check("S31/casefold: the 403 quote told with its normalization (B-F2: 'the raw value' MEANS stripped+lowercased as the guard reads it -- EVIL.Example:9999 is quoted 'evil.example:9999'; the wire's case is not preserved, and 'verbatim' in the DV-fix20 message is the erratum this lock retires)",
              "stripped and lowercased" in _rd,
              "fold=%r" % ("stripped and lowercased" in _rd))
        check("S31/bootwarn: the firewall sermon speaks the GUARD'S VIEW, not the family (B-F3 live: 'is NOT loopback' lied about a 127.0.0.2 bind -- loopback by address, OUTSIDE the three admitted names, and THAT is the only honest reason it fires)",
              "is NOT one of the three names the rebinding guard admits" in _src27
              and "is NOT loopback:" not in _src27,
              "new=%r old=%r"
              % ("is NOT one of the three names the rebinding guard admits" in _src27,
                 "is NOT loopback:" in _src27))
        check("S31/bootwarn-doc: the README's warning sentence tells the same truth (the same family over-claim sat in the prose beside the sermon -- 127.0.0.2 named as loopback-that-fires)",
              "`127.0.0.2` is loopback by address yet fires it" in _rd,
              "doc=%r" % ("`127.0.0.2` is loopback by address yet fires it" in _rd))
        check("S31/uidoor-src: both doors refuse userinfo NAMED, exactly once each, upstream of every comparison (NEW-1: the port-split read 'localhost' out of 'localhost:9999@evil.example' and the Origin authority regex read 'localhost' out of the same shape -- RFC 7230 5.4 carries no userinfo in a Host authority; a door that must guess refuses)",
              _src27.count("userinfo in Host refused") == 1
              and _src27.count("userinfo in Origin/Referer refused") == 1,
              "host=%d origin=%d"
              % (_src27.count("userinfo in Host refused"),
                 _src27.count("userinfo in Origin/Referer refused")))
        _nin31 = ("ni" + "ne honesty locks")
        _eig31 = ("eigh" + "t honesty locks")
        check("S31/banner8: S30's banner counts its OWN rows (A-F4: it printed NINE while check() ran eight -- a number remembered is a number that rots, and this time the rot sat in the banner the harvest itself wrote; the words are composed dynamically so this lock cannot become the quine it bans)",
              _nin31 not in _sm31 and _eig31 in _sm31,
              "nine=%r eight=%r" % (_nin31 in _sm31, _eig31 in _sm31))
        _cnt31 = 0
        _word31 = None
        for _n31 in ast.walk(ast.parse(_sm31)):
            if (isinstance(_n31, ast.Call) and isinstance(_n31.func, ast.Name)
                    and _n31.func.id == "check" and _n31.args
                    and isinstance(_n31.args[0], ast.Constant)
                    and isinstance(_n31.args[0].value, str)
                    and _n31.args[0].value.startswith("S3" + "0/")):
                _cnt31 += 1
            if (isinstance(_n31, ast.Call) and isinstance(_n31.func, ast.Name)
                    and _n31.func.id == "print" and _n31.args
                    and isinstance(_n31.args[0], ast.Constant)
                    and isinstance(_n31.args[0].value, str)
                    and ("honesty" + " locks") in _n31.args[0].value):
                _word31 = _n31.args[0].value.split(" honesty locks")[0].split()[-1]
        _W31 = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
                "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10}
        check("S31/bannerself: the banner's number-word IS the AST count of S30's rows -- the census lesson come home (DV-R16 NEW-1 and DV-R17's census were numbers elsewhere lying about themselves; this one is COMPUTED, so a row added without the banner, or a banner without the row, dies as a named mismatch)",
              _word31 in _W31 and _W31[_word31] == _cnt31,
              "word=%r count=%d" % (_word31, _cnt31))
        # -- live: the userinfo doors fire, and NOTHING ELSE moved. The
        # bracketed IPv6 rows and the foreign 403 are the controls (DV-R16's
        # Q1/Q2 bracket fix must NOT be collateral); the clean turn after
        # three refusals is the lane alive.
        _S31_BOX, _S31_RTR = 9170, 9171
        _free25(_S31_BOX)
        _free25(_S31_RTR)

        def _svc31(c31):                    # the honest house box: drains
            try:                            # the body, answers whole, closes
                c31.settimeout(8)
                buf31 = b""
                while b"\r\n\r\n" not in buf31:
                    g31 = c31.recv(4096)
                    if not g31:
                        return
                    buf31 += g31
                head31, _, rest31 = buf31.partition(b"\r\n\r\n")
                cl31 = 0
                for ln31 in head31.split(b"\r\n")[1:]:
                    if ln31.lower().startswith(b"content-length:"):
                        cl31 = int(ln31.split(b":", 1)[1])
                have31 = len(rest31)
                while have31 < cl31:
                    g31 = c31.recv(65536)
                    if not g31:
                        break
                    have31 += len(g31)
                c31.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n"
                            b"content-length: 8\r\nconnection: close\r\n\r\n{\"ok\":1}")
            except OSError:
                pass
            finally:
                try:
                    c31.close()
                except OSError:
                    pass

        def _box31(sock31):
            while True:
                try:
                    c31, _ = sock31.accept()
                except OSError:
                    return
                threading.Thread(target=_svc31, args=(c31,), daemon=True).start()

        def _probe31(data31):
            s31 = socket.create_connection(("127.0.0.1", _S31_RTR), timeout=8)
            s31.sendall(data31)
            t031 = time.monotonic()
            got31 = b""
            tf31 = None
            s31.settimeout(3.0)             # TTFB is the bound (the S27 lesson)
            try:
                while True:
                    g31 = s31.recv(65536)
                    if not g31:
                        break
                    if tf31 is None:
                        tf31 = time.monotonic() - t031
                    got31 += g31
            except OSError:
                pass
            s31.close()
            return got31, (tf31 if tf31 is not None else time.monotonic() - t031)

        _ls31 = _listen25(_S31_BOX)
        threading.Thread(target=_box31, args=(_ls31,), daemon=True).start()
        _p31 = _boot25("smoke-userinfo.json", _S31_RTR, _S31_BOX,
                       {"status_interval": 300})
        try:
            def _row31(label31, law31, req31, want31, thi=3.0):
                _d31, _t31 = _probe31(req31)
                check(label31 + ": " + law31,
                      want31(_d31) and _t31 < thi,
                      "first=%r ttfb=%.2fs body=%r"
                      % (_d31.split(b"\r\n", 1)[0][:40], _t31, _d31[-200:]))

            _row31(
                "S31/hostui",
                "Host: localhost:9999@evil.example dies NAMED 400 (NEW-1 live: the port-split read 'localhost' out of that value and the request rode to the box -- a value that NAMES a foreign host must never be READ into the loopback set, and userinfo has no legal place in a Host authority, so the door stops guessing)",
                b"POST /v1/messages HTTP/1.1\r\nhost: localhost:9999@evil.example\r\n"
                b"content-length: 5\r\n\r\nzzzzz",
                lambda d: d.startswith(b"HTTP/1.1 400") and b"userinfo in Host refused" in d)
            _row31(
                "S31/originui",
                "Origin: http://localhost:9999@evil.example dies NAMED 403 (the authority is what the door reads, and an authority wearing userinfo is unreadable by policy -- a browser never sends it per spec, and the missing-Host doctrine speaks for a host the guard cannot see)",
                b"POST /v1/messages HTTP/1.1\r\nhost: 127.0.0.1\r\n"
                b"origin: http://localhost:9999@evil.example\r\n"
                b"content-length: 5\r\n\r\nzzzzz",
                lambda d: d.startswith(b"HTTP/1.1 403") and b"userinfo in Origin/Referer refused" in d)
            _row31(
                "S31/ctrl-shapes",
                "the controls ride untouched: Host: [::1] still reaches its box AND Origin: http://[::1]:PORT still passes -- DV-R16's bracketed-IPv6 law is not collateral of a door tightening",
                b"POST /v1/messages HTTP/1.1\r\nhost: [::1]\r\n"
                b"origin: http://[::1]:%d\r\ncontent-length: 5\r\n\r\nzzzzz" % _S31_RTR,
                lambda d: d.startswith(b"HTTP/1.1 200") and b'{"ok":1}' in d)
            _row31(
                "S31/ctrl-foreign",
                "Host: evil.example is still the named rebinding 403 it always was -- the new door did not swallow the old sentence",
                b"POST /v1/messages HTTP/1.1\r\nhost: evil.example\r\n"
                b"content-length: 5\r\n\r\nzzzzz",
                lambda d: d.startswith(b"HTTP/1.1 403") and b"rebinding guard" in d)
            _row31(
                "S31/lane",
                "and the lane lives: after two named userinfo deaths, one named rebinding refusal and one clean control that answered 200, the next clean turn answers whole (DV-R20 P4-A: the old label claimed two guard refusals where the row sequence holds one -- the 200 control is not a refusal, and a label that pads the count poisons the lane sentence it stands to certify)",
                b"POST /v1/messages HTTP/1.1\r\nhost: 127.0.0.1\r\n"
                b"content-length: 5\r\n\r\nzzzzz",
                lambda d: d.startswith(b"HTTP/1.1 200") and b'{"ok":1}' in d)
        finally:
            _term(_p31)
            _retire25(_ls31)

        # ---- S32: DV-fix22 -- the wording harvest's own locks. Zero wiring
        # this round, so every row is static: the two README locks read _rd
        # (RAW -- the wrap trap is doctrine by now, so every phrase here is
        # single-line-contiguous BY CONSTRUCTION), the docstring lock reads
        # the engine source. The numbers inside quote the round-20 council
        # logs (r20f1/r20x1), never memory.
        print("S32) DV-fix22 rows on DV-R20 findings -- three honesty rows, zero wiring, re-taught by DV-fix23 where its own labels over-reached: the position paragraph carries its keep-alive condition and tells its leg-split exactly once, and _close_drain's docstring now prices a closing door by mechanism (what reaches the drain with nothing pending pays one quiet window; what WAITS FOR BYTES pays the FULL 2.0 s deadline -- THE PRICE OF A CLOSING DOOR)")
        check("S32/fate: the position paragraph carries its own condition (DV-R20 L1a OBS-1, council live: the same junk-before-declaration shape SURVIVES as read-until-close when the box's answer is close-delivered -- 200 with the body, while the keep-alive twin died the named 502; the fate sentence told 'dies' for both and that was the DV-fix21 wording over-claim this row retires)",
              "survives the same junk as read-until-close" in _rd
              and "behind it), and the named" not in _rd
              and "Four shapes, four fates" in _rd,
              "surv=%r old=%r fates=%r" % ("survives the same junk as read-until-close" in _rd,
                                           "behind it), and the named" in _rd,
                                           "Four shapes, four fates" in _rd))
        # The COUNT is normalized (" ".join(split())) on purpose: the
        # survivor's own copy wraps "rides\nthrough" across a README line, so
        # a raw count would grade the wrapped survivor ZERO and the deleted
        # fragment ONE -- the lock inverts unless read the way the phrase
        # actually lives (DV-fix21's _rd27 lesson, applied to a COUNT).
        _nrd32 = " ".join(_rd.split())
        check("S32/dedup: the position paragraph tells its leg-split EXACTLY ONCE (DV-R20 L1a P4-C: DV-fix21's rewrite left the superseded clause standing two sentences down -- a rewrite that doesn't delete its predecessor re-grows the finding it fixes; count, never remember)",
              _nrd32.count("rides through on neither leg") == 1
              and "DV-R20 wrote the leg split" in _rd,
              "count=%d survivor=%r" % (_nrd32.count("rides through on neither leg"),
                                        "DV-R20 wrote the leg split" in _rd))
        check("S32/docscope: _close_drain's door priced by mechanism at last (DV-R20 L1b F-1 taught the window's scope; DV-R21 NEW-1/F-A1 caught THAT rewrite over-claiming its own absolutes -- the parse-shape named 400s, the over-capacity 413 inside relay-path _read_body, and chunked under a keep-alive declaration all pay the FULL deadline, TE forcing close; DV-fix23's v3 title is THE PRICE OF A CLOSING DOOR, every number council-reproduced 16/16; the fix21-era absolute stays retired)",
              "THE PRICE OF A CLOSING DOOR" in _src27
              and "ONLY on closing paths (refusal doors)" not in _src27,
              "v3=%r old=%r" % ("THE PRICE OF A CLOSING DOOR" in _src27,
                                 "ONLY on closing paths (refusal doors)" in _src27))

        # ---- S33: DV-fix23 -- the round-21 wording harvest's own locks.
        # Zero wiring again: the alias lock reads both prose surfaces, the
        # scope lock reads the engine source NORMALIZED (" ".join(split()))
        # because the v2 absolutes sat across source line-wraps and a raw
        # substring hunt would miss what a reader reads (DV-fix21's wrap
        # trap, third generation -- a lock locks a STRING, so the string is
        # read the way it lives). Labels quote the tree, never memory.
        print("S33) DV-fix23: two honesty rows, zero wiring -- the verb doors finally named (PUT/PATCH/DELETE ride the POST door as code aliases, key injection included), and _close_drain's window sentence re-taught as the price-by-mechanism law its own scope was caught denying")
        check("S33/aliases: the Usage table and the README BOTH say PUT/PATCH/DELETE are code aliases of POST (DV-R21 L1b F-B1, council live: DELETE reached a box with authorization+x-api-key riding along, PUT at a POST-only door died named 405 -- the author knew the aliases existed, the claim-surface said nothing, and ops must not infer a DELETE can never reach a box)",
              "code aliases of POST" in _rd and "code aliases of POST" in _src27,
              "readme=%r usage=%r" % ("code aliases of POST" in _rd,
                                      "code aliases of POST" in _src27))
        _nsrc33 = " ".join(_src27.split())
        check("S33/scope: the closing-door sentence priced by DRAIN PRIMITIVE, not the close/KA axis (DV-R21 NEW-1/F-A1, council 16/16: the parse-shape named 400s pay the full deadline, the over-capacity 413 sits INSIDE relay-path _read_body so a giant-declared-CL relay POST pays it too, and chunked under a keep-alive declaration pays it because TE forces close; presence of the v3 title AND absence of both retired absolutes are graded -- a fix that re-anchors the docstring while its own labels keep telling the old lie re-grows the finding)",
              "THE PRICE OF A CLOSING DOOR" in _nsrc33
              and "never enters _drain_body" not in _nsrc33
              and "EVERY door that closes pays ONE window" not in _nsrc33,
              "v3=%r old1=%r old2=%r"
              % ("THE PRICE OF A CLOSING DOOR" in _nsrc33,
                 "never enters _drain_body" in _nsrc33,
                 "EVERY door that closes pays ONE window" in _nsrc33))

        # ---- S34: DV-fix27 -- the gh-70765-era stdlib (v3.13.10+ and
        # v3.14.1+ -- one backport cycle cut 2025-12-02; v3.14.0 is the lone
        # stable ON THE 3.14 LINE that missed it -- the whole 3.13.0..3.13.9
        # line missed it too; the 3.8-3.12 lines never got it) answers a
        # two-word GET with a PLAIN
        # dict and never reads the header block; run #18's three red checks
        # were one mechanism: this file's ONE Message-only call (get_all at
        # the duplicate-CL door) hit that dict, the handler died mid-parse,
        # and callers read ZERO bytes. The fix re-reads the skipped block at
        # the ONE parse choke, inside the tee window, bounded by the house
        # quiet window, fail-closed. Era-blind by construction: the base call
        # either read the block (stdlib Message: gate false, provably zero
        # change) or skipped it (dict: the re-read below). Locks here are the
        # era table's rows -- including the gh-70765 probe shape itself, which
        # had NO lock until the era table showed it crashing.
        print("S34) DV-fix27: the two-word GET stops being stdlib-bound and is law-bound again -- the skipped header block re-reads at the ONE parse choke (bounded, fail-closed, tee-internal), the dict never lives past the parse, and the crash CLASS is banned by a stderr witness (DV-R26; the era is CI's interpreter, not the CI)")
        _S34_RTR, _S34_BOX = 9127, 9  # 9 = discard port: never bound, refused instantly
        with open("s34_cfg.json", "w") as _f34c:
            json.dump({"listen": "127.0.0.1", "port": _S34_RTR,
                       "backends": [{"id": "s34box", "url": "http://127.0.0.1:%d" % _S34_BOX}]},
                      _f34c)
        _err34 = "s34_err.txt"
        with open(_err34, "wb") as _ef34:
            _p34r = subprocess.Popen(
                [sys.executable, ROUTER, "--config", "s34_cfg.json", "--log-level", "WARNING"],
                stdout=_ef34, stderr=_ef34)
            try:
                _up34 = False
                _t34u = time.monotonic()
                while time.monotonic() - _t34u < 15:
                    try:
                        socket.create_connection(("127.0.0.1", _S34_RTR), timeout=1).close()
                        _up34 = True
                        break
                    except OSError:
                        time.sleep(0.2)

                def _raw34(payload, fin=False, to=8.0):
                    if not _up34:
                        return b"", 99.0
                    _t34w = time.monotonic()
                    _b = b""
                    try:
                        _s34 = socket.create_connection(("127.0.0.1", _S34_RTR), timeout=to)
                        _s34.sendall(payload)
                        if fin:
                            _s34.shutdown(socket.SHUT_WR)
                        _s34.settimeout(to)
                        try:
                            while True:
                                _g34 = _s34.recv(65536)
                                if not _g34:
                                    break
                                _b += _g34
                        except OSError:
                            pass
                        _s34.close()
                    except OSError:
                        pass
                    return _b, time.monotonic() - _t34w

                _L34 = b"GET /v1/models\r\n"
                _H34 = b"Host: 127.0.0.1:%d\r\n" % _S34_RTR
                _d34a, _t34a = _raw34(_L34 + _H34 + b"\r\n")
                check("S34/A: a two-word GET + Host is READ as its Host on every stdlib -- the dead box answers it a framed 502 exactly like the explicit-0.9 control (the rebinding guard LET IT THROUGH: a Host the guard can see is a Host some stdlib must hand over; on the skip-era dict it was invisible AND the handler crashed, and the caller read b'' -- run #18's S21/S23 shape, era table row 1)",
                      _d34a.startswith(b"HTTP/1.1 502") and b"rebinding" not in _d34a,
                      "t=%.2fs first=%r" % (_t34a, _d34a.split(b"\r\n", 1)[0][:44]))
                _d34b, _t34b = _raw34(_L34 + b"\r\n")
                check("S34/B: the two-word GET with no Host still dies at the NAMED framed 403 -- fail-closed keeps its SENTENCE whatever the stdlib skipped (the dict crash made the absence answerless; run #18's S22 shape, era table row 2)",
                      _d34b.startswith(b"HTTP/1.1 403") and b"missing Host" in _d34b
                      and b"rebinding guard" in _d34b,
                      repr(_d34b.split(b"\r\n", 1)[0][:44]))
                _d34d, _t34d = _raw34(_L34, fin=True)
                check("S34/D: the gh-70765 probe ITSELF -- two-word GET + FIN, no header block at all -- arrives FRAMED and BOUNDED (t<1.5s): pre-70765 it got the 403 instantly (EOF ends the stdlib's read), the skip-era dict crashed it (zero bytes, the WIDEST exposure of the round -- every pure 0.9 probe died), and the re-read pays NOTHING on EOF (parse_headers ends at FIN; the ONE quiet window is only for the silent case this shape does not have). The shape had NO lock until the era table made its crash visible",
                      _d34d.startswith(b"HTTP/1.1 403") and b"missing Host" in _d34d
                      and _t34d < 1.5,
                      "t=%.2fs first=%r" % (_t34d, _d34d.split(b"\r\n", 1)[0][:44]))
                _d34c, _t34c = _raw34(b"GET /v1/models HTTP/0.9\r\n" + _H34 + b"\r\n")
                check("S34/C control: the explicit-0.9 THREE-word line -- same version, no skip (the stdlib parses when a version token exists) -- answered this framed 502 on BOTH eras (probe-measured era table row 3, and the pre-fix suite already ran it green on 3.13.17): the fix's gate rides the dict marker, NOT the version string, and this control's fate proves the gate reads what the stdlib actually did",
                      _d34c.startswith(b"HTTP/1.1 502") and b"rebinding" not in _d34c,
                      "t=%.2fs first=%r" % (_t34c, _d34c.split(b"\r\n", 1)[0][:44]))
            finally:
                _p34r.terminate()
                try:
                    _p34r.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    _p34r.kill()
                    _p34r.wait()
        with open(_err34, "rb") as _ef34:
            _err34s = _ef34.read().decode("latin-1")
        check("S34/witness: the 0.9 family drove this router with ZERO tracebacks in its stderr (DV-R26: the crash was INVISIBLE on the wire -- the caller read b'' and only the log knew; the DV-fix25 stderr-witness doctrine, and the ban is the CLASS 'Traceback', not the one string, because any handler death on these shapes is the same family; the pre-fix stderr witness r26/probe_31317.txt holds this exact crash -- the dict's AttributeError inside socketserver's dash box)",
              "Traceback" not in _err34s,
              repr(_err34s[:60]) + ("...|TB|" if "Traceback" in _err34s else ""))

        class _Sock34:
            def __init__(self):
                self.timeouts = []
            def gettimeout(self):
                return None
            def settimeout(self, t):
                self.timeouts.append(t)

        def _unit34(rest):
            h = R.Handler.__new__(R.Handler)
            h.raw_requestline = b"GET /v1/models\r\n"
            h.rfile = io.BytesIO(rest)
            h.wfile = io.BytesIO()
            h.connection = _Sock34()
            h.request = ("127.0.0.1", 1)
            h.client_address = ("127.0.0.1", 1)
            ok = h.parse_request()
            return h, ok

        _h34, _ok34 = _unit34(_H34 + b"\r\n")
        check("S34/U1: at the choke itself the dict NEVER lives past the parse -- the +Host two-word GET lands an HTTPMessage whose Host is VISIBLE, and the tee captured the block as A2 evidence (raw_hdr_lines == [Host line, terminator]) on BOTH stdlib paths: whether the base call read it or this file re-read it, the malformed-header door and the duplicate-CL door downstream see the same Message -- the era-blind unit, no sockets",
              _ok34 and isinstance(_h34.headers, http.client.HTTPMessage)
              and _h34.headers.get("Host") == "127.0.0.1:%d" % _S34_RTR
              and getattr(_h34, "_raw_hdr_lines", None) == [b"Host: 127.0.0.1:%d" % _S34_RTR, b""],
              "ok=%s headers=%r raw=%r" % (_ok34, type(_h34.headers).__name__,
                                           getattr(_h34, "_raw_hdr_lines", None)))
        _h34e, _ok34e = _unit34(b"")
        check("S34/U2: the EOF shape (two-word GET + FIN, unit side) lands an EMPTY Message with Host None -- parse_headers ends at EOF with no exception and no window on every era, so the guard downstream turns None into the named 403 that wire check S34/D heard; and the dict is STILL dead on arrival here (isinstance Message asserted)",
              _ok34e and isinstance(_h34e.headers, http.client.HTTPMessage)
              and _h34e.headers.get("Host") is None,
              "ok=%s headers=%r host=%r" % (_ok34e, type(_h34e.headers).__name__,
                                            _h34e.headers.get("Host")))

        # ---- S35: DV-R27 -- one-key repo update (v1.1.0). The owner
        # promise: a friend double-clicks in their clone and gets the
        # public line with their local settings EXACTLY as left. That is
        # git law (a fast-forward never touches untracked files, and every
        # local setting of this product is untracked BY DESIGN) PLUS the
        # tool's law: every state it did not predict aborts with NOTHING
        # WAS CHANGED. These locks run the REAL root update.py inside
        # throwaway upstream+clone pairs over FILE-PATH remotes -- zero
        # network, zero ports, and this repo itself is never operated on
        # (the fixtures only READ the tool's bytes to copy them). The tool
        # is COPIED into each clone so its script-dir anchor law is what
        # runs, not a flag escape hatch. Exit codes are law: 0 updated /
        # up to date, 1 refused, 2 environment.
        print("S35) DV-R27: one-key update -- the safe pull graded end to end: fast-forward only, every predicted refusal prints NOTHING WAS CHANGED (an unpredicted mid-way stop prints git's own words instead), local settings proven byte-untouched on the very run that updated, and the double-click wrappers graded by the root-entry doctrine (fakes do not count)")
        _ROOT35 = os.path.abspath(os.path.join(HERE, os.pardir))
        _TOOL35 = os.path.join(_ROOT35, "update.py")
        _LA35 = ("S35/A: a clean repo one-key update fast-forwards -- rc 0, the run itself says v 1.0.0 -> v 1.0.1 (VERSION read from git's object store, not a working-file guess), the stub on disk reads 1.0.1, and the upstream's brand-new file landed -- the whole double-click promise in one line (fixtures run the REAL root tool by copy, file-path remotes only: zero network, zero ports, zero git operations on this repo)")
        _LB35 = ("S35/B: THE owner promise, byte-exact -- router.json, the keyring, monitor.json and the log that sat in the clone BEFORE the update are byte-identical AFTER it: local settings are untracked by design and a fast-forward never touches untracked files, so the tool's sentence about it is git law, and this lock proves it on bytes in the same run as S35/A, not in prose")
        _LC35 = ("S35/C: edited TRACKED files refuse the update -- rc 1, the refusal NAMES the dirty paths (a count without names certifies nothing), HEAD never moved, and the user's edit bytes are still there untouched: the tool never stashes, never creates a merge, never overwrites work, and points at git add/restore as the user's own call")
        _LD35 = ("S35/D: a divergence refuses too -- local commit AND a newer upstream commit: rc 1, the run names the divergence, HEAD stays on the local commit, the stub on disk never half-merged: merging diverged history is a decision, and decisions belong to the human who made the local commit")
        _LE35 = ("S35/E: already-current answers rc 0 and says 'up to date' without moving HEAD a byte -- the one-click must be safe to double-click twice, and a no-op that lies (or errors) teaches the user to fear the button")
        _LF35 = ("S35/F: an unreachable origin (the far-end folder gone post-clone) is environment, not refusal: rc 2, 'could not reach origin' by name, git's own tail surfaced, HEAD unmoved -- offline is a fact of the day, never a repo defect, and nothing was fetched to half-land")
        _LG35 = ("S35/G: a detached HEAD refuses -- rc 1, 'detached' named, nothing moved: you are browsing history, and an update that switches branches under a detached HEAD loses your seat")
        _LW35 = ("S35/W: the double-click wrappers themselves are graded, read-only on the real repo root -- update.py exists, pure-ASCII, ast-parses; !-update.bat is ASCII+CRLF with an EXECUTABLE line running an interpreter on update.py (rem/echo/@-fakes do not count, the check_root_entry doctrine); update.sh references update.py with LF endings -- the !-start.bat house law applied to the new entry (R1-A/F4: cp950 does not forgive)")

        def _g35(cwd, *args, timeout=60):
            # every fixture git verb carries its own identity: commits in
            # a throwaway repo must never borrow the machine's user config
            return subprocess.run(
                ["git", "-c", "user.name=strata-smoke", "-c",
                 "user.email=smoke@localhost.invalid", "-C", cwd]
                + list(args),
                capture_output=True, text=True, timeout=timeout,
                encoding="utf-8", errors="replace")

        def _mk35(tag):
            # upstream + clone pair over a file-path remote. The fixture
            # .gitignore ships the same DESIGN the real repo ships: local
            # settings are untracked; the stub router.py carries a VERSION
            # line the tool can report.
            base = tempfile.mkdtemp(prefix="strata-up35-" + tag + "-")
            up = os.path.join(base, "up")
            us = os.path.join(base, "us")
            os.makedirs(os.path.join(up, "router"))
            with open(os.path.join(up, ".gitignore"), "w", encoding="utf-8") as _f35g:
                _f35g.write("router.json\n*.keys.json\n*.log\nmonitor.json\n")
            with open(os.path.join(up, "router", "router.py"), "w", encoding="utf-8") as _f35r:
                _f35r.write('VERSION = "1.0.0"\n')
            _g35(up, "init", "-q", "-b", "main")
            _g35(up, "add", "-A")
            _g35(up, "commit", "-q", "-m", "stub v1.0.0")
            _g35(base, "clone", "-q", up, us, timeout=120)
            shutil.copy(_TOOL35, os.path.join(us, "update.py"))
            return base, up, us

        def _up_move35(up):
            # upstream releases v1.0.1: a version bump AND a brand-new file
            # -- a fast-forward must land new files, not just edits
            with open(os.path.join(up, "router", "router.py"), "w", encoding="utf-8") as _f35r:
                _f35r.write('VERSION = "1.0.1"\n')
            with open(os.path.join(up, "router", "NEW35.md"), "w", encoding="utf-8") as _f35n:
                _f35n.write("landed by fast-forward\n")
            _g35(up, "add", "-A")
            _g35(up, "commit", "-q", "-m", "stub v1.0.1")

        def _run35(us, timeout=150):
            # the tool under test, on the suite's own interpreter (the era
            # pair runs it too: 3.13.17 skip-era and 3.12.10 pre-era, and
            # CI's 3.8 floor)
            return subprocess.run(
                [sys.executable, "-I", "-X", "utf8", "update.py"],
                cwd=us, capture_output=True, text=True, timeout=timeout,
                encoding="utf-8", errors="replace")

        def _sha35(us):
            return _g35(us, "rev-parse", "HEAD").stdout.strip()

        def _stub35(us):
            with open(os.path.join(us, "router", "router.py"), encoding="utf-8") as _f35s:
                return _f35s.read()

        def _rm35(path):
            # git's pack objects are BORN read-only -- a plain rmtree dies
            # on Windows with Access Denied (the rehearsal caught this
            # before any burn, 2026-11-28: a fixture that cannot clean up
            # is a fixture that lies on the next run). Version-neutral
            # unprotect: 3.8 knows only onerror, 3.12+ onexc -- so no
            # callback at all, just chmod the ground before removing it.
            for _rw35, _d35, _f35 in os.walk(path):
                for _n35 in _d35 + _f35:
                    try:
                        os.chmod(os.path.join(_rw35, _n35), 0o777)
                    except OSError:
                        pass
            shutil.rmtree(path, ignore_errors=True)

        # -- A + B: one fixture, the update AND the preserved-bytes proof
        _b35ab = ""
        try:
            _b35ab, _u35ab, _us35ab = _mk35("ab")
            _sent35 = {"router/router.json": b'{"keep": "A1-lan"}',
                       "router/router.keys.json": b'{"keys": ["A2-ring"]}',
                       "monitor/monitor.json": b'{"keep": "A3-panel"}',
                       "router/router.log": b"A4-log-tail"}
            for _rel35, _raw35 in _sent35.items():
                _p35 = os.path.join(_us35ab, *_rel35.split("/"))
                os.makedirs(os.path.dirname(_p35), exist_ok=True)
                with open(_p35, "wb") as _f35k:
                    _f35k.write(_raw35)
            _sha_pre35 = _sha35(_us35ab)
            _up_move35(_u35ab)
            _r35a = _run35(_us35ab)
            check(_LA35,
                  _r35a.returncode == 0
                  and "v 1.0.0 -> v 1.0.1" in _r35a.stdout
                  and 'VERSION = "1.0.1"' in _stub35(_us35ab)
                  and os.path.isfile(os.path.join(_us35ab, "router", "NEW35.md")),
                  "rc=%d out=%r err=%r" % (_r35a.returncode, _r35a.stdout[-300:],
                                           _r35a.stderr[-200:]))
            _bad35b = ""
            for _rel35, _raw35 in _sent35.items():
                _p35 = os.path.join(_us35ab, *_rel35.split("/"))
                try:
                    with open(_p35, "rb") as _f35k:
                        if _f35k.read() != _raw35:
                            _bad35b = "%s bytes changed" % _rel35
                            break
                except OSError as _e35k:
                    _bad35b = "%s unreadable: %s" % (_rel35, _e35k)
                    break
            check(_LB35, _bad35b == "" and _sha35(_us35ab) != _sha_pre35,
                  _bad35b or "sentinels intact, HEAD moved as A says")
        except Exception as _e35ab:
            check(_LA35, False, "fixture died: %r" % (_e35ab,))
            check(_LB35, False, "shared fixture died: %r" % (_e35ab,))
        finally:
            if _b35ab:
                _rm35(_b35ab)

        # -- C: dirty tracked file
        _b35c = ""
        try:
            _b35c, _u35c, _us35c = _mk35("c")
            _up_move35(_u35c)          # a pull WOULD be possible: the
            with open(os.path.join(_us35c, "router", "router.py"), "a",   # refusal is about the dirt
                      encoding="utf-8") as _f35c:
                _f35c.write("# my work, keep it\n")
            _sha35c = _sha35(_us35c)
            _r35c = _run35(_us35c)
            check(_LC35,
                  _r35c.returncode == 1
                  and "router/router.py" in _r35c.stdout
                  and "NOTHING WAS CHANGED" in _r35c.stdout
                  and _sha35(_us35c) == _sha35c
                  and "# my work, keep it" in _stub35(_us35c),
                  "rc=%d out=%r" % (_r35c.returncode, _r35c.stdout[-300:]))
        except Exception as _e35c:
            check(_LC35, False, "fixture died: %r" % (_e35c,))
        finally:
            if _b35c:
                _rm35(_b35c)

        # -- D: diverged history
        _b35d = ""
        try:
            _b35d, _u35d, _us35d = _mk35("d")
            _up_move35(_u35d)
            with open(os.path.join(_us35d, "local35.txt"), "w", encoding="utf-8") as _f35d:
                _f35d.write("my commit\n")
            _g35(_us35d, "add", "-A")
            _g35(_us35d, "commit", "-q", "-m", "my local commit")
            _sha35d = _sha35(_us35d)
            _r35d = _run35(_us35d)
            check(_LD35,
                  _r35d.returncode == 1
                  and "diverg" in _r35d.stdout.lower()
                  and "NOTHING WAS CHANGED" in _r35d.stdout
                  and _sha35(_us35d) == _sha35d
                  and 'VERSION = "1.0.0"' in _stub35(_us35d),
                  "rc=%d out=%r" % (_r35d.returncode, _r35d.stdout[-300:]))
        except Exception as _e35d:
            check(_LD35, False, "fixture died: %r" % (_e35d,))
        finally:
            if _b35d:
                _rm35(_b35d)

        # -- E: already up to date (double-click twice, it lies neither time)
        _b35e = ""
        try:
            _b35e, _u35e, _us35e = _mk35("e")
            _sha35e = _sha35(_us35e)
            _r35e = _run35(_us35e)
            check(_LE35,
                  _r35e.returncode == 0 and "up to date" in _r35e.stdout
                  and _sha35(_us35e) == _sha35e,
                  "rc=%d out=%r" % (_r35e.returncode, _r35e.stdout[-300:]))
        except Exception as _e35e:
            check(_LE35, False, "fixture died: %r" % (_e35e,))
        finally:
            if _b35e:
                _rm35(_b35e)

        # -- F: origin unreachable (environment, rc 2 by law)
        _b35f = ""
        try:
            _b35f, _u35f, _us35f = _mk35("f")
            _rm35(_u35f)
            if os.path.isdir(_u35f):
                raise RuntimeError("far end refused to disappear -- the "
                                   "unreachable shape was not actually built")
            _sha35f = _sha35(_us35f)
            _r35f = _run35(_us35f)
            check(_LF35,
                  _r35f.returncode == 2
                  and "could not reach origin" in _r35f.stdout
                  and "NOTHING WAS CHANGED" in _r35f.stdout
                  and _sha35(_us35f) == _sha35f,
                  "rc=%d out=%r" % (_r35f.returncode, _r35f.stdout[-300:]))
        except Exception as _e35f:
            check(_LF35, False, "fixture died: %r" % (_e35f,))
        finally:
            if _b35f:
                _rm35(_b35f)

        # -- G: detached HEAD
        _b35g = ""
        try:
            _b35g, _u35g, _us35g = _mk35("g")
            _up_move35(_u35g)
            _g35(_us35g, "checkout", "-q", "--detach")
            _sha35g = _sha35(_us35g)
            _r35g = _run35(_us35g)
            check(_LG35,
                  _r35g.returncode == 1
                  and "detached" in _r35g.stdout
                  and "NOTHING WAS CHANGED" in _r35g.stdout
                  and _sha35(_us35g) == _sha35g,
                  "rc=%d out=%r" % (_r35g.returncode, _r35g.stdout[-300:]))
        except Exception as _e35g:
            check(_LG35, False, "fixture died: %r" % (_e35g,))
        finally:
            if _b35g:
                _rm35(_b35g)

        # -- W: the real repo root, read-only: the wrappers that carry the
        # double-click are code that prints verdicts, and cmd parses them
        try:
            _raw35u = open(_TOOL35, "rb").read()
            _ok35py = True
            try:
                ast.parse(_raw35u.decode("ascii"))
            except Exception:
                _ok35py = False
            _raw35b = open(os.path.join(_ROOT35, "!-update.bat"), "rb").read()
            _raw35s = open(os.path.join(_ROOT35, "update.sh"), "rb").read()
            _int35 = re.compile(r"(?:^|[\s(<])(?:python(?:\.exe)?|py)(?:[\s)>]|$)")
            _exe35 = []
            for _ln35 in _raw35b.decode("ascii", "replace").splitlines():
                _s35 = _ln35.strip()
                if _s35.startswith("@"):
                    _s35 = _s35[1:].strip()   # '@' mutes echo; the rest really runs
                _low35 = _s35.lower()
                if (not _s35 or _low35.startswith("::")
                        or _low35.startswith("rem ") or _low35.startswith("echo")):
                    continue
                _exe35.append(_low35)
            check(_LW35,
                  all(_b35 <= 127 for _b35 in _raw35u) and _ok35py
                  and all(_b35 <= 127 for _b35 in _raw35b)
                  and b"\r\n" in _raw35b
                  and b"\n" not in _raw35b.replace(b"\r\n", b"")
                  and any("update.py" in _s35x and _int35.search(_s35x) for _s35x in _exe35)
                  and b"update.py" in _raw35s and b"\r" not in _raw35s,
                  "py_ascii=%s parses=%s bat_ascii=%s bat_crlf=%s bat_exec=%s sh=%s" % (
                      all(_b35 <= 127 for _b35 in _raw35u), _ok35py,
                      all(_b35 <= 127 for _b35 in _raw35b),
                      b"\r\n" in _raw35b and b"\n" not in _raw35b.replace(b"\r\n", b""),
                      any("update.py" in _s35x and _int35.search(_s35x) for _s35x in _exe35),
                      b"update.py" in _raw35s and b"\r" not in _raw35s))
        except Exception as _e35w:
            check(_LW35, False, "root surface unreadable: %r" % (_e35w,))

        # -- U1: the timeout shield, in-process (L1b-P2-1/OBS-5 +
        # C-R1 + C-R2). The wedge was the one friend-reachable state
        # that broke the tool's printed exit law: an uncaught
        # TimeoutExpired -- traceback and exit 1 where the law promised
        # an environment sentence. C-R1 is the second layer: killing
        # git does not close pipes its transport tree INHERITED (a
        # GIT_SSH_COMMAND wrapper .bat -- the everyday Windows
        # proxy-chain shape), and a killed child's open pipes make
        # communicate() wait forever: the bound must bound WALL TIME.
        # C-R2 is the third: the FIRST teaching of this path closed
        # our pipe ends after the grace, and that close was ITSELF the
        # wedge -- an in-process stack capture (terminal context)
        # caught main blocked forever at exactly that line: Windows
        # does not complete CloseHandle on a handle whose abandoned
        # reader thread still has a synchronous read pending, while an
        # orphan holds the far end; every sandbox context released the
        # handle and hid it. The fake below once faithfully TAUGHT the
        # old law (its comment praised the close); it now teaches the
        # measured one: communicate(timeout) raises what python raises
        # when the bound fires; kill() is recorded; the grace
        # communicate raises AGAIN carrying partial text. Assert:
        # synthesized rc 124, the named tail, kill called, the salvage
        # present, close NEVER called on the abandoned ends, the dead
        # child reaped via the process handle (poll), wall time
        # bounded. Milliseconds, zero git, zero ports; the real wedges
        # stay the council's sealed evidence.
        _LU35 = ("S35/U1: the timeout shield -- a git verb that neither answers nor fails inside its bound is SYNTHESIZED into the named failed result (rc 124, stderr says it timed out and the repo was not touched), never a propagating TimeoutExpired; and when the killed child's pipes stay open (transport tree inherited them -- C-R1), the tool takes its grace seconds and WALKS AWAY: partial output salvaged, the abandoned pipe ends left ALONE (close never called -- C-R2's stack capture caught main blocked forever at exactly the old close: a stranger's pending read, not this tool's cleanup, owned its wall time), the killed child reaped on the process handle (poll, kernel-bounded), wall time bounded by the tool and never by a stranger's lifetime (L1b-P2-1 measured the raw wedge at 180.6 s; C-R1 measured the pipe-holder past 240 s; C-R2 measured the close-wedge past 223 s; zero git, zero ports, in-process)")
        try:
            import importlib.util as _ilu35
            _spec35u = _ilu35.spec_from_file_location("_upd35u", _TOOL35)
            _mod35u = _ilu35.module_from_spec(_spec35u)
            _spec35u.loader.exec_module(_mod35u)
            _real35sub = _mod35u.subprocess

            class _Holder35(object):
                """one pipe end of a transport that inherited it"""

                def __init__(self):
                    self.was_closed = False

                def close(self):
                    self.was_closed = True

            class _Proc35(object):
                """fake Popen child: first communicate(timeout=) is the
                wedge; kill() records; the grace communicate is the
                pipe-holder -- raises AGAIN with partial text aboard"""

                def __init__(self, cmd):
                    self.cmd = cmd
                    self.killed = False
                    self.polled = False
                    # faithful to the REAL Popen interface (rehearsal
                    # lineage: a fake naming its pipes otherwise made
                    # the unit swallow an AttributeError and grade a
                    # lie); the ends are witnesses for the NEVER-CLOSE
                    # law -- the old comment here praised _git for
                    # closing them, and C-R2 proved that close is the
                    # wedge the fake must now forbid
                    self.stdout = _Holder35()
                    self.stderr = _Holder35()
                    self._n35 = 0

                def communicate(self, timeout=None):
                    self._n35 += 1
                    if self._n35 == 1:
                        raise subprocess.TimeoutExpired(self.cmd, timeout)
                    _late35 = subprocess.TimeoutExpired(self.cmd, timeout)
                    _late35.stdout = "partial git noise"
                    _late35.stderr = "partial git tail"
                    raise _late35

                def kill(self):
                    self.killed = True

                def poll(self):
                    # the C-R2 reap: wait on the PROCESS handle only
                    # -- kernel-bounded, immune to whoever holds a pipe
                    self.polled = True
                    return 1

            class _Wedge35(object):
                """Proxy over the REAL subprocess module: the exception,
                result and PIPE identities are the real ones (rehearsal
                lineage: a bare stand-in makes _git's own clause lookups
                die); Popen is the fake child; run() stays real."""
                TimeoutExpired = subprocess.TimeoutExpired
                CompletedProcess = subprocess.CompletedProcess
                PIPE = subprocess.PIPE

                def __init__(self, proc):
                    self._proc = proc

                def Popen(self, *a, **kw):
                    return self._proc

                def run(self, *a, **kw):
                    return subprocess.run(*a, **kw)

            _proc35 = _Proc35(["git", "-C", "_t35", "fetch"])
            _mod35u.subprocess = _Wedge35(_proc35)
            _t035 = time.monotonic()
            try:
                _res35u = _mod35u._git("fetch", "origin", "main",
                                       timeout=0.5)
                _dt35 = time.monotonic() - _t035
                _shield35 = (
                    getattr(_res35u, "returncode", None) == 124
                    and "timed out"
                    in (getattr(_res35u, "stderr", "") or "")
                    and _proc35.killed
                    and "partial git tail" in _res35u.stderr
                    and not _proc35.stdout.was_closed
                    and not _proc35.stderr.was_closed
                    and _proc35.polled
                    and _dt35 < 60)
            finally:
                _mod35u.subprocess = _real35sub
            check(_LU35, _shield35,
                  "shield dt=%.2fs result=%r" % (_dt35, _res35u))
        except Exception as _e35u:
            check(_LU35, False, "unit died: %r" % (_e35u,))

        # -- X: the never-close law pinned in the SOURCE (C-R2). The
        # stack capture (terminal context, sealed evidence) caught
        # main blocked forever at the abandon path's own pipe close:
        # Windows does not complete CloseHandle while an orphan-backed
        # synchronous read is pending on the handle, and every sandbox
        # context released the handle and hid it. U1 teaches the
        # behavior; this lock BANS the shape whole-file, fragments
        # assembled at runtime so neither the lock nor any future
        # comment can trip it by naming it (the CI-2 doctrine, applied
        # one file over) -- a law that lives only inside one test's
        # assertions is a law the next "tidy" refactor re-adds.
        _LX35 = ("S35/X: update.py carries neither end-close shape anywhere in its source (banned whole-file by runtime-assembled fragments, CI-2's doctrine) -- C-R2's stack capture PROVED that closing an abandoned pipe is itself the wedge (main blocked at exactly that line, terminal context, every sandbox context hiding it), and the never-close law must survive any future 'tidy' cleanup, not live only inside U1's assertions")
        try:
            _src35x = open(_TOOL35, "rb").read().decode("utf-8",
                                                        "replace")
            _ban35x = ["." + "stdout" + ".close" + "(",
                       "." + "stderr" + ".close" + "("]
            _hits35x = [b for b in _ban35x if b in _src35x]
            check(_LX35, not _hits35x,
                  "end-close shapes present: %r" % (_hits35x,))
        except Exception as _e35x:
            check(_LX35, False, "source scan died: %r" % (_e35x,))

        # ---- DV-R31: the wait-tolerance law, locked as behavior (not comment).
        # The first macOS run died exactly here: a pre-bind ConnectionRefusedError
        # killed the whole suite before the lab router ever got its boot seconds.
        # The class: absence during a wait is "not yet"; the tolerance may swallow
        # NOTHING else -- an all-Exception wait loop would launder real bugs.
        def _h_always_oserr():
            raise ConnectionRefusedError(61, "DV-R31 injected: never answers")
        check("DV-R31/H/1: wait_for turns transport absence (OSError family) into 'not yet' -- a condition that always raises ConnectionRefusedError lands the wait at its timeout and returns False; it does not kill the run (pre-fix, this exact shape died at the first poll: the sealed smoke-macos autopsy)",
              wait_for(_h_always_oserr, 0.35) is False)
        def _h_always_typeerr():
            raise TypeError("DV-R31 injected: a real bug must not be swallowed")
        _h_leak = None
        try:
            wait_for(_h_always_typeerr, 0.35)
        except TypeError as _h_exc:
            _h_leak = str(_h_exc)
        check("DV-R31/H/2: the tolerance swallows the OSError family ONLY -- a non-transport exception inside a waited condition still travels straight through to the runner",
              _h_leak == "DV-R31 injected: a real bug must not be swallowed")

        # ---- DV-R31: the prove-free rule and its death forensics. The WSL
        # rehearsals died here six times (v2..v6 + v6b); the v6b in-the-act
        # capture (/proc/net/tcp dumped from the failing bind) caught the
        # occupier: ONE live LISTEN (state 0A) on 9195 under thirteen
        # TIME_WAIT rows -- not TIME_WAIT (the era gate had that door open
        # since v5 and it did not save the run): S28's listener SURVIVED
        # its close() because the section's daemon accept-loop thread was
        # parked inside accept(), and a parked syscall keeps the socket and
        # its bound port alive until process death. The witnesses below pin
        # each class separately: P1 the teeth, P2 the TIME_WAIT door, P3
        # the parked-listener era split AND the shutdown-first ritual.

        def _w_live25():
            # witness shape: an OS-assigned port (zero fixed-port collision
            # risk, the S34 house rule) turned into a LIVE listener -- what
            # the era-gated probe must STILL refuse.
            _w1 = _listen25(0)
            _w1p = _w1.getsockname()[1]
            _w1r = False
            try:
                _free25(_w1p)
            except OSError:
                _w1r = True
            _w1.close()
            return _w1r

        check("DV-R31/P1: the era gate keeps the prove-free teeth -- a LIVE listener on the probed port still refuses the probe on BOTH platforms (the round-14 rule is era-gated, never era-lost)",
              _w_live25())

        def _w_tw25():
            # witness shape: the suite's OWN just-closed lane -- server side
            # closes FIRST so the kernel parks TIME_WAIT on the probed port
            # (the S28->S29 death, reproduced at witness scale). Memory of a
            # closed connection is not an occupier: the probe must pass.
            _w2 = _listen25(0)
            _w2p = _w2.getsockname()[1]
            _wc = socket.socket()
            _wc.connect(("127.0.0.1", _w2p))
            _wa, _ = _w2.accept()
            _wa.close()                       # active close from the lab side
            _wc.close()
            _w2.close()
            try:
                _free25(_w2p)
            except OSError:
                return False
            return True

        check("DV-R31/P2: TIME_WAIT left by this suite's own earlier lab lane does not block the probe (the first theory's door, kept honestly: a graceful close really does park TIME_WAIT and POSIX needs the reuse door -- the v6b capture stacked thirteen TIME_WAIT rows under the killer; Windows rides over TIME_WAIT natively. But the SEALED WSL death was NOT this class: the DBGPORT line caught a live LISTEN, locked one row below)",
              _w_tw25())

        def _w_park25():
            # witness shape = the sealed v6b capture ITSELF (DBGPORT line:
            # state 0A on 9195 while S29 probed): the death was a listener
            # whose daemon accept-loop sat PARKED in accept(), and a plain
            # close() of the fd left the park (and the port) alive on POSIX.
            # Reproduced at witness scale on a fresh OS-assigned port. The
            # era split is PINNED, not assumed: POSIX must show the port
            # STILL OCCUPIED after close-only (the death); Windows must show
            # it RELEASED (why this suite was always green there). Then the
            # new ritual -- shutdown FIRST (wakes the park), close after --
            # must release on EVERY era. The witness leaves no corpse: a
            # POSIX listener that survived close() is woken by one connect.
            _w3 = _listen25(0)
            _w3p = _w3.getsockname()[1]

            def _park3():
                try:
                    _c3, _ = _w3.accept()
                    _c3.close()
                except OSError:
                    pass

            _t3 = threading.Thread(target=_park3, daemon=True)
            _t3.start()
            time.sleep(0.2)                    # the park settles into accept()
            _w3.close()                        # the OLD ritual: close only
            time.sleep(0.2)
            _occupied = False
            try:
                _free25(_w3p)
            except OSError:
                _occupied = True
            # DV-R31 second closing case (run #23): the era law was pinned to the
            # runner that sealed it. Linux keeps a parked accept alive across a
            # plain close() (the v2..v6 deaths, DBGPORT state 0A, WSL); Windows
            # releases (measured -- why CI was always green). XNU releases too --
            # the only self-consistent reading of THIS check's macOS red (under
            # the Linux expectation the era clause alone could flip; run #24's
            # printed evidence below refutes or re-pins). POSIX was never one era.
            _era_pinned = _occupied if sys.platform == "linux" else (not _occupied)
            _wake_freed = True               # nothing to wake on an era that
            if _occupied:                    # already released at close
                try:                         # one connect wakes the corpse
                    _k3 = socket.create_connection(("127.0.0.1", _w3p),
                                                   timeout=1.0)
                    _k3.close()
                except OSError:
                    pass
                _t3.join(3.0)                # the parked syscall unwinds...
                for _wk25 in range(20):      # ...and the wake must CLEAN:
                    try:                     # the port becomes bindable
                        _free25(_w3p)
                        break
                    except OSError:
                        time.sleep(0.1)
                else:
                    _wake_freed = False
            _w4 = _listen25(0)
            _w4p = _w4.getsockname()[1]

            def _park4():
                try:
                    _c4, _ = _w4.accept()
                    _c4.close()
                except OSError:
                    pass

            _t4 = threading.Thread(target=_park4, daemon=True)
            _t4.start()
            time.sleep(0.2)
            _retire25(_w4)                     # the NEW ritual: wake, then close
            _t4.join(3.0)
            _released = False
            try:
                _free25(_w4p)
                _released = True
            except OSError:
                pass
            return (_era_pinned and _wake_freed and _released,
                    "os=%s linux_expects_survival=%s observed_occupied=%s "
                    "wake_freed=%s ritual_released=%s"
                    % (sys.platform, sys.platform == "linux", _occupied,
                       _wake_freed, _released))

        _p3ok25, _p3ev25 = _w_park25()
        check("DV-R31/P3: the SEALED WSL death class at witness scale -- a listener whose accept-loop is PARKED survives close() on LINUX ONLY (the v2..v6 death, DBGPORT state 0A; Windows: close releases, the measured reason CI was green; macOS/XNU: also releases -- pinned by run #23's era-clause flip, POSIX was never one era); the new ritual shutdown-then-close releases on ALL THREE, AND the wake is asserted, not assumed: the connect that wakes the parked corpse must leave the port bindable again (_retire25: the house rule for lab listeners from this round on -- five lab listeners converted, the early-section ones staying close-only is a REGISTERED exception, not an oversight)",
              _p3ok25, _p3ev25)

        # ---- A3: the Tests line, lexical (the footer IS the README's number)
        # Since DV-R31 the comparison is OS-aware, and the delta is NAMED, never a guess:
        # the README carries the WINDOWS live count; a POSIX run legitimately lands lower
        # by exactly the checks that can only exist on Windows -- listed here by their
        # exact labels (the count is DERIVED from this list, so list and delta cannot drift):
        #   1. the SO_EXCLUSIVEADDRUSE co-bind lock -- the flag itself is Windows-only
        #   2. the unopenable-DPAPI-blob lock -- DPAPI does not exist off Windows
        #      (both listed verbatim in the tuple below, which is the machine truth)
        # OS-gated if/else PAIRS (e.g. the v1.2.17 keys-replace retry gate vs its off-Windows
        # "keys write path intact" else) fire exactly once per run -- they are NOT deltas.
        # If a third OS-gated check appears without joining this list, A3 goes red on the
        # OTHER OS's burn until the list or the gate itself is fixed. (v7 WSL: README said
        # 704, the run landed 702 -- these two checks, found by label census against the
        # sealed Windows log; nothing else differed.)
        _NT_ONLY25 = (
            "Windows: a second router cannot silently co-bind the port (SO_EXCLUSIVEADDRUSE)",
            "v1.2.14: an unopenable DPAPI blob is fatal and names the copied-file "
            "failure mode (blobs never travel between users/machines)",
        )
        _ft25 = _rd.split("python smoke_test.py")[-1]
        _num25 = (_ft25.split("# ", 1)[1].split(" checks", 1)[0].strip()
                  if "# " in _ft25 else "?")
        _live25 = len(CHECKS) + len(FAILS) + 1
        try:
            _exp25 = int(_num25) - (0 if os.name == "nt" else len(_NT_ONLY25))
            _a3ok25 = (_live25 == _exp25)
        except ValueError:
            _exp25, _a3ok25 = _num25, False
        check("S25/A3: the README Tests number IS this run's live count -- the lexical upgrade of S16/F-7 (the old lock only BANNED a stale word; the footer is the README's number, so the number is now COMPARED, itself included); DV-R31 made it OS-aware: README carries the Windows count, any other OS expects it minus the Windows-only locks NAMED in the code above (the delta is derived from that list)",
              _a3ok25,
              "README says %r (%s expects %r), this run lands at %d" % (_num25, os.name, _exp25, _live25))
    finally:
        _term(_p25a)
        _term(_p25f)
        _term(_p25e)
        _st25.set()
        for _ls25 in (_ls25a, _ls25f, _ls25e):
            _retire25(_ls25)

    print("")
    if FAKE_ERRORS:
        print("FakeStrata swallowed %d handler tracebacks (last few):" % len(FAKE_ERRORS))
        for _fe in FAKE_ERRORS[-3:]:
            print("---- FAKE ERROR ----")
            print(_fe)
    print("%d checks passed, %d failed" % (len(CHECKS), len(FAILS)))
    for f in FAILS:
        print("  FAILED: " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
