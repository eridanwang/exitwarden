#!/usr/bin/env python3
"""Drive a headless Chromium through a list of steps on one page and report what happened.

    browser.py URL STEPS.json [--ignore-certificate-errors]

Run inside a lab machine; prints one JSON object. With --ignore-certificate-errors the browser
takes the panel's self-signed certificate, as a user does who has compared its fingerprint. STEPS.json holds a list of steps, carried out in
order on the page at URL:

    {"name": "...", "do": "<JavaScript expression>"}      evaluated once; a promise is awaited
    {"name": "...", "wait": "<JavaScript expression>",    evaluated again and again until it is
     "timeout": 10}                                        true, or the timeout (seconds) is over

The result: {"ok": true, "browser": <binary>, "values": {name: value of the expression, or for a
wait whether it came true}, "exceptions": [uncaught script errors and console.error calls],
"network": [failed requests the browser logged]}. When the browser cannot be started or driven:
{"ok": false, "error": "..."}; when none is installed, "error" is "no browser".

The browser is spoken to over the Chrome DevTools Protocol, which is JSON over a WebSocket; the
small WebSocket client below does just what that needs.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

BINARIES = ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable")


class WebSocket:
    def __init__(self, host: str, port: int, path: str):
        self.sock = socket.create_connection((host, port), timeout=10)
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\n"
                           f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
                           "Sec-WebSocket-Version: 13\r\n\r\n").encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise OSError("the browser closed the connection during the handshake")
            head += chunk
        if b" 101 " not in head.split(b"\r\n", 1)[0]:
            raise OSError("no WebSocket upgrade: " + head.split(b"\r\n", 1)[0].decode("latin-1"))
        self.buffer = head.split(b"\r\n\r\n", 1)[1]

    def _read(self, count: int) -> bytes:
        while len(self.buffer) < count:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise OSError("the browser closed the connection")
            self.buffer += chunk
        data, self.buffer = self.buffer[:count], self.buffer[count:]
        return data

    def _frame(self, opcode: int, payload: bytes) -> None:
        mask = os.urandom(4)
        size = len(payload)
        if size < 126:
            head = struct.pack("!BB", 0x80 | opcode, 0x80 | size)
        elif size < 65536:
            head = struct.pack("!BBH", 0x80 | opcode, 0x80 | 126, size)
        else:
            head = struct.pack("!BBQ", 0x80 | opcode, 0x80 | 127, size)
        self.sock.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

    def send(self, text: str) -> None:
        self._frame(0x1, text.encode())

    def receive(self, timeout: float) -> str:
        """The next text message; socket.timeout when none arrives in time."""
        self.sock.settimeout(timeout)
        message = b""
        while True:
            first, second = self._read(2)
            size = second & 0x7F
            if size == 126:
                size = struct.unpack("!H", self._read(2))[0]
            elif size == 127:
                size = struct.unpack("!Q", self._read(8))[0]
            payload = self._read(size)
            opcode = first & 0x0F
            if opcode == 0x9:                      # ping
                self._frame(0xA, payload)
                continue
            if opcode == 0x8:
                raise OSError("the browser closed the WebSocket")
            if opcode in (0x0, 0x1, 0x2):
                message += payload
                if first & 0x80:
                    return message.decode("utf-8", "replace")


class Page:
    """One browser tab, driven over the DevTools Protocol."""

    def __init__(self, port: int):
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=10) as response:
            target = next(t for t in json.load(response) if t.get("type") == "page")
        self.ws = WebSocket("127.0.0.1", port, "/" + target["webSocketDebuggerUrl"].split("/", 3)[3])
        self.serial = 0
        self.exceptions, self.network = [], []
        for domain in ("Page", "Runtime", "Log"):
            self.call(domain + ".enable")

    def _event(self, message: dict) -> None:
        method, params = message.get("method"), message.get("params", {})
        if method == "Runtime.exceptionThrown":
            details = params.get("exceptionDetails", {})
            text = (details.get("exception") or {}).get("description") or details.get("text") or "exception"
            self.exceptions.append(text[:500])
        elif method == "Runtime.consoleAPICalled" and params.get("type") == "error":
            self.exceptions.append("console.error: " + " ".join(
                str(a.get("value", a.get("description", ""))) for a in params.get("args", []))[:500])
        elif method == "Log.entryAdded" and params.get("entry", {}).get("level") == "error":
            entry = params["entry"]
            (self.network if entry.get("source") == "network" else self.exceptions).append(
                f"{entry.get('text', '')} {entry.get('url', '')}".strip()[:300])

    def call(self, method: str, params=None, timeout: float = 30) -> dict:
        self.serial += 1
        serial = self.serial
        self.ws.send(json.dumps({"id": serial, "method": method, "params": params or {}}))
        deadline = time.time() + timeout
        while True:
            message = json.loads(self.ws.receive(max(0.1, deadline - time.time())))
            if message.get("id") == serial:
                if "error" in message:
                    raise OSError(f"{method}: {message['error'].get('message')}")
                return message.get("result", {})
            self._event(message)

    def evaluate(self, expression: str, timeout: float = 30):
        result = self.call("Runtime.evaluate", {"expression": expression, "awaitPromise": True,
                                                "returnByValue": True, "userGesture": True}, timeout)
        if "exceptionDetails" in result:
            details = result["exceptionDetails"]
            raise ValueError((details.get("exception") or {}).get("description") or details.get("text"))
        return result.get("result", {}).get("value")


def run(url: str, steps: list, options=()) -> dict:
    binary = next((b for b in BINARIES if shutil.which(b)), None)
    if binary is None:
        return {"ok": False, "error": "no browser"}
    profile = tempfile.mkdtemp(prefix="browser-")
    process = subprocess.Popen(
        [binary, "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run",
         "--no-default-browser-check", "--remote-debugging-port=0", "--remote-allow-origins=*",
         "--user-data-dir=" + profile, *options, "about:blank"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        port_file, deadline = os.path.join(profile, "DevToolsActivePort"), time.time() + 60
        while not os.path.exists(port_file):
            if process.poll() is not None or time.time() > deadline:
                return {"ok": False, "error": f"{binary} did not open its DevTools port"}
            time.sleep(0.1)
        time.sleep(0.2)
        with open(port_file) as f:
            port = int(f.readline())
        page = Page(port)
        page.call("Page.navigate", {"url": url})
        values = {}
        for step in steps:
            name = step["name"]
            try:
                if "wait" in step:
                    until, values[name], error = time.time() + step.get("timeout", 15), False, None
                    while time.time() < until:
                        # An expression that throws is not true yet: the first wait can run while the
                        # browser still shows about:blank, before the navigation has committed.
                        try:
                            if page.evaluate(step["wait"]):
                                values[name], error = True, None
                                break
                        except ValueError as e:
                            error = e
                        time.sleep(0.25)
                    if error is not None:
                        raise error
                else:
                    values[name] = page.evaluate(step["do"], step.get("timeout", 30))
            except ValueError as e:
                values[name] = None
                page.exceptions.append(f"step {name!r}: {e}")
        try:
            page.call("Runtime.evaluate", {"expression": "0"}, 2)       # lets pending events arrive
        except OSError:
            pass
        return {"ok": True, "browser": binary, "values": values, "exceptions": page.exceptions,
                "network": page.network}
    except (OSError, ValueError, StopIteration, socket.timeout) as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
        shutil.rmtree(profile, ignore_errors=True)


if __name__ == "__main__":
    with open(sys.argv[2], encoding="utf-8") as f:
        json.dump(run(sys.argv[1], json.load(f), [a for a in sys.argv[3:] if a == "--ignore-certificate-errors"]),
                  sys.stdout)
    sys.stdout.write("\n")
