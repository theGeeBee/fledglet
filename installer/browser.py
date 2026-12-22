"""Temporary loopback recipe review, Apply, and handoff."""

import argparse
from collections import deque
from http.server import BaseHTTPRequestHandler, HTTPServer
from io import BytesIO
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
from threading import Lock, Thread, Timer
from time import monotonic

from . import apply, browser_options, recipe
from .native_run import Runner
from .paths import PROJECT_ROOT, RESOURCES
from .private_files import require_file


LOOPBACK = "127.0.0.1"
MAX_BODY = 2 * recipe.MAX_RECIPE_BYTES + 1024
MAX_ASSET = 256 * 1024
MAX_REPORT = 256 * 1024
MAX_LINES = 80
MAX_LINE_LENGTH = 500
REQUEST_SECONDS = 5
IDLE_SECONDS = 15 * 60
HANDOFF_SECONDS = 10 * 60

JSON = "application/json; charset=utf-8"
STATIC = {
    "/": (RESOURCES / "web/index.html", "text/html; charset=utf-8"),
    "/app.js": (RESOURCES / "web/app.js", "text/javascript; charset=utf-8"),
    "/recipe-form.js": (RESOURCES / "web/recipe-form.js", "text/javascript; charset=utf-8"),
    "/style.css": (RESOURCES / "web/style.css", "text/css; charset=utf-8"),
}
for example in ("nextcloud-only", "eurooffice", "collabora-harp"):
    STATIC[f"/examples/{example}.json"] = (PROJECT_ROOT / "examples" / f"{example}.json", JSON)

POST_ROUTES = {
    "/api/options": {"recipe"},
    "/api/plan": {"recipe"},
    "/api/resume": {"attempt"},
    "/api/apply": {"approval", "confirm", "acme_agreement", "inputs"},
    "/api/stop": set(),
}


class RequestError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def _recipe_bytes(text):
    if not isinstance(text, str):
        raise RequestError(400, "Supply the recipe as JSON text")
    return text.encode("utf-8")


def _read_report(path):
    # The executor returns the exact private report. Reject an unexpected
    # artifact (including the separate credential handoff) before exporting.
    path = Path(path)
    match = re.fullmatch(r"attempt-([a-f0-9]{32})\.json", path.name)
    if not match:
        raise ValueError("Expected the completed attempt report")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        require_file(os.fstat(stream.fileno()), MAX_REPORT, private=True)
        data = stream.read(MAX_REPORT + 1)
    if len(data) > MAX_REPORT:
        raise ValueError("Report exceeds the export limit")
    report = recipe.decode_json(data.decode("utf-8"))
    if not isinstance(report, dict) or report.get("phase") != "complete" or report.get("id") != match[1]:
        raise ValueError("Expected the completed attempt report")
    return data


def _safe_line(text, confidential):
    # Suppress the whole line if it contains a private value, even beyond
    # the displayed length. Search before normalizing control characters.
    if any(secret in text for secret in confidential):
        return "[Private detail omitted]"
    return "".join(char if char.isprintable() else " " for char in text[:MAX_LINE_LENGTH])


class BrowserServer(HTTPServer):
    """One HTTP request at a time; an accepted native job runs independently."""

    timeout = 0.25

    def __init__(self, port=8765):
        super().__init__((LOOPBACK, port), Handler)
        port = self.server_address[1]
        self.host = LOOPBACK if port == 80 else f"{LOOPBACK}:{port}"
        self.origin = f"http://{self.host}"
        self.token = secrets.token_urlsafe(32)
        self.approval = None
        self.approved = None
        self.source = None
        self.fields = None
        self.resuming = False
        self.lock = Lock()
        self.stopped = False
        self.deadline = monotonic() + IDLE_SECONDS
        self.state = "idle"
        self.lines = deque(maxlen=MAX_LINES)
        self.error = None
        self.report = None

    def run(self):
        while not self.expired():
            self.handle_request()

    def handle_error(self, request, client_address):
        print("The browser installer could not process a request.", file=sys.stderr)

    def expired(self):
        with self.lock:
            return self.stopped or (self.state != "running" and monotonic() >= self.deadline)

    def review(self, path, body):
        with self.lock:
            if self.state != "idle":
                raise RequestError(409, "This session already started an installation")
        # A new review replaces the old approval, even when validation fails.
        self.approval = self.approved = self.source = self.fields = None
        resuming = path == "/api/resume"
        try:
            if resuming:
                attempt = body["attempt"]
                if not isinstance(attempt, str) or not re.fullmatch(r"[a-f0-9]{32}", attempt):
                    raise RequestError(400, "Expected a 32-digit hexadecimal attempt ID")
                approved = apply.review_resume(attempt)
                source = None
            else:
                source = _recipe_bytes(body["recipe"])
                approved = recipe.ReviewedPlan(recipe.parse(BytesIO(source)))
            plan = approved.review
            fields = apply.browser_fields(plan)
        except recipe.RecipeError as error:
            raise RequestError(400, str(error)) from None
        except (OSError, ValueError, RuntimeError, TypeError):
            message = ("Cannot review this attempt. Check its private record and safe continuation state."
                       if resuming else "Cannot review this recipe. Check the selected installer options.")
            raise RequestError(400, message) from None
        self.approved, self.resuming = approved, resuming
        self.source = source
        self.fields = tuple(fields)
        self.approval = secrets.token_urlsafe(32)
        return {"approval": self.approval, "plan": plan, "summary": apply.review_summary(plan),
                "fields": self.fields, "resume": resuming}

    def start_job(self, body):
        with self.lock:
            if self.state != "idle":
                raise RequestError(409, "This session already started an installation")
            approval = body["approval"]
            if (self.approval is None or not isinstance(approval, str)
                    or not secrets.compare_digest(approval.encode("utf-8", "surrogatepass"), self.approval.encode())):
                raise RequestError(409, "Approval is missing or stale. Review the plan again.")
            if body["confirm"] != "APPLY" or type(body["acme_agreement"]) is not bool:
                raise RequestError(400, "Confirm with APPLY and supply the ACME agreement choice")
            if self.approved.review["tls"]["mode"] == "acme" and not body["acme_agreement"]:
                raise RequestError(400, "Accept the Let's Encrypt subscriber agreement before applying")
            try:
                inputs = apply.browser_inputs(self.fields, body["inputs"])
            except apply.BrowserApplyError as error:
                raise RequestError(400, str(error)) from None
            confidential = {self.token, self.approval}
            for field in self.fields:
                value = inputs.get(field["name"], "")
                if field.get("secret") and value:
                    confidential.add(value)
                path = value.strip()
                if path.startswith("/") and path != "/":
                    confidential.add(path)
            job = Thread(target=self._execute, args=(self.approved, inputs, self.resuming, confidential), daemon=False)
            self.state = "running"
            try:
                job.start()
            except RuntimeError:
                self.state = "idle"
                raise RequestError(503, "Unable to start the installation job") from None
            self.approval = self.approved = self.fields = None

    def _execute(self, approved, inputs, resuming, confidential):
        def progress(message):
            with self.lock:
                self.lines.append(_safe_line(message, confidential))

        report = error = None
        try:
            path = apply.execute_browser(approved, inputs, resuming=resuming, progress=progress)
        except apply.BrowserApplyError as failure:
            error = _safe_line(str(failure), confidential)
        except Exception:
            error = "Installation stopped. Check the last phase and the private attempt record on the installer host."
        complete = error is None
        if complete:
            try:
                report = _read_report(path)
            except (OSError, ValueError, RecursionError, TypeError):
                error = "Apply finished, but the report could not be exported. Check the private report on the host."
        with self.lock:
            self.error = error
            self.report = report
            self.state = "complete" if complete else "failed"
            self.deadline = monotonic() + HANDOFF_SECONDS

    def status(self):
        with self.lock:
            status = {"state": self.state, "lines": list(self.lines), "recipe_available": self.source is not None}
            if self.error is not None:
                status["error"] = self.error
            return status


class Handler(BaseHTTPRequestHandler):
    def handle(self):
        # A timeout between reads alone does not bound a slow request.
        def interrupt():
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        self.connection.settimeout(REQUEST_SECONDS)
        timer = Timer(REQUEST_SECONDS, interrupt)
        timer.daemon = True
        timer.start()
        try:
            super().handle()
        except OSError:
            pass  # The client may leave while its accepted job continues.
        finally:
            timer.cancel()

    def log_message(self, *_):
        pass  # Never log client-controlled headers, paths, or request data.

    def send_error(self, code, message=None, explain=None):
        self._json(code, {"error": "Unsupported or malformed HTTP request"})

    def _send(self, status, content_type, data):
        self.close_connection = True
        self.send_response_only(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; "
                         "connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status, value):
        self._send(status, JSON, json.dumps(value, allow_nan=False).encode("ascii"))

    def parse_request(self):
        if not super().parse_request():
            return False
        values = self.headers.get_all
        try:
            if values("Host") != [self.server.host]:
                raise RequestError(403, "Use the exact loopback URL shown on the installer terminal")
            if not self.path.startswith("/") or self.requestline.split()[1] != self.path:
                raise RequestError(400, "Expected a local request path")
            if self.path == "/api" or self.path.startswith("/api/"):
                auth = values("Authorization", [])
                if len(auth) != 1 or not secrets.compare_digest(
                    auth[0].encode("latin-1"), f"Bearer {self.server.token}".encode("ascii"),
                ):
                    raise RequestError(401, "A valid launch token is required")
            # Same-origin GETs need not send Origin; bearer auth protects API
            # reads, and no response grants cross-origin read access.
            if self.command == "POST" and values("Origin") != [self.server.origin]:
                raise RequestError(403, "The request origin does not match the installer")
            if self.server.expired():
                raise RequestError(410, "The installer session has expired")
        except RequestError as error:
            self._json(error.status, {"error": str(error)})
            return False
        return True

    def _body(self):
        values = self.headers.get_all
        if (values("Transfer-Encoding") is not None
                or values("Content-Encoding") is not None or values("Expect") is not None):
            raise RequestError(400, "Use a fixed-length, unencoded JSON request")
        if values("Content-Type") not in (["application/json"], [JSON]):
            raise RequestError(415, "Expected application/json")
        lengths = values("Content-Length", [])
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]+", lengths[0]):
            raise RequestError(400, "Expected a single decimal Content-Length")
        size = lengths[0].lstrip("0") or "0"
        if len(size) > len(str(MAX_BODY)) or int(size) > MAX_BODY:
            raise RequestError(413, "Request body exceeds the installer limit")
        data = self.rfile.read(int(size))
        try:
            if len(data) != int(size):
                raise ValueError
            body = recipe.decode_json(data.decode("utf-8"))
        except recipe.RecipeError as error:
            raise RequestError(400, str(error)) from None
        except (ValueError, RecursionError):
            raise RequestError(400, "Expected a UTF-8 JSON object") from None
        if not isinstance(body, dict) or body.keys() != POST_ROUTES[self.path]:
            raise RequestError(400, "Unexpected or missing request fields")
        return body

    def do_GET(self):
        if self.path == "/api/options":
            try:
                options = browser_options.options()
            except (OSError, ValueError, KeyError):
                self._json(500, {"error": "Guided options are unavailable. Use the JSON editor or check the installer files."})
            else:
                self._json(200, options)
        elif self.path == "/api/status":
            self._json(200, self.server.status())
        elif self.path == "/api/recipe":
            if self.server.source is None:
                self._json(404, {"error": "No reviewed recipe is available"})
            else:
                self._send(200, JSON, self.server.source)
        elif self.path == "/api/report":
            with self.server.lock:
                report = self.server.report
            if report is None:
                self._json(409, {"error": "No completed report is available"})
            else:
                self._send(200, JSON, report)
        elif self.path in STATIC:
            path, content_type = STATIC[self.path]
            try:
                with path.open("rb") as stream:
                    data = stream.read(MAX_ASSET + 1)
                if len(data) > MAX_ASSET:
                    raise ValueError
            except (OSError, ValueError):
                self._json(404, {"error": "Installer asset unavailable"})
            else:
                self._send(200, content_type, data)
        else:
            self._json(404, {"error": "No such installer resource"})

    def do_POST(self):
        try:
            if self.path not in POST_ROUTES:
                raise RequestError(404, "No such installer operation")
            body = self._body()
            # Recheck after a slow body before issuing approval or starting a job.
            if self.server.expired():
                raise RequestError(410, "The installer session has expired")
            with self.server.lock:
                if self.server.state == "idle":
                    self.server.deadline = monotonic() + IDLE_SECONDS
            if self.path == "/api/options":
                try:
                    source = recipe.parse(BytesIO(_recipe_bytes(body["recipe"])))
                    if not isinstance(source, dict):
                        raise recipe.RecipeError("The guided editor needs a JSON recipe object.")
                    browser_options.check_draft(source)
                except recipe.RecipeError as error:
                    raise RequestError(400, str(error)) from None
                except (UnicodeError, RecursionError):
                    raise RequestError(400, "Cannot read this recipe in the guided editor.") from None
                self._json(200, source)
            elif self.path in ("/api/plan", "/api/resume"):
                self._json(200, self.server.review(self.path, body))
            elif self.path == "/api/apply":
                self.server.start_job(body)
                self._json(202, {"state": "running"})
            else:
                with self.server.lock:
                    if self.server.state == "running":
                        raise RequestError(409, "The installation is still running")
                    self.server.stopped = True
                self._json(200, {"stopped": True})
        except RequestError as error:
            self._json(error.status, {"error": str(error)})


def main(argv=None):
    parser = argparse.ArgumentParser(prog="fledglet serve", description=__doc__)
    parser.add_argument("--port", type=int, default=8765, help="Local listening port (default: 8765)")
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    try:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            raise ValueError("Launch the browser installer from a private interactive terminal")
        apply._host(Runner())
        with BrowserServer(args.port) as server:
            print(f"Open {server.origin}/ on this host or through your SSH tunnel.")
            print(f"Launch token: {server.token}", flush=True)
            server.run()
    except KeyboardInterrupt:
        print("\nBrowser session closed. An accepted installation can finish; inspect the private attempt on the host.",
              file=sys.stderr)
        return 130
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Cannot start the browser installer: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
