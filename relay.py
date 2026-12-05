#!/usr/bin/env python3
"""
PharmaApp relay server.

Passes encrypted messages between the shop computer ("hub") and the linked phones.
It never sees shop data: every message body is encrypted on the sending device and
can only be opened by the receiving device. It only stores messages until they are
collected (at most 30 days).

Uses only the Python standard library (Python 3.10+). HTTPS uses a self-signed
certificate whose fingerprint is given to the shop computer and the phones, so they
only ever talk to this exact server.

Commands:
  relay.py serve        --config /etc/pharmaapp-relay/config.json
  relay.py setup-code   --config ...   (new one-time code to connect the shop computer;
                                        this also disconnects the old shop computer)
  relay.py connection-line --config ...  (prints the line to paste into the desktop app)
"""

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = 1
MAX_BODY = 12 * 1024 * 1024          # largest request (a compressed photo is far smaller)
MESSAGE_DAYS = 30                    # uncollected messages are deleted after this
MAX_PAIRING_MINUTES = 30
ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")

lock = threading.RLock()


def now():
    return int(time.time())


def sha256_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def new_id():
    return secrets.token_urlsafe(12)


# ---------------------------------------------------------------- storage

class Store:
    """State in state.json; messages as files in messages/<to>/<id>.meta.json and .bin"""

    def __init__(self, folder):
        self.folder = folder
        self.state_path = os.path.join(folder, "state.json")
        self.msg_root = os.path.join(folder, "messages")
        os.makedirs(self.msg_root, exist_ok=True)
        if os.path.exists(self.state_path):
            with open(self.state_path, "r", encoding="utf-8") as f:
                self.state = json.load(f)
        else:
            self.state = {"hubId": None, "devices": {}, "pairings": {}}
            self.save()
        self.setup_path = os.path.join(folder, "setup-code.sha256")

    # The one-time setup code is kept in its own file, so the command line can change it while the server runs
    def setup_code_hash(self):
        try:
            with open(self.setup_path, "r", encoding="ascii") as f:
                return f.read().strip() or None
        except OSError:
            return None

    def set_setup_code_hash(self, value):
        if value is None:
            try:
                os.remove(self.setup_path)
            except OSError:
                pass
            return
        tmp = self.setup_path + ".tmp"
        with open(tmp, "w", encoding="ascii") as f:
            f.write(value)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.setup_path)

    def save(self):
        tmp = self.state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.state, f, indent=1)
        os.replace(tmp, self.state_path)

    # --- devices
    def add_device(self, role, name):
        device_id = new_id()
        token = secrets.token_urlsafe(32)
        self.state["devices"][device_id] = {
            "role": role, "name": name[:60], "tokenHash": sha256_hex(token),
            "created": now(), "lastSeen": now(),
        }
        self.save()
        return device_id, token

    def remove_device(self, device_id):
        self.state["devices"].pop(device_id, None)
        if self.state.get("hubId") == device_id:
            self.state["hubId"] = None
        self.save()
        box = os.path.join(self.msg_root, device_id)
        if os.path.isdir(box):
            for name in os.listdir(box):
                try:
                    os.remove(os.path.join(box, name))
                except OSError:
                    pass
            try:
                os.rmdir(box)
            except OSError:
                pass

    def check_token(self, device_id, token):
        d = self.state["devices"].get(device_id)
        if not d or not secrets.compare_digest(d["tokenHash"], sha256_hex(token)):
            return None
        if now() - d.get("lastSeen", 0) > 300:      # do not rewrite the file on every request
            d["lastSeen"] = now()
            self.save()
        return d

    # --- messages
    def box(self, device_id):
        path = os.path.join(self.msg_root, device_id)
        os.makedirs(path, exist_ok=True)
        return path

    def put_message(self, sender, to, body_bytes, replace_key):
        box = self.box(to)
        if replace_key:
            for meta in self.list_messages(to):
                if meta.get("from") == sender and meta.get("replaceKey") == replace_key:
                    self.delete_message(to, meta["id"])
        msg_id = new_id()
        meta = {"id": msg_id, "from": sender, "created": now(), "replaceKey": replace_key,
                "size": len(body_bytes)}
        with open(os.path.join(box, msg_id + ".bin"), "wb") as f:
            f.write(body_bytes)
        with open(os.path.join(box, msg_id + ".meta.json"), "w", encoding="utf-8") as f:
            json.dump(meta, f)
        return msg_id

    def list_messages(self, device_id):
        box = os.path.join(self.msg_root, device_id)
        if not os.path.isdir(box):
            return []
        result = []
        for name in os.listdir(box):
            if name.endswith(".meta.json"):
                try:
                    with open(os.path.join(box, name), "r", encoding="utf-8") as f:
                        result.append(json.load(f))
                except (OSError, ValueError):
                    pass
        result.sort(key=lambda m: m.get("created", 0))
        return result

    def read_message(self, device_id, msg_id):
        if not ID_RE.match(msg_id):
            return None, None
        box = os.path.join(self.msg_root, device_id)
        try:
            with open(os.path.join(box, msg_id + ".meta.json"), "r", encoding="utf-8") as f:
                meta = json.load(f)
            with open(os.path.join(box, msg_id + ".bin"), "rb") as f:
                return meta, f.read()
        except (OSError, ValueError):
            return None, None

    def delete_message(self, device_id, msg_id):
        if not ID_RE.match(msg_id):
            return False
        box = os.path.join(self.msg_root, device_id)
        found = False
        for ext in (".meta.json", ".bin"):
            try:
                os.remove(os.path.join(box, msg_id + ext))
                found = True
            except OSError:
                pass
        return found

    def cleanup(self):
        limit = now() - MESSAGE_DAYS * 86400
        for device_id in list(os.listdir(self.msg_root)):
            if device_id not in self.state["devices"]:
                self.remove_device(device_id)
                continue
            for meta in self.list_messages(device_id):
                if meta.get("created", 0) < limit:
                    self.delete_message(device_id, meta["id"])
        expired = [k for k, p in self.state["pairings"].items() if p["expires"] < now()]
        for k in expired:
            del self.state["pairings"][k]
        if expired:
            self.save()


# ---------------------------------------------------------------- web handler

class FailedLogins:
    """Slows down anyone guessing tokens or codes"""

    def __init__(self):
        self.hits = {}

    def blocked(self, ip):
        t, count = self.hits.get(ip, (0, 0))
        return count >= 20 and now() - t < 600

    def add(self, ip):
        t, count = self.hits.get(ip, (now(), 0))
        if now() - t > 600:
            t, count = now(), 0
        self.hits[ip] = (t, count + 1)


failed = FailedLogins()
store = None  # set in main


class Handler(BaseHTTPRequestHandler):
    server_version = "PharmaAppRelay/1"
    sys_version = ""
    timeout = 60
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        # Short log line without request bodies (they are encrypted anyway)
        sys.stderr.write("%s %s\n" % (self.client_address[0], fmt % args))

    # --- helpers
    def reply(self, status, obj=None):
        data = json.dumps(obj if obj is not None else {}).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def error(self, status, message):
        self.reply(status, {"error": message})

    def read_chunked(self):
        """Body sent with 'Transfer-Encoding: chunked' (no Content-Length); None if too large or damaged"""
        raw = b""
        while True:
            line = self.rfile.readline(64)
            try:
                size = int(line.split(b";")[0].strip(), 16)
            except ValueError:
                return None
            if size == 0:
                while self.rfile.readline(1024) not in (b"\r\n", b"\n", b""):
                    pass
                return raw
            if len(raw) + size > MAX_BODY:
                return None
            raw += self.rfile.read(size)
            self.rfile.readline(4)

    def read_json(self):
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            raw = self.read_chunked()
            if raw is None:
                self.close_connection = True
                self.error(413, "Request too large or damaged")
                return None
        else:
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if length < 0 or length > MAX_BODY:
                self.error(413, "Request too large")
                return None
            raw = self.rfile.read(length) if length else b""
        try:
            return json.loads(raw.decode("utf-8")) if raw else {}
        except ValueError:
            self.error(400, "Bad JSON")
            return None

    def device(self):
        """Returns (id, device) for a valid 'Authorization: Bearer <id>.<token>' header"""
        ip = self.client_address[0]
        if failed.blocked(ip):
            self.error(429, "Too many failed attempts. Try again later.")
            return None, None
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer ") and "." in auth:
            device_id, token = auth[7:].split(".", 1)
            with lock:
                d = store.check_token(device_id, token)
            if d:
                return device_id, d
        failed.add(ip)
        self.error(401, "Not authorised")
        return None, None

    def route(self):
        path = self.path.split("?", 1)[0].rstrip("/")
        return [p for p in path.split("/") if p]

    # --- methods
    def do_GET(self):
        parts = self.route()
        if parts == ["v1", "health"]:
            return self.reply(200, {"ok": True, "version": VERSION, "time": now()})

        device_id, d = self.device()
        if not d:
            return
        if parts == ["v1", "messages"]:
            with lock:
                msgs = store.list_messages(device_id)
            return self.reply(200, {"messages": msgs})
        if len(parts) == 3 and parts[:2] == ["v1", "messages"]:
            with lock:
                meta, body = store.read_message(device_id, parts[2])
            if meta is None:
                return self.error(404, "No such message")
            meta = dict(meta)
            meta["body"] = base64.b64encode(body).decode("ascii")
            return self.reply(200, meta)
        if parts == ["v1", "devices"]:
            if d["role"] != "hub":
                return self.error(403, "Only the shop computer can do this")
            with lock:
                devices = [{"id": k, "name": v["name"], "role": v["role"], "created": v["created"],
                            "lastSeen": v.get("lastSeen", 0)}
                           for k, v in store.state["devices"].items()]
            return self.reply(200, {"devices": devices})
        return self.error(404, "Not found")

    def do_POST(self):
        parts = self.route()
        ip = self.client_address[0]

        # The shop computer connects once with the setup code printed by the installer
        if parts == ["v1", "hub", "register"]:
            if failed.blocked(ip):
                return self.error(429, "Too many failed attempts. Try again later.")
            req = self.read_json()
            if req is None:
                return
            code = str(req.get("setupCode", "")).strip().upper()
            with lock:
                expected = store.setup_code_hash()
                if not expected or not secrets.compare_digest(expected, sha256_hex(code)):
                    failed.add(ip)
                    return self.error(403, "Wrong or already used setup code")
                if store.state.get("hubId"):
                    store.remove_device(store.state["hubId"])
                device_id, token = store.add_device("hub", str(req.get("name", "Shop computer")))
                store.state["hubId"] = device_id
                store.save()
                store.set_setup_code_hash(None)
            return self.reply(200, {"deviceId": device_id, "token": token})

        # A phone joins with the one-time code from the QR shown on the shop computer
        if parts == ["v1", "devices", "claim"]:
            if failed.blocked(ip):
                return self.error(429, "Too many failed attempts. Try again later.")
            req = self.read_json()
            if req is None:
                return
            code_hash = sha256_hex(str(req.get("code", "")))
            with lock:
                pairing = store.state["pairings"].get(code_hash)
                if not pairing or pairing["expires"] < now() or not store.state.get("hubId"):
                    failed.add(ip)
                    return self.error(403, "This QR code is wrong or has expired. Make a new one on the shop computer.")
                del store.state["pairings"][code_hash]
                device_id, token = store.add_device("phone", str(req.get("name", "Phone")))
                notice = json.dumps({"event": "claimed", "deviceId": device_id,
                                     "label": pairing.get("label", ""), "name": str(req.get("name", ""))[:60]})
                store.put_message("relay", store.state["hubId"], notice.encode("utf-8"), None)
            return self.reply(200, {"deviceId": device_id, "token": token})

        device_id, d = self.device()
        if not d:
            return

        if parts == ["v1", "pairings"]:
            if d["role"] != "hub":
                return self.error(403, "Only the shop computer can do this")
            req = self.read_json()
            if req is None:
                return
            code = str(req.get("code", ""))
            if len(code) < 16:
                return self.error(400, "Code too short")
            minutes = max(1, min(int(req.get("minutes", 10)), MAX_PAIRING_MINUTES))
            with lock:
                store.state["pairings"][sha256_hex(code)] = {
                    "expires": now() + minutes * 60, "label": str(req.get("label", ""))[:80]}
                store.save()
            return self.reply(200, {"ok": True, "expires": now() + minutes * 60})

        if parts == ["v1", "messages"]:
            req = self.read_json()
            if req is None:
                return
            to = str(req.get("to", ""))
            with lock:
                hub = store.state.get("hubId")
                if to == "hub":
                    to = hub or ""
                if to not in store.state["devices"]:
                    return self.error(404, "No such device")
                # Phones may only send to the shop computer
                if d["role"] != "hub" and to != hub:
                    return self.error(403, "Phones can only send to the shop computer")
            try:
                body = base64.b64decode(str(req.get("body", "")), validate=True)
            except ValueError:
                return self.error(400, "Body must be base64")
            replace_key = req.get("replaceKey")
            replace_key = str(replace_key)[:40] if replace_key else None
            with lock:
                msg_id = store.put_message(device_id, to, body, replace_key)
            return self.reply(200, {"id": msg_id})

        return self.error(404, "Not found")

    def do_DELETE(self):
        parts = self.route()
        device_id, d = self.device()
        if not d:
            return
        if len(parts) == 3 and parts[:2] == ["v1", "messages"]:
            with lock:
                ok = store.delete_message(device_id, parts[2])
            return self.reply(200 if ok else 404, {"ok": ok})
        if len(parts) == 3 and parts[:2] == ["v1", "devices"]:
            if d["role"] != "hub":
                return self.error(403, "Only the shop computer can do this")
            if parts[2] == device_id:
                return self.error(400, "The shop computer cannot remove itself")
            with lock:
                if parts[2] not in store.state["devices"]:
                    return self.error(404, "No such device")
                store.remove_device(parts[2])
            return self.reply(200, {"ok": True})
        return self.error(404, "Not found")


# ---------------------------------------------------------------- commands

def load_config(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def cert_fingerprint(cert_path):
    with open(cert_path, "r", encoding="ascii") as f:
        der = ssl.PEM_cert_to_DER_cert(f.read())
    digest = hashlib.sha256(der).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def new_setup_code(cfg):
    alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
    code = "".join(secrets.choice(alphabet) for _ in range(12))
    os.makedirs(cfg["data"], exist_ok=True)
    s = Store.__new__(Store)
    s.setup_path = os.path.join(cfg["data"], "setup-code.sha256")
    s.set_setup_code_hash(sha256_hex(code))
    return code


def connection_line(cfg, code):
    host = cfg.get("publicAddress", "")
    port = int(cfg.get("port", 443))
    address = host if port == 443 else f"{host}:{port}"
    return f"pharmaapp-server:{address}|{cert_fingerprint(cfg['cert'])}|{code}"


class RelayServer(ThreadingHTTPServer):
    daemon_threads = True

    # Phones on mobile data often drop connections; that is normal and not worth a full error report
    def handle_error(self, request, client_address):
        err = sys.exc_info()[1]
        if isinstance(err, (ConnectionError, TimeoutError, ssl.SSLError, OSError)):
            return
        super().handle_error(request, client_address)


def serve(cfg):
    global store
    store = Store(cfg["data"])

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cfg["cert"], cfg["key"])

    httpd = RelayServer((cfg.get("listen", "0.0.0.0"), int(cfg.get("port", 443))), Handler)
    # The TLS handshake happens in each request's own thread, so a slow client cannot block others
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True, do_handshake_on_connect=False)

    def cleaner():
        while True:
            try:
                with lock:
                    store.cleanup()
            except Exception as e:  # keep running whatever happens
                sys.stderr.write(f"cleanup error: {e}\n")
            time.sleep(3600)

    threading.Thread(target=cleaner, daemon=True).start()
    sys.stderr.write(f"PharmaApp relay listening on port {cfg.get('port', 443)}\n")
    httpd.serve_forever()


def main():
    p = argparse.ArgumentParser(description="PharmaApp relay server")
    p.add_argument("command", choices=["serve", "setup-code", "connection-line"])
    p.add_argument("--config", default="/etc/pharmaapp-relay/config.json")
    args = p.parse_args()
    cfg = load_config(args.config)

    if args.command == "serve":
        serve(cfg)
    elif args.command in ("setup-code", "connection-line"):
        code = new_setup_code(cfg)
        print()
        print("Copy this whole line into PharmaApp on the shop computer (Admin > Server):")
        print()
        print("    " + connection_line(cfg, code))
        print()
        print("It can be used once. Making a new one disconnects the old shop computer.")


if __name__ == "__main__":
    main()
