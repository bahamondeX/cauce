"""Disposable, single-process loopback service. All state is private to one fixture."""
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
import time
import uuid

DB = "reference.sqlite"
STAGE = Path("staging")
PREFIX = 4096
NAME = re.compile(r"[a-z0-9-]{1,64}")


def observe(rid, event, **fields):
    with open("origin.jsonl", "a") as log:
        log.write(json.dumps(dict(rid=rid, event=event, **fields)) + "\n")


def lookup(db, key):
    row = db.execute("SELECT id, dest, digest FROM operations WHERE key=?", (key,)).fetchone()
    return dict(operation=row[0], destination=row[1], sha256=row[2]) if row else None


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, body=b""):
        if isinstance(body, dict):
            body = json.dumps(body, sort_keys=True).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        rid = self.headers["X-Request-ID"]
        observe(rid, "query", path=self.path, traceparent=self.headers.get("traceparent"))
        group, _, name = self.path.lstrip("/").partition("/")
        with closing(sqlite3.connect(DB)) as db:
            if group == "operations":
                item = lookup(db, name)
            elif group == "objects":
                row = db.execute("SELECT body FROM objects WHERE dest=?", (name,)).fetchone()
                item = row[0] if row else None
            else:
                item = None
        self.reply(404 if item is None else 200, item if item is not None else b"")

    def do_POST(self):
        self.connection.settimeout(5)
        dest = self.path.removeprefix("/objects/")
        key = self.headers.get("Idempotency-Key", "")
        expected = self.headers.get("X-Content-SHA256", "")
        length = self.headers.get("Content-Length", "")
        if (not self.path.startswith("/objects/") or not NAME.fullmatch(dest) or not NAME.fullmatch(key)
                or not re.fullmatch("[0-9a-f]{64}", expected) or not length.isdecimal()
                or not 0 < int(length) <= 65536):
            return self.reply(400)
        rid = self.headers["X-Request-ID"]
        with tempfile.NamedTemporaryFile(dir=STAGE, prefix="upload-") as tmp:
            head = self.rfile.read(min(PREFIX, int(length)))
            tmp.write(head)
            tmp.flush()
            observe(rid, "staged", key=key, dest=dest, bytes=len(head))
            if self.headers.get("X-Fixture-Gate") == "pause":
                deadline = time.monotonic() + 5
                while not Path("resume").exists():
                    if time.monotonic() >= deadline:
                        return self.reply(503)
                    time.sleep(.01)
            tail = self.rfile.read(int(length) - len(head))
            tmp.write(tail)
            tmp.seek(0)
            data = tmp.read()
            if len(data) != int(length):
                observe(rid, "incomplete", bytes=len(data))
                return
            if hashlib.sha256(data).hexdigest() != expected:
                return self.reply(422)
            with closing(sqlite3.connect(DB, timeout=2)) as db, db:
                db.execute("BEGIN IMMEDIATE")
                existing = lookup(db, key)
                if existing:
                    if (existing["destination"], existing["sha256"]) != (dest, expected):
                        return self.reply(409)
                    result = existing
                else:
                    if db.execute("SELECT 1 FROM objects WHERE dest=?", (dest,)).fetchone():
                        return self.reply(409)
                    db.execute("INSERT INTO objects VALUES(?,?)", (dest, data))
                    db.execute("INSERT INTO operations VALUES(?,?,?,?,?)",
                               (key, uuid.uuid4().hex, dest, expected, rid))
                    result = lookup(db, key)
        observe(rid, "replayed" if existing else "committed", key=key,
                traceparent=self.headers.get("traceparent"), **result)
        if not existing and self.headers.get("X-Fixture-Gate") == "lose-ack":
            self.close_connection = True
            return
        self.reply(200 if existing else 201, result)

    def finish(self):
        try:
            super().finish()
        finally:
            if getattr(self, "headers", None) and self.command == "POST":
                observe(self.headers["X-Request-ID"], "handler_finished", key=self.headers.get("Idempotency-Key"))

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    STAGE.mkdir(exist_ok=True)
    for orphan in STAGE.glob("upload-*"):
        orphan.unlink()
    with closing(sqlite3.connect(DB)) as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS objects(dest TEXT PRIMARY KEY, body BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS operations(key TEXT PRIMARY KEY, id TEXT UNIQUE NOT NULL,
                dest TEXT UNIQUE NOT NULL, digest TEXT NOT NULL, rid TEXT NOT NULL);
        """)
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
