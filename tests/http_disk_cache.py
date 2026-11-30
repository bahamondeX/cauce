#!/usr/bin/env python3
"""Disk-tier read, quota, recovery, and invalidation over real HTTP sockets."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import errno
import hashlib
import http.client
from pathlib import Path
import http.server
import json
import os
import signal
import subprocess
import tempfile
import threading
import time
import unittest

from content_handlers import request, settings, wait
from http_cache import Origin
from integration import BIN, port


LARGE_PAYLOAD = bytes(range(256)) * 16384


def quota_payload(version):
    return str(version).encode() * 4096


class DiskOrigin(Origin):
    def do_GET(self):
        if self.path.startswith("/quota-write/"):
            with self.server.lock:
                self.server.calls[self.path] += 1
                version = self.server.version
            self.reply(200, quota_payload(version), Cache_Control="public, max-age=60")
            return
        if self.path.startswith("/disk-large/"):
            with self.server.lock:
                self.server.calls[self.path] += 1
            self.reply(200, LARGE_PAYLOAD, Cache_Control="public, max-age=60")
            return
        super().do_GET()


class DiskCache(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name).resolve()
        if mount := os.environ.get("CAUCE_DISK_CACHE_MOUNT"):
            storage = tempfile.TemporaryDirectory(dir=mount)
            self.addCleanup(storage.cleanup)
            self.storage = Path(storage.name)
        else:
            self.storage = self.path / "disk"
        self.config = self.path / "cauce.yaml"
        self.origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), DiskOrigin)
        self.origin.calls, self.origin.lock = Counter(), threading.Lock()
        self.origin.entered, self.origin.release = threading.Event(), threading.Event()
        self.origin.version = 1
        self.origin.validators = []
        threading.Thread(target=self.origin.serve_forever, daemon=True).start()
        self.addCleanup(self.origin.server_close)
        self.addCleanup(self.origin.shutdown)
        self.listen = port()
        config = settings()
        config["http_policy"] = {"upstream": {"cache_revalidate": True}}
        config.update(listen=f"127.0.0.1:{self.listen}", admin=f"127.0.0.1:{port()}")
        config["upstreams"] = config["upstreams"][:1]
        config["upstreams"][0]["address"] = f"127.0.0.1:{self.origin.server_port}"
        config["routes"] = [{"id":"disk", "host":"localhost", "path_prefix":"/", "upstreams":["python"],
                            "cache":{"max_size": "16KiB", "max_entry_size":"4KiB", "max_entries":64,
                                     "max_fills":2, "disk":{"directory":str(self.storage),"max_size":"32KiB"}}}]
        self.config.write_text(json.dumps({"version":1, "proxy":config}))
        self.start()

    def start(self, env=None):
        self.log = self.path / f"gateway-{time.monotonic_ns()}.log"
        with self.log.open("w") as stderr:
            self.proxy = subprocess.Popen([BIN, self.config], cwd=self.path, stderr=stderr, env=env)
        process = self.proxy
        def finish():
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=8)
        self.addCleanup(finish)
        wait(self.log, '"started"', self.proxy)

    def stop(self, crash=False):
        self.proxy.send_signal(signal.SIGKILL if crash else signal.SIGTERM)
        self.proxy.wait(timeout=8)

    def get(self, url, cache_only=False, method="GET"):
        headers = {"Cache-Control":"only-if-cached"} if cache_only else {}
        return request(self.listen, url, method, headers)

    def objects(self):
        return list(self.storage.glob("*.cauce-object"))

    def await_disk(self, predicate):
        deadline = time.monotonic() + 3
        while not predicate():
            self.assertLess(time.monotonic(), deadline, self.log.read_text())
            time.sleep(0.025)

    def test_disk_miss_memory_eviction_and_clean_restart(self):
        for index in range(4):
            self.assertEqual(self.get(f"/weighted/{index}")[0], 200)
        self.await_disk(lambda: len(self.objects()) == 4)
        first = self.get("/weighted/0", cache_only=True)
        self.assertEqual(first[2], b"x" * 4096)
        self.assertEqual(self.origin.calls["/weighted/0"], 1)
        self.stop()
        self.assertTrue((self.storage / "clean").is_file())
        self.start()
        self.assertEqual(self.get("/weighted/0", cache_only=True, method="HEAD")[0], 200)
        self.assertEqual(self.get("/weighted/0")[2], b"x" * 4096)
        self.assertEqual(self.origin.calls["/weighted/0"], 1)
        self.assertEqual(sum(p.stat().st_size for p in self.objects()) <= 32 * 1024, True)

    def test_revalidation_metadata_and_invalidation_survive_clean_restart(self):
        target = "/conditional"
        self.assertEqual(self.get(target)[2], b"response 1")
        self.await_disk(lambda: len(self.objects()) == 1)
        self.stop()
        self.start()
        refreshed = request(self.listen, target, headers={"Cache-Control": "no-cache"})
        self.assertEqual((refreshed[0], refreshed[1]["x-metadata"], refreshed[2]), (200, "renewed", b"response 1"))
        self.stop()
        self.start()
        cached = self.get(target, cache_only=True)
        self.assertEqual((cached[0], cached[1]["x-metadata"], cached[2]), (200, "renewed", b"response 1"))
        self.assertEqual(self.origin.calls[target], 2)
        self.assertEqual(self.get(target, method="POST")[0], 204)
        self.await_disk(lambda: not self.objects())
        self.stop()
        self.start()
        self.assertEqual(self.get(target, cache_only=True)[0], 504)

    def test_corrupt_entry_and_ungraceful_restart_are_safe(self):
        self.get("/default")
        self.await_disk(lambda: len(self.objects()) == 1)
        self.stop()
        with self.objects()[0].open("r+b") as damaged:
            damaged.seek(-1, os.SEEK_END)
            damaged.write(b"\x00\x01")
        self.start()
        self.assertEqual(self.get("/default", cache_only=True)[0], 504)
        self.get("/default")
        self.await_disk(lambda: len(self.objects()) == 1)
        self.stop(crash=True)
        self.start()
        self.assertEqual(self.get("/default", cache_only=True)[0], 504)
        self.assertEqual(self.objects(), [])

    def test_concurrent_same_key_fills_publish_a_single_complete_disk_object(self):
        with ThreadPoolExecutor(max_workers=8) as client:
            requests = [client.submit(self.get, "/race") for _ in range(8)]
            try:
                self.assertTrue(self.origin.entered.wait(timeout=2))
                self.assertEqual(self.objects(), [])
            finally:
                self.origin.release.set()
            for pending in requests:
                status, _, body = pending.result(timeout=4)
                self.assertEqual((status, body), (200, b"response 1"))
        self.await_disk(lambda: len(self.objects()) == 1)
        self.stop()
        self.start()
        self.assertEqual(self.get("/race", cache_only=True)[2], b"response 1")
        self.assertEqual(self.origin.calls["/race"], 1)

    def add_uncached_route(self):
        config = json.loads(self.config.read_text())
        config["proxy"]["routes"].insert(0, {
            "id": "uncached", "host": "localhost", "path_match": "exact",
            "path_prefix": "/independent", "upstreams": ["python"],
        })
        return config

    def start_with_write_gate(self, **env):
        gate = self.path / "gate"
        gate.mkdir()
        self.start(env={**os.environ, "LD_PRELOAD": os.environ["CAUCE_DISK_WRITE_BARRIER"],
                        "CAUCE_TEST_DISK_DIRECTORY": str(self.storage), "CAUCE_TEST_DISK_GATE": str(gate), **env})
        return gate

    @unittest.skipUnless(os.environ.get("CAUCE_DISK_WRITE_BARRIER"), "requires the Linux disk-write injector")
    def test_crash_with_reserved_replacement_restarts_cold(self):
        self.check_interrupted_replacement(after_rename=False)

    @unittest.skipUnless(os.environ.get("CAUCE_DISK_WRITE_BARRIER"), "requires the Linux disk-write injector")
    def test_crash_after_rename_before_index_update_restarts_cold(self):
        self.check_interrupted_replacement(after_rename=True)

    @unittest.skipUnless(os.environ.get("CAUCE_DISK_WRITE_BARRIER"), "requires the Linux disk-write injector")
    def test_shutdown_deadline_with_reserved_replacement_restarts_cold(self):
        self.stop()
        config = json.loads(self.config.read_text())
        config["proxy"]["limits"]["shutdown_ms"] = 200
        self.config.write_text(json.dumps(config))
        self.start()
        self.check_interrupted_replacement(after_rename=False, shutdown_ms=200)

    def check_interrupted_replacement(self, *, after_rename, shutdown_ms=None):
        key = "/quota-write/recovery"
        self.assertEqual(self.get(key)[2], quota_payload(1))
        self.await_disk(lambda: len(self.objects()) == 1)
        self.stop()
        original, = self.objects()
        original_bytes = original.read_bytes()
        self.assertTrue((self.storage / "clean").is_file())

        gate = self.start_with_write_gate(
            **({"CAUCE_TEST_DISK_AFTER_RENAME": "1"} if after_rename else {})
        )
        marker = "renamed" if after_rename else "entered"
        self.assertEqual(self.get(key, cache_only=True)[2], quota_payload(1))
        with self.origin.lock:
            self.origin.version = 2
        shutdown = {}
        try:
            replacement = request(self.listen, key, headers={"Cache-Control": "no-cache"})
            self.assertEqual((replacement[0], replacement[2]), (200, quota_payload(2)))
            self.await_disk(lambda: (gate / marker).is_file())
            self.assertEqual(self.objects(), [original])
            renamed_bytes = original.read_bytes()
            parts = list(self.storage.glob("*.cauce-part"))
            if after_rename:
                self.assertEqual(parts, [])
                self.assertNotEqual(renamed_bytes, original_bytes)
                self.assertEqual(renamed_bytes[-32 - 4096:-32], quota_payload(2))
            else:
                part, = parts
                self.assertEqual(part.stat().st_size, 4)
                self.assertEqual(renamed_bytes, original_bytes)
            if shutdown_ms is None:
                self.stop(crash=True)
                self.assertEqual(self.proxy.returncode, -signal.SIGKILL)
            else:
                began = time.monotonic()
                self.proxy.send_signal(signal.SIGTERM)
                self.assertEqual(self.proxy.wait(timeout=3), 0)
                shutdown = {
                    "signal": "SIGTERM", "exit_status": self.proxy.returncode,
                    "configured_shutdown_ms": shutdown_ms,
                    "exit_elapsed_ms": round((time.monotonic() - began) * 1000),
                    "fixture_wait_limit_ms": 3000, "clean_marker_written": False,
                    "temporary_bytes_after_exit": part.stat().st_size,
                }
        finally:
            if self.proxy.poll() is None:
                (gate / "release").touch()
        self.assertFalse((gate / "release").exists())
        self.assertFalse((self.storage / "clean").exists())
        self.assertEqual(original.read_bytes(), renamed_bytes)
        self.assertEqual(list(self.storage.glob("*.cauce-part")), parts)
        if not after_rename:
            self.assertEqual(part.stat().st_size, 4)

        self.start()
        missed = self.get(key, cache_only=True)[0]
        self.assertEqual(missed, 504)
        self.assertEqual(self.origin.calls[key], 2)
        self.assertEqual(self.objects(), [])
        self.assertEqual(list(self.storage.glob("*.cauce-part")), [])
        with self.origin.lock:
            self.origin.version = 3
        fresh = self.get(key)
        self.assertEqual((fresh[0], fresh[2]), (200, quota_payload(3)))
        self.await_disk(lambda: len(self.objects()) == 1)
        self.stop()
        self.start()
        restored = self.get(key, cache_only=True)
        self.assertEqual((restored[0], restored[2]), (200, quota_payload(3)))
        self.assertEqual(self.origin.calls[key], 3)
        print(json.dumps({"gate_marker": marker,
                          "temporary_files_at_crash": len(parts),
                          "destination_body_version_at_crash": 2 if after_rename else 1,
                          "destination_sha256_at_crash": hashlib.sha256(renamed_bytes).hexdigest(),
                          "cold_restart_cache_only_status": missed,
                          "old_and_partial_removed": True,
                          "fresh_disk_hit_status": restored[0],
                          "fresh_disk_body_bytes": len(restored[2]),
                          "origin_requests": self.origin.calls[key], **shutdown}))

    @unittest.skipUnless(os.environ.get("CAUCE_DISK_WRITE_BARRIER"), "requires the Linux disk-write injector")
    def test_blocked_disk_write_isolates_uncached_traffic_and_publishes_complete_object(self):
        self.stop()
        self.config.write_text(json.dumps(self.add_uncached_route()))
        gate = self.start_with_write_gate()

        target = "/weighted/blocked"
        body = b"x" * 4096
        try:
            self.assertEqual(self.get(target)[2], body)
            self.await_disk(lambda: (gate / "entered").is_file())
            part, = self.storage.glob("*.cauce-part")
            self.assertEqual(part.stat().st_size, 4)
            self.assertEqual(self.objects(), [])
            independent = self.get("/independent")
            self.assertEqual((independent[0], independent[2]), (200, b"response 1"))
            self.assertEqual(self.origin.calls["/independent"], 1)
            cached = self.get(target, cache_only=True)
            self.assertEqual((cached[0], cached[2]), (200, body))
            staged_bytes = part.stat().st_size
            published_while_blocked = len(self.objects())
            self.assertEqual(staged_bytes, 4)
            self.assertEqual(published_while_blocked, 0)
        finally:
            (gate / "release").touch()
        self.await_disk(lambda: len(self.objects()) == 1)
        self.assertFalse(part.exists())
        self.assertNotIn("disk_cache_write_failed", self.log.read_text())
        self.stop()
        self.start()
        restored = self.get(target, cache_only=True)
        self.assertEqual((restored[0], restored[2]), (200, body))
        self.assertEqual(self.origin.calls[target], 1)
        print(json.dumps({"staged_bytes_while_blocked": staged_bytes,
                          "published_objects_while_blocked": published_while_blocked,
                          "uncached_status_while_blocked": independent[0],
                          "memory_body_bytes_while_blocked": len(cached[2]),
                          "restored_disk_body_bytes": len(restored[2]),
                          "target_origin_requests": self.origin.calls[target]}))

    @unittest.skipUnless(os.environ.get("CAUCE_DISK_WRITE_BARRIER"), "requires the Linux disk-write injector")
    def test_cold_disk_hit_during_same_zone_write(self):
        self.stop()
        config = self.add_uncached_route()
        proxy = config["proxy"]
        other = self.path / "other-disk"
        same_zone = proxy["routes"][-1]
        proxy["routes"].insert(0, same_zone | {
            "id": "other", "path_match": "exact", "path_prefix": "/other-zone",
            "cache": same_zone["cache"] | {"disk": {"directory": str(other), "max_size": "32KiB"}},
        })
        self.config.write_text(json.dumps(config))
        self.start()
        cold, other_key, written = "/cold-disk", "/other-zone", "/weighted/blocked"
        for path in (cold, other_key):
            self.assertEqual(self.get(path)[2], b"response 1")
        self.await_disk(lambda: len(self.objects()) == 1 and len(list(other.glob("*.cauce-object"))) == 1)
        original, = self.objects()
        original_sha = hashlib.sha256(original.read_bytes()).hexdigest()
        self.stop()
        self.assertTrue((self.storage / "clean").is_file() and (other / "clean").is_file())
        token = "disk-cache-lab-only-admin-token-32"
        gate = self.start_with_write_gate(CAUCE_ADMIN_TOKEN=token)
        admin_port = int(proxy["admin"].rsplit(":", 1)[1])

        def active_requests():
            status, _, body = request(admin_port, "/metrics", headers={"Authorization": f"Bearer {token}"})
            self.assertEqual(status, 200)
            return int(next(line.split()[1] for line in body.splitlines()
                            if line.startswith(b"cauce_requests_active ")))

        payload = b"x" * 4096
        expect_progress = os.environ.get("CAUCE_EXPECT_COLD_READ_PROGRESS") == "1"
        with ThreadPoolExecutor(max_workers=1) as client:
            try:
                self.assertEqual(self.get(written)[2], payload)
                self.await_disk(lambda: (gate / "entered").is_file() and active_requests() == 0)
                part, = self.storage.glob("*.cauce-part")
                self.assertEqual(part.stat().st_size, 4)
                pending = client.submit(self.get, cold, True)
                if expect_progress:
                    same_hit = pending.result(timeout=2)
                    self.assertEqual((same_hit[0], same_hit[2]), (200, b"response 1"))
                else:
                    self.await_disk(lambda: active_requests() == 1)
                    self.assertFalse(pending.done())
                independent = self.get("/independent")
                self.assertEqual((independent[0], independent[2]), (200, b"response 1"))
                other_hit = self.get(other_key, cache_only=True)
                self.assertEqual((other_hit[0], other_hit[2]), (200, b"response 1"))
                if not expect_progress:
                    with self.assertRaises(TimeoutError):
                        pending.result(timeout=0.25)
                    self.assertFalse(pending.done())
                    self.assertEqual(active_requests(), 1)
                self.assertEqual(part.stat().st_size, 4)
                self.assertEqual(self.objects(), [original])
            finally:
                (gate / "release").touch()
            restored = pending.result(timeout=3)
        self.assertEqual((restored[0], restored[2]), (200, b"response 1"))
        self.await_disk(lambda: len(self.objects()) == 2)
        self.assertFalse(part.exists())
        self.assertEqual(hashlib.sha256(original.read_bytes()).hexdigest(), original_sha)
        self.stop()
        self.start()
        for path, expected in ((cold, b"response 1"), (written, payload), (other_key, b"response 1")):
            hit = self.get(path, cache_only=True)
            self.assertEqual((hit[0], hit[2]), (200, expected))
        counts = {path: self.origin.calls[path] for path in (cold, written, other_key, "/independent")}
        self.assertEqual(set(counts.values()), {1})
        print(json.dumps({"same_zone_completed_before_release": expect_progress,
                          "same_zone_pending_window_ms": None if expect_progress else 250,
                          "uncached_status_while_blocked": independent[0],
                          "other_zone_disk_hit_status_while_blocked": other_hit[0],
                          "same_zone_status": restored[0], "original_object_hash_preserved": True,
                          "disk_only_bodies_verified_after_restart": 3, "origin_requests": counts}))

    @unittest.skipUnless(os.environ.get("CAUCE_EXPECT_COLD_READ_PROGRESS") == "1", "requires the candidate binary")
    def test_invalidation_discards_blocked_disk_write(self):
        self.stop()
        gate = self.start_with_write_gate()
        with ThreadPoolExecutor(max_workers=1) as client:
            try:
                self.assertEqual(self.get("/invalidated")[2], b"response 1")
                self.await_disk(lambda: (gate / "entered").is_file())
                part, = self.storage.glob("*.cauce-part")
                invalidation = client.submit(self.get, "/invalidated", False, "POST")
                self.assertEqual(invalidation.result(timeout=2)[0], 204)
                self.assertEqual(part.stat().st_size, 4)
                self.assertEqual(self.objects(), [])
            finally:
                (gate / "release").touch()
        self.await_disk(lambda: not part.exists())
        self.assertEqual(self.objects(), [])
        self.assertEqual(self.get("/invalidated", cache_only=True)[0], 504)
        self.assertEqual(self.get("/invalidated")[2], b"response 2")
        self.await_disk(lambda: len(self.objects()) == 1)
        print(json.dumps({"invalidation_completed_before_release": True,
                          "invalidated_temporary_published": False, "fresh_write_published": True}))

    @unittest.skipUnless(os.environ.get("CAUCE_EXPECT_COLD_READ_PROGRESS") == "1", "requires the candidate binary")
    def test_failed_disk_write_releases_temporary_quota(self):
        self.stop()
        config = json.loads(self.config.read_text())
        cache = config["proxy"]["routes"][0]["cache"]
        cache["max_entries"] = 1
        cache["disk"]["max_size"] = "6KiB"
        self.config.write_text(json.dumps(config))
        gate = self.start_with_write_gate(CAUCE_TEST_DISK_FAIL_ON_RELEASE="1")
        try:
            self.assertEqual(self.get("/weighted/failure")[2], b"x" * 4096)
            self.await_disk(lambda: (gate / "entered").is_file())
            part, = self.storage.glob("*.cauce-part")
            self.assertEqual(part.stat().st_size, 4)
        finally:
            (gate / "release").touch()
        self.await_disk(lambda: "disk_cache_write_failed" in self.log.read_text())
        self.assertFalse(part.exists())
        self.assertEqual(self.objects(), [])
        self.assertEqual(self.get("/weighted/recovered")[2], b"x" * 4096)
        self.await_disk(lambda: len(self.objects()) == 1)
        self.assertLessEqual(self.objects()[0].stat().st_size, 6 * 1024)
        print(json.dumps({"injected_write_error": "EIO", "temporary_cleaned": True,
                          "entry_quota": 1, "byte_quota": 6144, "next_object_published": True}))

    @unittest.skipUnless(os.environ.get("CAUCE_EXPECT_COLD_READ_PROGRESS") == "1", "requires the candidate binary")
    def test_disk_quota_counts_pending_replacement_and_protected_object(self):
        self.stop()
        config = json.loads(self.config.read_text())
        quota = 10 * 1024
        config["proxy"]["routes"][0]["cache"]["disk"]["max_size"] = "10KiB"
        self.config.write_text(json.dumps(config))
        self.start()
        original_key, competing_key = "/quota-write/original", "/quota-write/competing"
        self.assertEqual(self.get(original_key)[2], quota_payload(1))
        self.await_disk(lambda: len(self.objects()) == 1)
        original, = self.objects()
        original_content = original.read_bytes()
        competing_minimum = len(original_content) + 2 * len(quota_payload(1))
        self.assertGreater(competing_minimum, quota)
        self.stop()

        gate = self.start_with_write_gate()
        with self.origin.lock:
            self.origin.version = 2
        try:
            replacement = request(self.listen, original_key, headers={"Cache-Control": "no-cache"})
            self.assertEqual((replacement[0], replacement[2]), (200, quota_payload(2)))
            self.await_disk(lambda: (gate / "entered").is_file())
            part, = self.storage.glob("*.cauce-part")
            self.assertEqual(part.stat().st_size, 4)
            competing = self.get(competing_key)
            self.assertEqual((competing[0], competing[2]), (200, quota_payload(2)))
            cached = self.get(competing_key, cache_only=True)
            self.assertEqual((cached[0], cached[2]), (200, quota_payload(2)))
            self.assertEqual(self.origin.calls[competing_key], 1)
            self.assertEqual(list(self.storage.glob("*.cauce-part")), [part])
            self.assertEqual(part.stat().st_size, 4)
            self.assertEqual(self.objects(), [original])
            self.assertEqual(original.read_bytes(), original_content)
        finally:
            (gate / "release").touch()
        self.stop()
        self.assertTrue((self.storage / "clean").is_file())
        self.assertFalse(list(self.storage.glob("*.cauce-part")))
        self.assertEqual(self.objects(), [original])
        self.assertNotEqual(original.read_bytes(), original_content)
        replacement_size = original.stat().st_size
        self.assertLessEqual(len(original_content) + replacement_size, quota)
        self.start()
        self.assertEqual(self.get(original_key, cache_only=True)[2], quota_payload(2))
        self.assertEqual(self.get(competing_key, cache_only=True)[0], 504)
        self.assertEqual(self.origin.calls[competing_key], 1)
        self.assertEqual(self.get(competing_key)[2], quota_payload(2))
        self.await_disk(lambda: len(self.objects()) == 2)
        size = sum(path.stat().st_size for path in self.objects())
        self.assertLessEqual(size, quota)
        self.stop()
        self.start()
        for path in (original_key, competing_key):
            restored = self.get(path, cache_only=True)
            self.assertEqual((restored[0], restored[2]), (200, quota_payload(2)))
            self.assertEqual(self.origin.calls[path], 2)
        print(json.dumps({"quota_bytes": quota, "original_bytes": len(original_content),
                          "replacement_bytes": replacement_size,
                          "minimum_bytes_for_original_and_both_temporaries": competing_minimum,
                          "temporaries_while_blocked": 1, "staged_bytes_while_blocked": 4,
                          "original_contents_preserved_while_blocked": True,
                          "competing_http_status": competing[0], "competing_disk_status_after_drain": 504,
                          "published_bytes_after_retry": size, "objects_verified_from_disk": 2,
                          "origin_requests": {path: self.origin.calls[path] for path in (original_key, competing_key)}}))

    def test_open_disk_hit_remains_readable_across_quota_eviction(self):
        self.stop()
        config = json.loads(self.config.read_text())
        cache = config["proxy"]["routes"][0]["cache"]
        cache.update(max_size="8MiB", max_entry_size="4MiB")
        cache["disk"]["max_size"] = "6MiB"
        self.config.write_text(json.dumps(config))
        self.start()
        first_path = "/disk-large/first"
        self.assertEqual(self.get(first_path)[2], LARGE_PAYLOAD)
        self.await_disk(lambda: len(self.objects()) == 1)
        first_object, = self.objects()
        self.stop()
        self.start()

        with closing(http.client.HTTPConnection("127.0.0.1", self.listen, timeout=5)) as client:
            client.request(
                "GET", first_path, headers={"Host": "localhost", "Cache-Control": "only-if-cached"}
            )
            with client.getresponse() as reader:
                self.assertEqual(reader.status, 200)
                prefix = reader.read(1024)
                self.assertEqual(prefix, LARGE_PAYLOAD[:1024])
                self.assertEqual(self.get("/disk-large/second")[2], LARGE_PAYLOAD)
                self.await_disk(lambda: not first_object.exists() and len(self.objects()) == 1)
                self.assertLessEqual(sum(path.stat().st_size for path in self.objects()), 6 * 1024 * 1024)
                self.assertEqual(prefix + reader.read(), LARGE_PAYLOAD)
        self.assertEqual(self.origin.calls[first_path], 1)

    @unittest.skipUnless(os.environ.get("CAUCE_DISK_CACHE_MOUNT"), "requires a dedicated small filesystem")
    def test_enospc_then_recovers(self):
        filler = self.storage / "filler"
        with filler.open("wb", buffering=0) as file:
            with self.assertRaises(OSError) as exhausted:
                while True:
                    file.write(b"x" * 4096)
            self.assertEqual(exhausted.exception.errno, errno.ENOSPC)
        self.assertEqual(self.get("/first")[0], 200)
        self.await_disk(lambda: "disk_cache_write_failed" in self.log.read_text())
        self.assertFalse(self.objects())
        self.assertEqual(self.get("/first", cache_only=True)[0], 200)
        filler.unlink()
        self.assertEqual(self.get("/second")[0], 200)
        self.await_disk(lambda: len(self.objects()) == 1)
        self.assertFalse(list(self.storage.glob("*.cauce-part")))

    def test_write_invalidates_disk_and_fifo_eviction_respects_quota(self):
        self.assertEqual(self.get("/mutation")[2], b"response 1")
        self.await_disk(lambda: len(self.objects()) == 1)
        self.assertEqual(self.get("/mutation", method="POST")[0], 204)
        self.assertEqual(self.get("/mutation", cache_only=True)[0], 504)
        self.await_disk(lambda: not self.objects())
        for index in range(12):
            self.assertEqual(self.get(f"/weighted/{index}")[0], 200)
            time.sleep(0.03)
        self.assertLessEqual(sum(p.stat().st_size for p in self.objects()), 32 * 1024)
        self.assertEqual(self.get("/weighted/0", cache_only=True)[0], 504)
        self.assertEqual(self.get("/weighted/11", cache_only=True)[0], 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
