"""Synthetic context/legacy pipeline check. Run only in a dedicated isolated VM.

Requires a prebuilt Defender binary (no build/install/network is performed).
This uses queue-add JSONL; it tests transport, not filesystem watcher capture.
"""
import hashlib
import json
import os
import pathlib
import queue as thread_queue
import secrets
import socket
import subprocess
import tempfile
import threading
import urllib.error
import urllib.request

from live_demo import BIN

ROOT = pathlib.Path(__file__).resolve().parents[1]
TIMEOUT = 25


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def run(*args, expected=0, env=None):
    p = subprocess.run(
        [str(BIN), *map(str, args)], cwd=ROOT, text=True,
        capture_output=True, timeout=TIMEOUT, env=env or os.environ.copy(),
    )
    assert p.returncode == expected, (p.returncode, p.stdout, p.stderr)
    return json.loads(p.stdout) if p.stdout.strip() else None


def spawn(*args, env=None):
    return subprocess.Popen(
        [str(BIN), *map(str, args)], cwd=ROOT, env=env or os.environ.copy(),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )


def stop(proc):
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.communicate(timeout=5)


def await_ready(proc, phrase):
    lines = thread_queue.Queue()
    threading.Thread(target=lambda: lines.put(proc.stderr.readline()), daemon=True).start()
    try:
        line = lines.get(timeout=8)
    except thread_queue.Empty:
        raise AssertionError(f"server readiness timed out: {phrase}") from None
    assert phrase in line, line


def read_alerts(db):
    p = subprocess.run(
        [str(BIN), "alerts", str(db)], cwd=ROOT, text=True,
        capture_output=True, timeout=TIMEOUT,
    )
    assert p.returncode == 0, (p.returncode, p.stderr)
    return [json.loads(line) for line in p.stdout.splitlines() if line.strip()]
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate(timeout=5)


def jsonl(path, events):
    path.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")


def events(endpoint, prefix, kinds):
    return [
        {
            "schema_version": 1, "event_id": f"{prefix}-{i}",
            "endpoint_id": endpoint, "source": "filesystem.notify",
            "timestamp_utc": f"2026-12-24T12:00:{i:02d}Z",
            "event_type": kind,
        }
        for i, kind in enumerate(kinds)
    ]


def api(url, token, path):
    req = urllib.request.Request(
        url + path, headers={"Authorization": "Bearer " + token},
    )
    with urllib.request.urlopen(req, timeout=3) as response:
        return json.load(response)


def scenario(base, name, rule_file, kinds, should_alert):
    root = base / name
    root.mkdir()
    endpoint = "SYN-" + name.upper()
    token = secrets.token_hex(32)
    queue, dbroot = root / "queue.db", root / "journals"
    dbroot.mkdir()
    cfg = root / "enrollment.json"
    cfg.write_text(json.dumps({"organizations": [{
        "id": "synthetic-lab",
        "endpoints": [{"id": endpoint, "token_sha256":
                       hashlib.sha256(token.encode()).hexdigest()}],
    }]}), encoding="utf-8")
    fixture = root / "events.jsonl"
    batch = events(endpoint, name, kinds)
    jsonl(fixture, batch)
    assert run("queue-add", queue, fixture)["queued"]
    # Re-enqueue the exact fixture: transport deduplicates IDs, no extra alert.
    assert not run("queue-add", queue, fixture)["queued"]
    collector_port, dash_port = free_port(), free_port()
    while dash_port == collector_port:
        dash_port = free_port()
    collector = dashboard = None
    try:
        report = run(
            "queue-run-local", queue, collector_port, 12,
            env={**os.environ, "DEFENDER_LAB_TOKEN": token},
        )
        assert report["retryable_failures"] >= 1
        assert report["pending"]["events"] == len(batch)
        collector = spawn(
            "serve-collector-lab", dbroot, cfg, rule_file, collector_port,
        )
        await_ready(collector, "Collector multi-org LAB")
        sent = run("queue-send-local", queue, collector_port,
                   env={**os.environ, "DEFENDER_LAB_TOKEN": token})
        assert sent["acknowledged_events"] == len(batch)
        assert run("queue-status", queue)["events"] == 0

        db = dbroot / "synthetic-lab.db"
        alerts = read_alerts(db)
        assert len(alerts) == (1 if should_alert else 0), alerts
        # A fresh queue permits an identical retransmission without violating
        # the first queue's monotonic timestamp; this tests journal deduplication.
        duplicate_queue = root / "duplicate-queue.db"
        assert run("queue-add", duplicate_queue, fixture)["queued"]
        run("queue-send-local", duplicate_queue, collector_port,
            env={**os.environ, "DEFENDER_LAB_TOKEN": token})
        assert len(read_alerts(db)) == len(alerts)
        dashboard_token = secrets.token_hex(32)
        operators = root / "operators.json"
        operators.write_text(json.dumps({"operators": [{
            "id": "synthetic-analyst", "organization": "synthetic-lab",
            "role": "analyst",
            "token_sha256": hashlib.sha256(dashboard_token.encode()).hexdigest(),
        }]}), encoding="utf-8")
        dashboard = spawn("serve-operators-lab", dbroot, operators, dash_port)
        await_ready(dashboard, "Painel de operadores LAB")
        data = api(f"http://127.0.0.1:{dash_port}", dashboard_token, "/api/telemetry")
        assert len(data["recent_events"]) == len(batch), data
        assert {e["event_type"] for e in data["recent_events"]} == set(kinds)
        assert all(isinstance(e["event_type"], str) for e in data["recent_events"])
        assert len(read_alerts(db)) == (1 if should_alert else 0)
    finally:
        stop(dashboard)
        stop(collector)


if not BIN.is_file():
    raise SystemExit(f"Defender binary unavailable: {BIN}; build it before running in the VM.")

with tempfile.TemporaryDirectory(prefix="defender-context-pipeline-") as tmp:
    base = pathlib.Path(tmp)
    scenario(
        base, "context", "examples/files-context-rules.yaml",
        ["filesystem.modified", "filesystem.renamed", "filesystem.removed",
         "filesystem.modified", "filesystem.modified"],
        True,
    )
    scenario(
        base, "legacy", "examples/files-rules.yaml",
        ["filesystem.change"] * 5, True,
    )

print("PASS: synthetic queue transport, offline-to-loopback retry, context and legacy rules, journal/API event types, one alert despite duplicate IDs. No watcher/host collection.")
