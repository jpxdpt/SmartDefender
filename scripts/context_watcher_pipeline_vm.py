"""Exercise the contextual filesystem watcher pipeline in a dedicated VM only.

This script performs harmless create/modify/rename/remove operations only in
its own temporary directory. It does not install software or access external
networks. Do not run it on a host whose filesystem activity must not be captured.
"""
import hashlib
import json
import os
import pathlib
import secrets
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request

from live_demo import BIN

ROOT = pathlib.Path(__file__).resolve().parents[1]
TIMEOUT = 25
CAPTURE_SECONDS = 12
EXPECTED = {
    "filesystem.created",
    "filesystem.modified",
    "filesystem.renamed",
    "filesystem.removed",
}


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def invoke(*args, env=None):
    return subprocess.run(
        [str(BIN), *map(str, args)], cwd=ROOT, env=env or os.environ.copy(),
        text=True, capture_output=True, timeout=TIMEOUT,
    )


def result(*args):
    completed = invoke(*args)
    if completed.returncode:
        raise RuntimeError(
            f"{args[0]} failed ({completed.returncode}): {completed.stderr.strip()}"
        )
    return json.loads(completed.stdout) if completed.stdout.strip() else {}


def readiness(proc, phrase, timeout=8):
    lines = []
    done = threading.Event()

    def read_line():
        lines.append(proc.stderr.readline())
        done.set()

    threading.Thread(target=read_line, daemon=True).start()
    if not done.wait(timeout):
        raise RuntimeError(f"timed out waiting for readiness: {phrase}")
    if phrase not in lines[0]:
        raise RuntimeError(f"process did not report readiness: {lines[0].strip()}")


def stop(proc):
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
    try:
        proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate(timeout=5)


def api_json(port, token, endpoint):
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{endpoint}",
        headers={"Authorization": "Bearer " + token},
    )
    with urllib.request.urlopen(request, timeout=4) as response:
        return json.load(response)


def perform_benign_actions(folder):
    original = folder / "sample-a.txt"
    renamed = folder / "sample-b.txt"
    original.write_text("benign fixture\n", encoding="utf-8")
    time.sleep(0.25)
    original.write_text("benign fixture modified\n", encoding="utf-8")
    time.sleep(0.25)
    original.rename(renamed)
    time.sleep(0.25)
    renamed.unlink()


def main():
    if not BIN.is_file():
        raise SystemExit(
            f"Defender binary unavailable: {BIN}; use a prebuilt binary in the VM."
        )

    with tempfile.TemporaryDirectory(prefix="defender-context-vm-") as temporary:
        base = pathlib.Path(temporary)
        watch = base / "watch"
        watch.mkdir()
        journals = base / "journals"
        journals.mkdir()
        queue = base / "queue.db"
        endpoint = "CONTEXT-VM-" + secrets.token_hex(4).upper()
        collector_token = secrets.token_hex(32)
        operator_token = secrets.token_hex(32)
        collector_port = free_port()
        dashboard_port = free_port()
        while dashboard_port == collector_port:
            dashboard_port = free_port()

        enrollment = base / "enrollment.json"
        enrollment.write_text(json.dumps({"organizations": [{
            "id": "context-vm-lab",
            "endpoints": [{
                "id": endpoint,
                "token_sha256": hashlib.sha256(
                    collector_token.encode()
                ).hexdigest(),
            }],
        }]}), encoding="utf-8")
        operators = base / "operators.json"
        operators.write_text(json.dumps({"operators": [{
            "id": "context-vm-analyst",
            "organization": "context-vm-lab",
            "role": "analyst",
            "token_sha256": hashlib.sha256(operator_token.encode()).hexdigest(),
        }]}), encoding="utf-8")

        processes = []
        capture = collector = dashboard = None
        try:
            capture = subprocess.Popen(
                [str(BIN), "queue-capture-files-context", endpoint, str(watch),
                 str(CAPTURE_SECONDS), str(queue)],
                cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True,
            )
            processes.append(capture)
            readiness(capture, "Observação de pasta ativa")

            perform_benign_actions(watch)
            capture_out, capture_err = capture.communicate(
                timeout=CAPTURE_SECONDS + 8
            )
            if capture.returncode:
                raise RuntimeError(
                    f"capture failed ({capture.returncode}): {capture_err.strip()}"
                )
            queued = result("queue-status", queue).get("events", 0)
            if queued <= 0:
                raise RuntimeError("watcher captured no events")

            collector = subprocess.Popen(
                [str(BIN), "serve-collector-lab", str(journals),
                 str(enrollment), "examples/files-context-rules.yaml",
                 str(collector_port)],
                cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                text=True,
            )
            processes.append(collector)
            readiness(collector, "Collector multi-org LAB")
            sent = invoke(
                "queue-send-local", str(queue), str(collector_port),
                env={**os.environ, "DEFENDER_LAB_TOKEN": collector_token},
            )
            if sent.returncode:
                raise RuntimeError(f"queue sender failed: {sent.stderr.strip()}")
            delivered = json.loads(sent.stdout).get("acknowledged_events", 0)
            if delivered != queued:
                raise RuntimeError("acknowledged count differs from queued count")

            dashboard = subprocess.Popen(
                [str(BIN), "serve-operators-lab", str(journals),
                 str(operators), str(dashboard_port)],
                cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                text=True,
            )
            processes.append(dashboard)
            readiness(dashboard, "Painel de operadores LAB")

            status = result("queue-status", queue)
            if status.get("events", 0) > 0:
                raise RuntimeError("events were captured but not delivered")

            telemetry = api_json(dashboard_port, operator_token, "/api/telemetry")
            recent = telemetry.get("recent_events", [])
            categories = sorted({
                event.get("event_type") for event in recent
                if isinstance(event.get("event_type"), str)
                and event.get("source") == "filesystem.notify"
            })
            if not categories:
                raise RuntimeError("delivered queue produced no filesystem telemetry")

            journal = journals / "context-vm-lab.db"
            alerts_result = invoke("alerts", journal)
            if alerts_result.returncode:
                raise RuntimeError(f"alerts query failed: {alerts_result.stderr.strip()}")
            alerts = [
                json.loads(line) for line in alerts_result.stdout.splitlines()
                if line.strip()
            ]
            missing = sorted(EXPECTED - set(categories))
            print(json.dumps({
                "result": "observed" if not missing else "inconclusive",
                "captured_queue_events": queued,
                "delivered_queue_events": delivered,
                "pending_queue_events": status.get("events", 0),
                "observed_filesystem_categories": categories,
                "missing_expected_categories": missing,
                "journal_alert_count": len(alerts),
                "journal_alerts": alerts,
                "note": (
                    "Benign filesystem activity only; alerts are reported as "
                    "observations, not classified as attacks."
                ),
            }, indent=2))
        finally:
            for proc in reversed(processes):
                stop(proc)


if __name__ == "__main__":
    main()
