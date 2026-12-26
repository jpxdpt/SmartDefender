"""Measure own ephemeral Defender child processes and genuine benign file events on Linux.
No model, browser, malware, personal files or system actions. The observer polls
the authenticated loopback overview; measurements include this query workload.
"""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import statistics
import subprocess
import threading
import time
import urllib.parse
import urllib.request

from live_demo import BIN, DemoLab

TICKS = os.sysconf('SC_CLK_TCK') if os.name == 'posix' else 0
PAGE = os.sysconf('SC_PAGE_SIZE') if os.name == 'posix' else 0
POLL_SECONDS = 0.10
IDLE_SECONDS = 8.0
BURST_SECONDS = 6.0
ALERT_DEADLINE = 20.0

def read_api(lab, path):
    req = urllib.request.Request(lab.url + path, headers={'Authorization': 'Bearer ' + lab.tokens['analyst']})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=3) as response:
        return json.load(response)

def observe(proc):
    if proc.poll() is not None:
        raise RuntimeError('Owned lab process ended')
    # Only the processes created by this DemoLab instance; no process inventory.
    fields = pathlib.Path('/proc', str(proc.pid), 'stat').read_text().rsplit(')', 1)[1].split()
    if len(fields) < 22 or fields[0] == 'Z':
        raise RuntimeError('Owned lab process sample unavailable')
    return (int(fields[11]) + int(fields[12]), int(fields[21]) * PAGE)

def snapshots(lab):
    return {'endpoint': [observe(lab.capture), observe(lab.sender)],
            'central': [observe(lab.collector), observe(lab.dashboard)]}

def aggregate(samples):
    elapsed = samples[-1][0] - samples[0][0]
    if elapsed <= 0 or len(samples) < 2:
        raise ValueError('Insufficient samples')
    out = {'seconds': round(elapsed, 3), 'samples': len(samples)}
    for group in ('endpoint', 'central', 'combined'):
        names = ('endpoint', 'central') if group == 'combined' else (group,)
        def total(sample, index):
            return sum(value[index] for name in names for value in sample[1][name])
        cpu = 100 * (total(samples[-1], 0) - total(samples[0], 0)) / TICKS / elapsed
        rss = [total(sample, 1) / 1048576 for sample in samples]
        if cpu < 0 or min(rss) < 0:
            raise RuntimeError('Process counter inconsistent')
        out[group] = {'cpu_percent_one_core': round(cpu, 3),
                      'rss_mib_median': round(statistics.median(rss), 3),
                      'rss_mib_peak': round(max(rss), 3)}
    return out

def sample_window(lab, duration, *, burst=False):
    begin = time.monotonic()
    samples = []
    first_write = [None]
    write_finished = [None]
    writer_errors = []
    writer = None
    if burst:
        def make_files():
            try:
                first_write[0] = time.monotonic()
                lab.burst()
                write_finished[0] = time.monotonic()
            except BaseException as error:
                writer_errors.append(error)
        writer = threading.Thread(target=make_files)
    first_alert = None
    last_absent = None
    try:
        # Capture the starting counters before the first write.
        samples.append((time.monotonic(), snapshots(lab)))
        if writer:
            writer.start()
        while True:
            poll_started = time.monotonic()
            data = read_api(lab, '/api/overview')
            now = time.monotonic()
            samples.append((now, snapshots(lab)))
            if data['alerts']:
                if not burst:
                    raise RuntimeError('Unexpected alert before write')
                if first_alert is None:
                    first_alert = (now, poll_started, data, last_absent)
            else:
                last_absent = now
            if now - begin >= duration and (not burst or first_alert is not None):
                break
            if now - begin >= ALERT_DEADLINE:
                raise RuntimeError('No real detection before deadline')
            time.sleep(max(0.0, POLL_SECONDS - (time.monotonic() - poll_started)))
    finally:
        if writer:
            writer.join(timeout=10)
            if writer.is_alive():
                raise RuntimeError('Benign writer not finished')
    if writer_errors:
        raise RuntimeError('Benign writer failed') from writer_errors[0]
    out = aggregate(samples)
    if burst:
        if first_alert is None or first_write[0] is None or write_finished[0] is None:
            raise RuntimeError('Missing actual watcher result')
        observed, _, data, last_absent = first_alert
        result = data['recent_alerts'][0]
        if data['alerts'] != 1 or result['rule_id'] != 'LAB-LIVE-FILE-BURST':
            raise RuntimeError('Unexpected alert or rule')
        evidence = read_api(lab, '/api/incident-demo?' + urllib.parse.urlencode({'alert_id': result['alert_id']}))['evidence']
        if len(evidence) != 10 or any(item['source'] != 'filesystem.notify' or item['event_type'] != 'filesystem.change' for item in evidence):
            raise RuntimeError('Actual filesystem evidence incomplete')
        out.update({
            'first_write_to_api_alert_ms': round((observed - first_write[0]) * 1000, 3),
            'last_no_alert_observation_ms_since_first_write': None if last_absent is None else round((last_absent - first_write[0]) * 1000, 3),
            'write_batch_duration_ms': round((write_finished[0] - first_write[0]) * 1000, 3),
            'rule': result['rule_id'], 'real_alerts': data['alerts'], 'evidence_count': len(evidence),
        })
    return out

def trial():
    with DemoLab(90) as lab:
        deadline = time.monotonic() + 10
        while True:
            data = read_api(lab, '/api/telemetry')
            if data['devices'] and data['devices'][0]['status'] == 'recent_heartbeat':
                break
            if time.monotonic() >= deadline:
                raise RuntimeError('No real heartbeat')
            time.sleep(.15)
        time.sleep(2)
        idle = sample_window(lab, IDLE_SECONDS)
        burst = sample_window(lab, BURST_SECONDS, burst=True)
        return {'idle': idle, 'burst': burst}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--trials', type=int, default=5, choices=range(3, 6))
    parser.add_argument('--output', type=pathlib.Path, required=True)
    args = parser.parse_args()
    if os.name != 'posix' or not pathlib.Path('/proc/self/stat').exists():
        raise SystemExit('Linux isolated lab only')
    if args.output.exists():
        raise SystemExit('Choose a new results file')
    binary_info = json.loads(subprocess.run([str(BIN), '--version'], check=True, capture_output=True, text=True, timeout=10).stdout)
    with BIN.open('rb') as binary:
        binary_sha256 = hashlib.file_digest(binary, 'sha256').hexdigest()
    runs = []
    for i in range(args.trials):
        run = trial()
        runs.append(run)
        print(f"Trial {i+1}: observed real alert after {run['burst']['first_write_to_api_alert_ms']:.1f} ms", flush=True)
    latencies = [r['burst']['first_write_to_api_alert_ms'] for r in runs]
    summary = {'first_write_to_api_alert_ms': {'min': min(latencies), 'median': statistics.median(latencies), 'max': max(latencies)}}
    for phase in ('idle', 'burst'):
        summary[phase] = {}
        for group in ('endpoint', 'central', 'combined'):
            readings = [r[phase][group] for r in runs]
            summary[phase][group] = {'cpu_percent_one_core_median': statistics.median(x['cpu_percent_one_core'] for x in readings),
                'rss_mib_median_of_medians': statistics.median(x['rss_mib_median'] for x in readings),
                'rss_mib_max_observed': max(x['rss_mib_peak'] for x in readings)}
    output = {'measurement_time_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'binary_info': binary_info, 'binary_sha256': binary_sha256, 'logical_cpus_visible': os.cpu_count(),
        'memory_gib_visible': round(os.sysconf('SC_PHYS_PAGES') * PAGE / 2**30, 2),
        'clock_ticks_per_second': TICKS, 'sample_interval_target_ms': POLL_SECONDS * 1000,
        'description': 'Actual filesystem notification to authenticated API, release executable if configured; no browser, no AI. RSS is summed per owned process, shared pages may be counted twice. CPU is expressed as percent of one logical core. Timing includes observer poll and delivery batching.',
        'trials': runs, 'summary': summary}
    with args.output.open('x') as out:
        json.dump(output, out, indent=2)
        out.write('\n')
    print(json.dumps(summary, indent=2), flush=True)

if __name__ == '__main__':
    main()
