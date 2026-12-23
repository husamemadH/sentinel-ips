"""Reproducible course evaluation. All samples are synthetic and local."""

import argparse
import json
import platform
import random
import sqlite3
import statistics
import subprocess
import tempfile
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from importlib.metadata import version
from math import ceil
from pathlib import Path

import psutil
from browserkit import browser_session

from sentinel.config import Profile, defaults, load_config
from sentinel.coordinator import Coordinator, Options
from sentinel.engine import Engine
from sentinel.fixtures import IP, packet, scenarios
from sentinel.observations import labels

SEED = 42
RULES = ("SYN", "ICMP", "SCAN", "SSH", "PAYLOAD")
# Per rule, the two pairs are the ranges of event counts and durations (ms)
# for a labeled incident and for legitimate activity, respectively. The
# generator does not read thresholds or detector results.
BANDS = {
    "SYN": (((85, 180), (300, 1500)), ((2, 125), (450, 3500))),
    "ICMP": (((42, 97), (250, 1450)), ((1, 64), (400, 3300))),
    "SCAN": (((13, 30), (2500, 15000)), ((1, 18), (4000, 24000))),
    "SSH": (((4, 12), (5000, 90000)), ((1, 6), (20000, 160000))),
}


def episode(rng, rule, positive):
    """Labels come from scenario intent. Include slow incidents and legitimate bursts."""
    if rule == "PAYLOAD":
        if positive:
            value = rng.choice(
                [b"api_key=fiction", b"Authorization: test-only", b"password=example"]
            )
            value = b" " * rng.randint(0, 2450) + b"\r\n" + value
        else:
            value = rng.choice(
                [
                    b"api_key=",
                    b"password_changed=false",
                    b"Content-Type: text/plain",
                    b"Documentation example password=placeholder",
                    b"Authorization:",
                    b"Update complete",
                    b"api_key_required=true",
                    b"status=ok",
                ]
            )
        return [(0, packet(8080, labels=labels(value)))]
    sizes, durations = BANDS[rule][0 if positive else 1]
    count = rng.randint(*sizes)
    span = rng.randint(*durations)
    result = []
    for i, ts in enumerate(sorted(rng.randint(0, span) for _ in range(count))):
        if rule == "SYN":
            obs = packet(443, syn=True)
        elif rule == "ICMP":
            obs = dict(kind="packet", src=IP, protocol="ICMP", type=8, code=0)
        elif rule == "SCAN":
            obs = packet(1024 + i, syn=True)
        else:
            obs = dict(kind="ssh", src=IP, cursor=f"fixture-{i}")
        result.append((ts, obs))
    return result


def ratio(a, b):
    return round(a / b, 4) if b else None


def classify():
    rng = random.Random(SEED)
    scores = {}
    for rule in RULES:
        counts = Counter()
        for positive in (True, False):
            for _ in range(40):
                e = Engine()
                for ms, obs in episode(rng, rule, positive):
                    e.ingest(ms, obs)
                detections = sum(f["rule"] == rule for f in e.findings)
                outcome = (
                    ("TP" if detections else "FN")
                    if positive
                    else ("FP" if detections else "TN")
                )
                counts[outcome] += 1
                counts["duplicates"] += max(0, detections - 1)
        tp, fp, tn, fn = [counts[key] for key in ("TP", "FP", "TN", "FN")]
        scores[rule] = dict(
            TP=tp,
            FP=fp,
            TN=tn,
            FN=fn,
            duplicates=counts["duplicates"],
            precision=ratio(tp, tp + fp),
            recall=ratio(tp, tp + fn),
            false_positive_rate=ratio(fp, fp + tn),
        )
    e = Engine()
    for t, o in scenarios()["services"]:
        e.ingest(t, o)
    assert len(e.findings) == 1 and not e.services and not e.sources
    e = Engine()
    for t, o in scenarios()["deny"]:
        e.ingest(t, o)
    assert e.score(IP) == 100 and e.drops == 1
    e.manual("remove", IP, "evaluation complete")
    assert e.score(IP) == 0 and not e.blocked(IP)
    return scores


def stats(values):
    values = sorted(values)
    return dict(
        n=len(values),
        median=round(statistics.median(values), 3),
        p95=round(values[ceil(0.95 * len(values)) - 1], 3),
    )


def throughput():
    from scapy.layers.inet import IP as Internet
    from scapy.layers.inet import TCP
    from scapy.layers.l2 import Ether
    from scapy.utils import PcapWriter

    with tempfile.TemporaryDirectory() as tmp:
        file = Path(tmp) / "benign.pcap"
        record = (
            Ether(src="00:00:00:00:00:01", dst="00:00:00:00:00:02")
            / Internet(src=IP, dst="192.0.2.1")
            / TCP(flags="A", dport=443)
        )
        count = 2000
        with PcapWriter(str(file), linktype=1) as writer:
            writer.write_header(record)
            for i in range(count):
                writer.write_packet(record, sec=100 + i // 100, usec=(i % 100) * 10000)
        results = []
        options = Options(Profile.REPLAY, defaults(), file, ("192.0.2.1",))
        for num in range(3):
            before = time.perf_counter()
            with Coordinator(Path(tmp) / f"state-{num}.db", options) as controller:
                elapsed = time.perf_counter() - before
                assert controller.snapshot["packets"] == count
                results.append(round(count / elapsed, 2))
        return results


def timed(seconds: int):
    """Timestamp receipt, post-commit publication and a two-animation-frame DOM acknowledgement."""
    cfg = load_config(Path("config/lab.yaml"))
    cfg = cfg.model_copy(
        update={"policy": cfg.policy.model_copy(update={"inspect_payload": True})}
    )
    opts = Options(profile=Profile.OBSERVE, config=cfg)
    with browser_session(opts) as (page, controller):
        submitted = {}
        committed = {}
        rendered = {}
        original = controller.notify

        def stamp(snap):
            if snap["total"]:
                committed.setdefault(snap["total"], time.perf_counter_ns())
            if original:
                original(snap)

        controller.notify = stamp
        page.expose_function(
            "painted",
            lambda event: (
                rendered.setdefault(int(event), time.perf_counter_ns()) and True
            ),
        )
        page.evaluate("""() => {
          const seen = new Set();
          const mark = () => {
            for (const row of document.querySelectorAll('[data-event-id]')) {
              const id=row.dataset.eventId;
              if (!seen.has(id)){
                seen.add(id);
                requestAnimationFrame(()=>requestAnimationFrame(()=>window.painted(id)));
              }
            }
          };
          new MutationObserver(mark).observe(document.querySelector('.events'), {childList:true,subtree:true});
        }""")
        benign = dict(packet(443, ack=True), src="10.77.0.199", dst="10.77.0.1")
        event = dict(packet(8080, labels=labels(b"api_key=fixture")), dst="10.77.0.1")
        process = psutil.Process()
        peak = process.memory_info().rss
        start = time.perf_counter()
        start_cpu = time.process_time()

        def produce():
            for i in range(seconds * 100):
                remaining = start + i / 100 - time.perf_counter()
                if remaining > 0:
                    time.sleep(remaining)
                if i % 100 == 50:
                    index = 1 + i // 100
                    submitted[index] = time.perf_counter_ns()
                    controller.submit(dict(event, src=f"10.77.0.{index + 1}"))
                else:
                    controller.submit(benign)

        producer = threading.Thread(target=produce)
        producer.start()
        while producer.is_alive():
            page.wait_for_timeout(100)
            peak = max(peak, process.memory_info().rss)
        producer.join()
        elapsed = time.perf_counter() - start
        cpu = 100 * (time.process_time() - start_cpu) / elapsed
        deadline = time.perf_counter() + 5
        while (
            len(rendered) < seconds or controller.snapshot["packets"] < seconds * 100
        ) and time.perf_counter() < deadline:
            page.wait_for_timeout(50)
        assert len(submitted) == len(committed) == len(rendered) == seconds, (
            len(submitted),
            len(committed),
            len(rendered),
        )
        assert controller.snapshot["packets"] == seconds * 100

        def delta(first, last):
            return [(last[i] - first[i]) / 1e6 for i in submitted]

        return dict(
            seconds=round(elapsed, 2),
            target_rate=100,
            packets=controller.snapshot["packets"],
            alerts=seconds,
            cpu_percent=round(cpu, 2),
            peak_rss_mib=round(peak / 2**20, 2),
            queue_losses=controller.snapshot["totals"]["queue_losses"],
            receipt_to_commit_ms=stats(delta(submitted, committed)),
            commit_to_render_ms=stats(delta(committed, rendered)),
            receipt_to_render_ms=stats(delta(submitted, rendered)),
            hash=cfg.digest,
        )


def report(data):
    text = [
        "# Evaluation",
        "",
        "These are measurements from the course prototype. They describe the generated examples and this test machine. They do not estimate accuracy on real networks.",
        "",
        "## Detection quality",
        "",
        "The evaluation uses seed 42 and fresh state for each of 400 independent synthetic episodes. Every rule has 40 positives and 40 negatives. Scenario intent determines each label before the detector runs. These episodes are separate from the nine development demonstrations. The bands deliberately overlap. Event counts and durations are sampled uniformly, then event times are sampled independently within each duration. No packets or authentication attempts are sent.",
        "",
        "| Rule | TP | FP | TN | FN | Precision | Recall | False positive rate | Duplicates |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]

    def percent(v):
        return ("%.1f%%" % (100 * v)) if v is not None else "N/A"

    for rule, r in data["episodes"].items():
        text.append(
            f"| {rule} | {r['TP']} | {r['FP']} | {r['TN']} | {r['FN']} | {percent(r['precision'])} | {percent(r['recall'])} | {percent(r['false_positive_rate'])} | {r['duplicates']} |"
        )
    text += [
        "",
        "One source and rule contribute at most one classification per episode. Precision is TP/(TP+FP), recall is TP/(TP+FN), and the false positive rate is FP/(FP+TN). Undefined ratios display N/A. The balanced sample and chosen ranges strongly affect these numbers. Slower or smaller bursts and fields beyond the inspection limit can be missed. Legitimate peaks and documentation examples can trigger a warning.",
        "",
        "| Rule | Incident count | Incident duration (ms) | Benign count | Benign duration (ms) |",
        "|---|---:|---:|---:|---:|",
    ]
    for rule, (positive, negative) in BANDS.items():
        text.append(
            "| "
            + rule
            + " | "
            + " | ".join(f"{lo}–{hi}" for lo, hi in (*positive, *negative))
            + " |"
        )
    text += [
        "",
        "Payload positives contain an invented field after 0–2,450 padding bytes and a line break. The eight benign templates include an example assignment with a placeholder. The [generator](../scripts/evaluate.py) passes each example through the same label extractor used during replay.",
        "",
        "The independent service check raised one warning across two polls and resolved it after a complete empty poll. The deny check confirmed score override, suppression and restoration following removal.",
        "",
        "## End-to-end timing",
        "",
        "Three runs submit 100 normalized observations per second for 60 seconds. Each second includes a labeled plaintext observation from a fresh synthetic address. No real capture or firewall is attached. The same monotonic Python clock times enqueue, the first published snapshot after commit and Chromium acknowledgement after two animation frames. Rendering includes transport and the Playwright callback. CPU and sampled peak RSS refer to the Python process, excluding Chromium. The p95 uses nearest rank.",
        "",
        "| Run | Alerts | Commit median / p95 (ms) | Render after commit median / p95 (ms) | Total median / p95 (ms) | CPU | Peak MiB | Losses |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]

    def fmt(v):
        return f"{v['median']} / {v['p95']}"

    for i, v in enumerate(data["runs"]):
        text.append(
            f"| {i + 1} | {v['alerts']} | {fmt(v['receipt_to_commit_ms'])} | {fmt(v['commit_to_render_ms'])} | {fmt(v['receipt_to_render_ms'])} | {v['cpu_percent']}% | {v['peak_rss_mib']} | {v['queue_losses']} |"
        )
    text += [
        "",
        "The one-second p95 visibility target was "
        + ("met in all runs." if data["target_met"] else "missed in at least one run."),
        "",
        "Replay rates for three passes over a local 2,000-record benign capture were "
        + ", ".join(map(str, data["replay_records_per_second"]))
        + " records/s. Timing includes validation, decoding, rule processing, database setup and snapshot generation.",
        "",
        "## Kernel checks",
        "",
    ]
    if data.get("kernel"):
        lab = data["kernel"]["application"]
        text += [
            f"The separate isolated test confirmed {lab['kernel_drops']} kernel drops after UI commands and an in-memory override. Median commit-to-readback time was {lab['median_ms']} ms and p95 was {lab['p95_ms']} ms over {len(lab['commit_to_readback_ms'])} transitions. [Kernel evidence](lab-results.json) includes TTL and table ownership checks. These measurements are separate from the browser timing workload."
        ]
    else:
        text += ["No kernel measurement was supplied for this report."]
    text += [
        "",
        "## Reproduction",
        "",
        "Run `make evaluate` after setup with port 8765 free. The separate `make lab-check` updates optional kernel evidence. [Machine-readable results](results.json) record the tested revision, environment, hashes, counts and timings.",
        "",
    ]
    return "\n".join(text)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--smoke", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Evaluation requires assertions")
    cpu = next(
        (
            line.split(":", 1)[1].strip()
            for line in Path("/proc/cpuinfo").read_text().splitlines()
            if line.startswith("model name")
        ),
        platform.machine(),
    )
    data = dict(
        captured_utc=datetime.now(timezone.utc).isoformat(),
        seed=SEED,
        episode_ranges=BANDS,
        revision=subprocess.check_output(
            ["git", "rev-parse", "HEAD"], text=True
        ).strip()
        if Path(".git").exists()
        else "source archive",
        environment=dict(
            cpu=cpu,
            logical_cpus=psutil.cpu_count(),
            ram_gib=round(psutil.virtual_memory().total / 2**30, 2),
            kernel=platform.release(),
            python=platform.python_version(),
            sqlite=sqlite3.sqlite_version,
            node=subprocess.check_output(["node", "--version"], text=True).strip(),
            dependencies={
                n: version(n)
                for n in (
                    "scapy",
                    "psutil",
                    "pydantic",
                    "fastapi",
                    "uvicorn",
                    "playwright",
                )
            },
        ),
        config_hash=defaults().digest,
        episodes=classify(),
        replay_records_per_second=throughput(),
        runs=[],
    )
    if args.smoke:
        print(timed(3))
        return
    for i in range(3):
        run = timed(60)
        print(f"Run {i + 1}", run, flush=True)
        data["runs"].append(run)
    data["target_met"] = all(
        v["receipt_to_render_ms"]["p95"] < 1000 for v in data["runs"]
    )
    kernel = Path("docs/lab-results.json")
    if kernel.exists():
        data["kernel"] = json.loads(kernel.read_text())
    Path("docs/results.json").write_text(json.dumps(data, indent=2) + "\n")
    Path("docs/evaluation.md").write_text(report(data))


if __name__ == "__main__":
    main()
