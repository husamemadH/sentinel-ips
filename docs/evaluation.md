# Evaluation

These are measurements from the course prototype. They describe the generated examples and this test machine. They do not estimate accuracy on real networks.

## Detection quality

The evaluation uses seed 42 and fresh state for each of 400 independent synthetic episodes. Every rule has 40 positives and 40 negatives. Scenario intent determines each label before the detector runs. These episodes are separate from the nine development demonstrations. The bands deliberately overlap. Event counts and durations are sampled uniformly, then event times are sampled independently within each duration. No packets or authentication attempts are sent.

| Rule | TP | FP | TN | FN | Precision | Recall | False positive rate | Duplicates |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| SYN | 30 | 1 | 39 | 10 | 96.8% | 75.0% | 2.5% | 0 |
| ICMP | 37 | 5 | 35 | 3 | 88.1% | 92.5% | 12.5% | 0 |
| SCAN | 34 | 2 | 38 | 6 | 94.4% | 85.0% | 5.0% | 0 |
| SSH | 36 | 8 | 32 | 4 | 81.8% | 90.0% | 20.0% | 0 |
| PAYLOAD | 34 | 5 | 35 | 6 | 87.2% | 85.0% | 12.5% | 0 |

One source and rule contribute at most one classification per episode. Precision is TP/(TP+FP), recall is TP/(TP+FN), and the false positive rate is FP/(FP+TN). Undefined ratios display N/A. The balanced sample and chosen ranges strongly affect these numbers. Slower or smaller bursts and fields beyond the inspection limit can be missed. Legitimate peaks and documentation examples can trigger a warning.

| Rule | Incident count | Incident duration (ms) | Benign count | Benign duration (ms) |
|---|---:|---:|---:|---:|
| SYN | 85–180 | 300–1500 | 2–125 | 450–3500 |
| ICMP | 42–97 | 250–1450 | 1–64 | 400–3300 |
| SCAN | 13–30 | 2500–15000 | 1–18 | 4000–24000 |
| SSH | 4–12 | 5000–90000 | 1–6 | 20000–160000 |

Payload positives contain an invented field after 0–2,450 padding bytes and a line break. The eight benign templates include an example assignment with a placeholder. The [generator](../scripts/evaluate.py) passes each example through the same label extractor used during replay.

The independent service check raised one warning across two polls and resolved it after a complete empty poll. The deny check confirmed score override, suppression and restoration following removal.

## End-to-end timing

Three runs submit 100 normalized observations per second for 60 seconds. Each second includes a labeled plaintext observation from a fresh synthetic address. No real capture or firewall is attached. The same monotonic Python clock times enqueue, the first published snapshot after commit and Chromium acknowledgement after two animation frames. Rendering includes transport and the Playwright callback. CPU and sampled peak RSS refer to the Python process, excluding Chromium. The p95 uses nearest rank.

| Run | Alerts | Commit median / p95 (ms) | Render after commit median / p95 (ms) | Total median / p95 (ms) | CPU | Peak MiB | Losses |
|---|---:|---:|---:|---:|---:|---:|---:|
| 1 | 60 | 2.524 / 4.256 | 40.213 / 77.438 | 42.411 / 80.797 | 6.29% | 94.47 | 0 |
| 2 | 60 | 2.671 / 3.69 | 59.089 / 68.785 | 61.961 / 71.458 | 6.41% | 95.88 | 0 |
| 3 | 60 | 2.659 / 3.933 | 60.781 / 78.597 | 63.494 / 82.797 | 6.61% | 96.88 | 0 |

The one-second p95 visibility target was met in all runs.

Replay rates for three passes over a local 2,000-record benign capture were 3089.08, 2830.33, 3049.58 records/s. Timing includes validation, decoding, rule processing, database setup and snapshot generation.

## Kernel checks

The separate isolated test confirmed 3 kernel drops after UI commands and an in-memory override. Median commit-to-readback time was 86.222 ms and p95 was 106.229 ms over 6 transitions. [Kernel evidence](lab-results.json) includes TTL and table ownership checks. These measurements are separate from the browser timing workload.

## Reproduction

Run `make evaluate` after setup with port 8765 free. The separate `make lab-check` updates optional kernel evidence. [Machine-readable results](results.json) record the tested revision, environment, hashes, counts and timings.
