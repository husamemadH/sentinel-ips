# Three-minute classroom walkthrough

Run `make setup` once in advance. Rehearse `make demo` in a terminal with port 8765 free. Open the printed loopback address and enter the one-time code. The dashboard bundles its own assets and works without an internet connection. The [presentation PDF](presentation.pdf) includes the recorded evidence as a backup. The section headings give speaker timings. Scenario timestamps follow virtual time.

## 0:00–0:30 • Show the baseline

Choose **Normal traffic**, select 5×, then **Run scenario**. The result is 100 packets and zero findings. Point out the profile badge, elapsed time and paused state.

![Normal traffic](normal.png)

## 0:30–1:30 • Explain correlation

Click **Reset** and confirm. Choose **Correlated threats** at 1×. Start playback.

| Elapsed | Observation | Result |
|---|---|---|
| 1.4 s | 15 distinct TCP ports | 30 points |
| 6 s | Fifth failed SSH authentication record | 65 points |
| 7 s | Sensitive plaintext field | 90 points and a simulated block |
| 8 s | One additional packet | 17 packets, 3 findings and 1 simulated drop |

Open **Sensitive data**. Show the field label and the 65 → 90 calculation. Click **View 192.0.2.10** for the contribution history. Close the drawer and download the CSV before resetting anything.

![Correlated dashboard](dashboard.png)

## 1:30–2:10 • Demonstrate expiry

The timer shows 599 seconds left. Click **Jump to expiry** to reach 607 seconds. The base score is zero, the active block count is zero and the action history retains the expiry. For a precise boundary demonstration, use **Demo center** to advance 598999 milliseconds from the eight-second mark, then one more millisecond.

![After expiry](expired.png)

## 2:10–3:00 • Explain exceptions and limits

Reset and run **SYN flood** to show the immediate override at 60. Reset again and run **Service exposure** at 1×. Pause and open **Services**. A wildcard TCP 23 listener triggers review while a loopback listener does not. A local binding alone cannot establish whether an outside client can reach it.

Explain that shared or spoofed source addresses can create false positives. Show the [evaluation](evaluation.md) and the separate [kernel evidence](lab-results.json).

## Optional live prevention demonstration

Stop the demo, then run `make lab`. Sign in and wait for **Kernel verified**. The lab starts two idle peers. In another terminal in the checkout, run:

```sh
make lab-peers
make lab-peer PEER=peer-b ACTION=start
make lab-peer PEER=peer-a ACTION=send
make lab-simulate PEER=peer-a SCENARIO=icmp-flood
```

1. The first send from peer-a reports `delivered`. Peer-b sends a harmless UDP message every two seconds.
2. The simulation submits synthetic ICMP observations to the detection engine. Open the resulting finding and check the **Simulated input** label. Wait until the block is **Applied**.
3. Run `make lab-peer PEER=peer-a ACTION=send` again. It reports `no delivery` and **Kernel drops** increases. Run `make lab-peer PEER=peer-b ACTION=send` to confirm it still reports `delivered`.
4. Release peer-a in **Blocks** and send another message to confirm delivery resumes. Run `make lab-peer PEER=peer-b ACTION=stop` to stop the periodic messages. Ctrl+C stops the lab.

The lab screenshot below comes from an earlier isolated verification run. It includes 50 synthetic observations injected into the engine and six captured benign application messages. The three drops are measured kernel results. No flood was transmitted.

![Isolated kernel check](lab.png)
