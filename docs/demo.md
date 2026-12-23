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

Stop the demo before starting `make lab`. This starts a new isolated network, collector, firewall helper and dashboard. The lab peer sends a benign application message every two seconds. Wait for the kernel verification indicator and the packet count to rise.

1. Go to **Blocks**. Keep the suggested lab peer `10.77.0.2`, supply a reason and set 10 seconds.
2. Click **Add block** and confirm. Watch the operation change from pending to applied. Return to **Overview** to see actual kernel drops.
3. Wait for the timer and the next readback. The block disappears and drops stop increasing. The collector can see packets even when the kernel later drops them.
4. For persistent membership, use **Blacklist**, add the peer, verify and remove it before leaving. Stop with Ctrl+C.

The lab screenshot below comes from the isolated verification harness. It includes 50 synthetic observations injected into the engine and six captured benign application messages. The three drops are measured kernel results. No flood was transmitted.

![Isolated kernel check](lab.png)
