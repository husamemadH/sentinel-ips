# Sentinel lab demo commands

The lab creates two peers automatically. **peer-a** is `10.77.0.2`, **peer-b** is `10.77.0.3`, and the protected receiver is `10.77.0.1`.

## 1. Start the lab

In the first terminal, run:

```bash
cd ~/sentinel-ips
make lab
```

Leave this terminal open. Open **http://127.0.0.1:8765**, enter the one-time code printed in the terminal, and wait for **Kernel verified** in the dashboard.

## 2. List the peers

Open a second terminal and run:

```bash
cd ~/sentinel-ips
make lab-peers
```

The output shows both peers, their IP addresses, and whether they are sending messages periodically.

## 3. Send normal traffic

Send one harmless UDP message from each peer:

```bash
make lab-peer PEER=peer-a ACTION=send
make lab-peer PEER=peer-b ACTION=send
```

Both commands should report `delivered`. Open **Traffic** in the dashboard to see the packet metadata.

Start peer-b sending a message about every two seconds:

```bash
make lab-peer PEER=peer-b ACTION=start
```

## 4. Simulate a flood from peer-a

```bash
make lab-simulate PEER=peer-a SCENARIO=icmp-flood
```

The command submits simulated ICMP observations to Sentinel. In the dashboard, open the ICMP finding and show its **Simulated input** label. The default rule adds 50 points and requests an immediate block. Wait until `10.77.0.2` shows **Applied** under **Blocks**.

## 5. Compare the two peers

```bash
make lab-peer PEER=peer-a ACTION=send
make lab-peer PEER=peer-b ACTION=send
```

Peer-a should report `no delivery`, and **Kernel drops** should increase. Peer-b should report `delivered`. The simulated observations triggered the detection. The UDP messages and the firewall block are real within the isolated lab.

## 6. Release peer-a

In the dashboard, open **Blocks** and click **Release** for `10.77.0.2`. Wait for the block to disappear, then run:

```bash
make lab-peer PEER=peer-a ACTION=send
```

It should report `delivered` again. The kernel drop counter retains its previous value.

## 7. Stop periodic traffic and the lab

```bash
make lab-peer PEER=peer-b ACTION=stop
make lab-peers
```

Return to the first terminal and press **Ctrl+C** to stop the lab.

## All lab detection scenarios

Run one command at a time while the lab is active and the chosen peer is unblocked. Each command supplies simulated observations to Sentinel:

```bash
make lab-simulate PEER=peer-a SCENARIO=icmp-flood
```

The ICMP flood rule adds 50 points and requests an immediate block.

```bash
make lab-simulate PEER=peer-a SCENARIO=syn-flood
```

The SYN flood rule adds 60 points and requests an immediate block.

```bash
make lab-simulate PEER=peer-a SCENARIO=port-scan
```

The port-scan rule adds 30 points, which alone is below the default 75-point block threshold.

```bash
make lab-simulate PEER=peer-a SCENARIO=normal-traffic
```

This submits 100 synthetic normal observations without a finding. Use `make lab-peer PEER=peer-a ACTION=send` to send a real harmless UDP packet.

```bash
make lab-simulate PEER=peer-a SCENARIO=ssh-failures
```

This submits five simulated failed SSH records and adds 35 points under the default settings.

```bash
make lab-simulate PEER=peer-a SCENARIO=sensitive-data
```

This submits an invented sensitive-field label and adds 25 points. Real payload inspection remains disabled by default.

```bash
make lab-simulate PEER=peer-a SCENARIO=service-exposure
```

This raises a simulated service finding for an example TCP 23 listener. Open **Incidents** for its details. It does not change the real **Services** inventory.

```bash
make lab-simulate PEER=peer-a SCENARIO=blacklisted-source
```

This adds peer-a to the actual lab blacklist and requests a real persistent block. Remove peer-a from **Blocks → Blacklist** afterward.

```bash
make lab-simulate PEER=peer-a SCENARIO=correlated-threats
```

This submits simulated port-scan, SSH-failure, and sensitive-field observations. With a fresh score and default settings, they add up to 90 points and request a lab block.

Use `PEER=peer-b` to choose the other peer. Release any active temporary block or remove an active blacklist entry in **Blocks** before running another scenario for that peer. Existing scores, cooldowns, and settings affect subsequent results.

## Offline dashboard demo

Stop the lab first, then run:

```bash
cd ~/sentinel-ips
make demo
```

Sign in with the printed code. Select **Correlated threats** and click **Run scenario**. The default scenario shows a port scan, SSH failures, and a sensitive-field finding reaching 90 points and a simulated block. Click **Jump to expiry** to show that block expiring. Click **Reset** before choosing a different scenario.

### All dashboard scenarios

In `make demo`, choose one of these from the scenario dropdown and click **Run scenario**. The expected results assume default settings and a fresh **Reset**.

| Scenario | What it demonstrates | Expected result |
|---|---|---|
| **Normal traffic** | Ordinary example packets | 100 packets and no findings |
| **SYN flood** | 100 SYN observations within one second | 60 points and an immediate simulated block |
| **ICMP flood** | 50 ICMP echo requests within one second | 50 points and an immediate simulated block |
| **Port scan** | SYN observations to 15 different TCP ports | 30 points and no block from this finding alone |
| **SSH failures** | Five failed SSH password records | 35 points |
| **Sensitive data** | An invented sensitive field in plaintext traffic | 25 points and a redacted finding |
| **Service exposure** | A non-loopback listener on TCP port 23 | One service warning and no source points |
| **Blacklisted source** | An example IP added to the blacklist | 100 effective points and one simulated drop |
| **Correlated threats** | Port scan, SSH failures, and a sensitive field from one IP | 90 points, one simulated block, and one simulated drop |

All nine scenarios are also available through the lab CLI above. The lab submits synthetic observations as a batch. Firewall decisions use the live lab firewall.
