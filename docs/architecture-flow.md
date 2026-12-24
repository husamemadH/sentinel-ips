# Sentinel architecture and traffic flow

These diagrams describe `make lab`. The boxes are components, and the arrows show how packets, observations and decisions move between them.

## 1. The lab network

```mermaid
flowchart LR
    A["Peer A namespace<br/>10.77.0.2"] -->|"UDP packet"| S["Virtual switch<br/>bridge in its own namespace"]
    B["Peer B namespace<br/>10.77.0.3"] -->|"UDP packet"| S
    S -->|"virtual Ethernet link"| D["Defender namespace<br/>10.77.0.1"]
    D --> F["Linux firewall<br/>nftables"]
    D -. "traffic available for capture" .-> C["Capture service"]
```

The switch and virtual Ethernet links are Linux networking objects created by the lab setup in `src/sentinel/lab.py`. The peers and defender have separate network namespaces on the same machine. The diagram does not imply that captured packets wait for the engine before proceeding.

## 2. From observation to decision

```mermaid
flowchart TD
    PACKETS["Packets arriving at the lab interface"] --> CAPTURE["Capture service<br/>sensors.py"]
    CAPTURE -->|"packet observation"| OBS["Parse and validate observations<br/>observations.py"]
    LOGS["SSH journal"] -->|"failed login observations"| OBS
    SERVICES["Listening service inventory"] -->|"listener observations"| OBS
    OBS --> COORD["Coordinator<br/>coordinator.py"]
    COORD -->|"observation"| ENGINE["Detection engine<br/>engine.py"]
    ENGINE -->|"findings, score changes and decisions"| COORD
    COORD -->|"save records"| DB[("SQLite database")]
    COORD -->|"block request when policy calls for it"| HELPER["Firewall helper<br/>firewall.py"]
    HELPER -->|"apply rule"| NFT["Linux nftables<br/>in defender namespace"]
    NFT -->|"membership and drop counter"| HELPER
    HELPER -->|"verified state"| COORD
    COORD -->|"state and results"| API["Web API<br/>web.py"]
    DB -->|"saved history"| API
    API --> DASH["Dashboard"]
    DASH -->|"user commands"| API
    API -->|"actions and settings"| COORD
```

The engine tracks activity by source and applies the configured rules. It can request a block when a score reaches the threshold; SYN and ICMP flood rules can also trigger a block directly. In lab mode, the helper applies and verifies rules in the defender's isolated firewall. Later packets from a blocked peer can be dropped by the kernel.

Capture is passive: traffic does not pause while the Python engine decides. Capture is filtered and can miss packets, for example if the capture or observation queue cannot keep up. SSH and listener information comes from their respective sensors rather than packet capture.

## 3. Lab controls and simulated scenarios

```mermaid
flowchart LR
    USER["You run a lab command"] --> CONTROL["Lab control<br/>lab_control.py"]
    CONTROL -->|"send / start / stop"| PEER["Peer sends ordinary UDP packets"]
    PEER --> NETWORK["Lab network"]
    CONTROL -->|"simulate a detection scenario"| FIXTURES["Prepared observations<br/>fixtures.py"]
    FIXTURES --> COORD["Coordinator"]
    COORD --> ENGINE["Detection engine"]
    CONTROL -->|"blacklisted-source scenario"| BLACKLIST["Real lab blacklist command"]
    BLACKLIST --> COORD
```

Most scenario commands submit **simulated observations**, not real attack packets. The blacklist scenario instead creates an actual blacklist entry in the isolated lab. Ordinary peer UDP packets and lab firewall rules are real within that network.

`make demo` is a separate offline mode that uses synthetic scenarios and simulated blocking. `make observe` is passive and does not apply firewall blocks.
