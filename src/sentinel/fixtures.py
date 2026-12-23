from .observations import journal, labels, validated

IP = "192.0.2.10"


def packet(port=443, **kwargs):
    return validated(
        dict(
            kind="packet",
            src=IP,
            dst="192.0.2.1",
            wire_bytes=60,
            sport=41000,
            protocol="TCP",
            port=port,
            **kwargs,
        )
    )


def scenarios(prefix="test"):
    scan = [(i * 100, packet(8000 + i, syn=True)) for i in range(15)]
    ssh = [
        (
            i * 1000,
            journal(
                {
                    "_SYSTEMD_UNIT": "sshd.service",
                    "_COMM": "sshd",
                    "__CURSOR": f"{prefix}-{i}",
                    "MESSAGE": f"Failed password for invalid user fixture from {IP} port 41000 ssh2",
                }
            ),
        )
        for i in range(5)
    ]
    payload = packet(8080, labels=labels(b"api_key=invented-fixture"))
    poll = validated(
        dict(
            complete=True,
            visibility="full",
            kind="listeners",
            rows=[dict(bind="0.0.0.0", port=23), dict(bind="127.0.0.1", port=6379)],
        )
    )
    return dict(
        normal=[(100 * i, packet(ack=True)) for i in range(100)],
        syn=[(5 * i, packet(syn=True)) for i in range(100)],
        icmp=[
            (
                10 * i,
                validated(
                    dict(
                        kind="packet",
                        src=IP,
                        dst="192.0.2.1",
                        wire_bytes=84,
                        protocol="ICMP",
                        type=8,
                        code=0,
                    )
                ),
            )
            for i in range(50)
        ],
        scan=scan,
        ssh=ssh,
        payload=[(0, payload)],
        services=[
            (0, poll),
            (15000, poll),
            (30000, dict(kind="listeners", rows=[], visibility="full", complete=True)),
        ],
        deny=[(0, dict(kind="deny", src=IP)), (1000, packet())],
        correlated=scan
        + [(2000 + t, o) for t, o in ssh]
        + [(7000, payload), (8000, packet(ack=True))],
    )
