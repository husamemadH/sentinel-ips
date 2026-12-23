"""Write a benign, synthetic offline capture for the replay demonstration."""

import argparse
from pathlib import Path

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import PcapWriter


def write_sample(path: Path):
    # Exclusive create avoids replacing a user's capture.
    with path.open("xb") as f, PcapWriter(f, linktype=1) as out:
        for i in range(40):
            packet = (
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                / IP(src="192.0.2.10", dst="192.0.2.1")
                / TCP(flags="A", sport=42000, dport=8080)
            )
            if i == 20:
                packet = packet / b"api_key=classroom-placeholder"
            if i == 0:
                out.write_header(packet)
            out.write_packet(packet, sec=1700000000 + i // 4, usec=i % 4 * 250000)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    write_sample(args.output)
    print("Wrote 40 synthetic observations. Use --dest 192.0.2.1 for replay.")
