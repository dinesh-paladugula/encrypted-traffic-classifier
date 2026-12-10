import sys
from scapy.all import IP, TCP, UDP, rdpcap


def inspect_pcap(pcap_path: str, limit: int = 15) -> None:
    packets = rdpcap(pcap_path)
    print(f"Total packets loaded: {len(packets)}\n")

    shown = 0
    for pkt in packets:
        if IP not in pkt:
            continue

        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        length = len(pkt)
        ts = float(pkt.time)

        if TCP in pkt:
            proto, sport, dport = "TCP", pkt[TCP].sport, pkt[TCP].dport
        elif UDP in pkt:
            proto, sport, dport = "UDP", pkt[UDP].sport, pkt[UDP].dport
        else:
            continue

        print(
            f"[{ts:.4f}] {proto} {src_ip}:{sport} -> {dst_ip}:{dport} |"
            f" {length} bytes"
        )
        shown += 1
        if shown >= limit:
            break


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python src/inspect_packets.py <path_to_pcap>")
        sys.exit(1)
    inspect_pcap(sys.argv[1])
