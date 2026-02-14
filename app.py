from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, DNS, wrpcap
from collections import defaultdict, Counter
from datetime import datetime
import csv
import json
import signal
import sys

# -------------------------
# Storage + Metrics
# -------------------------

protocol_counts = Counter()
ip_talkers = Counter()
flows = Counter()
packet_records = []
captured_packets = []

start_time = datetime.now()


# -------------------------
# Helpers
# -------------------------

def safe_payload_preview(data, length=64):
    try:
        text = data.decode(errors="ignore")
        text = "".join(c if 32 <= ord(c) <= 126 else "." for c in text)
        return text[:length]
    except:
        return ""


def get_protocol(pkt):
    if TCP in pkt:
        return "TCP"
    if UDP in pkt:
        return "UDP"
    if ICMP in pkt:
        return "ICMP"
    return "OTHER"


# -------------------------
# Packet Analyzer
# -------------------------

def analyze_packet(pkt):
    timestamp = datetime.now().isoformat()

    if IP not in pkt:
        return

    ip = pkt[IP]
    proto = get_protocol(pkt)

    src_ip = ip.src
    dst_ip = ip.dst
    length = len(pkt)

    sport = None
    dport = None
    flags = None

    if TCP in pkt:
        sport = pkt[TCP].sport
        dport = pkt[TCP].dport
        flags = str(pkt[TCP].flags)

    elif UDP in pkt:
        sport = pkt[UDP].sport
        dport = pkt[UDP].dport

    # ---- Counters ----
    protocol_counts[proto] += 1
    ip_talkers[src_ip] += 1
    flows[(src_ip, dst_ip, sport, dport, proto)] += 1

    # ---- Payload ----
    payload_preview = ""
    if Raw in pkt:
        payload_preview = safe_payload_preview(pkt[Raw].load)

    # ---- Record ----
    record = {
        "time": timestamp,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": proto,
        "src_port": sport,
        "dst_port": dport,
        "length": length,
        "flags": flags,
        "payload_preview": payload_preview
    }

    packet_records.append(record)
    captured_packets.append(pkt)

    # ---- Console Output ----
    print("\n" + "-" * 70)
    print(f"{proto}  {src_ip}:{sport} → {dst_ip}:{dport}  len={length}")
    if flags:
        print(f"TCP flags: {flags}")
    if payload_preview:
        print(f"Payload: {payload_preview}")


# -------------------------
# Export Functions
# -------------------------

def export_csv(filename):
    if not packet_records:
        return

    keys = packet_records[0].keys()
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=keys)
        writer.writeheader()
        writer.writerows(packet_records)

    print(f"CSV exported → {filename}")


def export_json(filename):
    with open(filename, "w") as f:
        json.dump(packet_records, f, indent=2)

    print(f"JSON exported → {filename}")


def export_pcap(filename):
    if captured_packets:
        wrpcap(filename, captured_packets)
        print(f"PCAP exported → {filename}")


# -------------------------
# Summary Report
# -------------------------

def print_summary():
    duration = (datetime.now() - start_time).total_seconds()

    print("\n" + "=" * 80)
    print("CAPTURE SUMMARY")
    print("=" * 80)

    print(f"Duration: {duration:.1f}s")
    print(f"Total packets: {len(packet_records)}")
    print(f"Packets/sec: {len(packet_records)/max(duration,1):.2f}")

    print("\nProtocol distribution:")
    for proto, count in protocol_counts.most_common():
        print(f"  {proto}: {count}")

    print("\nTop talkers:")
    for ip, count in ip_talkers.most_common(5):
        print(f"  {ip}: {count}")

    print("\nTop flows:")
    for flow, count in flows.most_common(5):
        print(f"  {flow} → {count}")


# -------------------------
# Shutdown Handler
# -------------------------

def shutdown_handler(sig, frame):
    print("\nStopping capture...")
    print_summary()

    ts = int(datetime.now().timestamp())

    export_csv(f"capture_{ts}.csv")
    export_json(f"capture_{ts}.json")
    export_pcap(f"capture_{ts}.pcap")

    sys.exit(0)


signal.signal(signal.SIGINT, shutdown_handler)


# -------------------------
# Main
# -------------------------

def start_sniffer(interface=None, bpf_filter=None, count=0):
    print("Extended Network Sniffer Started")
    print("Ctrl+C to stop and export files")
    print(f"Interface: {interface or 'default'}")
    print(f"Filter: {bpf_filter}\n")

    sniff(
        iface=interface,
        filter=bpf_filter,
        prn=analyze_packet,
        count=count,
        store=False
    )


if __name__ == "__main__":
    # Example filters:
    # "tcp"
    # "udp port 53"
    # "port 80"
    # "host 192.168.1.10"

    start_sniffer(
        interface=None,
        bpf_filter=None,
        count=0
    )
