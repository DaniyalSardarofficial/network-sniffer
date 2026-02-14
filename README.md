# Python Network Sniffer 

An extended Python network sniffer built with Scapy for learning and analyzing network traffic.  
It captures live packets, parses protocol layers, tracks flows, and exports structured data files.

⚠️ This tool is for educational use and authorized network monitoring only.

---

## 🚀 Features

- Live packet capture
- Protocol detection (TCP / UDP / ICMP / DNS)
- Source & destination IP tracking
- Port and TCP flag extraction
- Payload preview (ASCII-safe)
- Flow/session tracking
- Protocol distribution statistics
- Top talkers analysis
- Packet rate metrics
- Capture filters (BPF syntax)
- Automatic export on stop:
  - CSV
  - JSON
  - PCAP
- Graceful shutdown with summary report

---

## 🧠 What This Project Demonstrates

- Packet structure analysis
- Protocol layer parsing
- Traffic flow behavior
- Network monitoring fundamentals
- Structured packet logging
- Exporting captures for offline analysis

---

## 📦 Requirements

- Python 3.9+
- Admin/root privileges for packet capture
- Packet capture driver:
  - Windows → install Npcap
  - Linux/macOS → usually built-in libpcap

---

## 🔧 Installation

Clone the repository:

```bash
git clone https://github.com/DaniyalSardarofficial/network-sniffer.git
cd network-sniffer
```

Create virtual environment:

```bash
python -m venv .venv
```

Activate environment:

**Windows (PowerShell)**

```powershell
.venv\Scripts\Activate.ps1
```

**Linux/macOS**

```bash
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

---

## ⚠️ Windows Users — Required Step

Install Npcap with these options enabled:

- Install in WinPcap compatibility mode
- Enable loopback traffic support

Without this, packet capture will not work.

---

## ▶️ Usage

Run the sniffer:

```bash
python app.py
```

Stop capture anytime:

```
Ctrl + C
```

When stopped, the program automatically generates:

```
capture_<timestamp>.csv
capture_<timestamp>.json
capture_<timestamp>.pcap
```

---

## 🔍 Capture Filters (Optional)

You can set a BPF filter inside the script.

Examples:

```
tcp
udp port 53
port 80
host 192.168.1.5
net 192.168.1.0/24
```

---

## 📊 Exported Packet Fields

Each captured packet record contains:

- time
- src_ip
- dst_ip
- protocol
- src_port
- dst_port
- packet length
- TCP flags (if applicable)
- payload preview

---

## 🛡 Legal Notice

Only use this tool on networks you own or have explicit permission to monitor.  
Unauthorized packet interception may violate laws or policies.

---

## 🧪 Suggested Experiments

- Observe DNS queries while browsing
- Compare TCP vs UDP traffic patterns
- Analyze top talkers on your network
- Study flow/session behavior
- Apply different capture filters

---

## 🔮 Possible Extensions

- HTTP header parser
- DNS query tracker
- Port scan detection
- Real-time dashboard
- Alert rules
- Flow reassembly
- TLS metadata extraction

---

## 📄 License

MIT License
