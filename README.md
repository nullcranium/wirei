# Wire Inspector (Wirei)

## Overview
Wirei is a lightweight, Python-based network traffic analyzer designed to demonstrate low-level networking concepts. Acting as a "digital customs officer," it inspects network packets in real-time, parsing protocols from the Ethernet layer up to the Application layer.

Unlike standard tools that rely on heavy libraries like Scapy, Wirei is built using Python's native `socket` and `struct` modules. This approach highlights a deep understanding of byte-level packet manipulation, header structures, and network protocols.

## Technical Architecture
The project avoids high-level abstractions to prioritize performance and educational value:
- **Sniffer**           : Implements `socket.SOCK_RAW` to handle network frames directly from the kernel.
- **Manual Unpacking**  : Uses `struct.unpack` to decode binary data based on RFC specifications for each protocol.
- **Concurrency**       : Utilizes `threading` to handle packet capture, analysis, and the web dashboard simultaneously without blocking.

## Installation
No external dependencies are required. The tool runs on standard Python 3 libraries.

1. Clone the repository:
   ```bash
   git clone https://github.com/nullcranium/aeris.git
   cd aeris
   ```

2. Install dependencies:
   ```bash
   pip3 install rich
   ```

## Usage
Root or admin privileges are required to open raw sockets and enable promiscuous mode.

1. **Start the Sniffer**:
   ```bash
   sudo python3 main.py -i wlan0
   ```

2. **Access the Dashboard**:
   Open a web browser and navigate to:
   `http://localhost:8080`

3. **Stop the Session**:
   Press `Ctrl+C` in the terminal. The tool will generate a session summary and safely close the PCAP file.

## Disclaimer
This tool is for educational and portfolio purposes only. It is designed to analyze traffic on networks you own or have explicit permission to monitor. Unauthorized interception of network traffic is illegal and unethical.

---
