# Basic Network Sniffer

## Project Overview
This project is a Python-based network packet sniffer developed using the Scapy library. It captures and analyzes network packets in real time.

## Tools and Technologies
- Kali Linux
- Python 3
- Scapy
- Wireshark (for packet analysis comparison)

## Features
- Captures IPv4 network packets.
- Identifies TCP, UDP and ICMP protocols.
- Displays source and destination IP addresses.
- Displays source and destination ports.
- Captures packet timestamps.
- Displays payload information.
- Detects DNS queries and responses.
- Saves captured packet information in a log file.

## Testing
The project was tested using:
- Ping command for ICMP traffic.
- nslookup for DNS traffic.
- curl for HTTP/HTTPS traffic.

## Project Files
- network_sniffer.py – Main Python program.
- packet_log.txt – Captured packet logs.

## How to Run

Install Scapy:

```bash
pip install scapy
```

Run the program:

```bash
sudo python3 network_sniffer.py
```

## Conclusion
This project helped me understand network packet capturing, protocol analysis, DNS monitoring and basic network traffic inspection using Python and Scapy.
