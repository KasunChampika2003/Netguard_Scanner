# NetGuard CLI

A simple Python-based network discovery and SYN port-scan monitoring tool built with Scapy.

## Features
- ARP scan to list active devices on a local network
- Basic IDS mode to detect TCP SYN packets

## Setup
```bash
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt

## Usage

## powershell
python scanner.py -m arp -t 192.168.8.0/24
python scanner.py -m syn

