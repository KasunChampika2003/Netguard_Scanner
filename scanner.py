from datetime import datetime
from scapy.all import ARP, Ether, srp, sniff, TCP, IP

def scan_network(ip_range):
    print(f"\n[*] Scanning network: {ip_range} ...")
    result, _ = srp(
        Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip_range),
        timeout=3,
        retry=2,
        verbose=False,
    )

    devices = []
    for sent, received in result:
        devices.append({"ip": received.psrc, "mac": received.hwsrc})

    print("\nIP Address\t\tMAC Address")
    print("-" * 40)
    for device in devices:
        print(f"{device['ip']}\t\t{device['mac']}")
    return devices

def detect_port_scan(packet):
    if packet.haslayer(TCP) and packet.haslayer(IP):
        if packet[TCP].flags == "S":
            src_ip = packet[IP].src
            dst_port = packet[TCP].dport
            timestamp = datetime.now().strftime("%H:%M:%S")
            print(f"[ALERT - {timestamp}] Potential SYN Scan from {src_ip} -> Port {dst_port}")

if __name__ == "__main__":
    print("=== NetGuard CLI: Network & Security Tool ===")
    print("1. Scan Local Network (ARP Discovery)")
    print("2. Monitor for SYN Port Scans (IDS Mode)")

    choice = input("\nSelect an option (1 or 2): ")

    if choice == "1":
        target = input("Enter Network CIDR (e.g., 192.168.1.0/24): ")
        scan_network(target)
    elif choice == "2":
        print("\n[*] Starting Intrusion Detection Mode... Press Ctrl+C to stop.")
        sniff(filter="tcp", prn=detect_port_scan, store=0)
    else:
        print("Invalid option!")
