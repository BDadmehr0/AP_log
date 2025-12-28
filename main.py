import subprocess
import re
import requests
import socket
from scapy.all import sr1, IP, ICMP
import dns.resolver

# -----------------------------
# ARP TABLE
# -----------------------------
def get_arp_table():
    output = subprocess.check_output("arp -a", shell=True).decode(errors="ignore")
    devices = []

    pattern = re.compile(
        r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F\-]{17})"
    )

    for line in output.splitlines():
        match = pattern.search(line)
        if match:
            ip = match.group(1)
            mac = match.group(2).replace("-", ":").lower()
            devices.append((ip, mac))

    return devices


# -----------------------------
# VENDOR LOOKUP
# -----------------------------
def get_vendor(mac):
    try:
        r = requests.get(f"https://api.macvendors.com/{mac}", timeout=3)
        if r.status_code == 200:
            return r.text.strip()
    except:
        pass
    return "Unknown"


# -----------------------------
# NETBIOS HOSTNAME
# -----------------------------
def get_netbios_name(ip):
    try:
        output = subprocess.check_output(
            f"nbtstat -A {ip}", shell=True
        ).decode(errors="ignore")

        for line in output.splitlines():
            if "<00>" in line and "UNIQUE" in line:
                return line.split()[0]
    except:
        pass
    return None


# -----------------------------
# mDNS (.local)
# -----------------------------
def get_mdns_name(ip):
    try:
        addr = dns.reversename.from_address(ip)
        answers = dns.resolver.resolve(addr, "PTR", lifetime=2)
        for rdata in answers:
            return str(rdata).rstrip(".")
    except:
        pass
    return None


# -----------------------------
# TTL / OS GUESS
# -----------------------------
def guess_os(ip):
    try:
        pkt = sr1(IP(dst=ip)/ICMP(), timeout=2, verbose=0)
        if pkt:
            ttl = pkt.ttl
            if ttl <= 64:
                return "Linux / Android", ttl
            elif ttl <= 128:
                return "Windows", ttl
            else:
                return "iOS / Network Device", ttl
    except:
        pass
    return "Unknown", None


# -----------------------------
# MAIN
# -----------------------------
def main():
    devices = get_arp_table()

    print("=" * 80)
    for ip, mac in devices:
        vendor = get_vendor(mac)
        netbios = get_netbios_name(ip)
        mdns = get_mdns_name(ip)
        os_guess, ttl = guess_os(ip)

        # Best name selection
        device_name = netbios or mdns or "Unknown"

        confidence = "Low"
        if netbios or mdns:
            confidence = "High"
        elif vendor != "Unknown":
            confidence = "Medium"

        print(f"""
IP        : {ip}
MAC       : {mac}
Vendor    : {vendor}
Name      : {device_name}
OS Guess  : {os_guess} (TTL={ttl})
Confidence: {confidence}
""")
        print("-" * 80)


if __name__ == "__main__":
    main()
