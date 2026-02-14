# AP_log

Who connected my access point?

## Overview

AP_log is a network reconnaissance tool that scans your ARP table and identifies devices connected to your access point (AP). It gathers comprehensive information about each device on your local network.

## Features

- **ARP Table Scanning**: Automatically scans the local ARP table for connected devices
- **Vendor Detection**: Identifies device manufacturers via MAC address lookup using the macvendors.com API
- **NetBIOS Hostname**: Retrieves NetBIOS names for Windows devices
- **mDNS Discovery**: Discovers device names via mDNS (.local) queries
- **OS Fingerprinting**: Guesses the operating system based on TTL values
- **Confidence Scoring**: Provides confidence levels (High/Medium/Low) for device identification

## Requirements

- Python 3.x
- scapy: `pip install scapy`
- requests: `pip install requests`
- dnspython: `pip install dnspython`

## Usage

```bash
python main.py
```

## Output Format

For each device found, AP_log displays:

- **IP Address**: The device's IP address
- **MAC Address**: The device's hardware address
- **Vendor**: Manufacturer information from MAC address
- **Name**: Device hostname (from NetBIOS or mDNS)
- **OS Guess**: Estimated operating system based on TTL
  - TTL ≤ 64: Linux / Android
  - TTL ≤ 128: Windows
  - TTL > 128: iOS / Network Device
- **Confidence**: Identification confidence level

## Example Output

```
================================================================================
IP        : 192.168.1.100
MAC       : 00:11:22:33:44:55
Vendor    : Apple, Inc.
Name      : MacBook-Pro.local
OS Guess  : iOS / Network Device (TTL=64)
Confidence: High
--------------------------------------------------------------------------------
```

## How It Works

1. **ARP Scanning**: Parses the system's ARP table for active devices
2. **Vendor Lookup**: Queries macvendors.com API for manufacturer information
3. **Hostname Discovery**: Attempts NetBIOS and mDNS queries
4. **OS Detection**: Sends ICMP packets and analyzes TTL responses
5. **Confidence Scoring**: Rates identification reliability based on available data

## License

See the project license file for details.
