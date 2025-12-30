# FortiGate to Excel

<!-- TOC -->
- [Overview](#overview)
  - [Supported Object Types](#supported-object-types)
  - [Key Features](#key-features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
  - [Arguments](#arguments)
  - [Examples](#examples)
  - [Getting FortiGate Configuration](#getting-fortigate-configuration)
- [Output Format](#output-format)
  - [1. Firewall Policies](#1-firewall-policies)
  - [2. Addresses](#2-addresses)
  - [3. Address Groups](#3-address-groups)
  - [4. Services](#4-services)
  - [5. Service Groups](#5-service-groups)
- [Risk Scoring Methodology](#risk-scoring-methodology)
  - [Instant Maximum Risk (score = 100)](#instant-maximum-risk-score-100)
  - [Graduated Scoring (if no instant-max triggers)](#graduated-scoring-if-no-instant-max-triggers)
- [Troubleshooting](#troubleshooting)
- [Use Cases](#use-cases)
- [Limitations](#limitations)
- [Contributing](#contributing)
- [License](#license)
<!-- /TOC -->

Parse FortiGate CLI configuration files and export firewall objects to Excel with automated risk scoring.

## Overview

This tool converts FortiGate configuration backups into structured Excel workbooks for security analysis, documentation, and compliance reviews. Each object type is exported to a separate worksheet with color-coded headers, auto-filters, and auto-sized columns.

### Supported Object Types

- **Firewall Policies** - Security rules with risk scores, source/destination addresses, services, and actions
- **Addresses** - Address objects (subnets, FQDNs, IP ranges)
- **Address Groups** - Grouped address objects
- **Services** - Custom service definitions (TCP, UDP, SCTP, ICMP)
- **Service Groups** - Grouped service objects

### Key Features

- **Automated Risk Scoring** - Calculates risk scores (1-100) for each firewall policy based on:
  - Address openness (large subnets, "ALL" addresses)
  - Service scope (port ranges, service groups)
  - Unencrypted protocol usage (HTTP, FTP, Telnet, etc.)
  - Interface configuration (any vs. specific)
- **Visual Risk Indicators** - Color-coded risk scores (green=low, yellow=medium, red=high)
- **Formatted Output** - Frozen headers, auto-filters, adjusted column widths

## Requirements

- Python 3.9 or higher
- openpyxl 3.0.0 or higher

## Installation

Install the required dependency:

```bash
pip install -r requirements.txt
```

Or install directly:

```bash
pip install openpyxl
```

## Usage

```bash
python fgtoxls.py [-h] [-o OUTPUT] config_file
```

### Arguments

- `config_file` - Path to FortiGate configuration file (required)
- `-o, --output` - Output Excel file path (default: `policies.xlsx`)
- `-h, --help` - Show help message

### Examples

Export to default filename:

```bash
python fgtoxls.py firewall_config.txt
```

Export with custom output filename:

```bash
python fgtoxls.py firewall_config.txt -o firewall_audit_2025.xlsx
```

### Getting FortiGate Configuration

Export your FortiGate configuration via CLI:

```bash
execute backup config ftp <filename> <server> <user> <password>
```

Or download from the web interface:
**System > Configuration > Backup > Backup to Local PC**

## Output Format

The Excel workbook contains five worksheets:

### 1. Firewall Policies
- ID, Risk Score, Name, Source/Destination Interfaces and Addresses
- Action, Schedule, Service, Log Traffic, NAT, Status, Comments
- Risk Score column uses color gradient (green → yellow → red)

### 2. Addresses
- Name, Type, Subnet, FQDN, Start/End IP, Interface, Comment

### 3. Address Groups
- Name, Members (comma-separated), Comment

### 4. Services
- Name, Protocol, TCP/UDP/SCTP Port Ranges, ICMP Type/Code, Comment

### 5. Service Groups
- Name, Members (comma-separated), Comment

Each worksheet includes:
- Frozen header row
- Auto-filter on all columns
- Auto-sized columns (max 52 characters width)
- Thin borders on all cells

## Risk Scoring Methodology

Risk scores range from 1 (lowest risk) to 100 (highest risk):

### Instant Maximum Risk (score = 100)
- **"ALL" in srcaddr or dstaddr** - Any rule allowing traffic from/to "all" addresses
- **"ALL" service** - Any rule allowing all services/ports
- **Deny policies** - Always score 1 (safe)

### Graduated Scoring (if no instant-max triggers)
- **Address openness** (0-50 points)
  - Large subnets (/16 or larger): +20
  - Medium subnets (/17-/24): +10
  - FQDNs: +5
  - IP ranges: +10
  - Specific hosts (/25-/32): +2
- **Service scope** (0-30 points)
  - Port ranges ≥100 ports: +15
  - Service groups >5 members: +10
  - Specific services: +2
- **Unencrypted protocols** (0-20 points)
  - Telnet/RSH/RLogin/Rexec: +10
  - VNC/FTP/TFTP: +8
  - LDAP/SNMP/Redis/Memcached: +7
  - HTTP/NFS/MySQL/MSSQL/PostgreSQL/MongoDB/finger: +6
  - POP3/IMAP/NetBIOS/RADIUS/MQTT: +5
  - Kerberos/Syslog/SMB/NNTP: +3-4
  - SMTP: +3
- **Interface wildcard** (0-100 points)
  - "ANY" interface: +50 per field

Scores for groups and ranges use the maximum risk of any member.

## Troubleshooting

**Error: openpyxl is required**
```bash
pip install openpyxl
```

**Error: Configuration file not found**
- Verify the file path is correct
- Use absolute paths if working directory differs

**No firewall objects found**
- Ensure the file is a valid FortiGate configuration
- Check the file contains `config firewall` sections
- Verify file encoding (UTF-8 recommended)

**Missing policies or objects**
- The parser expects standard FortiGate CLI format
- GUI exports may differ from CLI backups
- Custom or nested configurations may not parse correctly

## Use Cases

- **Security Audits** - Identify high-risk firewall rules based on automated scoring
- **Compliance Reviews** - Document firewall configurations for regulatory requirements
- **Migration Planning** - Export and analyze rules before platform migrations
- **Change Management** - Track configuration changes over time
- **Documentation** - Generate readable firewall documentation for stakeholders

## Limitations

- Parses only the object types listed above (policies, addresses, services)
- Does not parse IPsec VPN, SSL VPN, routing, or other FortiGate features
- Risk scoring is heuristic-based, not a substitute for security analysis
- Requires standard FortiGate CLI configuration format
- Does not validate policy effectiveness or security posture

## Contributing

Contributions welcome. Submit issues or pull requests on the project repository.

## License

This project is provided as-is without warranty. Check repository for license details.
