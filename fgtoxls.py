#!/usr/bin/env python3
"""
FortiGate Configuration to Excel Parser
Parses FortiGate CLI configuration files and exports firewall policies to Excel.
"""

__version__ = "0.1.2"

import argparse
import ipaddress
import logging
import re
import sys
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import TypedDict

# Logging setup - default WARNING, can be changed via set_log_level()
logger = logging.getLogger(__name__)
_log_handler = logging.StreamHandler()
_log_handler.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
logger.addHandler(_log_handler)
logger.setLevel(logging.WARNING)


def set_log_level(level: int) -> None:
    """Set logging level (DEBUG, INFO, WARNING, ERROR)."""
    logger.setLevel(level)


class Action(Enum):
    """Firewall policy actions."""
    ACCEPT = "accept"
    DENY = "deny"


class SpecialAddress(Enum):
    """Special address values."""
    ALL = "all"
    ALL6 = "all6"
    ANY = "any"


@dataclass(frozen=True)
class RiskScores:
    """Centralized risk score configuration."""
    # Address scores (0-25 scale)
    ALL_ADDRESS: int = 25
    VERY_LARGE_SUBNET: int = 20  # /16 or larger (IPv4)
    LARGE_SUBNET: int = 10       # /17-24 (IPv4)
    SMALL_SUBNET: int = 2        # /25 or smaller (IPv4)
    FQDN: int = 5
    IP_RANGE: int = 10
    UNKNOWN_ADDRESS: int = 5

    # IPv4 CIDR boundaries
    CIDR_VERY_LARGE: int = 16    # /16 = 65,536 hosts
    CIDR_LARGE: int = 24         # /24 = 256 hosts

    # IPv6 CIDR boundaries (proportional to IPv4)
    CIDR6_VERY_LARGE: int = 48   # /48 or larger
    CIDR6_LARGE: int = 64        # /49-64

    # Host count thresholds (for scoring address groups)
    HOST_VERY_LARGE: int = 65536  # /16 IPv4, /112 IPv6
    HOST_LARGE: int = 256         # /24 IPv4, /120 IPv6


# Default risk scores instance
RISK = RiskScores()

# Backwards compatibility aliases
MAX_CONFIG_SIZE = 100 * 1024 * 1024  # 100MB
MAX_RECURSION_DEPTH = 100
CIDR_VERY_LARGE = RISK.CIDR_VERY_LARGE
CIDR_LARGE = RISK.CIDR_LARGE
CIDR6_VERY_LARGE = RISK.CIDR6_VERY_LARGE
CIDR6_LARGE = RISK.CIDR6_LARGE
RISK_ALL_ADDRESS = RISK.ALL_ADDRESS
RISK_VERY_LARGE_SUBNET = RISK.VERY_LARGE_SUBNET
RISK_LARGE_SUBNET = RISK.LARGE_SUBNET
RISK_FQDN = RISK.FQDN
RISK_IP_RANGE = RISK.IP_RANGE
RISK_SMALL_SUBNET = RISK.SMALL_SUBNET
RISK_UNKNOWN_ADDRESS = RISK.UNKNOWN_ADDRESS


# TypedDict definitions for parsed FortiGate objects
class FirewallAddress(TypedDict, total=False):
    """IPv4 firewall address object."""
    name: str
    type: str
    subnet: str
    fqdn: str
    comment: str
    interface: str


class FirewallAddress6(TypedDict, total=False):
    """IPv6 firewall address object."""
    name: str
    type: str
    ip6: str
    fqdn: str
    comment: str


class FirewallAddressGroup(TypedDict, total=False):
    """Address group object (IPv4 or IPv6)."""
    name: str
    member: str  # Comma-separated member names
    comment: str


class FirewallService(TypedDict, total=False):
    """Firewall service object."""
    name: str
    protocol: str
    comment: str


class FirewallServiceGroup(TypedDict, total=False):
    """Service group object."""
    name: str
    member: str  # Comma-separated member names
    comment: str


class FirewallPolicy(TypedDict, total=False):
    """Firewall policy object."""
    id: str
    name: str
    srcintf: str
    dstintf: str
    srcaddr: str
    dstaddr: str
    srcaddr6: str
    dstaddr6: str
    action: str
    schedule: str
    service: str
    logtraffic: str
    nat: str
    status: str
    comments: str
    risk_score: int


try:
    import openpyxl
    from openpyxl.formatting.rule import ColorScaleRule
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
except ImportError:
    print("Error: openpyxl is required. Install it with: pip install openpyxl")
    sys.exit(1)


# Unencrypted protocol definitions for risk scoring
UNENCRYPTED_PROTOCOLS = {
    # Remote access - highest risk
    "telnet": 10, "rsh": 10, "rlogin": 10, "rexec": 10,
    "vnc": 8, "vnc-tcp": 8,
    # File transfer
    "ftp": 8, "tftp": 8, "nfs": 6,
    # Web
    "http": 6,
    # Email
    "pop3": 5, "imap": 5, "smtp": 3,
    # Directory/Auth
    "ldap": 7, "radius": 5, "kerberos": 4,
    # Network management
    "snmp": 7, "snmpv1": 8, "snmpv2c": 8, "syslog": 4,
    # Database
    "mysql": 6, "mssql": 6, "postgresql": 6,
    "redis": 7, "memcached": 7, "mongodb": 6,
    # Legacy/dangerous
    "finger": 6, "gopher": 5, "nntp": 4,
    "netbios-ns": 5, "netbios-dgm": 5, "netbios-ssn": 5,
    # IoT
    "mqtt": 5,
}
UNENCRYPTED_PORTS = {
    # Remote access
    23: 10, 513: 10, 514: 10, 512: 10,  # telnet, rlogin, rsh/syslog, rexec
    5900: 8, 5901: 8,                   # VNC
    # File transfer
    21: 8, 69: 8, 2049: 6,              # FTP, TFTP, NFS
    # Web
    80: 6, 8080: 5, 8000: 5,            # HTTP, HTTP alt
    # Email
    110: 5, 143: 5, 25: 3,              # POP3, IMAP, SMTP
    # Directory/Auth
    389: 7, 1812: 5, 88: 4,             # LDAP, RADIUS, Kerberos
    # Network management
    161: 7, 162: 7,                     # SNMP, SNMP trap
    # Database
    3306: 6, 1433: 6, 5432: 6,          # MySQL, MSSQL, PostgreSQL
    6379: 7, 11211: 7, 27017: 6,        # Redis, Memcached, MongoDB
    # Legacy
    79: 6, 70: 5, 119: 4,               # finger, gopher, NNTP
    137: 5, 138: 5, 139: 5, 445: 4,     # NetBIOS NS/DGM/SSN, SMB
    # IoT
    1883: 5,                            # MQTT
}

# Pre-compiled regex patterns for performance
EDIT_PATTERN = re.compile(
    r'^\s*edit\s+(?:"([^"]+)"|(\d+))\s*$(.*?)(?=^\s*next\s*$)',
    re.MULTILINE | re.DOTALL,
)
SET_PATTERN = re.compile(r"^\s*set\s+(\S+)\s+(.+?)\s*$", re.MULTILINE)
MULTI_QUOTE_PATTERN = re.compile(r'"((?:[^"\\]|\\.)*)"')


def _score_subnet(subnet: str, addr_name: str) -> int | None:
    """Score a subnet string, return None if invalid.

    Args:
        subnet: Subnet string in CIDR or dotted mask notation (IPv4 or IPv6)
        addr_name: Name of address (for logging)

    Returns:
        Risk score or None if parsing failed
    """
    cidr = None
    is_ipv6 = False

    # Handle CIDR notation: "10.0.0.0/24" or "2001:db8::/32"
    if "/" in subnet:
        try:
            # Validate using ipaddress module (strict=False allows host bits)
            network = ipaddress.ip_network(subnet, strict=False)
            cidr = network.prefixlen
            is_ipv6 = network.version == 6
        except ValueError as e:
            logger.warning(
                "Invalid CIDR notation in address '%s': '%s' (%s)", addr_name, subnet, e
            )
            return None
    else:
        # Handle dotted mask notation: "10.0.0.0 255.255.255.0" (IPv4 only)
        # split() handles multi-space separators
        parts = subnet.split()
        if len(parts) >= 2:
            ip_str, mask = parts[0], parts[1]
            try:
                # Validate IP address
                ip_obj = ipaddress.ip_address(ip_str)
                is_ipv6 = ip_obj.version == 6
                if is_ipv6:
                    # IPv6 doesn't use dotted mask notation
                    logger.warning(
                        "Invalid IPv6 notation in address '%s': '%s' (use CIDR)", addr_name, subnet
                    )
                    return None
                # Convert dotted mask to CIDR (IPv4 only)
                cidr = sum(bin(int(x)).count("1") for x in mask.split("."))
                if not (0 <= cidr <= 32):
                    logger.warning(
                        "Invalid mask bits in address '%s': '%s'", addr_name, mask
                    )
                    return None
            except ValueError as e:
                logger.warning(
                    "Invalid subnet in address '%s': '%s' (%s)", addr_name, subnet, e
                )
                return None

    if cidr is not None:
        if is_ipv6:
            # IPv6 thresholds
            if cidr <= CIDR6_VERY_LARGE:
                return RISK_VERY_LARGE_SUBNET
            elif cidr <= CIDR6_LARGE:
                return RISK_LARGE_SUBNET
            else:
                return RISK_SMALL_SUBNET
        else:
            # IPv4 thresholds
            if cidr <= CIDR_VERY_LARGE:
                return RISK_VERY_LARGE_SUBNET
            elif cidr <= CIDR_LARGE:
                return RISK_LARGE_SUBNET
            else:
                return RISK_SMALL_SUBNET

    return None


def get_host_count(addr_name: str, addresses: dict[str, dict],
                   addrgroups: dict[str, dict], visited: set | None = None,
                   depth: int = 0, addresses6: dict[str, dict] | None = None,
                   addrgroups6: dict[str, dict] | None = None) -> int:
    """Return number of hosts covered by address/group. Used for group scoring.

    Args:
        addr_name: Name of the address or address group
        addresses: Dict mapping address names to address objects
        addrgroups: Dict mapping address group names to group objects
        visited: Set of already-visited names (cycle detection)
        depth: Current recursion depth
        addresses6: Dict mapping IPv6 address names to address objects
        addrgroups6: Dict mapping IPv6 address group names to group objects

    Returns:
        Number of IP addresses covered
    """
    if addresses6 is None:
        addresses6 = {}
    if addrgroups6 is None:
        addrgroups6 = {}

    if depth > MAX_RECURSION_DEPTH:
        logger.warning("Max recursion depth exceeded for address '%s'", addr_name)
        return -1  # Signal depth exceeded
    if visited is None:
        visited = set()
    if addr_name in visited:
        logger.debug("Circular reference detected for address '%s'", addr_name)
        return 0
    visited.add(addr_name)

    addr_name_lower = addr_name.lower()
    # "all" = entire IPv4 internet
    if addr_name_lower == SpecialAddress.ALL.value:
        return 2**32
    # "all6" = entire IPv6 internet
    if addr_name_lower == SpecialAddress.ALL6.value:
        return 2**128

    # IPv4 Address group: sum of members
    if addr_name in addrgroups:
        members = [m.strip() for m in addrgroups[addr_name].get("member", "").split(", ") if m.strip()]
        total = 0
        for m in members:
            # Share visited set across siblings to prevent double-counting
            count = get_host_count(m, addresses, addrgroups, visited, depth + 1, addresses6, addrgroups6)
            if count < 0:
                return -1  # Propagate depth exceeded signal
            total += count
        return total

    # IPv6 Address group: sum of members
    if addr_name in addrgroups6:
        members = [m.strip() for m in addrgroups6[addr_name].get("member", "").split(", ") if m.strip()]
        total = 0
        for m in members:
            # Share visited set across siblings to prevent double-counting
            count = get_host_count(m, addresses, addrgroups, visited, depth + 1, addresses6, addrgroups6)
            if count < 0:
                return -1  # Propagate depth exceeded signal
            total += count
        return total

    # Check IPv4 address
    if addr_name in addresses:
        addr = addresses[addr_name]

        # FQDN
        if addr.get("type") == "fqdn" or addr.get("fqdn"):
            return 1

        # Subnet
        subnet = addr.get("subnet", "")
        if subnet:
            if "/" in subnet:
                try:
                    network = ipaddress.ip_network(subnet, strict=False)
                    return network.num_addresses
                except ValueError:
                    return 1
            else:
                parts = subnet.split()
                if len(parts) >= 2:
                    try:
                        cidr = sum(bin(int(x)).count("1") for x in parts[1].split("."))
                        return 2 ** (32 - cidr)
                    except ValueError:
                        return 1

        # IP range
        if addr.get("start-ip") and addr.get("end-ip"):
            try:
                start = int(ipaddress.IPv4Address(addr["start-ip"]))
                end = int(ipaddress.IPv4Address(addr["end-ip"]))
                return max(1, end - start + 1)
            except (ValueError, ipaddress.AddressValueError) as e:
                logger.warning(
                    "Invalid IPv4 range in address '%s': '%s' to '%s' (%s)",
                    addr_name, addr.get("start-ip"), addr.get("end-ip"), e
                )
                return 1

        return 1  # default single host

    # Check IPv6 address
    if addr_name in addresses6:
        addr6 = addresses6[addr_name]

        # FQDN
        if addr6.get("type") == "fqdn" or addr6.get("fqdn"):
            return 1

        # IPv6 uses "ip6" field instead of "subnet"
        ip6 = addr6.get("ip6", "")
        if ip6:
            try:
                network = ipaddress.ip_network(ip6, strict=False)
                return network.num_addresses
            except ValueError:
                return 1

        # IP range
        if addr6.get("start-ip") and addr6.get("end-ip"):
            try:
                start = int(ipaddress.IPv6Address(addr6["start-ip"]))
                end = int(ipaddress.IPv6Address(addr6["end-ip"]))
                return max(1, end - start + 1)
            except (ValueError, ipaddress.AddressValueError) as e:
                logger.warning(
                    "Invalid IPv6 range in address '%s': '%s' to '%s' (%s)",
                    addr_name, addr6.get("start-ip"), addr6.get("end-ip"), e
                )
                return 1

        return 1  # default single host

    return 1  # unknown = conservative


def score_from_host_count(host_count: int) -> int:
    """Map total host count to risk score (0-25 scale).

    Args:
        host_count: Number of IP addresses (IPv4 or IPv6)

    Returns:
        Risk score 0-25 where higher = more open/risky

    Note:
        Thresholds are checked largest-first. IPv6 "all6" returns 2^128,
        IPv4 "all" returns 2^32. Both get max risk score (25).
    """
    if host_count <= 0:
        return 0  # Empty group or circular reference = no risk

    # Check largest-first: IPv6 "all6" (2^128) must be checked before IPv4 "all" (2^32)
    # because 2^32 < 2^128, so checking 2^32 first would incorrectly match "all6"
    if host_count >= 2**128:
        return RISK_ALL_ADDRESS       # 25 - entire IPv6 internet ("all6")
    if host_count >= 2**32:
        return RISK_ALL_ADDRESS       # 25 - entire IPv4 internet ("all")

    # Standard subnet thresholds (applicable to both IPv4 and IPv6 by host count)
    if host_count >= RISK.HOST_VERY_LARGE:   # 65536+ hosts (/16 IPv4, /112 IPv6)
        return RISK_VERY_LARGE_SUBNET  # 20
    elif host_count >= RISK.HOST_LARGE:      # 256+ hosts (/24 IPv4, /120 IPv6)
        return RISK_LARGE_SUBNET       # 10
    else:
        return RISK_SMALL_SUBNET       # 2


def get_address_openness_score(addr_name: str, addresses: dict[str, dict],
                                addrgroups: dict[str, dict], visited: set | None = None,
                                depth: int = 0, addresses6: dict[str, dict] | None = None,
                                addrgroups6: dict[str, dict] | None = None) -> int:
    """Calculate openness score for an address object (0-25 scale).

    Args:
        addr_name: Name of the address object
        addresses: Dict mapping address names to address objects
        addrgroups: Dict mapping address group names to group objects
        visited: Set of already-visited names (cycle detection)
        depth: Current recursion depth
        addresses6: Dict mapping IPv6 address names to address objects
        addrgroups6: Dict mapping IPv6 address group names to group objects

    Returns:
        Score 0-25 where higher = more open/risky
    """
    if addresses6 is None:
        addresses6 = {}
    if addrgroups6 is None:
        addrgroups6 = {}

    if depth > MAX_RECURSION_DEPTH:
        logger.warning("Max recursion depth exceeded for address '%s'", addr_name)
        return RISK_UNKNOWN_ADDRESS

    if visited is None:
        visited = set()
    if addr_name in visited:
        logger.debug("Circular reference detected for address '%s'", addr_name)
        return 0
    visited.add(addr_name)

    addr_name_lower = addr_name.lower()
    # Handle "all" (IPv4) and "all6" (IPv6) special addresses
    if addr_name_lower == SpecialAddress.ALL.value:
        return RISK_ALL_ADDRESS
    if addr_name_lower == SpecialAddress.ALL6.value:
        return RISK_ALL_ADDRESS

    # Check if it's an IPv4 address group - score based on total host count
    if addr_name in addrgroups:
        total_hosts = get_host_count(addr_name, addresses, addrgroups, None, 0, addresses6, addrgroups6)
        if total_hosts < 0:  # Depth exceeded
            return RISK_UNKNOWN_ADDRESS
        return score_from_host_count(total_hosts)

    # Check if it's an IPv6 address group - score based on total host count
    if addr_name in addrgroups6:
        total_hosts = get_host_count(addr_name, addresses, addrgroups, None, 0, addresses6, addrgroups6)
        if total_hosts < 0:  # Depth exceeded
            return RISK_UNKNOWN_ADDRESS
        return score_from_host_count(total_hosts)

    # Check IPv4 address object
    if addr_name in addresses:
        addr = addresses[addr_name]
        addr_type = addr.get("type", "")

        if addr_type == "fqdn" or addr.get("fqdn"):
            return RISK_FQDN

        subnet = addr.get("subnet", "")
        if subnet:
            score = _score_subnet(subnet, addr_name)
            if score is not None:
                return score
            # Invalid subnet - return unknown
            return RISK_UNKNOWN_ADDRESS

        # IP range
        if addr.get("start-ip") and addr.get("end-ip"):
            return RISK_IP_RANGE

        return RISK_SMALL_SUBNET  # Default to low risk (specific host)

    # Check IPv6 address object
    if addr_name in addresses6:
        addr6 = addresses6[addr_name]
        addr_type = addr6.get("type", "")

        if addr_type == "fqdn" or addr6.get("fqdn"):
            return RISK_FQDN

        # IPv6 uses "ip6" field instead of "subnet"
        ip6 = addr6.get("ip6", "")
        if ip6:
            score = _score_subnet(ip6, addr_name)
            if score is not None:
                return score
            # Invalid subnet - return unknown
            return RISK_UNKNOWN_ADDRESS

        # IP range
        if addr6.get("start-ip") and addr6.get("end-ip"):
            return RISK_IP_RANGE

        return RISK_SMALL_SUBNET  # Default to low risk (specific host)

    return RISK_UNKNOWN_ADDRESS  # Address not found


def contains_all_address(addr_name: str, addrgroups: dict[str, dict],
                         visited: set | None = None, depth: int = 0,
                         addrgroups6: dict[str, dict] | None = None) -> bool:
    """Check if address or address group contains 'all' or 'all6' as a member.

    Args:
        addr_name: Name of the address or address group
        addrgroups: Dict mapping address group names to group objects
        visited: Set of already-visited names (cycle detection)
        depth: Current recursion depth
        addrgroups6: Dict mapping IPv6 address group names to group objects

    Returns:
        True if the address is "all"/"all6" or the group contains them as a member
    """
    if addrgroups6 is None:
        addrgroups6 = {}

    if depth > MAX_RECURSION_DEPTH:
        return False
    if visited is None:
        visited = set()
    if addr_name in visited:
        return False
    visited.add(addr_name)

    addr_name_lower = addr_name.lower()
    if addr_name_lower == SpecialAddress.ALL.value:
        return True
    if addr_name_lower == SpecialAddress.ALL6.value:
        return True

    # Check IPv4 address groups
    if addr_name in addrgroups:
        members = [m.strip() for m in addrgroups[addr_name].get("member", "").split(", ") if m.strip()]
        for member in members:
            # Share visited set across siblings to detect cross-branch references
            if contains_all_address(member, addrgroups, visited, depth + 1, addrgroups6):
                return True

    # Check IPv6 address groups
    if addr_name in addrgroups6:
        members = [m.strip() for m in addrgroups6[addr_name].get("member", "").split(", ") if m.strip()]
        for member in members:
            # Share visited set across siblings to detect cross-branch references
            if contains_all_address(member, addrgroups, visited, depth + 1, addrgroups6):
                return True

    return False


def get_service_info(svc_name: str, services: dict[str, dict],
                      svc_groups: dict[str, dict], visited: set | None = None,
                      depth: int = 0) -> tuple[int, int]:
    """Get service openness score and unencrypted protocol penalty.

    Args:
        svc_name: Name of the service object
        services: Dict mapping service names to service objects
        svc_groups: Dict mapping service group names to group objects
        visited: Set of already-visited names (cycle detection)
        depth: Current recursion depth

    Returns:
        Tuple of (service_score, protocol_penalty)
    """
    if depth > MAX_RECURSION_DEPTH:
        logger.warning("Max recursion depth exceeded for service '%s'", svc_name)
        return (2, 0)

    if visited is None:
        visited = set()
    if svc_name in visited:
        logger.debug("Circular reference detected for service '%s'", svc_name)
        return (0, 0)
    visited.add(svc_name)

    svc_name_lower = svc_name.lower()
    if svc_name_lower == SpecialAddress.ALL.value:
        # "ALL" service includes all protocols including unencrypted ones
        return (30, 15)

    # Check if it's a service group
    if svc_name in svc_groups:
        members = [m.strip() for m in svc_groups[svc_name].get("member", "").split(", ") if m.strip()]
        total_score = 0
        total_penalty = 0
        for m in members:
            s, p = get_service_info(m, services, svc_groups, visited, depth + 1)
            total_score += s
            total_penalty += p
        if len(members) > 5:
            total_score = max(total_score, 10)
        return (min(total_score, 30), min(total_penalty, 20))

    # Check for unencrypted protocol by name (exact match only)
    protocol_penalty = 0
    encrypted_protocols = {"https", "ssl", "tls", "ftps", "imaps", "pop3s", "smtps",
                           "ldaps", "ssh", "sftp", "scp", "snmpv3", "mqtts", "wss", "rediss"}
    if svc_name_lower not in encrypted_protocols:
        if svc_name_lower in UNENCRYPTED_PROTOCOLS:
            protocol_penalty = UNENCRYPTED_PROTOCOLS[svc_name_lower]

    if svc_name not in services:
        return (2, protocol_penalty)

    svc = services[svc_name]
    service_score = 2  # Default for specific service

    # Check port ranges for width and unencrypted ports
    for port_field in ["tcp-portrange", "udp-portrange"]:
        port_range = svc.get(port_field, "")
        if port_range:
            for port_spec in port_range.split():
                if "-" in port_spec:
                    try:
                        start, end = port_spec.split("-")[:2]
                        start_port = int(start)
                        end_port = int(end.split(":")[0]) if ":" in end else int(end)
                        if end_port - start_port >= 100:
                            service_score = max(service_score, 15)
                        # Check for unencrypted ports in range
                        for port, penalty in UNENCRYPTED_PORTS.items():
                            if start_port <= port <= end_port:
                                protocol_penalty = max(protocol_penalty, penalty)
                    except (ValueError, IndexError):
                        logger.warning(
                            "Invalid port range in service '%s': '%s'", svc_name, port_spec
                        )
                else:
                    try:
                        port = int(port_spec.split(":")[0])
                        if port in UNENCRYPTED_PORTS:
                            protocol_penalty = max(protocol_penalty, UNENCRYPTED_PORTS[port])
                    except (ValueError, IndexError):
                        logger.warning(
                            "Invalid port in service '%s': '%s'", svc_name, port_spec
                        )

    return (service_score, min(protocol_penalty, 20))


def calculate_risk_score(policy: dict, addresses: dict[str, dict], addrgroups: dict[str, dict],
                          services: dict[str, dict], svc_groups: dict[str, dict],
                          addresses6: dict[str, dict] | None = None,
                          addrgroups6: dict[str, dict] | None = None,
                          addr_score_cache: dict[str, int] | None = None) -> int:
    """Calculate risk score (1-100) for a firewall policy.

    Args:
        policy: The policy dict to score
        addresses: Pre-built dict mapping address names to address objects
        addrgroups: Pre-built dict mapping address group names to group objects
        services: Pre-built dict mapping service names to service objects
        svc_groups: Pre-built dict mapping service group names to group objects
        addresses6: Pre-built dict mapping IPv6 address names to address objects
        addrgroups6: Pre-built dict mapping IPv6 address group names to group objects
        addr_score_cache: Optional cache for address openness scores (O(1) lookup)

    Returns:
        Risk score 1-100 where higher = more risky
    """
    if addresses6 is None:
        addresses6 = {}
    if addrgroups6 is None:
        addrgroups6 = {}

    # Deny rules are always safe
    if policy.get("action", "").lower() == Action.DENY.value:
        return 1

    # Instant max risk for "all"/"all6" addresses (src or dst) or groups containing them
    for addr_field in ["srcaddr", "dstaddr", "srcaddr6", "dstaddr6"]:
        for addr in policy.get(addr_field, "").split(", "):
            addr = addr.strip()
            if contains_all_address(addr, addrgroups, None, 0, addrgroups6):
                return 100

    # Instant max risk for "ALL" service
    for svc in policy.get("service", "").split(", "):
        if svc.strip().upper() == "ALL":
            return 100

    score = 0

    # Helper to get cached address score
    def get_addr_score(addr: str) -> int:
        if addr_score_cache is not None:
            if addr not in addr_score_cache:
                addr_score_cache[addr] = get_address_openness_score(
                    addr, addresses, addrgroups, None, 0, addresses6, addrgroups6)
            return addr_score_cache[addr]
        return get_address_openness_score(
            addr, addresses, addrgroups, None, 0, addresses6, addrgroups6)

    # Address openness (0-50 total: 0-25 src + 0-25 dst)
    # For dual-stack policies, take max of IPv4/IPv6 per direction (not sum)
    for src_fields, dst_fields in [(["srcaddr", "srcaddr6"], ["dstaddr", "dstaddr6"])]:
        # Source address openness: max across IPv4 and IPv6
        src_score = 0
        for addr_field in src_fields:
            for addr in policy.get(addr_field, "").split(", "):
                addr = addr.strip()
                if addr:
                    src_score = max(src_score, get_addr_score(addr))
        score += src_score

        # Destination address openness: max across IPv4 and IPv6
        dst_score = 0
        for addr_field in dst_fields:
            for addr in policy.get(addr_field, "").split(", "):
                addr = addr.strip()
                if addr:
                    dst_score = max(dst_score, get_addr_score(addr))
        score += dst_score

    # Service openness and protocol penalty (0-30 + 0-20)
    svc_list = [s for s in policy.get("service", "").split(", ") if s]
    max_svc_score = 0
    total_proto_penalty = 0
    for svc in svc_list:
        svc_score, proto_penalty = get_service_info(svc, services, svc_groups)
        max_svc_score = max(max_svc_score, svc_score)
        total_proto_penalty += proto_penalty

    if len(svc_list) > 5:
        max_svc_score = max(max_svc_score, 10)

    score += max_svc_score
    score += min(total_proto_penalty, 20)

    # Interface openness (0-100)
    for intf_field in ["srcintf", "dstintf"]:
        if policy.get(intf_field, "").lower() == SpecialAddress.ANY.value:
            score += 50

    return max(1, min(100, score))


def parse_config_section(config_text: str, section_name: str, id_field: str = "id") -> list[dict]:
    """Parse a FortiGate configuration section and extract objects.

    Parses sections in FortiGate CLI format:
        config <section_name>
            edit "<id>" or edit <number>
                set <key> <value>
                set <key> "<value1>" "<value2>"  # multi-value
            next
        end

    Args:
        config_text: Full FortiGate configuration text
        section_name: Section to parse (e.g., "firewall policy")
        id_field: Key name for the edit ID in returned dicts

    Returns:
        List of dicts, each containing id_field and all set key-value pairs.
        Multi-value fields are joined with ", ".
    """
    objects = []

    # Find the section using MULTILINE for safer matching
    section_pattern = re.compile(
        rf"^config {re.escape(section_name)}\s*$(.*?)^end\s*$",
        re.MULTILINE | re.DOTALL,
    )

    section_match = section_pattern.search(config_text)
    if not section_match:
        return objects

    section_content = section_match.group(1)

    # Use pre-compiled pattern for edit blocks
    for match in EDIT_PATTERN.finditer(section_content):
        obj_id = match.group(1) or match.group(2)  # quoted string or number
        obj_content = match.group(3)

        obj = {id_field: obj_id}

        # Use pre-compiled pattern for set statements
        for set_match in SET_PATTERN.finditer(obj_content):
            key = set_match.group(1)
            value = set_match.group(2)

            # Handle multi-value quoted fields first (e.g., "addr1" "addr2")
            if '" "' in value or value.count('"') > 2:
                # Extract all quoted values using pre-compiled pattern
                values = MULTI_QUOTE_PATTERN.findall(value)
                if values:
                    value = ", ".join(v.replace(r'\"', '"') for v in values)
            else:
                # Single value - remove outer quotes if present
                value = re.sub(r'^"(.*)"$', r"\1", value)

            obj[key] = value

        objects.append(obj)

    return objects


def parse_fortigate_config(config_text: str) -> dict:
    """Parse FortiGate configuration and extract policies, addresses, address groups, services, and service groups."""
    return {
        "policies": parse_config_section(config_text, "firewall policy", "id"),
        "addresses": parse_config_section(config_text, "firewall address", "name"),
        "address_groups": parse_config_section(config_text, "firewall addrgrp", "name"),
        "addresses6": parse_config_section(config_text, "firewall address6", "name"),
        "address_groups6": parse_config_section(config_text, "firewall addrgrp6", "name"),
        "services": parse_config_section(config_text, "firewall service custom", "name"),
        "service_groups": parse_config_section(config_text, "firewall service group", "name"),
    }


def write_sheet(wb: openpyxl.Workbook, sheet_name: str, data: list[dict],
                 base_columns: list[tuple], header_color: str = "4472C4") -> None:
    """Write data to a worksheet with formatting.

    Creates a new sheet with:
    - Frozen header row with colored background
    - Auto-filter enabled on all columns
    - Auto-sized columns (max 50 chars)
    - Cell borders and text wrapping

    Args:
        wb: openpyxl Workbook to add sheet to
        sheet_name: Name for the new worksheet
        data: List of dicts to write (one row per dict)
        base_columns: List of (key, header) tuples defining column order.
                      Extra keys in data are appended as additional columns.
        header_color: Hex color for header background (default: blue)
    """
    if not data:
        return

    ws = wb.create_sheet(title=sheet_name)

    # Build columns list starting with base columns
    columns = list(base_columns)

    # Collect any additional fields not in the standard list
    all_keys = set()
    for item in data:
        all_keys.update(item.keys())

    extra_keys = sorted(all_keys - {col[0] for col in columns})
    for key in extra_keys:
        columns.append((key, key.replace("-", " ").title()))

    # Style definitions
    header_font = Font(bold=True, color="FFFFFF")
    header_fill = PatternFill(start_color=header_color, end_color=header_color, fill_type="solid")
    header_alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    cell_alignment = Alignment(vertical="top", wrap_text=True)
    thin_border = Border(
        left=Side(style="thin"),
        right=Side(style="thin"),
        top=Side(style="thin"),
        bottom=Side(style="thin"),
    )

    # Track column widths during write (O(n) vs O(n*m))
    col_widths = [len(header) for _, header in columns]

    # Write headers
    for col_idx, (_, header) in enumerate(columns, 1):
        cell = ws.cell(row=1, column=col_idx, value=header)
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = header_alignment
        cell.border = thin_border

    # Write data and track widths
    for row_idx, item in enumerate(data, 2):
        for col_idx, (key, _) in enumerate(columns, 1):
            value = item.get(key, "")
            cell = ws.cell(row=row_idx, column=col_idx, value=value)
            cell.alignment = cell_alignment
            cell.border = thin_border
            # Update width tracking (cap at 50)
            col_widths[col_idx - 1] = max(col_widths[col_idx - 1], min(len(str(value)), 50))

    # Apply column widths
    for col_idx, width in enumerate(col_widths, 1):
        ws.column_dimensions[openpyxl.utils.get_column_letter(col_idx)].width = width + 2

    # Freeze the header row
    ws.freeze_panes = "A2"

    # Add auto-filter
    ws.auto_filter.ref = ws.dimensions


def create_excel(parsed_data: dict, output_path: str) -> None:
    """Create Excel file with multiple sheets from parsed data."""
    wb = openpyxl.Workbook()
    # Remove default sheet
    wb.remove(wb.active)

    # Build lookup dicts once for O(1) access during scoring
    # Validate 'name' key exists to prevent KeyError
    addr_dict = {}
    for a in parsed_data["addresses"]:
        if "name" not in a:
            logger.warning("Address object missing 'name' field: %s", a)
            continue
        addr_dict[a["name"]] = a

    addrgrp_dict = {}
    for g in parsed_data["address_groups"]:
        if "name" not in g:
            logger.warning("Address group missing 'name' field: %s", g)
            continue
        addrgrp_dict[g["name"]] = g

    svc_dict = {}
    for s in parsed_data["services"]:
        if "name" not in s:
            logger.warning("Service object missing 'name' field: %s", s)
            continue
        svc_dict[s["name"]] = s

    svcgrp_dict = {}
    for g in parsed_data["service_groups"]:
        if "name" not in g:
            logger.warning("Service group missing 'name' field: %s", g)
            continue
        svcgrp_dict[g["name"]] = g

    # Build IPv6 lookup dicts
    addr6_dict = {}
    for a in parsed_data.get("addresses6", []):
        if "name" not in a:
            logger.warning("IPv6 address object missing 'name' field: %s", a)
            continue
        addr6_dict[a["name"]] = a

    addrgrp6_dict = {}
    for g in parsed_data.get("address_groups6", []):
        if "name" not in g:
            logger.warning("IPv6 address group missing 'name' field: %s", g)
            continue
        addrgrp6_dict[g["name"]] = g

    # Calculate risk scores for policies with progress indicator
    # Cache address scores across policies for O(1) lookup of repeated addresses
    addr_score_cache: dict[str, int] = {}
    num_policies = len(parsed_data["policies"])
    for idx, policy in enumerate(parsed_data["policies"], 1):
        policy["risk_score"] = calculate_risk_score(
            policy, addr_dict, addrgrp_dict, svc_dict, svcgrp_dict,
            addr6_dict, addrgrp6_dict, addr_score_cache,
        )
        if num_policies >= 100 and (idx % 100 == 0 or idx == num_policies):
            print(f"  Risk scoring: {idx}/{num_policies} ({idx*100//num_policies}%)", end="\r")
    if num_policies >= 100:
        print()  # Newline after progress

    # Policy columns
    policy_columns = [
        ("id", "ID"),
        ("risk_score", "Risk Score"),
        ("name", "Name"),
        ("srcintf", "Source Interface"),
        ("dstintf", "Destination Interface"),
        ("srcaddr", "Source Address"),
        ("dstaddr", "Destination Address"),
        ("srcaddr6", "Source Address IPv6"),
        ("dstaddr6", "Destination Address IPv6"),
        ("action", "Action"),
        ("schedule", "Schedule"),
        ("service", "Service"),
        ("logtraffic", "Log Traffic"),
        ("nat", "NAT"),
        ("status", "Status"),
        ("comments", "Comments"),
    ]

    # Address columns
    address_columns = [
        ("name", "Name"),
        ("type", "Type"),
        ("subnet", "Subnet"),
        ("fqdn", "FQDN"),
        ("start-ip", "Start IP"),
        ("end-ip", "End IP"),
        ("interface", "Interface"),
        ("comment", "Comment"),
    ]

    # Address group columns
    addrgrp_columns = [
        ("name", "Name"),
        ("member", "Members"),
        ("comment", "Comment"),
    ]

    # IPv6 Address columns
    address6_columns = [
        ("name", "Name"),
        ("type", "Type"),
        ("ip6", "IPv6 Address"),
        ("fqdn", "FQDN"),
        ("start-ip", "Start IP"),
        ("end-ip", "End IP"),
        ("comment", "Comment"),
    ]

    # IPv6 Address group columns
    addrgrp6_columns = [
        ("name", "Name"),
        ("member", "Members"),
        ("comment", "Comment"),
    ]

    # Service columns
    service_columns = [
        ("name", "Name"),
        ("protocol", "Protocol"),
        ("tcp-portrange", "TCP Port Range"),
        ("udp-portrange", "UDP Port Range"),
        ("sctp-portrange", "SCTP Port Range"),
        ("icmptype", "ICMP Type"),
        ("icmpcode", "ICMP Code"),
        ("protocol-number", "Protocol Number"),
        ("comment", "Comment"),
    ]

    # Service group columns
    svcgrp_columns = [
        ("name", "Name"),
        ("member", "Members"),
        ("comment", "Comment"),
    ]

    # Write each sheet
    write_sheet(wb, "Firewall Policies", parsed_data["policies"], policy_columns, "4472C4")

    # Add conditional formatting for Risk Score column (column B)
    if parsed_data["policies"]:
        ws = wb["Firewall Policies"]
        num_rows = len(parsed_data["policies"]) + 1
        color_scale = ColorScaleRule(
            start_type="num", start_value=1, start_color="00FF00",      # Green
            mid_type="num", mid_value=50, mid_color="FFFF00",           # Yellow
            end_type="num", end_value=100, end_color="FF0000",           # Red
        )
        ws.conditional_formatting.add(f"B2:B{num_rows}", color_scale)

    write_sheet(wb, "Addresses", parsed_data["addresses"], address_columns, "548235")
    write_sheet(wb, "Address Groups", parsed_data["address_groups"], addrgrp_columns, "C65911")
    write_sheet(wb, "IPv6 Addresses", parsed_data.get("addresses6", []), address6_columns, "548235")
    write_sheet(wb, "IPv6 Address Groups", parsed_data.get("address_groups6", []), addrgrp6_columns, "C65911")
    write_sheet(wb, "Services", parsed_data["services"], service_columns, "7030A0")
    write_sheet(wb, "Service Groups", parsed_data["service_groups"], svcgrp_columns, "BF8F00")

    # Save with error handling
    try:
        wb.save(output_path)
    except PermissionError:
        raise RuntimeError(
            f"Permission denied: '{output_path}'. File may be open in Excel."
        ) from None
    except OSError as e:
        if e.errno == 28:  # ENOSPC
            raise RuntimeError(f"No disk space for '{output_path}'") from None
        raise RuntimeError(f"Failed to write Excel: {e}") from None
    except Exception as e:
        raise RuntimeError(f"Failed to create Excel file: {e}") from None


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Parse FortiGate configuration and export firewall policies to Excel",
    )
    parser.add_argument("config_file", help="Path to FortiGate configuration file")
    parser.add_argument(
        "-o", "--output",
        help="Output Excel file path (default: policies.xlsx)",
        default="policies.xlsx",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose output (INFO level logging)",
    )
    parser.add_argument(
        "-d", "--debug",
        action="store_true",
        help="Enable debug output (DEBUG level logging)",
    )

    args = parser.parse_args()

    # Set logging level based on flags
    if args.debug:
        set_log_level(logging.DEBUG)
    elif args.verbose:
        set_log_level(logging.INFO)

    # Validate input file
    config_path = Path(args.config_file)
    if not config_path.exists():
        print(f"Error: Configuration file not found: {config_path}")
        sys.exit(1)
    if not config_path.is_file():
        print(f"Error: Not a file: {config_path}")
        sys.exit(1)

    # Check file size
    file_size = config_path.stat().st_size
    if file_size > MAX_CONFIG_SIZE:
        max_mb = MAX_CONFIG_SIZE // 1024 // 1024
        print(f"Error: Config too large ({file_size / 1024 / 1024:.1f}MB). Max: {max_mb}MB")
        sys.exit(1)

    # Validate output path
    output_path = Path(args.output)
    if output_path.suffix.lower() not in (".xlsx", ".xlsm"):
        print(f"Warning: Output should have .xlsx extension, got: {output_path.suffix}")
    if output_path.exists():
        print(f"Warning: Overwriting: {output_path}")

    # Read config with encoding fallback
    print(f"Reading configuration from: {config_path}")
    try:
        config_text = config_path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        logger.warning("Non-UTF-8 characters detected, using latin-1 encoding")
        config_text = config_path.read_text(encoding="latin-1")
    except MemoryError:
        print("Error: Insufficient memory to load config file")
        sys.exit(1)
    except OSError as e:
        print(f"Error reading file: {e}")
        sys.exit(1)

    print("Parsing configuration...")
    parsed_data = parse_fortigate_config(config_text)

    total = sum(len(v) for v in parsed_data.values())
    if total == 0:
        print("No firewall objects found in the configuration file.")
        sys.exit(1)

    num_policies = len(parsed_data["policies"])
    print(f"Found {num_policies} policies, "
          f"{len(parsed_data['addresses'])} addresses, "
          f"{len(parsed_data['address_groups'])} address groups, "
          f"{len(parsed_data.get('addresses6', []))} IPv6 addresses, "
          f"{len(parsed_data.get('address_groups6', []))} IPv6 address groups, "
          f"{len(parsed_data['services'])} services, "
          f"{len(parsed_data['service_groups'])} service groups")

    print(f"Writing to Excel: {output_path}")
    try:
        create_excel(parsed_data, str(output_path))
    except RuntimeError as e:
        print(f"Error: {e}")
        sys.exit(1)

    print(f"Done! Exported to {output_path}")


if __name__ == "__main__":
    main()
