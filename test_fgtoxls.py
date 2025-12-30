#!/usr/bin/env python3
"""Tests for fgtoxls.py - FortiGate to Excel parser."""

import pytest
from fgtoxls import (
    _score_subnet,
    get_host_count,
    get_address_openness_score,
    score_from_host_count,
    parse_fortigate_config,
    calculate_risk_score,
    contains_all_address,
    RISK_ALL_ADDRESS,
    RISK_VERY_LARGE_SUBNET,
    RISK_LARGE_SUBNET,
    RISK_SMALL_SUBNET,
    RISK_FQDN,
    RISK_IP_RANGE,
    RISK_UNKNOWN_ADDRESS,
)


class TestScoreSubnetIPv6:
    """Tests for _score_subnet() with IPv6 addresses."""

    def test_ipv6_very_large_subnet_32(self):
        """IPv6 /32 should be scored as very large."""
        assert _score_subnet("2001:db8::/32", "test") == RISK_VERY_LARGE_SUBNET

    def test_ipv6_very_large_subnet_48(self):
        """IPv6 /48 should be scored as very large (boundary)."""
        assert _score_subnet("2001:db8::/48", "test") == RISK_VERY_LARGE_SUBNET

    def test_ipv6_large_subnet_56(self):
        """IPv6 /56 should be scored as large."""
        assert _score_subnet("2001:db8::/56", "test") == RISK_LARGE_SUBNET

    def test_ipv6_large_subnet_64(self):
        """IPv6 /64 should be scored as large (boundary)."""
        assert _score_subnet("2001:db8::/64", "test") == RISK_LARGE_SUBNET

    def test_ipv6_small_subnet_96(self):
        """IPv6 /96 should be scored as small."""
        assert _score_subnet("2001:db8::/96", "test") == RISK_SMALL_SUBNET

    def test_ipv6_single_host_128(self):
        """IPv6 /128 (single host) should be scored as small."""
        assert _score_subnet("2001:db8::1/128", "test") == RISK_SMALL_SUBNET

    def test_ipv6_ula_prefix(self):
        """IPv6 ULA fd00::/64 should be scored as large."""
        assert _score_subnet("fd00::/64", "test") == RISK_LARGE_SUBNET

    def test_ipv6_link_local(self):
        """IPv6 link-local fe80::/10 should be scored as very large."""
        assert _score_subnet("fe80::/10", "test") == RISK_VERY_LARGE_SUBNET


class TestScoreSubnetIPv4:
    """Tests for _score_subnet() with IPv4 addresses (regression tests)."""

    def test_ipv4_very_large_subnet_8(self):
        """IPv4 /8 should be scored as very large."""
        assert _score_subnet("10.0.0.0/8", "test") == RISK_VERY_LARGE_SUBNET

    def test_ipv4_very_large_subnet_16(self):
        """IPv4 /16 should be scored as very large (boundary)."""
        assert _score_subnet("192.168.0.0/16", "test") == RISK_VERY_LARGE_SUBNET

    def test_ipv4_large_subnet_17(self):
        """IPv4 /17 should be scored as large."""
        assert _score_subnet("192.168.0.0/17", "test") == RISK_LARGE_SUBNET

    def test_ipv4_large_subnet_24(self):
        """IPv4 /24 should be scored as large (boundary)."""
        assert _score_subnet("192.168.1.0/24", "test") == RISK_LARGE_SUBNET

    def test_ipv4_small_subnet_25(self):
        """IPv4 /25 should be scored as small."""
        assert _score_subnet("192.168.1.0/25", "test") == RISK_SMALL_SUBNET

    def test_ipv4_single_host_32(self):
        """IPv4 /32 (single host) should be scored as small."""
        assert _score_subnet("192.168.1.1/32", "test") == RISK_SMALL_SUBNET

    def test_ipv4_dotted_mask_notation(self):
        """IPv4 with dotted mask notation should work."""
        assert _score_subnet("192.168.1.0 255.255.255.0", "test") == RISK_LARGE_SUBNET


class TestGetHostCountIPv6:
    """Tests for get_host_count() with IPv6 addresses."""

    def test_all6_returns_full_ipv6_space(self):
        """'all6' should return 2^128."""
        result = get_host_count("all6", {}, {}, None, 0, {}, {})
        assert result == 2**128

    def test_ipv6_single_host(self):
        """IPv6 /128 should return 1 host."""
        addr6 = {"test": {"name": "test", "ip6": "2001:db8::1/128"}}
        result = get_host_count("test", {}, {}, None, 0, addr6, {})
        assert result == 1

    def test_ipv6_64_subnet(self):
        """IPv6 /64 should return 2^64 hosts."""
        addr6 = {"test": {"name": "test", "ip6": "2001:db8::/64"}}
        result = get_host_count("test", {}, {}, None, 0, addr6, {})
        assert result == 2**64

    def test_ipv6_group_sums_members(self):
        """IPv6 address group should sum member host counts."""
        addr6 = {
            "host1": {"name": "host1", "ip6": "2001:db8::1/128"},
            "host2": {"name": "host2", "ip6": "2001:db8::2/128"},
        }
        addrgrp6 = {
            "group": {"name": "group", "member": "host1, host2"}
        }
        result = get_host_count("group", {}, {}, None, 0, addr6, addrgrp6)
        assert result == 2


class TestGetAddressOpennessScoreIPv6:
    """Tests for get_address_openness_score() with IPv6 addresses."""

    def test_all6_returns_max_risk(self):
        """'all6' should return maximum address risk score."""
        result = get_address_openness_score("all6", {}, {}, None, 0, {}, {})
        assert result == RISK_ALL_ADDRESS

    def test_ipv6_large_subnet_scored_correctly(self):
        """IPv6 /64 should be scored as large subnet."""
        addr6 = {"test": {"name": "test", "ip6": "fd00::/64"}}
        result = get_address_openness_score("test", {}, {}, None, 0, addr6, {})
        assert result == RISK_LARGE_SUBNET

    def test_ipv6_single_host_scored_correctly(self):
        """IPv6 /128 should be scored as small subnet."""
        addr6 = {"test": {"name": "test", "ip6": "2001:db8::10/128"}}
        result = get_address_openness_score("test", {}, {}, None, 0, addr6, {})
        assert result == RISK_SMALL_SUBNET

    def test_ipv6_very_large_subnet_scored_correctly(self):
        """IPv6 /48 should be scored as very large subnet."""
        addr6 = {"test": {"name": "test", "ip6": "2001:db8:1::/48"}}
        result = get_address_openness_score("test", {}, {}, None, 0, addr6, {})
        assert result == RISK_VERY_LARGE_SUBNET

    def test_ipv6_group_scored_by_total_hosts(self):
        """IPv6 address group should be scored by total host count."""
        addr6 = {"host": {"name": "host", "ip6": "2001:db8::1/128"}}
        addrgrp6 = {"group": {"name": "group", "member": "host"}}
        result = get_address_openness_score("group", {}, {}, None, 0, addr6, addrgrp6)
        assert result == RISK_SMALL_SUBNET


class TestContainsAllAddressIPv6:
    """Tests for contains_all_address() with IPv6 addresses."""

    def test_all6_returns_true(self):
        """'all6' should return True."""
        assert contains_all_address("all6", {}, None, 0, {}) is True

    def test_all6_case_insensitive(self):
        """'ALL6' should return True (case insensitive)."""
        assert contains_all_address("ALL6", {}, None, 0, {}) is True

    def test_ipv6_group_containing_all6(self):
        """IPv6 group containing 'all6' should return True."""
        addrgrp6 = {"risky-group": {"name": "risky-group", "member": "all6"}}
        assert contains_all_address("risky-group", {}, None, 0, addrgrp6) is True


class TestScoreFromHostCount:
    """Tests for score_from_host_count() with IPv6 scale."""

    def test_ipv6_full_internet_returns_max_risk(self):
        """2^128 hosts (full IPv6 internet) should return max risk."""
        assert score_from_host_count(2**128) == RISK_ALL_ADDRESS

    def test_ipv4_full_internet_returns_max_risk(self):
        """2^32 hosts (full IPv4 internet) should return max risk."""
        assert score_from_host_count(2**32) == RISK_ALL_ADDRESS


class TestParseFortigateConfigIPv6:
    """Tests for parse_fortigate_config() with IPv6 sections."""

    def test_parses_ipv6_addresses(self):
        """Should parse config firewall address6 section."""
        config = '''
config firewall address6
    edit "test-ipv6"
        set ip6 2001:db8::/64
    next
end
'''
        result = parse_fortigate_config(config)
        assert len(result["addresses6"]) == 1
        assert result["addresses6"][0]["name"] == "test-ipv6"
        assert result["addresses6"][0]["ip6"] == "2001:db8::/64"

    def test_parses_ipv6_address_groups(self):
        """Should parse config firewall addrgrp6 section."""
        config = '''
config firewall addrgrp6
    edit "ipv6-servers"
        set member "server1" "server2"
    next
end
'''
        result = parse_fortigate_config(config)
        assert len(result["address_groups6"]) == 1
        assert result["address_groups6"][0]["name"] == "ipv6-servers"


class TestCalculateRiskScoreIPv6:
    """Tests for calculate_risk_score() with IPv6 policies."""

    def test_ipv6_policy_with_all6_returns_max_risk(self):
        """Policy with srcaddr6='all6' should return 100."""
        policy = {
            "action": "accept",
            "srcaddr6": "all6",
            "dstaddr6": "test",
            "service": "HTTP",
        }
        result = calculate_risk_score(policy, {}, {}, {}, {}, {}, {})
        assert result == 100

    def test_ipv6_policy_scored_correctly(self):
        """IPv6 policy should include IPv6 address scores."""
        addr6 = {"internal-ipv6": {"name": "internal-ipv6", "ip6": "fd00::/64"}}
        policy = {
            "action": "accept",
            "srcaddr6": "internal-ipv6",
            "dstaddr6": "internal-ipv6",
            "service": "HTTP",
        }
        result = calculate_risk_score(policy, {}, {}, {}, {}, addr6, {})
        # Should score: srcaddr6 (10) + dstaddr6 (10) + service (2) = 22
        assert result >= 20  # At least the address scores

    def test_deny_policy_always_safe(self):
        """Deny policy should always return 1 even with IPv6 all6."""
        policy = {
            "action": "deny",
            "srcaddr6": "all6",
            "dstaddr6": "all6",
            "service": "ALL",
        }
        result = calculate_risk_score(policy, {}, {}, {}, {}, {}, {})
        assert result == 1


class TestIntegrationSampleConfig:
    """Integration tests using sample_fortigate.conf."""

    @pytest.fixture
    def parsed_config(self):
        """Load and parse sample config."""
        with open("sample_fortigate.conf") as f:
            return parse_fortigate_config(f.read())

    def test_parses_ipv6_addresses_from_sample(self, parsed_config):
        """Should find IPv6 addresses in sample config."""
        names = [a["name"] for a in parsed_config["addresses6"]]
        assert "Internal-IPv6" in names
        assert "Server-IPv6" in names
        assert "DMZ-IPv6-Net" in names

    def test_parses_ipv6_groups_from_sample(self, parsed_config):
        """Should find IPv6 address groups in sample config."""
        names = [g["name"] for g in parsed_config["address_groups6"]]
        assert "IPv6-Servers" in names

    def test_parses_ipv6_policies_from_sample(self, parsed_config):
        """Should find policies with srcaddr6/dstaddr6 fields."""
        policies_with_ipv6 = [
            p for p in parsed_config["policies"]
            if p.get("srcaddr6") or p.get("dstaddr6")
        ]
        assert len(policies_with_ipv6) >= 2


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
