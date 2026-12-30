#!/usr/bin/env python3
"""Model one IPv4 packet's path through a Cisco IOS router using read-only SSH queries.

Requires Python 3.10+ and Netmiko 4.5 or later in the 4.x series.
Install with python -m pip install "netmiko>=4.5,<5" and run with --help.
The terminal report and optional --json trace describe the modeled path.
It can include router names, IP addresses, ACL entries, and translation rules.
"""

import argparse
from collections import deque
from dataclasses import dataclass, field, replace
from functools import cache
from getpass import GetPassWarning, getpass
from ipaddress import IPv4Address, IPv4Network, IPv6Address
import json
import os
import re
import shutil
import socket
import sys
import textwrap
import warnings


CLI_PERMISSION_PATTERN = re.compile(r"authorization failed|permission denied", re.IGNORECASE)
NAT_CONFIG_COMMAND = "show running-config | include ^ip nat |^nat64"
NAT_INTERFACE_FILTER = "| include ^interface|^ +ip nat|^ +nat64"
SOURCE_NAT_ACL_COMMAND = (
    "show running-config | section ^ip access-list (standard|extended) {acl} *$"
    "|^access-list {acl} "
    "|^ip nat (inside|outside) source list {acl} (pool|interface) .+"
)
SOURCE_NAT_ACL_COMMAND_PATTERN = re.escape(SOURCE_NAT_ACL_COMMAND).replace(
    re.escape("{acl}"), r"(?P<nat_acl>[A-Za-z0-9](?:[A-Za-z0-9_-]|\[\.\])*)", 1,
).replace(re.escape("{acl}"), r"(?P=nat_acl)")
INTERFACE = re.compile(r"([A-Za-z][A-Za-z-]*)([0-9]+(?:[/.:][0-9]+)*)")
ACL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")
ACL_HEADER = re.compile(r"(Standard|Extended) IP access list (\S+)", re.IGNORECASE)
IPV4_TOKEN = re.compile(r"(?:[0-9]+\.){3}[0-9]+")
READ_ONLY_COMMAND = re.compile(
    rf"show ip interface {INTERFACE.pattern}"
    rf"|show ip route(?: vrf {ACL_NAME.pattern})? {IPV4_TOKEN.pattern}"
    rf"|show ip cef {IPV4_TOKEN.pattern}"
    rf"|show ip access-lists {ACL_NAME.pattern}"
    rf"|show ip nat translations(?: vrf {ACL_NAME.pattern})?"
    rf"|show ip policy"
    rf"|show route-map {ACL_NAME.pattern}"
    rf"|show object-group name {ACL_NAME.pattern}"
    rf"|{re.escape(NAT_CONFIG_COMMAND)}"
    rf"|{SOURCE_NAT_ACL_COMMAND_PATTERN}"
    rf"|show running-config interface {INTERFACE.pattern} {re.escape(NAT_INTERFACE_FILTER)}"
)
CEF_PREFIX = re.compile(rf"{IPV4_TOKEN.pattern}/[0-9]{{1,2}}")
CEF_PATH = re.compile(
    rf"(?:nexthop\s+(?P<next_hop>{IPV4_TOKEN.pattern})|attached\s+to)\s+(?P<interface>{INTERFACE.pattern})",
    re.IGNORECASE,
)
CEF_NO_ROUTE = re.compile(r"%?\s*(?:Prefix not found|No route)\.?", re.IGNORECASE)
ROUTE_PATH = re.compile(r"\s*\*?\s*((?:[0-9]+\.){3}[0-9]+|directly connected)(?=[,\s]|$)(.*)")
ROUTE_PATH_TAIL = re.compile(
    r"(?:,\s+from\s+(?:[0-9]+\.){3}[0-9]+)?"
    r"(?:,\s+[A-Za-z0-9:.]+ ago)?"
    r"(?:(?:,\s+|\s+)via\s+(?P<interface>[^\s,]+))?"
    r"(?:,\s+[A-Za-z0-9:.]+ ago)?"
    r"(?:,\s+(?:prefer-non-rib-labels|merge-labels))*\s*"
)
NO_ROUTE = re.compile(r"%?\s*(?:Network not in table|Subnet not in table)\.?", re.IGNORECASE)
ROUTE_TABLE = re.compile(r"Routing Table:[ \t]*(\S+)[ \t]*")
ROUTE_PATH_DETAIL = re.compile(
    r"(?:Route metric is |Route tag |Route count is |AS Hops |MPLS label: |"
    r"MPLS Flags: |SR Incoming Label: |Repair Path: ).+"
)
EIGRP_ROUTE_PATH_DETAIL = re.compile(
    r"Total delay is [0-9]+ (?:microseconds|picoseconds), minimum bandwidth is [0-9]+ Kbit"
    r"|Reliability [0-9]+/[0-9]+, minimum MTU [0-9]+ bytes"
    r"|Loading [0-9]+/[0-9]+, Hops [0-9]+"
)
ROUTE_MAP_HEADER = re.compile(r"route-map (\S+), +(permit|deny), +sequence +([0-9]+)")
TRACKED_NEXT_HOP = re.compile(
    r"ip next-hop verify-availability (\S+) ([0-9]+) track [0-9]+\s*\[\s*(up|down)\s*\]"
)
NAT_TABLE_HEADER = re.compile(r"Pro\s+Inside global\s+Inside local\s+Outside local\s+Outside global", re.IGNORECASE)
NAT_TABLE_COUNT = re.compile(r"Total number of translations:\s*([0-9]+|[0-9]{1,3}(?:,[0-9]{3})+)", re.IGNORECASE)
PORT_OPERATORS = {"eq", "neq", "lt", "gt", "range"}
PORT_BOUNDARIES = {
    "any", "host", "object-group", "destination", "log", "log-input", "established",
    "fragments", "time-range", "reflect", "precedence", "tos", "dscp", "option", "ttl",
}
PROTOCOLS = {
    "icmp": 1, "igmp": 2, "ipinip": 4, "tcp": 6, "udp": 17, "gre": 47,
    "esp": 50, "ahp": 51, "eigrp": 88, "ospf": 89, "pim": 103, "sctp": 132,
}
PORT_NAMES = {
    6: {
        "bgp": 179, "cmd": 514, "domain": 53, "ftp-data": 20, "ftp": 21,
        "http": 80, "https": 443, "lpd": 515, "pop3": 110, "smtp": 25,
        "ssh": 22, "telnet": 23, "www": 80,
    },
    17: {
        "bootpc": 68, "bootps": 67, "domain": 53, "isakmp": 500,
        "non500-isakmp": 4500, "ntp": 123, "snmp": 161, "snmptrap": 162,
        "syslog": 514, "tftp": 69,
    },
}
PORT_PROTOCOLS = {6, 17, 132}


class Undetermined(RuntimeError):
    """The available CLI output cannot establish a packet-path decision."""


@dataclass(frozen=True)
class Packet:
    source: IPv4Address
    destination: IPv4Address
    protocol: int
    source_port: int | None
    destination_port: int | None


@dataclass(frozen=True)
class RoutePath:
    interface: str | None
    next_hop: IPv4Address | None


@dataclass(frozen=True)
class RouteEntry:
    prefix: IPv4Network
    protocol: str
    paths: tuple[RoutePath, ...]

    def is_directed_broadcast(self, address):
        return self.protocol == "connected" and self.prefix.prefixlen < 31 and address == self.prefix.broadcast_address


@dataclass
class RouteMapEntry:
    sequence: int
    action: str
    matches: list[str] = field(default_factory=list)
    setters: list[str] = field(default_factory=list)
    controls: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class NatRule:
    text: str
    family: str
    kind: str
    original: IPv4Network | None = None
    translated: IPv4Network | None = None
    original_port: int | None = None
    translated_port: int | None = None
    protocol: int | None = None
    interface: str | None = None
    pool: str | None = None
    acl: str | None = None
    route_map: str | None = None
    vrf: str | None = None
    match_in_vrf: bool = False
    scope_unknown: bool = False
    binding_required: bool = False
    overload: bool = False


@dataclass(frozen=True)
class NatEndpoint:
    ip: IPv4Address
    port: int | None = None


@dataclass(frozen=True)
class NatBinding:
    text: str
    protocol: int | None
    inside_global: NatEndpoint | None
    inside_local: NatEndpoint | None
    outside_local: NatEndpoint | None
    outside_global: NatEndpoint | None


def protocol_number(value):
    number = int(value) if value.isascii() and value.isdecimal() else PROTOCOLS.get(value)
    if number is None or not 0 <= number <= 255:
        raise ValueError(f"Unknown IP protocol: {value}")
    return number


def packet_input(src_ip, dst_ip, protocol, dport, src_port):
    if not isinstance(src_ip, str) or not isinstance(dst_ip, str):
        raise ValueError("src_ip and dst_ip must be IPv4 addresses as text.")
    if not isinstance(protocol, str):
        raise ValueError("protocol must be a protocol name or number as text.")
    number = protocol_number(protocol.strip().lower())
    for label, port in (("src_port", src_port), ("dport", dport)):
        if port is not None and (type(port) is not int or not 0 <= port <= 65535):
            raise ValueError(f"{label} must be an integer from 0 to 65535.")
        if port is not None and number not in PORT_PROTOCOLS:
            raise ValueError(f"{label} applies only to TCP, UDP, or SCTP.")
    return Packet(IPv4Address(src_ip.strip()), IPv4Address(dst_ip.strip()), number, src_port, dport)


def missing_route(output):
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if len(lines) == 2 and ROUTE_TABLE.fullmatch(lines[0]):
        lines = lines[1:]
    return len(lines) == 1 and NO_ROUTE.fullmatch(lines[0]) is not None


def read_route(show, address, vrf, stage):
    table = f" vrf {vrf}" if vrf else ""
    output = show(f"show ip route{table} {address}", stage)
    tables = []
    for line in output.splitlines():
        label = line.strip()
        if label.startswith("Routing Table:"):
            table_label = ROUTE_TABLE.fullmatch(label)
            if not table_label:
                raise Undetermined("The route lookup returned an incomplete routing table label.")
            tables.append(table_label[1])
    if tables and tables != [vrf or "default"]:
        raise Undetermined("The router returned a different routing table. Check the VRF on the ingress interface.")
    if missing_route(output):
        return None
    headings = re.findall(r"(?m)^Routing entry for ([0-9.]+/[0-9]+)(?:, [^\n]+)?[ \t]*$", output)
    try:
        prefix = IPv4Network(headings[0], strict=False) if len(headings) == 1 else None
    except ValueError:
        prefix = None
    if prefix is None or address not in prefix:
        raise Undetermined("The route lookup returned an unrecognized prefix.")

    protocols = re.findall(r'(?m)^[ \t]*Known via "([^"]+)"', output)
    if len(protocols) != 1:
        raise Undetermined("The route lookup did not report a unique routing protocol.")
    protocol = protocols[0].lower()
    if protocol == "local":
        return RouteEntry(prefix, protocol, ())
    eigrp = protocol == "eigrp" or protocol.startswith("eigrp ")
    _, separator, blocks = output.partition("Routing Descriptor Blocks:")
    if not separator:
        raise Undetermined("The route lookup did not report its forwarding paths.")

    lines = [line for line in blocks.splitlines() if line.strip()]
    parsed = [(line, ROUTE_PATH.fullmatch(line)) for line in lines]
    path_indent = min((len(line) - len(line.lstrip()) for line, path in parsed if path), default=None)
    if lines and re.fullmatch(r"\s*\*?\s*receive via \S+\s*", lines[0], re.IGNORECASE):
        if all(ROUTE_PATH_DETAIL.fullmatch(line.strip()) for line in lines[1:]):
            return RouteEntry(prefix, "local", ())
    paths = []
    for line, path in parsed:
        if not path:
            # Descriptor statistics are indented underneath their path.
            detail = line.strip()
            statistic = ROUTE_PATH_DETAIL.fullmatch(detail) or (eigrp and EIGRP_ROUTE_PATH_DETAIL.fullmatch(detail))
            if (
                path_indent is None or len(line) - len(line.lstrip()) <= path_indent
                or not statistic
            ):
                raise Undetermined("The route contains an unrecognized path.")
            continue
        tail = ROUTE_PATH_TAIL.fullmatch(path[2])
        if not tail:
            raise Undetermined("The route uses an unsupported next-hop routing context.")
        try:
            next_hop = IPv4Address(path[1]) if path[1] != "directly connected" else None
        except ValueError:
            raise Undetermined("The route reported an invalid next hop.") from None
        interface = tail["interface"]
        if interface and not INTERFACE.fullmatch(interface):
            raise Undetermined("The route reported an unsupported forwarding interface.")
        if not interface and next_hop in (None, IPv4Address("0.0.0.0")):
            raise Undetermined("The route reported neither an interface nor a usable next hop.")
        paths.append(RoutePath(interface, next_hop if next_hop != IPv4Address("0.0.0.0") else None))
    if not paths:
        raise Undetermined("The route lookup returned no forwarding paths.")
    return RouteEntry(prefix, protocol, tuple(dict.fromkeys(paths)))


def resolve_route(show, address, vrf, stage, *, connected_only=False):
    outcome = {
        "status": "undetermined",
        "lookup_ip": str(address),
        "prefix": None,
        "next_hop": None,
        "candidate_interfaces": [],
        "reason": None,
    }
    visited = set()
    for depth in range(8):
        if address in visited:
            break
        visited.add(address)
        route = read_route(show, address, vrf, stage)
        if route is None:
            status = "no_route" if depth == 0 else "undetermined"
            reason = "No route for the lookup address." if depth == 0 else "A recursive next hop has no route."
            return dict(outcome, status=status, reason=reason)
        if depth == 0:
            outcome["prefix"] = str(route.prefix)
            first_hops = {path.next_hop for path in route.paths}
            if len(first_hops) == 1 and None not in first_hops:
                outcome["next_hop"] = str(first_hops.pop())
        if route.protocol == "local":
            status = "local" if depth == 0 else "undetermined"
            return dict(outcome, status=status, reason="The lookup resolves to a router-owned address.")
        if route.is_directed_broadcast(address):
            status = "broadcast" if depth == 0 else "undetermined"
            return dict(outcome, status=status, reason="The lookup resolves to a connected subnet broadcast.")
        interfaces = sorted({path.interface for path in route.paths if path.interface})
        unresolved = {path.next_hop for path in route.paths if not path.interface}
        if len(interfaces) == 1 and not unresolved and interfaces[0].lower() == "null0":
            return dict(outcome, status="discard", candidate_interfaces=interfaces, reason="The route points to Null0.")
        if connected_only and route.protocol != "connected":
            return dict(outcome, reason="The routing table does not confirm that the policy next hop is directly reachable.")
        if len(interfaces) == 1 and not unresolved:
            if route.protocol == "connected" and route.prefix.prefixlen == 32:
                return dict(outcome, candidate_interfaces=interfaces, reason="A connected host route cannot establish forwarding.")
            return dict(outcome, status="resolved", candidate_interfaces=interfaces)
        if not interfaces and len(unresolved) == 1 and not connected_only:
            address = unresolved.pop()
            continue
        return dict(outcome, candidate_interfaces=interfaces, reason="The route does not resolve to a single interface.")
    return dict(outcome, reason="The recursive route could not be resolved.")


def is_usable_ipv4_next_hop(address):
    return not (address.is_unspecified or address.is_multicast or int(address) == 0xFFFFFFFF)


def resolve_cef(show, address, stage):
    outcome = {
        "status": "undetermined", "lookup_ip": str(address), "prefix": None, "next_hop": None,
        "candidate_interfaces": [], "reason": None,
    }
    output = show(f"show ip cef {address}", stage)
    no_route = f"No forwarding entry for {address} was found in the global CEF table."
    if CEF_NO_ROUTE.fullmatch(output.strip()):
        return dict(outcome, status="no_route", reason=no_route)
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    try:
        prefix = IPv4Network(lines[0]) if lines and CEF_PREFIX.fullmatch(lines[0]) else None
    except ValueError:
        prefix = None
    if prefix is None or address not in prefix:
        return dict(outcome, reason="The CEF lookup did not report a matching IPv4 prefix.")
    outcome["prefix"] = str(prefix)

    paths = lines[1:]
    if len(paths) == 1 and CEF_NO_ROUTE.fullmatch(paths[0]):
        return dict(outcome, status="no_route", reason=no_route)
    path_error = "The CEF lookup has no single usable forwarding interface."
    interfaces = []
    next_hops = set()
    for path in paths:
        match = CEF_PATH.fullmatch(path)
        if not match:
            return dict(outcome, reason=path_error)
        interface = match["interface"]
        try:
            next_hop = IPv4Address(match["next_hop"]) if match["next_hop"] else None
        except ValueError:
            return dict(outcome, reason=path_error)
        next_hops.add(next_hop)
        if not any(same_interface(known, interface) for known in interfaces):
            interfaces.append(interface)
    outcome["candidate_interfaces"] = sorted(interfaces)
    if len(interfaces) != 1:
        return dict(outcome, reason=path_error)
    if same_interface(interfaces[0], "Null0"):
        return dict(outcome, status="discard", reason="The CEF lookup points to Null0.")
    if any(hop is not None and not is_usable_ipv4_next_hop(hop) for hop in next_hops):
        return dict(outcome, reason="The CEF lookup reported a next hop unsuitable for IPv4 unicast.")
    if next_hops == {None} and prefix.prefixlen < 31 and address == prefix.broadcast_address:
        return dict(outcome, status="broadcast", reason="The CEF lookup resolves to a connected subnet broadcast.")
    if len(next_hops) == 1 and None not in next_hops:
        outcome["next_hop"] = str(next_hops.pop())
    return dict(outcome, status="resolved")


def infer_interface(show, source):
    step = {
        "step": "src_intf_lookup", "status": "undetermined", "src_ip": str(source),
        "vrf": "global", "matched_prefix": None, "src_intf": None,
    }
    try:
        route = resolve_cef(show, source, "source_cef")
    except Undetermined as error:
        return dict(step, reason=str(error))
    step["matched_prefix"] = route["prefix"]
    if route["status"] == "resolved":
        return dict(step, status="inferred", src_intf=route["candidate_interfaces"][0])
    return dict(step, reason=f"{route['reason']} Specify the ingress interface with --src-intf.")


def same_interface(left, right):
    left = INTERFACE.fullmatch(left)
    right = INTERFACE.fullmatch(right)
    if not left or not right or left[2] != right[2]:
        return False
    left_type, right_type = left[1].lower(), right[1].lower()
    return left_type.startswith(right_type) or right_type.startswith(left_type)


def read_ip_interface(show, interface):
    output = show(f"show ip interface {interface}", "interface_acl")
    headings = re.findall(r"(?m)^(\S+) is ([^\r\n]+), line protocol is ([^\r\n]+)", output)
    if len(headings) != 1:
        raise Undetermined("The interface lookup did not report exactly one IPv4 interface.")
    reported, interface_state, protocol_state = headings[0]
    if not same_interface(interface, reported):
        raise Undetermined("The router returned a different interface. Check the interface abbreviation.")
    is_up = interface_state.strip().lower() == "up" and bool(
        re.fullmatch(r"up(?: +\(connected\))?", protocol_state.strip(), re.IGNORECASE)
    )
    return reported, output, is_up


def read_interface_acl(show, interface, direction):
    reported, output, is_up = read_ip_interface(show, interface)
    if not is_up:
        raise Undetermined(f"The {direction} interface is not up with an active line protocol.")
    label = "Inbound" if direction == "inbound" else "Outgoing"
    common = re.findall(rf"(?im)^[ \t]*{label} +Common +access +list +is\b([^\r\n]*)", output)
    if len(common) > 1 or any(entry.strip().lower() != "not set" for entry in common):
        raise Undetermined(f"The interface has an {direction} common ACL, which this evaluator does not resolve.")
    access_lists = re.findall(rf"(?im)^[ \t]*{label} +access +list +is\b([^\r\n]*)", output)
    if len(access_lists) != 1:
        raise Undetermined(f"The interface output did not identify one {direction} IPv4 ACL.")
    name = access_lists[0].strip()
    if name.lower() == "not set":
        return reported, None, output
    if not ACL_NAME.fullmatch(name):
        raise Undetermined(f"The router reported an unsupported {direction} ACL name.")
    return reported, name, output


def take(tokens):
    if not tokens:
        raise ValueError("Incomplete ACL expression.")
    return tokens.popleft()


def port_number(token, protocol):
    if token.isascii() and token.isdecimal():
        number = int(token)
        if 0 <= number <= 65535:
            return number
        raise ValueError("Invalid ACL port number.")
    try:
        return PORT_NAMES[protocol][token]
    except KeyError:
        raise ValueError("Unrecognized Cisco port name.") from None


def port_matches(tokens, port, protocol, *, generic_port=False):
    operator = take(tokens)
    if operator not in PORT_OPERATORS or protocol not in PORT_PROTOCOLS:
        raise ValueError("Unsupported ACL port expression.")
    first = port_number(take(tokens), protocol)
    if operator in {"eq", "neq"}:
        ports = {first}
        while tokens and tokens[0] not in PORT_BOUNDARIES and not IPV4_TOKEN.fullmatch(tokens[0]):
            ports.add(port_number(tokens.popleft(), protocol))
        if port is None:
            return False if generic_port else None
        return (port in ports) == (operator == "eq")
    last = port_number(take(tokens), protocol) if operator == "range" else first
    if last < first:
        raise ValueError("Invalid ACL port range.")
    if port is None:
        return False if generic_port else None
    if operator == "lt":
        return port < first
    if operator == "gt":
        return port > first
    return first <= port <= last


def and_matches(*checks):
    if False in checks:
        return False
    return None if None in checks else True


class ACLMatcher:
    def __init__(self, packet, show, *, unknown_source=False, unknown_destination=False, generic_source_port=False):
        self.packet = packet
        self.show = show
        self.source = None if unknown_source else packet.source
        self.destination = None if unknown_destination else packet.destination
        self.source_port = None if unknown_source else packet.source_port
        self.destination_port = None if unknown_destination else packet.destination_port
        self.generic_source_port = generic_source_port
        self.group_members = {}
        self.group_cache = {}

    def read_group(self, kind, name):
        key = (kind, name)
        if key not in self.group_members:
            if not ACL_NAME.fullmatch(name):
                raise ValueError("Unsupported Cisco object-group name.")
            output = self.show(f"show object-group name {name}", "acl_object_group")
            lines = [line.strip() for line in output.splitlines() if line.strip()]
            header = re.fullmatch(r"(Network|Service) +object +group +(\S+)", lines[0], re.IGNORECASE) if lines else None
            if not header or header[1].lower() != kind or header[2] != name:
                raise Undetermined("The router did not return the referenced IPv4 object group.")
            self.group_members[key] = [
                line.split() for line in lines[1:] if not line.startswith("description ")
            ]
        return self.group_members[key]

    def group_matches(self, kind, name, address=None, parents=()):
        key = (kind, name, address)
        if key in self.group_cache:
            return self.group_cache[key]
        if key in parents or len(parents) >= 32:
            return None
        try:
            members = self.read_group(kind, name)
        except Undetermined:
            self.group_cache[key] = None
            return None
        if not members:
            return None
        checks = []
        for fields in members:
            try:
                if fields[0] == "group-object" and len(fields) == 2:
                    match = self.group_matches(kind, fields[1], address, (*parents, key))
                elif kind == "network":
                    match = self.network_member(fields, address)
                else:
                    match = self.service_member(fields)
            except ValueError:
                match = None
            if match is True:
                self.group_cache[key] = True
                return True
            checks.append(match)
        decision = None if None in checks else False
        if not parents or decision is False:
            self.group_cache[key] = decision
        return decision

    @staticmethod
    def network_member(fields, address):
        if len(fields) == 2 and fields[0] == "host":
            return address == IPv4Address(fields[1])
        if len(fields) == 3 and fields[0] == "range":
            first, last = map(IPv4Address, fields[1:])
            if first > last:
                raise ValueError("Invalid address range in the network object group.")
            return first <= address <= last
        if len(fields) == 2 and fields[0][0].isdigit():
            mask = int(IPv4Address(fields[1]))
            inverse = mask ^ 0xFFFFFFFF
            if inverse & (inverse + 1):
                return None
            return (int(IPv4Address(fields[0])) ^ int(address)) & mask == 0
        return None

    def service_member(self, fields):
        tokens = deque(fields)
        protocol = take(tokens)
        if protocol == "ip":
            return True if not tokens else None
        matches = self.packet.protocol in (6, 17) if protocol == "tcp-udp" else (
            self.packet.protocol == protocol_number(protocol)
        )
        if not matches or not tokens:
            return matches
        if self.packet.protocol not in PORT_PROTOCOLS:
            return None
        source = True
        destination = True
        if tokens and tokens[0] == "source":
            tokens.popleft()
            source = port_matches(tokens, self.source_port, self.packet.protocol, generic_port=self.generic_source_port)
        if tokens and tokens[0] == "destination":
            tokens.popleft()
            destination = port_matches(tokens, self.destination_port, self.packet.protocol)
        elif tokens and fields[1] != "source" and tokens[0] in PORT_OPERATORS:
            destination = port_matches(tokens, self.destination_port, self.packet.protocol)
        return and_matches(source, destination, None if tokens else True)

    def address_matches(self, tokens, address, extended):
        token = take(tokens)
        if token == "any":
            return True
        if token == "host":
            host = IPv4Address(take(tokens))
            return None if address is None else address == host
        if token == "object-group":
            group = take(tokens)
            return None if address is None else self.group_matches("network", group, address)
        base = IPv4Address(token)
        wildcard = 0
        if tokens and IPV4_TOKEN.fullmatch(tokens[0]):
            wildcard = int(IPv4Address(tokens.popleft()))
        elif extended:
            raise ValueError("Extended ACL address without a wildcard mask.")
        if address is None:
            return True if wildcard == 0xFFFFFFFF else None
        return (int(base) ^ int(address)) & ~wildcard == 0

    def rule_matches(self, tokens, extended):
        packet = self.packet
        checks = []
        acl_protocol = None
        if extended:
            protocol = take(tokens)
            if protocol == "object-group":
                checks.append(self.group_matches("service", take(tokens)))
            elif protocol != "ip":
                acl_protocol = protocol_number(protocol)
                checks.append(acl_protocol == packet.protocol)
            if False in checks:
                return False
        source = self.address_matches(tokens, self.source, extended)
        if source is False:
            return False
        checks.append(source)
        if extended:
            if tokens and tokens[0] in PORT_OPERATORS:
                checks.append(
                    port_matches(tokens, self.source_port, acl_protocol, generic_port=self.generic_source_port)
                )
            if False in checks:
                return False
            checks.append(self.address_matches(tokens, self.destination, extended))
            if False in checks:
                return False
            if tokens and tokens[0] in PORT_OPERATORS:
                checks.append(port_matches(tokens, self.destination_port, acl_protocol))
        if len(tokens) == 1 and tokens[0] in {"log", "log-input"}:
            tokens.clear()
        return and_matches(*checks, None if tokens else True)

    def evaluate(self, output, acl_name, *, direction="inbound", nat_selector=False):
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        header = ACL_HEADER.fullmatch(lines[0]) if lines else None
        if not header or header[2] != acl_name:
            raise Undetermined("The requested IPv4 ACL was missing or had an unexpected header.")
        extended = header[1].lower() == "extended"
        has_rules = False
        possible_actions = set()
        uncertain = None
        for line in lines[1:]:
            rule = re.sub(r"\s*\([0-9,]+ match(?:es)?\)$", "", line, flags=re.IGNORECASE)
            expression = rule
            if not extended:
                expression = re.sub(r"\s+(log),\s+wildcard bits\s+([0-9.]+)$", r" \2 \1", expression)
                expression = re.sub(r",\s+wildcard bits\s+(?=[0-9.]+(?:\s|$))", " ", expression)
            tokens = deque(expression.split())
            if not tokens:
                raise Undetermined(f"The router returned an incomplete {direction} ACL entry.")
            sequence = int(tokens.popleft()) if tokens[0].isascii() and tokens[0].isdecimal() else None
            action = tokens.popleft() if tokens else ""
            if action == "remark":
                continue
            has_rules = True
            try:
                match = self.rule_matches(tokens, extended) if action in {"permit", "deny"} else None
            except ValueError:
                match = None
            if match is None:
                reason = "The packet details or supported ACL conditions are insufficient to decide whether this rule matches."
                if direction == "inbound" or action not in {"permit", "deny"}:
                    return "undetermined", rule, sequence, reason
                uncertain = uncertain or ("undetermined", rule, sequence, reason)
                possible_actions.add(action)
                if len(possible_actions) > 1:
                    return uncertain
            if match:
                if uncertain:
                    if possible_actions != {action}:
                        return uncertain
                    return action, None, None, "Every possible first match has the same ACL decision."
                return action, rule, sequence, f"First matching {direction} ACL rule."
        if not has_rules:
            if nat_selector:
                return "deny", None, None, "The configured NAT selector ACL has no operative entries."
            raise Undetermined(f"The router did not report any operative entries for the {direction} ACL.")
        if uncertain:
            if possible_actions != {"deny"}:
                return uncertain
            return "deny", None, None, "Every possible match or the implicit deny would deny the packet."
        return "deny", None, None, f"Implicit deny at the end of the {direction} ACL."


def interface_vrf(output):
    lines = re.findall(r"(?m)^[ \t]*VPN Routing/Forwarding\b([^\n]*)", output)
    if not lines:
        return None
    name = re.fullmatch(r'\s+"([^"]+)"\s*', lines[0]) if len(lines) == 1 else None
    if not name or not ACL_NAME.fullmatch(name[1]):
        raise Undetermined("The ingress interface reported an unsupported IPv4 routing table.")
    return name[1]


def interface_policy(show, interface, output):
    state = re.findall(r"(?im)^[ \t]*Policy routing is\b([^\r\n]*)", output)
    named_policy = None
    if state:
        if len(state) == 1 and state[0].strip().lower() == "disabled":
            return None
        enabled = re.fullmatch(
            r'enabled(?:,\s+using route[- ]map\s+"?([^"\s]+)"?)?', state[0].strip(), re.IGNORECASE
        )
        if len(state) != 1 or not enabled:
            raise Undetermined("The ingress interface reported an unrecognized PBR state.")
        named_policy = enabled[1]
    table = show("show ip policy", "pbr_interfaces")
    rows = [line.split() for line in table.splitlines() if line.strip()]
    if not rows or [word.lower() for word in rows[0]] != ["interface", "route", "map"]:
        raise Undetermined("The router did not return the IPv4 policy routing table.")
    policies = []
    for row in rows[1:]:
        if len(row) != 2 or not (INTERFACE.fullmatch(row[0]) or row[0].lower() == "local"):
            raise Undetermined("The IPv4 policy routing table contains an unsupported entry.")
        if same_interface(interface, row[0]):
            policies.append(row[1])
    if policies:
        if len(policies) != 1 or not ACL_NAME.fullmatch(policies[0]):
            raise Undetermined("The ingress interface reported an ambiguous route map.")
        if named_policy and named_policy != policies[0]:
            raise Undetermined("The interface and policy routing table disagree on which route map is active.")
        return policies[0]
    if state:
        raise Undetermined("The ingress interface reports PBR enabled but has no policy table entry.")
    return None


def read_route_map(show, name):
    output = show(f"show route-map {name}", "pbr_route_map")
    entries = {}
    current = None
    sections = []
    complete = False
    for raw in output.splitlines():
        line = " ".join(raw.split())
        if not line:
            continue
        header = ROUTE_MAP_HEADER.fullmatch(line)
        if header:
            if current and not complete:
                raise Undetermined("The router did not return a complete route map entry.")
            sequence = int(header[3])
            if header[1] != name or sequence in entries:
                raise Undetermined("The router returned a different or ambiguous route map.")
            current = entries[sequence] = RouteMapEntry(sequence, header[2])
            sections = []
            complete = False
        elif current is None:
            raise Undetermined("The router did not return the requested route map.")
        elif complete:
            raise Undetermined("The router returned unexpected text after a route-map entry.")
        elif line in {"Match clauses:", "Set clauses:"}:
            sections.append(line)
        elif re.fullmatch(r"Policy routing matches: [0-9,]+ packets?, [0-9,]+ bytes?", line):
            if sections != ["Match clauses:", "Set clauses:"]:
                raise Undetermined("The route map entry did not report both match and set clauses.")
            complete = True
        elif line.startswith("description "):
            continue
        elif re.match(r"(?i)^(?:continue|call|on-match)\b", line) or not sections:
            current.controls.append(line)
        elif sections[-1] == "Match clauses:":
            current.matches.append(line)
        else:
            current.setters.append(line)

    if not complete:
        raise Undetermined("The router did not return a complete route map entry.")
    return [entries[sequence] for sequence in sorted(entries)]


def pbr_match(entry, evaluate_acl):
    if not entry.matches:
        return True, None
    names = []
    for clause in entry.matches:
        field = re.fullmatch(r"ip address \(access-lists?\): (.+)", clause)
        if not field:
            return None, None
        names.extend(field[1].replace(",", " ").split())
    uncertain = not names
    for name in names:
        try:
            decision, _, _, _ = evaluate_acl(name)
        except Undetermined:
            decision = "undetermined"
        if decision == "permit":
            return True, name
        uncertain |= decision == "undetermined"
    return (None if uncertain else False), None


def policy_next_hops(setters):
    tracked = [TRACKED_NEXT_HOP.fullmatch(line) for line in setters]
    if all(tracked):
        priorities = [int(hop[2]) for hop in tracked]
        if len(set(priorities)) != len(priorities):
            raise Undetermined("The tracked PBR next hops have duplicate priorities.")
        ordered = sorted(tracked, key=lambda hop: int(hop[2]))
        return "tracked_next_hop", [hop[1] for hop in ordered if hop[3] == "up"]
    if len(setters) != 1:
        raise Undetermined("This PBR entry combines set actions whose forwarding order is unresolved.")
    line = setters[0]
    supported = {
        "ip next-hop recursive ": "recursive_next_hop",
        "ip default next-hop ": "default_next_hop",
        "ip next-hop ": "next_hop",
    }
    for prefix, action in supported.items():
        if line.startswith(prefix):
            values = line[len(prefix):].split()
            if not values or (action == "recursive_next_hop" and len(values) != 1):
                break
            return action, values
    raise Undetermined("This route-map set action is outside the supported IPv4 next-hop syntax.")


def apply_route_map(show, packet, vrf, name, evaluate_acl, pbr):
    for entry in read_route_map(show, name):
        match, acl_name = pbr_match(entry, evaluate_acl)
        if match is False:
            continue
        pbr.update(sequence=entry.sequence, matched_acl=acl_name)
        if match is None or entry.controls:
            raise Undetermined("This route-map sequence may match but requires unsupported conditions or control flow.")
        if entry.action == "deny":
            pbr.update(status="route_map_deny", reason="The matching deny sequence uses ordinary destination routing.")
            return None
        if not entry.setters:
            pbr.update(status="fallback", reason="The matching sequence does not specify a forwarding action.")
            return None

        destination = read_route(show, packet.destination, vrf, "destination_route")
        if destination and destination.protocol == "local":
            pbr.update(status="fallback", reason="The destination is a router-owned address.")
            return None
        if destination and destination.is_directed_broadcast(packet.destination):
            pbr.update(status="fallback", reason="The destination is a connected subnet broadcast.")
            return None
        if destination and destination.protocol == "connected" and destination.prefix.prefixlen == 32:
            raise Undetermined("The destination host route may be local. PBR forwarding could not be established.")
        if [line.lower() for line in entry.setters] == ["interface null0"]:
            pbr.update(status="applied", set_action="interface")
            return {
                "status": "discard", "lookup_ip": str(packet.destination), "prefix": None,
                "next_hop": None, "candidate_interfaces": ["Null0"], "reason": "The route map selects Null0.",
            }

        action, candidates = policy_next_hops(entry.setters)
        pbr["set_action"] = action
        try:
            next_hops = [IPv4Address(candidate) for candidate in candidates]
        except ValueError:
            raise Undetermined("The route map reported an unsupported next-hop expression.") from None
        if any(not is_usable_ipv4_next_hop(hop) for hop in next_hops):
            raise Undetermined("The route map reported a next hop unsuitable for IPv4 unicast.")
        if action == "default_next_hop" and destination and destination.prefix.prefixlen > 0:
            pbr.update(status="fallback", reason="An explicit destination route takes precedence over the default PBR next hop.")
            return None
        for hop in next_hops:
            route = resolve_route(
                show, hop, vrf, "pbr_next_hop_route", connected_only=action != "recursive_next_hop"
            )
            if route["status"] in {"no_route", "discard", "local", "broadcast"}:
                continue
            if route["status"] != "resolved":
                raise Undetermined(route["reason"])
            pbr.update(status="applied", next_hop=str(hop))
            return route
        pbr.update(status="fallback", reason="The matching sequence has no usable PBR next hop.")
        return None

    pbr.update(status="no_match", reason="No route-map sequence matched the packet.")
    return None


def nat_options(tokens):
    options = {}
    binding_required = False
    flags = {"extendable", "no-alias", "no-payload", "add-route"}
    while tokens:
        word = tokens.popleft()
        if word in flags:
            continue
        if word in {"vrf", "route-map", "redundancy", "mapping-id"}:
            value = take(tokens)
            if not ACL_NAME.fullmatch(value) or word in options:
                raise ValueError("Invalid NAT rule option.")
            options[word] = value
            binding_required |= word != "vrf"
        elif word == "match-in-vrf":
            options[word] = True
        else:
            binding_required = True
    if options.get("match-in-vrf") and not options.get("vrf"):
        raise ValueError("A NAT match-in-vrf rule is missing its VRF.")
    return options.get("vrf"), bool(options.get("match-in-vrf")), binding_required


def static_nat_rule(text, family, tokens):
    kind, prefix = "static_address", "32"
    protocol = None
    if tokens and tokens[0] in {"tcp", "udp", "network"}:
        form = tokens.popleft()
        if form == "network":
            kind = "static_network"
        else:
            kind, protocol = "static_port", PROTOCOLS[form]
    first = IPv4Address(take(tokens))
    first_port = port_number(take(tokens), protocol) if protocol else None
    mapped_interface = None
    second_token = take(tokens)
    if second_token == "interface":
        mapped_interface = take(tokens)
        if family == "outside_source" or kind == "static_network" or not INTERFACE.fullmatch(mapped_interface):
            raise ValueError("Unsupported static NAT interface expression.")
        kind = "static_interface_port" if protocol else "static_interface"
        second = None
    else:
        second = IPv4Address(second_token)
    second_port = port_number(take(tokens), protocol) if protocol else None
    if protocol and (first_port == 0 or second_port == 0):
        raise ValueError("A static NAT port must be nonzero.")
    if kind == "static_network":
        prefix = take(tokens)
        if prefix in {"netmask", "prefix-length"}:
            prefix = take(tokens)
        prefix = prefix.removeprefix("/")
        if "." in prefix and str(IPv4Network(f"0.0.0.0/{prefix}").netmask) != prefix:
            raise ValueError("A NAT network rule requires a subnet mask.")
    overload = "overload" in tokens
    vrf, match_in_vrf, requires_binding = nat_options(tokens)
    return NatRule(
        text=text, family=family, kind=kind,
        original=IPv4Network(f"{second}/{prefix}") if second is not None else None,
        translated=IPv4Network(f"{first}/{prefix}"),
        original_port=second_port, translated_port=first_port, protocol=protocol,
        interface=mapped_interface, vrf=vrf, match_in_vrf=match_in_vrf,
        binding_required=requires_binding or (family == "outside_source" and kind != "static_address"),
        overload=overload,
    )


def dynamic_nat_rule(text, family, tokens):
    selector_type, selector = take(tokens), take(tokens)
    target_type, target = take(tokens), take(tokens)
    if selector_type not in {"list", "route-map"} or not ACL_NAME.fullmatch(selector):
        raise ValueError("Unsupported NAT selector.")
    if target_type == "pool" and ACL_NAME.fullmatch(target):
        kind = "destination_pool" if family == "inside_destination" else "dynamic_pool"
    elif target_type == "interface" and INTERFACE.fullmatch(target) and family != "inside_destination":
        kind = "dynamic_interface"
    else:
        raise ValueError("Unsupported dynamic NAT destination.")
    overload = "overload" in tokens or target_type == "interface"
    vrf, match_in_vrf, _ = nat_options(tokens)
    return NatRule(
        text=text, family=family, kind=kind, vrf=vrf, match_in_vrf=match_in_vrf,
        interface=target if target_type == "interface" else None,
        pool=target if target_type == "pool" else None,
        acl=selector if selector_type == "list" else None,
        route_map=selector if selector_type == "route-map" else None,
        binding_required=True, overload=overload,
    )


def parse_nat_pool(tokens):
    start, end = IPv4Address(take(tokens)), IPv4Address(take(tokens))
    prefix_type, prefix = take(tokens), take(tokens)
    if start > end:
        raise ValueError("Invalid NAT pool range.")
    if prefix_type == "netmask":
        if str(IPv4Network(f"0.0.0.0/{prefix}").netmask) != prefix:
            raise ValueError("Invalid NAT pool netmask.")
    elif prefix_type != "prefix-length" or not prefix.isascii() or not prefix.isdecimal() or not 1 <= int(prefix) <= 32:
        raise ValueError("Invalid NAT pool prefix length.")
    return start, end


def unsupported_nat_rule(line, family):
    words = line.split()[2:]
    vrfs = [words[index + 1] if index + 1 < len(words) else "" for index, word in enumerate(words) if word == "vrf"]
    vrf = vrfs[0] if len(vrfs) == 1 and ACL_NAME.fullmatch(vrfs[0]) else None
    match_in_vrf = "match-in-vrf" in words
    return NatRule(
        line, family, "unsupported", vrf=vrf, match_in_vrf=match_in_vrf,
        scope_unknown=bool((vrfs or match_in_vrf) and vrf is None), binding_required=True,
    )


def read_nat_config(show):
    rules = []
    pools = {}
    for raw in show(NAT_CONFIG_COMMAND, "dnat_config").splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("nat64 "):
            rules.append(NatRule(line, "special", "nat64", binding_required=True))
            continue
        if not line.startswith("ip nat "):
            raise Undetermined("The NAT configuration filter returned unexpected output.")
        tokens = deque(line.split()[2:])
        if not tokens:
            raise Undetermined("The NAT configuration contains an incomplete line.")
        if tokens[0] == "pool":
            tokens.popleft()
            name = tokens.popleft() if tokens else ""
            if not ACL_NAME.fullmatch(name):
                continue
            try:
                pools[name] = parse_nat_pool(tokens) if name not in pools else None
            except ValueError:
                pools[name] = None
            continue
        if list(tokens)[:3] == ["settings", "mode", "cgn"]:
            rules.append(NatRule(line, "special", "cgn", binding_required=True))
            continue
        root = tokens.popleft()
        if root in {"inside", "outside"}:
            subtype = tokens.popleft() if tokens else ""
            if root == "outside" and subtype in {"list", "route-map"}:
                tokens.appendleft(subtype)
                subtype = "source"
            family = f"{root}_{subtype}"
        elif root == "source":
            family = "nvi_source"
        elif root in {"translation", "service", "log", "route", "settings", "create", "switchover"}:
            continue
        else:
            family = "special"
        if family not in {"inside_source", "outside_source", "inside_destination", "nvi_source"}:
            rules.append(NatRule(line, "special", "unsupported", binding_required=True))
            continue
        try:
            if tokens and tokens[0] == "static" and family != "inside_destination":
                tokens.popleft()
                rule = static_nat_rule(line, family, tokens)
            else:
                rule = dynamic_nat_rule(line, family, tokens)
        except ValueError:
            rule = unsupported_nat_rule(line, family)
        rules.append(rule)
    return rules, pools


def interface_nat_role(show, interface):
    command = f"show running-config interface {interface} {NAT_INTERFACE_FILTER}"
    lines = [line.strip() for line in show(command, "dnat_interface").splitlines() if line.strip()]
    headers = [line.removeprefix("interface ") for line in lines if line.startswith("interface ")]
    if len(headers) != 1 or not same_interface(interface, headers[0]):
        raise Undetermined("The router did not return the NAT configuration for the requested interface.")
    directives = [line for line in lines if not line.startswith("interface ")]
    roles_supported = {"ip nat inside", "ip nat outside", "ip nat enable"}
    if any(line not in roles_supported | {"ip nat stick", "nat64 enable"} for line in directives):
        raise Undetermined("The interface output contains an unrecognized NAT directive.")
    if "nat64 enable" in lines:
        return "nat64"
    if "ip nat stick" in lines:
        return "hairpin"
    roles = [line.removeprefix("ip nat ") for line in directives if line in roles_supported]
    if len(roles) > 1:
        raise Undetermined("The interface has conflicting NAT roles.")
    return roles[0] if roles else None


def nat_interface_address(show, interface):
    _, output, _ = read_ip_interface(show, interface)
    address = re.findall(r"(?m)^[ \t]*Internet address is ([0-9.]+/[0-9]+)[ \t]*$", output)
    if len(address) != 1:
        raise Undetermined("The interface-based NAT rule has no single visible primary IPv4 address.")
    host, _, _ = address[0].partition("/")
    try:
        return IPv4Address(host)
    except ValueError:
        raise Undetermined("The NAT interface reported an invalid IPv4 address.") from None


def nat_endpoint(token):
    if token == "---":
        return None
    host, separator, port = token.partition(":")
    number = int(port) if separator and port.isascii() and port.isdecimal() else None
    if separator and (number is None or not 0 <= number <= 65535):
        raise ValueError("Invalid NAT port or identifier.")
    return NatEndpoint(IPv4Address(host), number)


def read_nat_bindings(show, vrf, address, column):
    table = f" vrf {vrf}" if vrf else ""
    output = show(f"show ip nat translations{table}", "nat_translations")
    index = ("inside_global", "inside_local", "outside_local", "outside_global").index(column)
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    footer = NAT_TABLE_COUNT.fullmatch(lines[-1]) if lines else None
    try:
        count = int(footer[1].replace(",", "")) if footer else None
    except ValueError:
        raise Undetermined("The NAT translation table contains an unsupported count.") from None
    if len(lines) == 1 and count == 0:
        return []
    if not lines or not NAT_TABLE_HEADER.fullmatch(lines[0]):
        raise Undetermined("The router did not return a scoped IPv4 NAT translation table. Check the VRF and table header.")
    rows = lines[1:-1] if footer else lines[1:]
    if count is not None and len(rows) != count:
        raise Undetermined("The NAT translation table is incomplete.")
    bindings = []
    for row in rows:
        try:
            proto, *endpoints = row.split()
            if len(endpoints) != 4:
                raise ValueError()
            target = nat_endpoint(endpoints[index])
            if target is None or target.ip != address:
                continue
            protocol = None if proto == "---" else protocol_number(proto.lower())
            bindings.append(NatBinding(row, protocol, *(nat_endpoint(token) for token in endpoints)))
        except ValueError:
            raise Undetermined("The NAT translation table contains an unsupported row.") from None
    return bindings


def binding_endpoint(binding, packet, outside, source, *, require_ports):
    if outside:
        before = (binding.outside_global, binding.inside_global)
        after = (binding.outside_local, binding.inside_local)
    else:
        before = (binding.inside_local, binding.outside_local)
        after = (binding.inside_global, binding.outside_global)
    side = 0 if source else 1
    original, translated, peer = before[side], after[side], before[1 - side]
    address, peer_address = (packet.source, packet.destination) if source else (packet.destination, packet.source)
    port, peer_port = (
        (packet.source_port, packet.destination_port) if source else (packet.destination_port, packet.source_port)
    ) if packet.protocol in PORT_PROTOCOLS else (None, None)
    if not original or original.ip != address:
        return None
    if binding.protocol is not None and binding.protocol != packet.protocol:
        return None
    if peer and peer.ip != peer_address:
        return None
    if original.port is not None and port is not None and original.port != port:
        return None
    if peer and peer.port is not None and peer_port is not None and peer.port != peer_port:
        return None
    if translated is None:
        raise Undetermined("A possible active NAT translation is missing its translated endpoint.")
    if packet.protocol in PORT_PROTOCOLS and (original.port is None) != (translated.port is None):
        raise Undetermined("A possible active NAT translation has an incomplete port mapping.")
    if require_ports and (binding.protocol is None or original.port is None or translated.port is None):
        return None
    uncertain = (
        (original.port is not None and port is None)
        or (peer is not None and peer.port is not None and peer_port is None)
        or (translated.port is not None and packet.protocol not in PORT_PROTOCOLS)
    )
    endpoint = NatEndpoint(translated.ip, translated.port if translated.port is not None else port)
    specificity = (original.port is not None, peer is not None, peer is not None and peer.port is not None)
    return endpoint, specificity, uncertain


def nat_rule_scope(rule, ingress_vrf, outside):
    if rule.scope_unknown:
        return True
    if rule.match_in_vrf or not outside:
        return ingress_vrf == rule.vrf
    return ingress_vrf is None


def nat_rule_candidate(show, rule, packet, pools, evaluate_acl):
    if rule.protocol is not None and rule.protocol != packet.protocol:
        return False, None
    if rule.original_port is not None and packet.destination_port not in (None, rule.original_port):
        return False, None
    original = rule.original
    if rule.family == "inside_destination":
        if rule.acl:
            try:
                decision, _, _, _ = evaluate_acl(rule.acl, packet, True, nat_selector=True)
            except Undetermined:
                decision = "undetermined"
            if decision == "deny":
                return False, None
    elif rule.pool:
        limits = pools.get(rule.pool)
        if limits and not limits[0] <= packet.destination <= limits[1]:
            return False, None
    elif rule.interface:
        address = nat_interface_address(show, rule.interface)
        original = IPv4Network(f"{address}/32")
    if original is not None and packet.destination not in original:
        return False, None
    if rule.binding_required or original is None or rule.translated is None:
        return True, None
    if rule.original_port is not None and packet.destination_port is None:
        return True, None
    address = rule.translated.network_address + (int(packet.destination) - int(original.network_address))
    port = rule.translated_port if rule.translated_port is not None else packet.destination_port
    return True, NatEndpoint(address, port)


def select_nat_binding(bindings, packet, outside, *, peer_required, source=False, require_ports=False):
    matches = [
        match for binding in bindings
        if (match := binding_endpoint(binding, packet, outside, source, require_ports=require_ports)) is not None
        and (not peer_required or (match[1][1] and (packet.protocol not in PORT_PROTOCOLS or match[1][2])))
    ]
    if not matches:
        raise Undetermined("A matching NAT rule requires an active translation for this packet.")
    specificity = max(match[1] for match in matches)
    preferred = [match for match in matches if match[1] == specificity]
    endpoints = {match[0] for match in preferred}
    if len(endpoints) != 1 or all(match[2] for match in preferred):
        address_field = "sources" if source else "destinations"
        raise Undetermined(f"The active NAT translations need more packet details or resolve to different {address_field}.")
    return endpoints.pop()


def destination_nat(show, rules, pools, packet, vrf, direction, evaluate_acl, result):
    outside = direction in {"outside_to_inside", "nvi", "hairpin"}
    families = {
        "outside_to_inside": {"inside_source", "inside_destination"},
        "inside_to_outside": {"outside_source"},
        "nvi": {"nvi_source"},
        "hairpin": {"inside_source", "inside_destination"},
    }
    candidates = []
    unknown_targets = set()
    cross_vrf_rule = None
    for rule in rules:
        if rule.family not in families[direction]:
            continue
        scoped = nat_rule_scope(rule, vrf, outside)
        if not scoped and not (outside and vrf is not None and not rule.match_in_vrf):
            continue
        try:
            relevant, endpoint = nat_rule_candidate(show, rule, packet, pools, evaluate_acl)
        except Undetermined:
            unknown_targets.add(rule)
            relevant, endpoint = True, None
        if relevant and scoped:
            candidates.append((rule, endpoint))
        elif relevant:
            cross_vrf_rule = rule
    result["direction"] = direction
    fixed = [(rule, endpoint) for rule, endpoint in candidates if endpoint is not None]
    unresolved = [rule for rule, endpoint in candidates if endpoint is None]
    if len(fixed) == 1 and fixed[0][0].original_port is not None:
        # A static port mapping reserves its protocol/port from ordinary PAT.
        rule, _ = fixed[0]
        unresolved = [
            other for other in unresolved
            if other.kind not in {"dynamic_pool", "dynamic_interface"}
            or other.family != rule.family or other.vrf != rule.vrf
            or other.match_in_vrf != rule.match_in_vrf or " route-map " in other.text
        ]
    relevant = [rule for rule, _ in fixed] + unresolved
    if len(relevant) == 1:
        result.update(rule=relevant[0].text, rule_type=relevant[0].kind)
    resolved = {(endpoint, rule.vrf) for rule, endpoint in fixed}
    unverified_interface_rules = unknown_targets.intersection(unresolved)
    unverified_pool_rules = {rule for rule in unresolved if rule.pool and pools.get(rule.pool) is None}
    unverified_reverse_rules = unverified_interface_rules | unverified_pool_rules
    if unresolved:
        scopes = {rule.vrf for rule in unresolved}
        if any(rule.kind == "unsupported" for rule in unresolved):
            raise Undetermined("A destination NAT rule in this path has unsupported syntax or scope.")
        if unverified_pool_rules and (
            direction != "outside_to_inside" or any(
                rule.family != "inside_source" or rule.kind != "dynamic_pool" for rule in unverified_pool_rules
            )
        ):
            raise Undetermined("A destination NAT rule references a pool without a verified address range.")
        if unverified_interface_rules and (
            direction != "outside_to_inside" or any(rule.kind != "dynamic_interface" for rule in unverified_interface_rules)
        ):
            raise Undetermined("A destination NAT rule has no verified mapped interface address.")
        if len(scopes) > 1 or (None in scopes and any(rule.vrf for rule in rules)):
            raise Undetermined("The active NAT table cannot distinguish the possible translation VRFs.")
        scope = next(iter(scopes))
        column = "inside_global" if outside else "outside_local"
        bindings = read_nat_bindings(show, scope, packet.destination, column)
        if unverified_reverse_rules:
            possible_endpoints = {
                match[0] for binding in bindings
                if (match := binding_endpoint(binding, packet, outside, source=False, require_ports=False)) is not None
            }
            fixed_endpoints = {endpoint for endpoint, fixed_scope in resolved if fixed_scope == scope}
            # A permanent row can agree with a configured static mapping without introducing another destination.
            if possible_endpoints and (unverified_interface_rules or possible_endpoints - fixed_endpoints):
                targets = []
                if unverified_pool_rules:
                    targets.append("pool address range")
                if unverified_interface_rules:
                    targets.append("mapped interface address")
                raise Undetermined(f"An active translation may match, but its {' or '.join(targets)} could not be verified.")
            unresolved = [rule for rule in unresolved if rule not in unverified_reverse_rules]
            relevant = [rule for rule, _ in fixed] + unresolved
            if len(relevant) == 1:
                result.update(rule=relevant[0].text, rule_type=relevant[0].kind)
            else:
                result.pop("rule", None)
                result.pop("rule_type", None)
    if unresolved:
        peer_required = any(
            rule.overload or rule.kind not in {"dynamic_interface", "dynamic_pool"} or " route-map " in rule.text
            for rule in unresolved
        )
        endpoint = select_nat_binding(
            bindings, packet, outside, peer_required=peer_required,
            require_ports=any(rule.overload or rule.protocol is not None for rule in unresolved),
        )
        if not any(
            (rule.translated is None or endpoint.ip in rule.translated)
            and (rule.translated_port is None or endpoint.port == rule.translated_port)
            and (
                rule.family != "inside_destination" or pools[rule.pool][0] <= endpoint.ip <= pools[rule.pool][1]
            )
            for rule in unresolved
        ):
            raise Undetermined("The active translation differs from the destination in the matching NAT rule.")
        resolved.add((endpoint, scope))
    if not resolved:
        if cross_vrf_rule:
            result.update(rule=cross_vrf_rule.text, rule_type=cross_vrf_rule.kind)
            raise Undetermined("The rule's destination may match, but its behavior across the two VRFs is unclear.")
        reason = (
            "No active reverse translation matches the packet."
            if unverified_reverse_rules else "No destination NAT rule matches the packet in this direction."
        )
        result.update(status="no_match", reason=reason)
        return packet, vrf
    if len(resolved) != 1:
        raise Undetermined("Matching NAT rules lead to different destinations or routing tables.")

    endpoint, scope = resolved.pop()
    result.update(
        status="translated", translated_destination={"ip": str(endpoint.ip), "port": endpoint.port},
        evidence="translation_table" if unresolved else "configuration",
        reason="Destination mapping resolved.",
    )
    return replace(packet, destination=endpoint.ip, destination_port=endpoint.port), scope if outside else vrf


def source_nat_route_map(show, name, packet, evaluate_acl, output_interface, *, destination_pending):
    for entry in read_route_map(show, name):
        interface_matches = [clause.split()[1:] for clause in entry.matches if clause.startswith("interface ")]
        if interface_matches:
            interfaces = [interface for names in interface_matches for interface in names]
            if output_interface is None or not all(INTERFACE.fullmatch(interface) for interface in interfaces):
                return None
            if not any(same_interface(output_interface, interface) for interface in interfaces):
                continue
        matches = [clause for clause in entry.matches if not clause.startswith("interface ")]
        if destination_pending and matches:
            return None
        match, _ = pbr_match(replace(entry, matches=matches), lambda name: evaluate_acl(name, packet, nat_selector=True))
        if match is False:
            continue
        if match is None or entry.controls or entry.setters:
            return None
        return entry.action == "permit"
    return False


def source_nat_acl_has_no_entries(show, name, rule):
    command = SOURCE_NAT_ACL_COMMAND.format(acl=name.replace(".", "[.]"))
    output = show(command, "nat_acl_config")
    literal = re.escape(name)
    acl_header = re.compile(rf"ip access-list (?:standard|extended) {literal}")
    reference = re.compile(rf"ip nat (?:inside|outside) source list {literal} (?:pool|interface) .+")
    remark = re.compile(r"(?:[0-9]+\s+)?remark(?:\s+.*)?")
    inside_acl = False
    found_rule = False
    rule_fields = rule.split()
    for raw in output.splitlines():
        line = raw.strip()
        if not line or line == "!":
            continue
        if reference.fullmatch(line):
            found_rule |= line.split() == rule_fields
            inside_acl = False
        elif acl_header.fullmatch(line):
            inside_acl = True
        elif line.startswith(f"access-list {name} ") and remark.fullmatch(line.split(None, 2)[2]):
            inside_acl = False
        elif not (inside_acl and raw[0].isspace() and remark.fullmatch(line)):
            return False
    # Seeing the same NAT rule confirms the filtered configuration read returned relevant data.
    return found_rule


def source_rule_match(show, rule, packet, forwarded, evaluate_acl, output_interface, destination_pending):
    if rule.protocol is not None and rule.protocol != packet.protocol:
        return False, None
    if rule.translated_port is not None and packet.source_port not in (None, rule.translated_port):
        return False, None
    if rule.translated is not None and packet.source not in rule.translated:
        return False, None
    uncertain = (
        rule.kind == "unsupported" or rule.scope_unknown
        or (rule.translated_port is not None and packet.source_port is None)
        or ((rule.acl or rule.route_map) and (
            (packet.destination, packet.destination_port) != (forwarded.destination, forwarded.destination_port)
        ))
    )
    # A configured selector may run on either destination view when both sides are translated.
    for view in dict.fromkeys((packet, forwarded)):
        possible = uncertain
        acl_sequence = None
        try:
            if rule.acl:
                if destination_pending:
                    possible = True
                else:
                    decision, _, sequence, _ = evaluate_acl(rule.acl, view, nat_selector=True, source_nat_rule=rule.text)
                    if decision == "deny":
                        continue
                    if decision == "permit":
                        acl_sequence = sequence
                    else:
                        possible = True
            if rule.route_map:
                selected = source_nat_route_map(
                    show, rule.route_map, view, evaluate_acl, output_interface, destination_pending=destination_pending
                )
                if selected is False:
                    continue
                possible = possible or selected is None
        except Undetermined:
            return None, acl_sequence
        return (None if possible else True), acl_sequence
    return False, None


def source_target(show, rule, pools):
    if rule.original:
        return rule.original.network_address, rule.original.broadcast_address
    if rule.interface:
        try:
            address = nat_interface_address(show, rule.interface)
            return address, address
        except Undetermined:
            return None
    return pools.get(rule.pool)


def source_nat(show, rules, pools, packet, forwarded, vrf, lookup_vrf, evaluate_acl, result, *, outside,
               output_interface=None, destination_pending=False):
    @cache
    def target_for(rule):
        return source_target(show, rule, pools)

    family = "outside_source" if outside else "inside_source"
    fixed = []
    pending = []
    selector_results = {}
    cross_vrf_rule = None
    for rule in rules:
        if rule.family != family:
            continue
        scoped = nat_rule_scope(rule, vrf, outside)
        if not scoped and not (outside and vrf is not None and not rule.match_in_vrf):
            continue
        selector_match, acl_sequence = source_rule_match(
            show, rule, packet, forwarded, evaluate_acl, output_interface, destination_pending,
        )
        if selector_match is False:
            continue
        if not scoped:
            cross_vrf_rule = rule
            continue
        if outside and (rule.scope_unknown or rule.vrf != lookup_vrf):
            result.update(rule=rule.text, rule_type=rule.kind, routing_context_pending=True)
            raise Undetermined("The outside-source rule and the forwarding lookup use different NAT routing contexts.")
        selector_results[rule] = selector_match, acl_sequence
        if rule.binding_required or rule.translated is None or (rule.translated_port is not None and packet.source_port is None):
            pending.append(rule)
            continue
        bounds = target_for(rule)
        if bounds is None:
            pending.append(rule)
            continue
        first, _ = bounds
        address = first + (int(packet.source) - int(rule.translated.network_address))
        port = rule.original_port if rule.original_port is not None else packet.source_port
        fixed.append((rule, NatEndpoint(address, port)))

    if fixed:
        # An unconditional static source mapping reserves the local address or port.
        pending = [
            rule for rule in pending if rule.kind not in {"dynamic_pool", "dynamic_interface"}
            or rule.route_map or any(
                (rule.vrf, rule.match_in_vrf) != (known.vrf, known.match_in_vrf)
                for known, _ in fixed
            )
        ]
    relevant = [rule for rule, _ in fixed] + pending
    if not relevant:
        if cross_vrf_rule:
            result.update(rule=cross_vrf_rule.text, rule_type=cross_vrf_rule.kind, routing_context_pending=True)
            raise Undetermined("The outside-source rule may match, but its behavior across the two VRFs is unclear.")
        result.update(status="no_match", reason="No source NAT rule matches the packet in this direction.")
        return forwarded
    if len(relevant) == 1:
        rule = relevant[0]
        result.update(rule=rule.text, rule_type=rule.kind, pool=rule.pool, interface=rule.interface)
    candidates = {}
    for rule in relevant:
        selector_match, acl_sequence = selector_results[rule]
        candidate = {
            "rule": rule.text, "rule_type": rule.kind,
            "selector_status": "matched" if selector_match is True else "possible",
        }
        for field in ("acl", "pool", "interface", "route_map", "vrf"):
            if (value := getattr(rule, field)) is not None:
                candidate[field] = value
        if acl_sequence is not None:
            candidate["acl_sequence"] = acl_sequence
        if bounds := pools.get(rule.pool):
            candidate["pool_range"] = {"first": str(bounds[0]), "last": str(bounds[1])}
            if bounds[0] == bounds[1]:
                candidate["candidate_source_ip"] = str(bounds[0])
        candidates[rule] = candidate
    result["candidates"] = list(candidates.values())
    for rule, endpoint in fixed:
        candidates[rule]["candidate_source_ip"] = str(endpoint.ip)
    if pending:
        if any(rule.kind == "unsupported" for rule in pending):
            raise Undetermined("A source NAT rule in this path has unsupported syntax or scope.")
        scopes = {rule.vrf for rule in pending}
        if len(scopes) != 1 or (None in scopes and any(rule.vrf for rule in rules)):
            raise Undetermined("The active NAT table cannot distinguish the possible source translation VRFs.")
        targets = {rule: target_for(rule) for rule in pending}
        for rule, bounds in targets.items():
            if bounds is not None and bounds[0] == bounds[1]:
                candidates[rule]["candidate_source_ip"] = str(bounds[0])
        if any(bounds is None and (rule.pool or rule.interface) for rule, bounds in targets.items()):
            raise Undetermined("A source NAT rule has no verified pool range or mapped interface address.")
        if len(relevant) == 1 and (bounds := targets.get(relevant[0])) and bounds[0] == bounds[1]:
            result["candidate_source_ip"] = str(bounds[0])
        column = "outside_global" if outside else "inside_local"
        bindings = read_nat_bindings(show, next(iter(scopes)), packet.source, column)
        if not outside and len(relevant) == 1 and packet.protocol in PORT_PROTOCOLS and packet.source_port is None:
            rule = relevant[0]
            bounds = targets.get(rule)
            if (
                rule.kind == "dynamic_pool" and rule.acl and rule.overload and selector_results[rule][0] is True
                and bounds and bounds[0] == bounds[1]
            ):
                address = bounds[0]
                # An existing translation with a different address can outlive a configuration change.
                if not any(
                    match[0].ip != address for binding in bindings
                    if (match := binding_endpoint(binding, packet, outside=False, source=True, require_ports=False))
                ):
                    result.update(
                        status="predicted", translated_source={"ip": str(address), "port": None},
                        evidence="configuration", report_ports=True,
                        reason="The matching single-address pool determines the source IP. PAT assigns the port at runtime.",
                    )
                    return replace(forwarded, source=address, source_port=None)
        peer_required = any(
            rule.overload or rule.kind not in {"dynamic_pool", "dynamic_interface"} or rule.route_map
            for rule in pending
        )
        requires_ports = any(rule.overload or rule.protocol is not None for rule in pending)
        endpoint = select_nat_binding(
            bindings, packet, outside, peer_required=peer_required, source=True, require_ports=requires_ports,
        )
        if not any(
            (bounds is None or bounds[0] <= endpoint.ip <= bounds[1])
            and (rule.original_port is None or endpoint.port == rule.original_port)
            for rule, bounds in targets.items()
        ):
            raise Undetermined("The active translation differs from the source target in the matching NAT rule.")
        resolved = {endpoint}
        result["report_ports"] = requires_ports
    else:
        resolved = set()
    resolved.update(endpoint for _, endpoint in fixed)
    if len(resolved) != 1:
        raise Undetermined("Matching NAT rules lead to different translated sources.")
    endpoint = resolved.pop()
    result.update(
        status="translated", translated_source={"ip": str(endpoint.ip), "port": endpoint.port},
        evidence="translation_table" if pending else "configuration",
    )
    return replace(forwarded, source=endpoint.ip, source_port=endpoint.port)


def trace_source_nat(show, rules, pools, packet, forwarded, vrf, lookup_vrf, evaluate_acl, result, *,
                     outside, output_interface=None, destination_pending=False):
    result["lookup_order"] = "before_routing" if outside else "after_routing"
    try:
        return source_nat(
            show, rules, pools, packet, forwarded, vrf, lookup_vrf, evaluate_acl, result,
            outside=outside, output_interface=output_interface, destination_pending=destination_pending,
        )
    except Undetermined as error:
        result.update(status="undetermined", reason=str(error))
        return forwarded


def trace_forwarding(show, packet, interface_output, evaluate_acl, result, vrf, *, source_pending=False):
    pbr, routing = result["pbr"], result["routing"]
    if packet.destination.is_multicast or int(packet.destination) == 0xFFFFFFFF:
        routing.update(status="undetermined", reason="The destination is outside IPv4 unicast routing.")
        return
    routing["vrf"] = vrf or "global"
    try:
        name = interface_policy(show, result["src_intf"], interface_output)
        pbr["route_map"] = name
        if name is None:
            pbr.update(status="not_configured", reason="No IPv4 policy route map is applied to the ingress interface.")
            route = None
        else:
            if source_pending:
                raise Undetermined("Outside source NAT may change the packet before route-map matching.")
            route = apply_route_map(show, packet, vrf, name, lambda acl: evaluate_acl(acl, packet), pbr)
    except Undetermined as error:
        pbr.update(status="undetermined", reason=str(error))
        return

    if route is None:
        routing["method"] = "destination"
        try:
            route = resolve_route(show, packet.destination, vrf, "destination_route")
            if route["status"] == "no_route" and vrf is None:
                routing["lookup_source"] = "cef"
                route = resolve_cef(show, packet.destination, "destination_cef")
        except Undetermined as error:
            routing.update(status="undetermined", lookup_ip=str(packet.destination), reason=str(error))
            return
    else:
        routing["method"] = "pbr"
    routing.update(route)
    if route["status"] in {"resolved", "discard"}:
        result["output_intf"] = route["candidate_interfaces"][0]
        result["output_intf_provisional"] = True


def trace_outbound_nat(show, rules, pools, packet, vrf, evaluate_acl, result):
    dnat, snat, routing = result["dnat"], result["snat"], result["routing"]
    if routing["status"] == "not_checked":
        return packet
    has_dnat = any(rule.family == "outside_source" and nat_rule_scope(rule, vrf, False) for rule in rules)
    has_snat = any(rule.family == "inside_source" and nat_rule_scope(rule, vrf, False) for rule in rules)
    dnat.update(direction="inside_to_outside", lookup_order="after_routing")
    if not has_dnat:
        dnat.update(status="no_match", reason="No outside-source NAT rule can change the packet's destination.")
    if routing["status"] != "resolved":
        if has_dnat:
            dnat.update(status="undetermined", reason="The selected interface could not be established for outside-source NAT.")
        return packet
    snat["lookup_order"] = "after_routing"
    if not has_snat:
        snat.update(status="no_match", reason="No inside-source NAT rule applies in the ingress routing table.")
    if not (has_dnat or has_snat):
        return packet
    output_interface = result["output_intf"]
    pending = [step for step, configured in ((dnat, has_dnat), (snat, has_snat)) if configured]
    try:
        role = interface_nat_role(show, output_interface)
        if role in {"enable", "hairpin", "nat64"}:
            raise Undetermined("The outgoing interface uses a NAT mode other than classic inside/outside NAT.")
    except Undetermined as error:
        for step in pending:
            step.update(status="undetermined", reason=str(error))
        return packet
    if role != "outside":
        for step in pending:
            step.update(status="no_match", reason="The selected egress interface has no outside NAT role.")
        return packet

    forwarded = packet
    if has_dnat:
        try:
            forwarded, _ = destination_nat(show, rules, pools, packet, vrf, "inside_to_outside", evaluate_acl, dnat)
        except Undetermined as error:
            dnat.update(status="undetermined", reason=str(error))
    if has_snat:
        return trace_source_nat(
            show, rules, pools, packet, forwarded, vrf, vrf, evaluate_acl, snat,
            outside=False, output_interface=output_interface, destination_pending=dnat["status"] == "undetermined",
        )
    return forwarded


def trace_nat_and_forwarding(show, packet, interface_output, evaluate_acl, result):
    dnat, snat, routing = result["dnat"], result["snat"], result["routing"]
    try:
        vrf = interface_vrf(interface_output)
    except Undetermined as error:
        routing.update(status="undetermined", reason=str(error))
        return
    if packet.destination.is_multicast or int(packet.destination) == 0xFFFFFFFF:
        trace_forwarding(show, packet, interface_output, evaluate_acl, result, vrf)
        return

    try:
        rules, pools = read_nat_config(show)
        if not rules:
            for step in (dnat, snat):
                step.update(status="not_configured", reason="The router reported no NAT rules.")
            trace_forwarding(show, packet, interface_output, evaluate_acl, result, vrf)
            return packet
        role = interface_nat_role(show, result["src_intf"])
        if role is None:
            for step in (dnat, snat):
                step.update(status="no_match", reason="The ingress interface has no NAT role.")
            trace_forwarding(show, packet, interface_output, evaluate_acl, result, vrf)
            return packet
        special = next((rule for rule in rules if rule.family == "special" and rule.kind != "nat64"), None)
        if role == "nat64" or special:
            if special:
                dnat.update(rule=special.text, rule_type=special.kind)
            else:
                dnat.update(rule_type="nat64")
            raise Undetermined("This trace supports classic IPv4 inside/outside NAT only. Check the NAT mode on the ingress interface.")
        if role in {"enable", "hairpin"}:
            kind = "nvi" if role == "enable" else "hairpin"
            dnat.update(direction=kind, lookup_order="unverified")
            destination_nat(show, rules, pools, packet, vrf, kind, evaluate_acl, dnat)
            raise Undetermined("The script cannot determine the order of NAT and routing for this interface mode.")
        if role == "outside":
            dnat.update(direction="outside_to_inside", lookup_order="before_routing")
            routed_packet, lookup_vrf = destination_nat(
                show, rules, pools, packet, vrf, "outside_to_inside", evaluate_acl, dnat
            )
            routed_packet = trace_source_nat(
                show, rules, pools, packet, routed_packet, vrf, lookup_vrf, evaluate_acl, snat, outside=True,
            )
            if snat.get("routing_context_pending"):
                return
            trace_forwarding(
                show, routed_packet, interface_output, evaluate_acl, result, lookup_vrf,
                source_pending=snat["status"] == "undetermined",
            )
            translated = [step for step in (dnat, snat) if step["status"] == "translated"]
            if translated and routing["status"] == "resolved":
                output_interface = result["output_intf"]
                result.update(output_intf=None, output_intf_provisional=None)
                routing.update(status="undetermined", reason="The outside-to-inside NAT path requires an inside egress interface.")
                try:
                    if interface_nat_role(show, output_interface) != "inside":
                        raise Undetermined(routing["reason"])
                except Undetermined as error:
                    for step in translated:
                        step.update(status="undetermined", reason=str(error))
                    return
                routing.update(status="resolved", reason=None)
                result.update(output_intf=output_interface, output_intf_provisional=True)
            return routed_packet

        trace_forwarding(show, packet, interface_output, evaluate_acl, result, vrf)
        return trace_outbound_nat(show, rules, pools, packet, vrf, evaluate_acl, result)
    except Undetermined as error:
        dnat.update(status="undetermined", reason=str(error))


def trace_output_acl(show, packet, evaluate_acl, result):
    status = result["routing"]["status"]
    if status in {"discard", "local", "no_route"}:
        return None
    step = {
        "step": "output_acl", "status": "undetermined", "output_intf": result["output_intf"],
        "acl": None, "sequence": None, "rule": None,
    }
    if status != "resolved" or packet is None:
        return dict(step, reason="The outbound ACL cannot be evaluated until the outgoing interface and packet addresses are known.")

    snat = result["snat"]
    unknown_source = snat["status"] == "undetermined"
    unknown_destination = result["dnat"]["status"] == "undetermined"
    step["packet"] = {
        "src_ip": None if unknown_source else str(packet.source),
        "dst_ip": None if unknown_destination else str(packet.destination),
        "protocol": next((name for name, number in PROTOCOLS.items() if number == packet.protocol), str(packet.protocol)),
    }
    if packet.protocol in PORT_PROTOCOLS:
        step["packet"].update(
            src_port=None if unknown_source else packet.source_port,
            dport=None if unknown_destination else packet.destination_port,
        )
    try:
        _, step["acl"], _ = read_interface_acl(show, result["output_intf"], "outbound")
        if step["acl"] is None:
            return dict(step, status="no_acl", reason="No IPv4 ACL is applied outbound on this interface.")
        generic_source_port = (
            packet.protocol in PORT_PROTOCOLS and packet.source_port is None
            and snat["original_source"]["port"] is None and snat["status"] not in {"undetermined", "predicted"}
        )
        decision, rule, sequence, reason = evaluate_acl(
            step["acl"], packet, direction="outbound",
            unknown_source=unknown_source, unknown_destination=unknown_destination,
            generic_source_port=generic_source_port,
        )
        if generic_source_port:
            step["source_port_assumed_generic"] = True
        step.update(status=decision, rule=rule, sequence=sequence)
        if decision != "permit" or rule is None:
            step["reason"] = reason
    except Undetermined as error:
        step["reason"] = str(error)
    return step


def packet_decision(result, input_acl, output_acl):
    if input_acl is None or input_acl["status"] == "undetermined":
        return "undetermined"
    if input_acl["status"] == "deny":
        return "deny"
    routing_status = result["routing"]["status"]
    if routing_status in {"discard", "local", "no_route"}:
        return routing_status
    if output_acl and output_acl["status"] == "deny":
        return "deny"
    if output_acl and output_acl["status"] in {"permit", "no_acl"}:
        if all(result[name]["status"] != "undetermined" for name in ("dnat", "snat")):
            return "permit"
    return "undetermined"


def nat_output(name, field, trace):
    step = {"step": name, "status": trace["status"]}
    for key in ("rule_type", "rule", "pool", "interface"):
        if trace.get(key) is not None:
            step[key] = trace[key]
    if trace.get("candidates"):
        step["candidates"] = trace["candidates"]
    if trace.get("direction") in {"nvi", "hairpin"}:
        step["direction"] = trace["direction"]
    original, translated = trace[f"original_{field}"], trace[f"translated_{field}"]
    step[f"original_{field}_ip"] = original["ip"]
    if translated is not None:
        step[f"translated_{field}_ip"] = translated["ip"]
        if (
            trace["rule_type"] in {"static_port", "static_interface_port"}
            or trace.get("report_ports") or original["port"] != translated["port"]
        ):
            step[f"original_{field}_port"] = original["port"]
            step[f"translated_{field}_port"] = translated["port"]
    elif trace.get("candidate_source_ip"):
        step["candidate_source_ip"] = trace["candidate_source_ip"]
    if trace["evidence"] == "translation_table" or trace["status"] == "predicted":
        step["evidence"] = trace["evidence"]
    if trace["status"] != "translated" and trace["reason"]:
        step["reason"] = trace["reason"]
    return step


def packet_trace_output(result, source_lookup, input_acl, output_acl=None):
    steps = [step for step in (source_lookup, input_acl) if step is not None]
    pbr, routing = result["pbr"], result["routing"]
    nat_steps = (("dnat", "destination"), ("snat", "source"))
    for name, field in nat_steps:
        trace = result[name]
        if trace["status"] != "not_checked" and trace["lookup_order"] != "after_routing":
            steps.append(nat_output(name, field, trace))
    if pbr["status"] != "not_checked":
        step = {"step": "pbr", "status": pbr["status"]}
        for key in ("route_map", "sequence", "matched_acl", "next_hop", "reason"):
            if pbr[key] is not None:
                step[key] = pbr[key]
        if pbr["set_action"] not in (None, "next_hop"):
            step["set_action"] = pbr["set_action"]
        steps.append(step)
    if routing["status"] != "not_checked":
        step = {
            "step": "routing", "status": routing["status"], "method": routing["method"],
            "vrf": routing["vrf"], "lookup_ip": routing["lookup_ip"], "matched_prefix": routing["prefix"],
        }
        if "lookup_source" in routing:
            step["lookup_source"] = routing["lookup_source"]
        if routing["next_hop"] is not None:
            step["next_hop"] = routing["next_hop"]
        step["output_intf"] = result["output_intf"]
        if result["output_intf"] is None and routing["candidate_interfaces"]:
            step["candidate_interfaces"] = routing["candidate_interfaces"]
        if routing["reason"]:
            step["reason"] = routing["reason"]
        steps.append(step)
    for name, field in nat_steps:
        trace = result[name]
        if trace["status"] != "not_checked" and trace["lookup_order"] == "after_routing":
            steps.append(nat_output(name, field, trace))
    if output_acl is not None:
        steps.append(output_acl)
    steps.append({
        "step": "result", "output_intf": result["output_intf"],
        "output_intf_provisional": result["output_intf_provisional"],
        "decision": packet_decision(result, input_acl, output_acl),
    })
    return steps


def trace_packet(show, packet, src_intf):
    show = cache(show)

    @cache
    def matcher_for(packet, unknown_source, unknown_destination, generic_source_port):
        return ACLMatcher(
            packet, show, unknown_source=unknown_source, unknown_destination=unknown_destination,
            generic_source_port=generic_source_port,
        )

    @cache
    def evaluate_acl(name, target=packet, destination_selector=False, *, direction="inbound", nat_selector=False,
                     source_nat_rule=None, unknown_source=False, unknown_destination=False, generic_source_port=False):
        if not ACL_NAME.fullmatch(name):
            raise Undetermined("The router reported an unsupported IPv4 ACL name.")
        output = show(f"show ip access-lists {name}", "acl_rules")
        if source_nat_rule and not output.strip() and source_nat_acl_has_no_entries(show, name, source_nat_rule):
            return "deny", None, None, "The running configuration has no entries for this NAT selector ACL."
        if destination_selector:
            first_line = next((line.strip() for line in output.splitlines() if line.strip()), "")
            header = ACL_HEADER.fullmatch(first_line)
            if header and header[1].lower() == "standard":
                target = replace(target, source=target.destination)
        return matcher_for(target, unknown_source, unknown_destination, generic_source_port).evaluate(
            output, name, direction=direction, nat_selector=nat_selector,
        )

    result = {
        "src_intf": src_intf,
        "pbr": {
            "status": "not_checked", "route_map": None, "sequence": None,
            "matched_acl": None, "set_action": None, "next_hop": None, "reason": None,
        },
        "routing": {
            "status": "not_checked", "method": None, "vrf": None, "lookup_ip": None, "prefix": None,
            "next_hop": None, "candidate_interfaces": [], "reason": None,
        },
        "dnat": {
            "status": "not_checked", "direction": None, "lookup_order": None, "rule": None, "rule_type": None,
            "original_destination": {"ip": str(packet.destination), "port": packet.destination_port},
            "translated_destination": None, "evidence": None, "reason": None,
        },
        "snat": {
            "status": "not_checked", "lookup_order": None, "rule": None, "rule_type": None,
            "original_source": {"ip": str(packet.source), "port": packet.source_port},
            "translated_source": None, "evidence": None, "reason": None,
        },
        "output_intf": None,
        "output_intf_provisional": None,
    }
    source_lookup = None
    if src_intf is None:
        source_lookup = infer_interface(show, packet.source)
        result["src_intf"] = source_lookup["src_intf"]
        if result["src_intf"] is None:
            return packet_trace_output(result, source_lookup, None)

    input_acl = {"step": "input_acl", "status": "undetermined", "acl": None, "sequence": None, "rule": None}
    try:
        result["src_intf"], input_acl["acl"], interface_output = read_interface_acl(show, result["src_intf"], "inbound")
        if input_acl["acl"] is None:
            input_acl.update(status="no_acl", reason="No IPv4 ACL is applied inbound on this interface.")
        else:
            generic_source_port = packet.protocol in PORT_PROTOCOLS and packet.source_port is None
            decision, rule, sequence, reason = evaluate_acl(input_acl["acl"], generic_source_port=generic_source_port)
            if generic_source_port:
                input_acl["source_port_assumed_generic"] = True
            input_acl.update(status=decision, rule=rule, sequence=sequence)
            if decision in {"deny", "undetermined"}:
                input_acl["reason"] = reason
    except Undetermined as error:
        input_acl["reason"] = str(error)
    output_acl = None
    if input_acl["status"] in {"permit", "no_acl"}:
        forwarded = trace_nat_and_forwarding(show, packet, interface_output, evaluate_acl, result)
        output_acl = trace_output_acl(show, forwarded, evaluate_acl, result)
    return packet_trace_output(result, source_lookup, input_acl, output_acl)


class SessionError(RuntimeError):
    """A user-facing session failure with no raw SSH exception details."""


def exception_chain(error):
    """Follow wrapped transport exceptions without displaying their contents."""
    seen = set()
    while error is not None and id(error) not in seen:
        seen.add(id(error))
        yield error
        error = error.__cause__ or error.__context__


def trace_guidance(step, packet):
    """Suggest checks for an inconclusive step without changing the decision."""
    name = step["step"]
    if name == "src_intf_lookup":
        return "Use --src-intf with the actual ingress interface, for example --src-intf Gi0/0."
    if name in {"input_acl", "output_acl"}:
        if step.get("rule") and packet.protocol in PORT_PROTOCOLS:
            if packet.destination_port is None:
                return "Supply the destination port with --dport and retry the lookup."
            if packet.source_port is None:
                return "Supply --src-port if known and check the matching conditions in the ACL."
        if name == "output_acl" and not step.get("packet"):
            return "Resolve the earlier routing or NAT uncertainty before checking the outbound ACL."
        return "Check the interface state, the assigned IPv4 ACL and any referenced object groups."
    if name == "routing":
        return "Check the route and each next hop in the indicated routing table, including equal-cost paths."
    if name == "pbr":
        return "Check the ingress route map, its match conditions and the reachability of its next hops."
    if name in {"dnat", "snat"}:
        return "Compare the NAT rules and active translations for this flow, including ports, interface roles and VRF."


def query_router(connection, packet, src_intf, host):
    """Run the trace through a restricted command interface."""
    def show(command, stage):
        if not READ_ONLY_COMMAND.fullmatch(command):
            raise Undetermined("The requested CLI command is outside the read-only packet trace.")
        try:
            output = connection.send_command(command, read_timeout=90, cmd_verify=True)
        except Exception as error:
            if any(isinstance(e, TimeoutError) or type(e).__name__ == "ReadTimeout"
                   for e in exception_chain(error)):
                raise Undetermined(f"Timed out waiting for '{command}'. Check router load and SSH connectivity.") from None
            raise Undetermined(f"SSH read failed for '{command}'. Check the session and retry.") from None
        if not isinstance(output, str):
            raise Undetermined(f"The router did not return CLI text for '{command}'. Check the SSH session.")
        if CLI_PERMISSION_PATTERN.search(output):
            raise Undetermined(f"The read-only account was denied access to '{command}'. Check command authorization.")
        if command.startswith("show ip route ") and missing_route(output):
            return output
        if command.startswith("show ip cef ") and CEF_NO_ROUTE.fullmatch(output.strip()):
            return output
        if "--More--" in output:
            raise Undetermined(f"Output for '{command}' is incomplete. Check that the session can disable paging.")
        if re.search(r"(?m)^\s*%", output):
            raise Undetermined(f"The router reported an error for '{command}'. Check CLI support and permissions.")
        return output

    trace = trace_packet(show, packet, src_intf)
    for step in trace:
        if step.get("status") == "undetermined":
            hint = trace_guidance(step, packet)
            reason = step.get("reason") or ""
            if hint and "--src-intf" not in reason and "'show " not in reason:
                step["next_step"] = hint
    trace[-1]["router"] = host
    return trace


def connect_router(host, username, port, ssh_agent):
    """Authenticate against a known SSH host without accepting new host keys."""
    try:
        from netmiko import ConnectHandler, NetmikoAuthenticationException, NetmikoTimeoutException
        from netmiko.exceptions import ReadTimeout
        from paramiko import AuthenticationException, BadHostKeyException, SSHException
        from paramiko.ssh_exception import NoValidConnectionsError
    except ImportError:
        raise SessionError('Could not load Netmiko or Paramiko. Check the active Python environment and run python -m pip install "netmiko>=4.5,<5"') from None

    password = None
    if not ssh_agent:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", GetPassWarning)
                password = getpass("SSH password: ")
        except (GetPassWarning, EOFError, OSError):
            raise SessionError("Cannot read a hidden password here. Run in an interactive terminal or use --ssh-agent with a loaded key.") from None
        if not password:
            raise SessionError("The SSH password was empty. Enter a password at the prompt or use --ssh-agent.")

    try:
        return ConnectHandler(
            device_type="cisco_ios",
            host=host,
            username=username,
            port=port,
            password=password,
            allow_agent=ssh_agent,
            use_keys=False,
            ssh_strict=True,
            system_host_keys=True,
            conn_timeout=15,
            auth_timeout=20,
            banner_timeout=20,
        )
    except Exception as error:
        # Netmiko may report host key and network failures as the same timeout type.
        causes = list(exception_chain(error))
        for cause in list(causes):
            if isinstance(cause, NoValidConnectionsError):
                causes.extend(cause.errors.values())

        def has(*types):
            return any(isinstance(cause, types) for cause in causes)

        target = f"{host} (SSH port {port})"
        if has(BadHostKeyException):
            message = (
                "SSH host key mismatch. The router presented a different key from the saved one. "
                "Stop and verify the fingerprint with the administrator before updating ~/.ssh/known_hosts."
            )
        elif any(isinstance(e, SSHException) and "not found in known_hosts" in str(e) for e in causes):
            message = (
                "Unknown SSH host key. No trusted key was loaded for this host and port. "
                "Verify the fingerprint independently before saving it in ~/.ssh/known_hosts. "
                f"To inspect the key, run ssh -p {port} -l USERNAME {host} with your SSH username."
            )
        elif has(socket.gaierror):
            message = "Cannot resolve the router name. Check --host and DNS, or use its management IP."
        elif has(ConnectionRefusedError):
            message = "SSH connection refused. Check --ssh-port and whether the router accepts SSH connections."
        elif has(NetmikoAuthenticationException, AuthenticationException) or any(
            isinstance(e, SSHException) and "No authentication methods available" in str(e) for e in causes
        ):
            advice = ("Check --username and run ssh-add -l to confirm the intended key is loaded."
                      if ssh_agent else "Check --username, the password and whether password login is allowed.")
            message = "SSH authentication failed. " + advice
        elif has(ReadTimeout):
            message = "The router prompt did not appear in time. Check the login banner and terminal settings."
        elif has(SSHException):
            message = "SSH negotiation failed. Check the SSH service and compatible host key and encryption algorithms."
        elif has(TimeoutError):
            message = "SSH connection timed out. Check reachability, firewall rules and --ssh-port."
        elif has(NetmikoTimeoutException, OSError):
            message = "Cannot open the SSH connection. Check the management address, network route and --ssh-port."
        else:
            message = "Cannot start the IOS session. Check SSH access and the installed Netmiko version."
        raise SessionError(f"{target}: {message}") from None


def router_host(value):
    host = value.strip()
    if "%" in host and not re.fullmatch(r"[a-fA-F0-9:.]+%[a-zA-Z0-9_.-]+", host):
        raise ValueError("Invalid IPv6 scope.")
    if ":" in host:
        return str(IPv6Address(host))
    if re.fullmatch(r"[0-9.]+", host):
        return str(IPv4Address(host))
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", host):
        raise ValueError("Expected a router hostname or IP address.")
    return host


class TraceParser(argparse.ArgumentParser):
    def error(self, message):
        # Unknown arguments can include a password pasted on the command line.
        if message.startswith("unrecognized arguments:"):
            message = "Unexpected arguments. Use named options only. Enter passwords at the hidden prompt."
        elif ": invalid int value:" in message:
            message = message.split(": invalid int value:", 1)[0] + " requires a whole number."
        safe = "".join(c if c.isprintable() else " " for c in message)
        self.exit(2, f"Input error: {safe}\nRun {self.prog} --help for options and an example.\n")


def parse_args(argv):
    parser = TraceParser(
        description="Model an IPv4 packet path on one Cisco IOS router and print a step-by-step report.",
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Example:
  %(prog)s --host router.example.net -u reader --src-ip 192.0.2.10 --dst-ip 198.51.100.20 --protocol tcp --dport 443 --src-intf Gi0/0

Use a read-only account authorized for the required show commands, including
filtered running configuration. Verify the router's SSH host key and add it
to ~/.ssh/known_hosts before connecting. No enable password is requested.
The trace evaluates one router only. No test packets are sent.
Use --json for automation. Redirected output is always free of color codes.

Exit codes: 0 completed (including deny or no route), 1 session error,
2 invalid arguments, 3 undetermined decision, 130 interrupted.""",
    )
    parser.add_argument("--json", action="store_true", help="Print the full ordered trace as JSON")
    parser.add_argument("--no-color", action="store_true", help="Disable terminal colors")
    ssh = parser.add_argument_group("SSH connection")
    ssh.add_argument("--host", required=True, help="Router hostname or management IP")
    ssh.add_argument("-u", "--username", required=True, help="SSH username")
    ssh.add_argument("--ssh-port", type=int, default=22, help="SSH port (default: 22)")
    ssh.add_argument("--ssh-agent", action="store_true", help="Use an SSH agent instead of a password prompt")
    flow = parser.add_argument_group("IPv4 packet")
    flow.add_argument("--src-ip", required=True, help="Source IPv4 address")
    flow.add_argument("--dst-ip", required=True, help="Destination IPv4 address")
    flow.add_argument("--protocol", required=True, help="IP protocol name (e.g. tcp, udp, icmp) or number 0-255")
    flow.add_argument("--src-port", type=int, help="TCP/UDP/SCTP source port (assumed generic if omitted)")
    flow.add_argument("--dport", "--dst-port", type=int, help="TCP/UDP/SCTP destination port")
    flow.add_argument("--src-intf", help="Ingress interface, e.g. Gi0/0 (default: infer from global source CEF)")
    args = parser.parse_args(argv)
    try:
        args.host = router_host(args.host)
    except ValueError:
        parser.error("--host requires a hostname or management IP. Omit the URL scheme and use --ssh-port for the port.")
    for option, address in (("--src-ip", args.src_ip), ("--dst-ip", args.dst_ip)):
        try:
            IPv4Address(address.strip())
        except ValueError as error:
            parser.error(f"{option} requires one IPv4 address, for example 192.0.2.10. {error}")
    if not 1 <= args.ssh_port <= 65535:
        parser.error("--ssh-port must be between 1 and 65535")
    if not args.username.strip() or not args.username.isprintable():
        parser.error("--username requires a nonempty SSH username without control characters.")
    if args.src_intf is not None:
        args.src_intf = args.src_intf.strip() or None
        if args.src_intf and not INTERFACE.fullmatch(args.src_intf):
            parser.error("--src-intf must be a single Cisco IPv4 interface name, such as Gi0/0/0.")
    try:
        packet = packet_input(args.src_ip, args.dst_ip, args.protocol, args.dport, args.src_port)
    except ValueError as error:
        message = str(error)
        if message.startswith("Unknown IP protocol") or len(args.protocol) > 4000:
            parser.error("Unknown IP protocol. Use --protocol with a name such as tcp, udp or icmp, or a number from 0 to 255.")
        parser.error(message.replace("src_port", "--src-port").replace("dport", "--dport"))
    return args, packet


STEP_TITLES = {
    "src_intf_lookup": "Ingress lookup (CEF)",
    "input_acl": "Inbound ACL",
    "dnat": "Destination NAT",
    "snat": "Source NAT",
    "pbr": "Policy-based routing",
    "routing": "Routing",
    "output_acl": "Outbound ACL",
}


def terminal_color():
    if not sys.stdout.isatty() or os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return False
    if os.name == "nt":
        import ctypes
        import msvcrt

        mode = ctypes.c_uint()
        handle = ctypes.c_void_p(msvcrt.get_osfhandle(sys.stdout.fileno()))
        # Only emit ANSI sequences when virtual terminal processing is enabled.
        return bool(ctypes.windll.kernel32.GetConsoleMode(handle, ctypes.byref(mode)) and mode.value & 4)
    return True


def status_label(status, color):
    label = status.replace("_", " ").upper()
    if not color:
        return label
    if status in {"deny", "discard", "no_route"}:
        code = 31
    elif status in {"undetermined", "predicted", "fallback", "route_map_deny"}:
        code = 33
    elif status in {"permit", "resolved", "applied", "translated"}:
        code = 32
    else:
        code = 36
    return f"\033[1;{code}m{label}\033[0m"


def endpoint(ip, port):
    address = str(ip) if ip is not None else "unknown"
    return f"{address}:{port}" if port is not None else address


def step_details(step, provisional):
    """Select the fields that explain a decision without repeating the packet header."""
    name = step["step"]
    if name in {"dnat", "snat"}:
        field = "destination" if name == "dnat" else "source"
        if f"translated_{field}_ip" in step:
            for label, kind in (("Original", "original"), ("Translated", "translated")):
                prefix = f"{kind}_{field}"
                port = step.get(f"{prefix}_port")
                address = endpoint(step[f"{prefix}_ip"], port)
                if f"{prefix}_port" in step and port is None:
                    address += " (port unknown)"
                yield label, address
        for candidate in step.get("candidates", []):
            yield "Candidate", f"{candidate['selector_status']} - {candidate['rule']}"
    for key, label in (
        ("src_intf", "Ingress"), ("acl", "ACL"), ("route_map", "Route map"),
        ("sequence", "Sequence"), ("matched_acl", "Matched ACL"), ("rule", "Rule"),
        ("pool", "Pool"), ("interface", "Interface"), ("direction", "Direction"),
        ("candidate_source_ip", "Candidate IP"), ("evidence", "Evidence"),
        ("set_action", "Action"), ("method", "Method"), ("vrf", "VRF"),
        ("lookup_source", "Lookup source"), ("lookup_ip", "Lookup IP"),
        ("matched_prefix", "Prefix"), ("next_hop", "Next hop"),
    ):
        if step.get(key) is not None:
            yield label, step[key]
    if step.get("candidate_interfaces"):
        yield "Possible exits", ", ".join(step["candidate_interfaces"])
    if name == "routing" and step.get("output_intf"):
        yield "Egress", step["output_intf"] + (" (provisional)" if provisional else "")
    if step.get("source_port_assumed_generic"):
        yield "Source port", "Assumed generic"
    if step.get("packet") and step["status"] != "no_acl":
        pkt = step["packet"]
        src = endpoint(pkt["src_ip"], pkt.get("src_port"))
        dst = endpoint(pkt["dst_ip"], pkt.get("dport"))
        yield "Packet", f"{pkt['protocol'].upper()} {src} -> {dst}"
    if step.get("reason") and step["status"] not in {"not_configured", "no_acl"}:
        yield "Reason", step["reason"]
    if step.get("next_step"):
        yield "Next step", step["next_step"]


def format_trace(trace, packet, src_intf, *, color=False, width=76):
    result = trace[-1]
    width = max(50, min(width, 80))
    divider = "=" * width
    lines = ["Cisco IPv4 Packet Path Analysis", divider]

    def detail(label, value, indent=""):
        # Device output may contain control characters, including terminal escapes.
        safe = "".join(c if c.isprintable() else ascii(c)[1:-1] for c in str(value))
        prefix = f"{indent}{label:<14} : "
        lines.append(textwrap.fill(safe, width, initial_indent=prefix,
                                   subsequent_indent=" " * len(prefix), break_on_hyphens=False))

    protocol = next((k for k, v in PROTOCOLS.items() if v == packet.protocol), str(packet.protocol))
    detail("Router", result["router"])
    detail("Source", endpoint(packet.source, packet.source_port))
    detail("Destination", endpoint(packet.destination, packet.destination_port))
    detail("Protocol", protocol.upper())
    if src_intf:
        detail("Ingress", src_intf)
    lines.append(divider)
    for number, step in enumerate(trace[:-1], 1):
        title = f"[{number}] {STEP_TITLES[step['step']]}"
        label = status_label(step["status"], color)
        lines.extend(["", f"{title:<{width - 16}}{label}"])
        for key, value in step_details(step, result["output_intf_provisional"]):
            detail(key, value, "    ")
    lines.extend(["", divider, f"FINAL DECISION : {status_label(result['decision'], color)}", divider])
    return "\n".join(lines)


def main(argv=None):
    args, packet = parse_args(argv)
    try:
        connection = connect_router(args.host, args.username, args.ssh_port, args.ssh_agent)
        try:
            trace = query_router(connection, packet, args.src_intf, args.host)
        finally:
            try:
                connection.disconnect()
            except Exception:
                print("Warning: SSH cleanup failed. Check for an open session on the router.", file=sys.stderr)
    except (SessionError, Undetermined) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    except Exception:
        print("Error: Could not interpret the router response. Check IOS output and command permissions.", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(trace, indent=2))
    else:
        color = not args.no_color and terminal_color()
        width = shutil.get_terminal_size().columns if sys.stdout.isatty() else 76
        print(format_trace(trace, packet, args.src_intf, color=color, width=width))
    return 3 if trace[-1]["decision"] == "undetermined" else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nInterrupted. The trace did not finish.", file=sys.stderr)
        sys.exit(130)
