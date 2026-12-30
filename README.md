# Cisco IOS and IOS XE Automation with Python

This repository contains Python scripts for automating configuration and troubleshooting tasks on Cisco IOS and IOS XE devices.

---

## Cisco IPv4 Packet Flow and Path Analysis

[check_cisco_packet_path.py](check_cisco_packet_path.py) shows how a single router would handle an IPv4 packet. It identifies the matching access control list (ACL) rule, any address or port translations, and the next hop and outgoing interface when the router provides enough information.

The script connects over SSH and uses read-only `show` commands. It sends no test traffic and makes no configuration changes. A `permit` decision applies to the modeled path on this router only. It does not confirm end-to-end connectivity or the return path.

### Use Cases

- Check whether a Cisco router would [permit HTTPS traffic](#1-https-permitted) or block it.
- Identify [which ACL rule denies SSH traffic](#2-ssh-denied-by-the-inbound-acl) and its sequence number.
- Troubleshoot [static NAT port forwarding](#3-static-port-forwarding) by comparing the original and translated IP addresses and ports.
- Find the next hop and outgoing interface, or check why [no route matches the destination](#4-no-route-to-the-destination).
- Check whether a policy-based routing (PBR) route map selects the next hop.
- Simulate packet forwarding without sending test traffic.

### Order of operations

For classic inside/outside NAT, the script follows the order of operations described in Cisco’s [Understand the NAT Order of Operation](https://www.cisco.com/c/en/us/support/docs/ip/network-address-translation-nat/6209-5.html) (document 6209) for the stages it models.

| Direction | Processing order |
| --- | --- |
| Inside to outside | Inbound ACL → Policy-based routing (PBR) → Routing → NAT → Outbound ACL |
| Outside to inside | Inbound ACL → NAT → PBR → Routing → Outbound ACL |

For example, when a public address is translated to an internal server address, the inbound ACL checks the public address. The route lookup then uses the internal address. [Example 3](#3-static-port-forwarding) shows both addresses in the trace.

Cisco’s example is based on IOS 12.2(27). The script models a subset of packet processing. It does not evaluate features such as IPsec or stateful inspection. Platform behavior and CLI output can vary by software release.

### Requirements

- Python 3.10 or later and Netmiko 4.5 or later in the 4.x series.
- SSH access to the router with a read-only account authorized to view routes, Cisco Express Forwarding (CEF) entries, interface details, ACLs, route maps, object groups, NAT translations, and filtered running configuration. The script does not request an enable password.
- A verified SSH host key in `~/.ssh/known_hosts`. Before the first run, verify the router’s fingerprint with a trusted source and save the key using the same hostname or IP address and SSH port you will pass to the script.

From the directory containing the script, install Netmiko and display the available options.

```shell
python -m pip install "netmiko>=4.5,<5"
python check_cisco_packet_path.py --help
```

### Inputs and options

The router’s management address goes in `--host`. Use `--src-ip` and `--dst-ip` for the packet addresses as they appear **on arrival**, before any translation on this router.

| Required input | Description |
| --- | --- |
| `--host` | Router hostname or management IP address. |
| `-u`, `--username` | SSH username. The script prompts for a password unless you use `--ssh-agent`. |
| `--src-ip` | Source IPv4 address. |
| `--dst-ip` | Destination IPv4 address. |
| `--protocol` | IP protocol number from 0 to 255 or a name listed below. |

Supported protocol names are `icmp`, `igmp`, `ipinip`, `tcp`, `udp`, `gre`, `esp`, `ahp`, `eigrp`, `ospf`, `pim`, and `sctp`.

| Option | Description |
| --- | --- |
| `--src-intf` | Ingress interface, such as `Gi0/0`. If omitted, the script uses a global CEF lookup for the source address to infer it. Specify the actual interface for asymmetric routing or a VRF. |
| `--src-port` | TCP, UDP, or SCTP source port from 0 to 65535. If omitted, the script treats the source port as generic and can skip source-port conditions in interface ACLs. |
| `--dport`, `--dst-port` | TCP, UDP, or SCTP destination port from 0 to 65535. Omitting it can make a port-specific rule impossible to evaluate. |
| `--ssh-port` | SSH port from 1 to 65535. Defaults to `22`. |
| `--ssh-agent` | Authenticate using a key loaded in your SSH agent instead of entering a password. |
| `--json` | Print the complete ordered trace as a JSON array. |
| `--no-color` | Disable terminal colors. Redirected output also omits colors. |
| `-h`, `--help` | Display usage and exit without connecting. |

### Output

The default terminal report shows the packet, each evaluated step, and the final decision. A denied inbound packet stops at the matching rule. An interface marked `provisional` is the predicted egress. A NAT result marked `predicted` is an estimate based on configuration.

With `--json`, the last object has `"step": "result"`. Read its `decision` field to determine the outcome. **Exit code 0 means the trace completed**, including when the router would deny or discard the packet.

| Decision | Meaning |
| --- | --- |
| `permit` | The modeled checks allow forwarding. |
| `deny` | An inbound or outbound ACL blocks the packet. |
| `no_route` | The lookup found no route or forwarding entry for the destination. |
| `discard` | The route points to a discard interface such as `Null0`. |
| `local` | The destination belongs to the router itself. |
| `undetermined` | The available packet details or router output cannot establish a decision. Check the reason in the trace. |

Other exit codes are `1` for a session error, `2` for invalid arguments, `3` for an undetermined decision, and `130` for interruption.

Both formats can reveal router names, IP addresses, ACL rules, and NAT mappings. Redact sensitive details before sharing a trace.

### Examples

These examples use simulated router responses and an SSH agent. Replace the sample values with your own. For password authentication, remove `--ssh-agent`. The expected results depend on the rules and routes described in each example.

#### 1. HTTPS permitted

The inbound ACL allows TCP port 443. The router has a route to `198.51.100.0/24` and no outbound ACL.

```shell
python check_cisco_packet_path.py --host router.example.net -u reader --ssh-agent \
  --src-ip 192.0.2.10 --dst-ip 198.51.100.20 \
  --protocol tcp --src-port 50123 --dport 443 --src-intf Gi0/0
```

**Expected result** — The packet matches sequence 10 of `EDGE-IN`. The router selects next hop `203.0.113.1` through `GigabitEthernet0/1`.

<details>
<summary>View the complete terminal report</summary>

```text
Cisco IPv4 Packet Path Analysis
============================================================================
Router         : router.example.net
Source         : 192.0.2.10:50123
Destination    : 198.51.100.20:443
Protocol       : TCP
Ingress        : Gi0/0
============================================================================

[1] Inbound ACL                                             PERMIT
    ACL            : EDGE-IN
    Sequence       : 10
    Rule           : 10 permit tcp any any eq 443

[2] Destination NAT                                         NOT CONFIGURED

[3] Source NAT                                              NOT CONFIGURED

[4] Policy-based routing                                    NOT CONFIGURED

[5] Routing                                                 RESOLVED
    Method         : destination
    VRF            : global
    Lookup IP      : 198.51.100.20
    Prefix         : 198.51.100.0/24
    Next hop       : 203.0.113.1
    Egress         : GigabitEthernet0/1 (provisional)

[6] Outbound ACL                                            NO ACL

============================================================================
FINAL DECISION : PERMIT
============================================================================
```

</details>

#### 2. SSH denied by the inbound ACL

The packet targets TCP port 22. This example uses `--json` to show the matching rule and the final decision.

```shell
python check_cisco_packet_path.py --host router.example.net -u reader --ssh-agent \
  --src-ip 192.0.2.10 --dst-ip 198.51.100.20 \
  --protocol tcp --src-port 50124 --dport 22 --src-intf Gi0/0 --json
```

**Expected result** — Sequence 10 denies SSH, so the trace ends before routing. The process exits with code `0`.

```json
[
  {
    "step": "input_acl",
    "status": "deny",
    "acl": "EDGE-IN",
    "sequence": 10,
    "rule": "10 deny tcp any any eq 22",
    "reason": "First matching inbound ACL rule."
  },
  {
    "step": "result",
    "output_intf": null,
    "output_intf_provisional": null,
    "decision": "deny",
    "router": "router.example.net"
  }
]
```

#### 3. Static port forwarding

The packet arrives on an outside interface. A static NAT rule maps `203.0.113.80:8443` to `198.51.100.20:443`.

```shell
python check_cisco_packet_path.py --host router.example.net -u reader --ssh-agent \
  --src-ip 192.0.2.10 --dst-ip 203.0.113.80 \
  --protocol tcp --src-port 50125 --dport 8443 --src-intf Gi0/0
```

**Expected result** — The inbound ACL matches port 8443. The route lookup uses `198.51.100.20` after translation, and the final decision is `PERMIT`.

```text
Cisco IPv4 Packet Path Analysis
============================================================================
Router         : router.example.net
Source         : 192.0.2.10:50125
Destination    : 203.0.113.80:8443
Protocol       : TCP
Ingress        : Gi0/0
============================================================================

[1] Inbound ACL                                             PERMIT
    ACL            : EDGE-IN
    Sequence       : 10
    Rule           : 10 permit tcp any host 203.0.113.80 eq 8443

[2] Destination NAT                                         TRANSLATED
    Original       : 203.0.113.80:8443
    Translated     : 198.51.100.20:443
    Rule           : ip nat inside source static tcp 198.51.100.20 443
                     203.0.113.80 8443 extendable

[3] Source NAT                                              NO MATCH
    Reason         : No source NAT rule matches the packet in this
                     direction.

[4] Policy-based routing                                    NOT CONFIGURED

[5] Routing                                                 RESOLVED
    Method         : destination
    VRF            : global
    Lookup IP      : 198.51.100.20
    Prefix         : 198.51.100.0/24
    Next hop       : 203.0.113.1
    Egress         : GigabitEthernet0/1 (provisional)

[6] Outbound ACL                                            NO ACL

============================================================================
FINAL DECISION : PERMIT
============================================================================
```

#### 4. No route to the destination

The inbound ACL permits ICMP, but neither the global routing table nor CEF has a matching entry.

```shell
python check_cisco_packet_path.py --host router.example.net -u reader --ssh-agent \
  --src-ip 192.0.2.10 --dst-ip 203.0.113.90 \
  --protocol icmp --src-intf Gi0/0
```

**Expected result** — The decision is `NO ROUTE`. The script reports no outgoing interface and exits with code `0`.

#### 5. Missing destination port

The first ACL rule permits UDP traffic to port 53. The command omits the destination port.

```shell
python check_cisco_packet_path.py --host router.example.net -u reader --ssh-agent \
  --src-ip 192.0.2.10 --dst-ip 198.51.100.53 \
  --protocol udp --src-port 50126 --src-intf Gi0/0
```

**Expected result** — The script cannot determine whether the rule matches. It reports `UNDETERMINED` and exits with code `3`. If the packet is a DNS query to port 53, add `--dport 53` and run the trace again.
