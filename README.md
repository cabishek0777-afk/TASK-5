# Task 5 — Capture and Analyze Network Traffic Using Wireshark

**Cyber Security Internship — Elevate Labs**

## Objective
Capture live network packets and identify basic protocols and traffic types using Wireshark / tshark (Wireshark's command-line engine).

## Tools Used
- **tcpdump** — to perform the live packet capture
- **tshark** (Wireshark CLI, v4.2.2) — to filter and analyze the capture
- Traffic generated using `curl` (HTTPS requests) and `getent`/system DNS resolution (DNS queries) against `github.com`, `api.github.com`, `pypi.org`, and `registry.npmjs.org`

## What Was Done
1. Installed `tcpdump` and `tshark`.
2. Started a live capture on the active network interface (`eth0`).
3. Generated real traffic while capturing:
   - DNS lookups for 4 different domains
   - HTTPS (TLS) requests to those domains via `curl`
4. Stopped the capture after ~45 seconds.
5. Analyzed the `.pcap` in tshark: protocol hierarchy, DNS queries/responses, TLS handshakes (SNI), TCP three-way handshakes, and IPv6/ICMPv6 traffic.
6. Exported the result as `capture.pcap` (included in this repo).

## Capture Summary

| Metric | Value |
|---|---|
| Total packets captured | 217 |
| Total bytes | 629,971 |
| Capture duration | ~39.4 seconds |
| Interface | eth0 |

## Protocols Identified

| Protocol | Frames | Description |
|---|---|---|
| **TCP** | 199 | Transport-layer protocol carrying HTTPS/TLS sessions |
| **TLS** | 84 (+3 reassembled) | Encrypted HTTPS traffic to GitHub, PyPI, npm registry |
| **DNS** | 16 | Domain name lookups (UDP-based) over port 53 to `8.8.8.8` |
| **UDP** | 16 | Transport carrying all DNS traffic |
| **ICMPv6** | 2 | IPv6 Neighbor Discovery / Router Solicitation (type 133) |
| **Ethernet / IP / IPv6** | 217 / 215 / 2 | Link and network layer framing for all packets above |

This satisfies the "identify at least 3 different protocols" requirement — **DNS, TCP, and TLS (HTTPS)** were all clearly observed, plus ICMPv6 as a bonus.

### 1. DNS Traffic (16 packets)
Four domains were resolved via the system resolver `8.8.8.8`:

| Query | Resolved IP(s) |
|---|---|
| `github.com` | 140.82.113.3, 140.82.114.4 |
| `pypi.org` | 151.101.64.223, 151.101.0.223, 151.101.128.223, 151.101.192.223 |
| `api.github.com` | 140.82.113.5 |
| `registry.npmjs.org` | 104.16.10.34 (+ 11 other Cloudflare edge IPs) |

Each lookup shows the classic DNS query/response pair — a UDP packet to port 53 asking for an `A` record, followed by a response containing the resolved IPv4 address(es). Some domains (e.g. `github.com`) were queried twice, which is normal caching/refresh behavior.

### 2. TCP Traffic (199 packets)
Every HTTPS connection began with a standard **TCP three-way handshake** (SYN → SYN-ACK → ACK) on port 443, and ended with a FIN. Example (GitHub connection):

```
#31  192.0.2.2       -> 140.82.114.4   [SYN]
#32  140.82.114.4    -> 192.0.2.2      [SYN, ACK]
#112 140.82.114.4    -> 192.0.2.2      [FIN, ACK]
```

This pattern repeated identically for all four remote hosts contacted (GitHub, GitHub API, PyPI/Fastly, npm/Cloudflare), confirming reliable, connection-oriented TCP behavior.

### 3. TLS / HTTPS Traffic (84 packets)
Once each TCP connection was established, a **TLS handshake** followed. The Client Hello's SNI (Server Name Indication) field confirms exactly which server each encrypted session was for — even though the payload itself was encrypted:

| Frame | Server IP | SNI (hostname) |
|---|---|---|
| 34 | 140.82.114.4 | github.com |
| 123 | 151.101.64.223 | pypi.org |
| 153 | 140.82.113.5 | api.github.com |
| 178 | 104.16.10.34 | registry.npmjs.org |

This demonstrates that even with TLS encryption, Wireshark can still reveal *metadata* (server name, IP, port, timing, packet sizes) without decrypting the actual content — a key concept in traffic analysis.

### 4. ICMPv6 (2 packets)
Two IPv6 **Neighbor Discovery / Router Solicitation** messages (type 133) were seen from the link-local address to the all-routers multicast group (`ff02::2`) — standard background IPv6 housekeeping traffic, unrelated to the HTTP(S) activity.

## Top IP Conversations

| Endpoint A | Endpoint B | Total Frames | Total Bytes |
|---|---|---|---|
| 192.0.2.2 | 140.82.114.4 (GitHub) | 83 | 579 kB |
| 192.0.2.2 | 8.8.8.8 (DNS resolver) | 16 | 1,969 bytes |
| 192.0.2.2 | 151.101.64.223 (PyPI/Fastly) | 24 | 30 kB |
| 192.0.2.2 | 140.82.113.5 (GitHub API) | 19 | 6,867 bytes |
| 192.0.2.2 | 104.16.10.34 (npm/Cloudflare) | 18 | 5,981 bytes |

GitHub's main site accounts for the bulk of the data transferred, consistent with loading a full webpage over HTTPS versus the smaller API/package-registry pings.

## Files in This Repository

| File | Description |
|---|---|
| `capture.pcap` | The raw packet capture, importable directly into Wireshark |
| `README.md` | This report |
| `protocol_hierarchy.txt` | tshark's protocol hierarchy statistics (`-z io,phs`) |
| `ip_conversations.txt` | tshark's IP conversation statistics (`-z conv,ip`) |
| `sample_packet_details.txt` | Full verbose decode (`-V`) of the first 5 packets, showing every layer (Ethernet → IP → TCP/UDP → DNS/TLS) |

## Key Takeaways / Findings
- A single web request in practice generates **multiple protocols working together**: DNS resolves the name, TCP establishes a reliable channel, and TLS encrypts the actual data — all visible and distinguishable in Wireshark even without decrypting payloads.
- **Wireshark cannot read the contents of TLS-encrypted traffic** without the session keys, but metadata such as the SNI hostname, IP addresses, ports, and packet timing/sizes remain visible, which is often enough for troubleshooting or basic traffic analysis.
- Filtering by protocol (`dns`, `tcp`, `tls`, `icmpv6`) in Wireshark's display filter bar is the fastest way to isolate a specific type of traffic from a busy capture.

---

## Interview Questions & Answers

**1. What is Wireshark used for?**
Wireshark is a network protocol analyzer that captures and displays the traffic passing through a network interface in real time, letting you inspect individual packets down to their raw bytes. It's used for troubleshooting network problems, analyzing protocol behavior, learning networking concepts, and investigating security incidents.

**2. What is a packet?**
A packet is a small formatted unit of data that is transmitted over a network. It typically contains a header (with source/destination addresses, protocol info, sequence numbers, etc.) and a payload (the actual data being sent). Large messages are broken into many packets and reassembled at the destination.

**3. How to filter packets in Wireshark?**
Wireshark has two filter types: **capture filters** (set before capturing, using tcpdump/BPF syntax, e.g. `port 443`) and **display filters** (applied after capture, in the filter bar, e.g. `dns`, `tcp.port == 443`, `ip.addr == 8.8.8.8`, `tls.handshake.type == 1`). Display filters are more flexible and are what's normally used to narrow down a capture during analysis.

**4. What is the difference between TCP and UDP?**
TCP (Transmission Control Protocol) is connection-oriented: it establishes a session via a three-way handshake, guarantees delivery, and reorders/retransmits packets as needed — used for things like web browsing (HTTPS) and file transfers. UDP (User Datagram Protocol) is connectionless: it sends packets without establishing a session or guaranteeing delivery/order, which makes it faster and lower-overhead — used for DNS, video streaming, and gaming, where speed matters more than perfect reliability.

**5. What is a DNS query packet?**
A DNS query packet is a request sent (usually over UDP port 53) asking a DNS server to resolve a human-readable domain name (like `github.com`) into its numeric IP address. The server replies with a DNS response packet containing the resolved address(es), which the client then uses to establish a connection.

**6. How can packet capture help in troubleshooting?**
Packet captures let you see exactly what's happening on the wire — whether DNS is resolving correctly, whether a TCP handshake completes, whether a server is responding, retransmissions/packet loss, latency between request and response, and unexpected traffic. This turns "the connection isn't working" into concrete evidence of *where* in the process it's failing.

**7. What is a protocol?**
A protocol is an agreed-upon set of rules that defines how devices communicate — the format of messages, the order of operations, and how errors are handled. Examples include TCP (reliable transport), DNS (name resolution), and TLS/HTTP (secure web communication). Protocols let devices from different vendors interoperate seamlessly.

**8. Can Wireshark decrypt encrypted traffic?**
Not by default — TLS-encrypted payloads appear as opaque ciphertext. However, Wireshark *can* decrypt TLS traffic if you provide the necessary secrets, most commonly by pointing it at a session-key log file (via the `SSLKEYLOGFILE` environment variable, which browsers like Chrome/Firefox can generate) or, in older TLS versions, the server's private key. Without these secrets, only metadata (SNI, IPs, ports, packet sizes/timing) is visible — the actual application data stays hidden.
