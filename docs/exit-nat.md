# Userspace Exit NAT (`exit_nat`)

> **Throughput & Scope Warning — Not for 10G / Datacenter Transit**
>
> `exit_nat` is an embedded userspace L3/L4 NAT proxy built on gVisor netstack.
> It is designed for **personal and selective VPN exit traffic** (typically tens
> to a few hundred Mbps per CPU core) where **zero host OS configuration**
> matters most — for example, running an exit node inside a distroless or
> unprivileged container without enabling `net.ipv4.ip_forward`, writing
> `iptables`/`nftables` `MASQUERADE` rules, or configuring `TCPMSS` clamping.
>
> It is **NOT intended for 10G or high-throughput datacenter L3 transit**. For
> multi-Gbps / 10G forwarding, keep `exit_nat.enabled: false` and use kernel
> L3 forwarding (`net.ipv4.ip_forward=1`) with `iptables`/`nftables`
> `MASQUERADE` (or routed subnets without NAT) and kernel `TCPMSS` clamping.

## How it works

When `exit_nat.enabled: true`, inbound overlay packets that pass the Nebula
firewall and are not addressed to this node's own overlay IP, broadcast address,
or multicast are handed to the embedded gVisor netstack instead of the host TUN
device:

1. **TCP** connections are terminated in userspace by gVisor. Nebula dials the
   target from the host network stack *before* completing the TCP handshake, so
   refused or unreachable targets immediately return an honest TCP `RST` to the
   peer instead of hanging an already-accepted socket.
2. **UDP** flows create per-4-tuple sessions proxied through connected host UDP
   sockets, torn down automatically after `udp_idle_timeout`.
3. **ICMPv4 Echo** (`ping`) requests are intercepted (when `icmp_enabled: true`),
   probed via host ICMP sockets (`udp4` unprivileged ping sockets first, falling
   back to raw `ip4:icmp`), and answered with synthesized IPv4 + ICMPv4 Echo
   Replies.

All outbound sockets originate from the exit node's normal host network
namespace, so replies route naturally back through the host without any host
`MASQUERADE` rules or kernel IP forwarding.

## Prerequisites

Two Nebula-level requirements must be configured in addition to `exit_nat.enabled: true`:

1. **Certificate subnet (`unsafe_networks`):** Sign the exit node's certificate
   with `-subnets 0.0.0.0/0` (and/or `-subnets ::/0` or specific exit prefixes)
   so peers are allowed to route external traffic to this node via
   `tun.unsafe_routes`.
2. **Inbound firewall rule (`local_cidr`):** By default, Nebula inbound firewall
   rules only match the node's own overlay network (`default_local_cidr_any: false`).
   Add explicit `firewall.inbound` rule(s) with `local_cidr: 0.0.0.0/0` (and/or
   `::/0`) restricting which peers/groups may use the exit node:

   ```yaml
   firewall:
     inbound:
       - port: any
         proto: any
         group: exit-clients
         local_cidr: 0.0.0.0/0
   ```

3. **Client `tun.unsafe_routes`:** On client nodes, route desired external
   CIDRs (or `0.0.0.0/0`) via the exit node's overlay IP.

## Configuration Reference

```yaml
exit_nat:
  # Startup-only (requires restart when changed). Default: false.
  enabled: true

  # Optional MTU cap for exit traffic. 0 (default) automatically tracks the
  # peer's overlay route MTU (from tun.routes / tun.mtu). When > 0, effective
  # MTU is min(peerRouteMTU, exit_nat.mtu), clamped to >= 576 (IPv4) / >= 1280 (IPv6).
  # Reloadable.
  mtu: 0

  # Linux SO_MARK applied to outbound host TCP/UDP sockets (decimal or 0x hex).
  # Useful with policy-based routing to pin exit traffic to a specific WAN
  # uplink without looping back into Nebula. Warning + no-op on non-Linux.
  # Reloadable.
  mark: 0

  # Optional destination allowlist. Empty (default) means exit_nat owns all
  # non-local destinations permitted by the certificate and firewall. When
  # non-empty, only matching destinations are handled by exit_nat; non-matching
  # unsafe_route destinations fall through to the host TUN device as usual.
  # Reloadable.
  allow_cidrs: []

  # Destination denylist. When omitted, defaults to RFC1918 / link-local /
  # CGNAT / ULA ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16,
  # 169.254.0.0/16, 100.64.0.0/10, fc00::/7, fe80::/10) so LAN hosts behind
  # the exit node are protected by default. Set explicitly to [] to allow
  # RFC1918 LAN targets behind the exit node.
  # Loopback (127.0.0.0/8, ::1/128), unspecified (0.0.0.0/8, ::/128),
  # multicast (224.0.0.0/4, ff00::/8), and this node's own overlay networks
  # are ALWAYS unconditionally denied regardless of deny_cidrs.
  # Reloadable.
  #deny_cidrs: []

  # Concurrency limits and idle/dial timeouts. All reloadable.
  max_tcp_conns: 4096
  max_udp_sessions: 4096
  tcp_dial_timeout: 10s
  tcp_idle_timeout: 5m
  udp_idle_timeout: 2m

  # Proxy ICMPv4 Echo Request/Reply (ping). Reloadable.
  icmp_enabled: true
```

## Security & Ownership Semantics

- **Ownership:** When `allow_cidrs` is empty, `exit_nat` owns every non-local
  destination. When `allow_cidrs` is non-empty, `exit_nat` owns only matching
  destinations and lets other `unsafe_routes` continue to the kernel TUN device.
- **No fall-through on deny:** If `exit_nat` owns a destination and drops it due
  to `deny_cidrs` or an unconditionally denied range (loopback, unspecified,
  multicast, or the node's own overlay networks), the packet is dropped and
  counted in `exit_nat.dropped.denied` — it **never** falls through to the host
  TUN device.
- **Default LAN protection:** Omitting `deny_cidrs` blocks private LAN and
  link-local ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
  `169.254.0.0/16`, `100.64.0.0/10`, `fc00::/7`, `fe80::/10`) by default. Set
  `deny_cidrs: []` explicitly if you want peers to reach private subnets behind
  the exit node.
- **Default-exit advertisement guard (`linkFlagExitNat` / `AdvertisesDefaultExit`):**
  A node running `exit_nat` only advertises the `linkFlagExitNat` capability bit
  in lighthouse link reports (making it discoverable as a general internet exit
  gateway in `exit_client` / `vpn_panel`) when **both** conditions hold:
  1. Its Nebula certificate includes a `/0` default prefix in `UnsafeNetworks`
     (`0.0.0.0/0` or `::/0`).
  2. `exit_nat.allow_cidrs` is either empty (unrestricted) or explicitly
     includes a `/0` prefix (`0.0.0.0/0` or `::/0`).

  LAN-only exit gateways with narrow certificate `-subnets` and/or narrow
  `allow_cidrs` therefore never advertise themselves as default internet exits,
  preventing `exit_client` nodes from accidentally selecting a LAN-only gateway
  as their default route.

### LAN-Only Exit Gateway Example

To expose a private LAN subnet (for example `192.168.15.0/24`) behind an
`exit_nat` node without advertising it as an internet exit gateway:

1. Sign the gateway's certificate with only the target LAN prefix (no `0.0.0.0/0`):

   ```sh
   nebula-cert sign -name "lan-gw" -ip "10.42.0.30/24" -subnets "192.168.15.0/24"
   ```

2. Configure `exit_nat` with explicit `allow_cidrs` and `deny_cidrs: []`, plus a
   matching `firewall.inbound` rule:

   ```yaml
   exit_nat:
     enabled: true
     allow_cidrs:
       - 192.168.15.0/24
     deny_cidrs: []

   firewall:
     inbound:
       - port: any
         proto: any
         group: lan-clients
         local_cidr: 192.168.15.0/24
   ```

3. On client nodes, route that subnet explicitly via `exit_client.split_routes`
   (or `nebula ctl vpn-split-add -cidr 192.168.15.0/24 -via 10.42.0.30`) or
   `tun.unsafe_routes`. Because `AdvertisesDefaultExit` returns `false`, the LAN
   gateway is excluded from automatic default-exit discovery.

## MTU & MSS Behavior

Exit nodes frequently serve peers over heterogeneous overlay MTUs (for example,
a `1400`-MTU exit node serving a mobile peer on a `1180`-MTU route). For every
packet, `exit_nat` resolves `peerMTU` from the overlay device's per-route
`MTUProvider` (`tun.routes` / `tun.mtu`), capped by `exit_nat.mtu` when `> 0`:

- **Bidirectional TCP MSS clamping:** `exit_nat` clamps the TCP MSS option to
  `min(existingMSS, peerMTU - ipHdrLen - 20)` on **both** inbound `SYN` packets
  (so gVisor never sends oversized segments back to the peer) and outbound
  `SYN-ACK` packets (so the peer never sends oversized segments to the exit
  node), recomputing the TCP checksum in both directions.
- **Non-TCP IPv4 fragmentation:** Outbound non-TCP IPv4 packets exceeding
  `peerMTU` with `DF=0` are fragmented cleanly into `<= peerMTU` IPv4 fragments.
  Packets with `DF=1` (or oversized IPv6 packets) are dropped, counted in
  `exit_nat.dropped.mtu`, and (for IPv4) answered internally with ICMPv4
  Type 3 Code 4 (Fragmentation Needed) carrying `nextHopMTU = peerMTU`.

## Supported Protocols & Limits

- **Supported:** TCP (IPv4 & IPv6), UDP (IPv4 & IPv6), ICMPv4 Echo (`ping`).
- **Not supported:** Other L4 protocols (SCTP, GRE, ESP), ICMPv6 Echo, raw
  broadcast/multicast forwarding.
- **ICMP permissions:** Unprivileged `udp4` ping sockets require Linux
  `net.ipv4.ping_group_range` to include the Nebula user's GID (otherwise raw
  `ip4:icmp` requires `CAP_NET_RAW`). If the OS denies both, `exit_nat` logs a
  rate-limited warning and drops ICMP echo requests gracefully without affecting
  TCP or UDP.
- **Resource bounds:** Active TCP connections are capped by `max_tcp_conns`
  (excess SYNs receive `RST` and increment `exit_nat.tcp.rejected`), active UDP
  sessions by `max_udp_sessions` (excess flows drop and increment
  `exit_nat.udp.rejected`), and in-flight ICMP probes at 64 concurrent probes.

## Observability

- **Metrics (`go-metrics` / Prometheus / Graphite):**
  `exit_nat.rx.packets`, `exit_nat.tx.packets`, `exit_nat.dropped.denied`,
  `exit_nat.dropped.mtu`, `exit_nat.tcp.active`, `exit_nat.tcp.rejected`,
  `exit_nat.tcp.dial_errors`, `exit_nat.udp.active`, `exit_nat.udp.rejected`.
- **Status endpoint (`/status.json`):** Includes an `exitNat` object when
  enabled with effective MTU, active TCP/UDP counts, and packet/drop counters.
