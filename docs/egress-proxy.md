# Embedded Egress Proxy (`egress_proxy`)

`egress_proxy` embeds a lightweight, overlay-only TCP egress proxy inside Nebula that speaks both **SOCKS5 TCP CONNECT** (RFC 1928, no-auth) and **HTTP CONNECT** (RFC 9110) on the **same TCP port**, auto-detecting the protocol from the first byte (`0x05` for SOCKS5, otherwise HTTP).

Unlike L3 `exit_nat`, `egress_proxy` does not require certificate `unsafe_networks`, `tun.unsafe_routes`, or host kernel forwarding/NAT. Authorized Nebula peers connect directly to the exit node's overlay IP and port, protected by Nebula's mutual TLS tunnel and `firewall.inbound` rules.

## Security Guarantees

1. **Overlay-only listener binding:** `egress_proxy.listen` is validated at startup and **must** match one of this node's own overlay VPN IPs from its Nebula certificate. Wildcard addresses (`0.0.0.0`, `::`, `:port`), hostnames, and non-overlay host/WAN IPs are rejected.
2. **Nebula firewall enforcement:** Access control is enforced by standard `firewall.inbound` rules on the exit node for the configured TCP port (restrict by `group` or `host`).
3. **SSRF & DNS-rebinding protection:**
   - Domain names are resolved on the exit node (`LookupNetIP` bounded by `dial_timeout`) and every candidate IP is checked against `allow_cidrs`, `deny_cidrs`, and unconditional safety denials.
   - If all resolved IPs are denied, the connection is rejected (`0x02 Connection not allowed by ruleset` for SOCKS5, `403 Forbidden` for HTTP CONNECT) and `egress_proxy.denied` is incremented.
   - The exact same IP policy check is enforced a second time inside `net.Dialer.Control` immediately before `connect(2)` (alongside Linux `SO_MARK`), preventing DNS-rebinding bypasses.
   - Loopback (`127.0.0.0/8`, `::1/128`), unspecified (`0.0.0.0/8`, `::/128`), multicast (`224.0.0.0/4`, `ff00::/8`), IPv4 limited broadcast (`255.255.255.255/32`), and this node's own overlay networks are **always unconditionally denied**, even when `deny_cidrs: []`.
4. **TCP CONNECT only:** SOCKS5 `BIND` and `UDP ASSOCIATE` are rejected with `0x07 Command not supported`; non-`CONNECT` HTTP methods are rejected with `405 Method Not Allowed`.

## Configuration Reference

```yaml
egress_proxy:
  # Startup-only (requires restart when changed). Default: false.
  enabled: true

  # Startup-only. Required when enabled. Must bind strictly to one of this
  # node's own overlay VPN IPs from its Nebula certificate (not 0.0.0.0 or ::).
  listen: "192.168.110.11:4289"

  # Protocol toggles (reloadable). At least one must be true.
  allow_socks5: true
  allow_http_connect: true

  # Optional destination allowlist (reloadable). Empty means all non-denied
  # destinations are permitted.
  allow_cidrs: []

  # Destination denylist (reloadable). When omitted, defaults to RFC1918,
  # CGNAT, link-local, and ULA ranges (10.0.0.0/8, 172.16.0.0/12,
  # 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10, fc00::/7, fe80::/10).
  # Set explicitly to [] to allow RFC1918 LAN targets behind the exit node
  # (loopback, unspecified, multicast, and own overlay networks remain denied).
  #deny_cidrs: []

  # Linux SO_MARK applied to outbound TCP sockets (decimal or 0x hex).
  # Reloadable. Warning + no-op on non-Linux.
  mark: 0

  # Concurrency cap and timeouts (all reloadable).
  max_conns: 4096
  dial_timeout: 10s
  idle_timeout: 5m
```

Add an explicit `firewall.inbound` rule on the exit node so only authorized peers/groups can reach the proxy port:

```yaml
firewall:
  inbound:
    - port: 4289
      proto: tcp
      group: proxy-clients
```

## Observability

- **`/status.json`:** exposes `egressProxy` with `enabled`, `listen`, `allowSocks5`, `allowHttpConnect`, `activeConns`, `totalConns`, `socks5Conns`, `httpConnectConns`, `denied`, `rejected`, `dialErrors`, and `protocolErrors`.
- **Metrics (`go-metrics`):**
  - `egress_proxy.conns.active` (gauge)
  - `egress_proxy.conns.total` (counter)
  - `egress_proxy.conns.socks5` (counter)
  - `egress_proxy.conns.http_connect` (counter)
  - `egress_proxy.denied` (counter)
  - `egress_proxy.rejected` (counter)
  - `egress_proxy.dial_errors` (counter)
  - `egress_proxy.protocol_errors` (counter)

---

# Embedded Client-Side Proxy Router (`proxy_router`)

`proxy_router` embeds a local SOCKS5 TCP CONNECT + HTTP CONNECT router inside Nebula so host processes and Docker containers can route outbound TCP connections through remote `egress_proxy` exit pools—either via dedicated per-pool local ports or by domain suffix rules—with zero external proxy daemon (`3proxy`, `gost`, `xray`, etc.).

Every listener auto-detects both **SOCKS5 TCP CONNECT** (`0x05`) and **HTTP CONNECT** on the same port and forwards domain requests to remote `egress_proxy` upstreams using SOCKS5 `ATYP 0x03` so DNS always resolves on the exit node.

## Routing, Self-Pool Short-Circuit & Failover

1. **Private/local listener binding:** Each `listeners[].listen` address is validated at startup and **must** bind to loopback (`127.0.0.0/8`, `::1`), RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), ULA (`fc00::/7`), or one of this node's own overlay VPN IPs. Wildcards (`0.0.0.0`, `::`), public IPs, port `0`, and duplicate listen addresses are rejected.
2. **Domain suffix rules:** Rules on a listener are evaluated in order for domain targets (case-insensitive, trailing dot stripped, strict DNS label boundary: `"vk.com"` matches `"vk.com"` and `"api.vk.com"`, never `"evilvk.com"`). Unmatched domains and literal IP targets fall through to `default_pool` or `default_action` (`"direct"` or `"deny"`, defaulting to `"deny"` when neither is set; setting both is rejected).
3. **Automatic self-pool short-circuit:** If a request resolves to a pool that contains any of this node's own overlay VPN IPs (for example, a container on `c2d1` targeting pool `c2`), `proxy_router` immediately short-circuits to **`direct`** local egress without hairpinning over Nebula, enforcing `allow_cidrs`, `deny_cidrs`, unconditional SSRF denials, `net.Dialer.Control`, and `mark`.
4. **Live peer health selection & failover:** Remote pool upstreams are ranked using Nebula's live peer health (`HostMap`, `path_probe` RTT/loss, `bulk_probe` state): healthy upstreams not in `failure_cooldown` are tried first, ordered by `RTTMs` (`strategy: lowest_rtt`, default) or config order (`strategy: ordered`), with unhealthy/cooled-down upstreams as last-resort fallback. On upstream TCP dial failure, SOCKS5 handshake/protocol failure, timeout, or upstream network/overload failure (never on explicit `0x02` policy denial), the failed upstream is placed into `failure_cooldown` and `proxy_router` immediately fails over to the next candidate (up to 3 attempts within `dial_timeout`).
5. **Warm standby tunnels:** When `warm_standby: true` (default) is set on any remote pool, a background goroutine periodically warms up to 2 standby peer tunnels per pool so failover requires zero handshake RTT.
6. **Live SIGHUP reload:** `pools`, listener `rules`/`default_pool`/`default_action`, `allow_cidrs`, `deny_cidrs`, `mark`, `max_conns`, `dial_timeout`, `idle_timeout`, and `failure_cooldown` reload atomically without dropping active tunnels. Changing `proxy_router.enabled` or adding/removing/changing listener `listen` addresses flags restart required.

## Fleet Configuration Example (`f`, `c2`, `ru_isp`, `fi`)

```yaml
proxy_router:
  # Startup-only. Default: false.
  enabled: true

  # Direct-path policy & concurrency limits (all reloadable).
  # Same SSRF defaults as egress_proxy when deny_cidrs is omitted.
  #deny_cidrs: []
  mark: 0
  max_conns: 4096
  dial_timeout: 10s
  idle_timeout: 5m
  failure_cooldown: 15s

  # Reloadable upstream egress_proxy pools.
  pools:
    f:
      strategy: lowest_rtt
      warm_standby: true
      upstreams:
        - "192.168.110.11:4289" # f1
        - "192.168.110.12:4289" # f2
    c2:
      strategy: lowest_rtt
      warm_standby: true
      upstreams:
        - "192.168.110.21:4289" # c2d1
        - "192.168.110.22:4289" # c2d2
    ru_isp:
      strategy: ordered
      warm_standby: true
      upstreams:
        - "192.168.110.31:4289"
        - "192.168.110.32:4289"
    fi:
      strategy: lowest_rtt
      warm_standby: true
      upstreams:
        - "192.168.110.41:4289"

  # Listener bind addresses are startup-only; rules and defaults are reloadable.
  listeners:
    # Smart domain-routing listener for apps/containers:
    - listen: "172.18.0.1:4290"
      default_action: direct
      rules:
        - pool: c2
          domains: ["vk.com", "max.ru"]
        - pool: ru_isp
          domains: ["gosuslugi.ru"]
        - pool: f
          domains: ["telegram.org", "openai.com"]

    # Dedicated per-pool local ports on the Docker bridge:
    - listen: "172.18.0.1:4291"
      default_pool: f
    - listen: "172.18.0.1:4292"
      default_pool: c2
    - listen: "172.18.0.1:4293"
      default_pool: ru_isp
    - listen: "172.18.0.1:4294"
      default_pool: fi
```

## Observability (`proxy_router`)

- **`/status.json`:** exposes `proxyRouter` with `enabled`, `listeners`, `pools` (including per-pool `selfLocal` and per-upstream `healthy`, `hasTunnel`, `inCooldown`, `rttMs`, `lossPct`, `bulkState`), `activeConns`, `totalConns`, `socks5Conns`, `httpConnectConns`, `directConns`, `poolConns`, `selfShortCircuits`, `failovers`, `denied`, `rejected`, `dialErrors`, and `protocolErrors`.
- **Metrics (`go-metrics`):**
  - `proxy_router.conns.active` (gauge)
  - `proxy_router.conns.total` (counter)
  - `proxy_router.conns.socks5` (counter)
  - `proxy_router.conns.http_connect` (counter)
  - `proxy_router.conns.direct` (counter)
  - `proxy_router.conns.pool` (counter)
  - `proxy_router.conns.self_short_circuit` (counter)
  - `proxy_router.failovers` (counter)
  - `proxy_router.denied` (counter)
  - `proxy_router.rejected` (counter)
  - `proxy_router.dial_errors` (counter)
  - `proxy_router.protocol_errors` (counter)
