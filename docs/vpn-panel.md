# Local Web Control Panel (`vpn_panel`)

`vpn_panel` provides an opt-in, self-contained local web UI and JSON API for
controlling client-side `exit_client` routing, split-routing policies, live
channel telemetry, and macOS host routing / PF killswitch / DNS switching.

Disabled by default (`vpn_panel.enabled: false`).

## Security Model

Because the control panel can change host routing, PF rules, and active exit
gateways, it enforces multiple defense-in-depth protections:

1. **Loopback-only binding:** `vpn_panel.listen` (default `127.0.0.1:4288`) must
   resolve exclusively to loopback (`127.0.0.0/8`, `::1`, or `localhost`
   resolving only to loopback). Wildcard (`0.0.0.0`, `::`, `:4288`) and
   non-loopback addresses are rejected at both startup and `nebula -test`.
2. **DNS-rebinding protection:** Every HTTP request must carry a loopback
   `Host` header matching the listener port; any other `Host` returns `403`.
3. **CSRF & cross-origin protection:** On startup the panel generates a 32-byte
   `crypto/rand` hex token embedded into `GET /`. Every `POST` request must
   present a matching `X-Nebula-Token` header (compared in constant time) and,
   when `Origin` is present, an `Origin` whose host matches `r.Host`.
4. **Hardened headers & offline operation:** Responses set
   `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and
   `Cache-Control: no-store`. The UI has zero external CDN dependencies so it
   continues to work cleanly while a fail-closed killswitch is active.

## Active-Standby vs ECMP

`exit_client` uses **strict single-exit Active-Standby**, never ECMP across
multiple exit nodes. NATed client connections break if packets from a flow
bounce between two egress public IPs. Only one exit gateway carries default
traffic at a time; lower-priority exits in the queue act as warm standby and
take over automatically on consecutive health failures (`auto_failover`), with
optional sticky standby (`auto_failback: false` by default).

Switching the active exit (`POST /api/exit/select`) swaps the userspace route
atomically inside Nebula without tearing down host routes, PF killswitch, or DNS.

## Split Routing & Direct Hosts

Split rules (`POST /api/split` or `exit_client.split_routes`) override the
default VPN mode by longest-prefix match:

- **`via: <exit-ip>`**: Pins matching destinations to a specific exit node (and
  on macOS installs an explicit tunnel route via `<tunDev>`).
- **`direct: true`**: Bypasses `exit_nat` completely (and on macOS routes the
  CIDR via the physical gateway and includes it in `<bypass_nets>`).

The panel distinguishes both levels of "direct" visibility:
- **Direct vs relayed Nebula peers:** Which overlay peers communicate directly
  over UDP (`direct`) versus via a relay or 2-hop chain.
- **Direct bypass routes:** Local `bypass_cidrs`, `split_direct` rules, and live
  Nebula peer/lighthouse underlay IPs routed via the physical gateway.

## macOS Requirements & Crash Recovery

On macOS (`darwin`), changing system routes (`route`), loading PF killswitch
rules (`pfctl`), and switching DNS (`networksetup`) require **root privileges**
(run Nebula via `sudo` or a macOS `LaunchDaemon`). On Linux and other platforms,
the OS driver reports `supported: false` for macOS PF/DNS while `exit_client`
Active-Standby, split routing, channel telemetry, and external IP checks remain
available.

To prevent leaving a host locked behind a stale PF killswitch or modified DNS
after a crash or `SIGKILL`, the macOS driver persists its PF reference token
(`<state_dir>/pf.token`) and saved original gateway/DNS/routes
(`<state_dir>/os_state.json`) under `vpn_panel.state_dir` (default
`/var/run/nebula-vpn-panel`, mode `0700`). On clean shutdown (`Control.Stop` /
`Interface.Close`), `Restore()` reverts routes, DNS, and PF automatically. On
the next startup after an unclean exit, `Recover()` detects leftover state files
and restores `/etc/pf.conf`, releases the PF token (`pfctl -X`), and restores
saved DNS and routes before starting normal operation.

## Configuration Reference

```yaml
vpn_panel:
  enabled: true                 # startup-only; default false
  listen: 127.0.0.1:4288        # startup-only; loopback-only enforced
  state_dir: /var/run/nebula-vpn-panel # startup-only
  dns:                          # live-reloadable
    - 1.1.1.1
    - 8.8.8.8
  bypass_cidrs:                 # live-reloadable
    - 192.168.0.0/24
    - 172.20.0.0/16
```
