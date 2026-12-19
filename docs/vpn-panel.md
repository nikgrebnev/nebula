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

### Standby Exit Warm-Up & Fast Degraded Wake-Up

When `default_enabled` and `auto_failover` are enabled with at least two exits,
`exit_client` periodically warms up the top `standby_warmup_count` (default `2`,
max `3`) non-active exits every `standby_warmup_interval` (default `20s`, `0`
disables) using lightweight 0-byte `TestRequest` probes. Keeping standby tunnels
and `path_probe` measurements warm eliminates handshake RTT on failover. In
addition, `connection_manager` wakes the failover monitor immediately via
`NotifyPeerDegraded` whenever the active exit enters `pendingDeletion` or records
a `bulk=cut`/`fail` result, rather than waiting for the next `failover_interval`
tick.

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
`Interface.Close`), `Restore()` reverts routes, DNS, and PF automatically unless
Always-On + Killswitch are active. On the next startup after an unclean exit (when
Always-On is off), `Recover()` detects leftover state files and restores
`/etc/pf.conf`, releases the PF token (`pfctl -X`), and restores saved DNS and
routes before starting normal operation.

### Always-On Zero-Leak Restart & `-vpn-restore` Escape Hatch

When `vpn_panel.always_on` is enabled (via YAML config or the **Always-On** toggle
in Card 2):

- Mutations via `/api/vpn`, `/api/exit/select`, and `/api/split` are persisted
  atomically (`0600`) to `<state_dir>/desired.json`.
- If Nebula shuts down or restarts while both **Always-On** and **Killswitch** are
  enabled, `vpnPanel.Close()` stops the HTTP server cleanly but **skips
  `Restore()`** so the macOS PF killswitch stays fail-closed across the restart
  window (zero packet leak to the physical gateway).
- On startup, if `<state_dir>/desired.json` exists with `alwaysOn: true` and an
  active VPN/killswitch/split-route policy, Nebula skips destructive `Recover()`,
  restores the desired policy into `exit_client`, and applies OS rules in-place by
  adopting the existing `<state_dir>/pf.token` via atomic `pfctl -f <pf.conf>`
  (without calling `pfctl -f /etc/pf.conf`, `pfctl -X`, or `pfctl -F states`).
- **Escape hatch:** To manually release the PF killswitch, restore routes/DNS, and
  clear `desired.json` while Nebula is stopped, run:

  ```sh
  sudo nebula -vpn-restore
  # or with a custom state_dir from config:
  sudo nebula -vpn-restore -config /etc/nebula/config.yml
  ```

### macOS Network-Change Auto-Rebind

When macOS switches Wi-Fi/Ethernet networks (`Control.RebindUDPServer`), the panel
receives a coalesced, debounced (`1s`) notification (`OnNetworkChange()`). While
VPN, killswitch, or split routes are active, it re-detects the current physical
default gateway (`route -n get default`), re-collects live underlay peers, updates
underlay routes, and atomically reloads PF rules via `pfctl -f` without disabling
PF or flushing active VPN states.

## Configuration Reference

```yaml
vpn_panel:
  enabled: true                 # startup-only; default false
  always_on: false              # live-reloadable; zero-leak killswitch across restarts
  listen: 127.0.0.1:4288        # startup-only; loopback-only enforced
  state_dir: /var/run/nebula-vpn-panel # startup-only
  dns:                          # live-reloadable
    - 1.1.1.1
    - 8.8.8.8
  bypass_cidrs:                 # live-reloadable
    - 192.168.0.0/24
    - 172.20.0.0/16
```
