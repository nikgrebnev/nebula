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

## Web UI Controls

- **Explicit fail-closed Killswitch toggle:** The top bar provides separate
  **VPN: ON / OFF** (`#vpnToggleBtn`) and 1-click **Killswitch**
  (`#ksToggleBtn`) controls. Turning VPN OFF from the top bar sends only
  `{"defaultEnabled": false}` and **never** silently disables Killswitch — PF
  stays fail-closed until Killswitch is turned off explicitly via
  `#ksToggleBtn`, Card 2, or `nebula ctl vpn-off`. Turning VPN ON while Card 2
  has unsaved protection edits submits those edits together with
  `defaultEnabled: true` so pending checkbox/DNS/bypass changes are honored.
- **Mutation audit logging:** Every successful state mutation (`apply_update`,
  `disable_vpn`, `select_exit`, `set_split_routes`, `upsert_split_route`,
  `delete_split_route`) emits an `Info`-level structured log entry recording
  `defaultEnabled`, `killswitch`, `alwaysOn`, `blockIPv6`, `manageDNS`,
  `activeExit`, and `splitCount`.

## HTTP JSON API

All `POST` endpoints require `X-Nebula-Token` (embedded in `GET /` as
`<meta name="nebula-token">`) and a matching loopback `Host` (and `Origin`, if
present):

| Endpoint | Method | Description |
| --- | --- | --- |
| `/` | `GET` | Serves the self-contained HTML/JS control panel UI with the per-process CSRF token embedded. |
| `/api/state` | `GET` | Returns the full live `vpnPanelState` snapshot (exit client, OS status, protection flags, split routes, uplinks, lighthouses, direct/relayed peers, bypass routes). |
| `/api/vpn` | `POST` | Applies partial updates (`defaultEnabled`, `exits`, `activeExit`, `autoFailover`, `autoFailback`, `alwaysOn`, `killswitch`, `blockIPv6`, `manageDNS`, `dnsServers`, `bypassCIDRs`) atomically with rollback on OS apply failure, returning the updated `vpnPanelState`. |
| `/api/exit/select` | `POST` | Switches the active exit gateway in userspace (`{"exit": "<vpn_ip>"}`) without touching host routes, PF killswitch, or DNS, returning the updated `vpnPanelState`. |
| `/api/split` | `POST` | Replaces the `splitRoutes` list (`{"splitRoutes": [{"cidr", "via", "direct", "comment"}]}`), reconciling `exit_client`, host OS routes, and `desired.json`, returning the updated `vpnPanelState`. |
| `/api/external-ip` | `POST` | Probes current external egress IP and latency (4s timeout), returning `{"ip", "endpoint", "elapsedMs", "error"}`. |

## Active-Standby vs ECMP

`exit_client` uses **strict single-exit Active-Standby**, never ECMP across
multiple exit nodes. NATed client connections break if packets from a flow
bounce between two egress public IPs. Only one exit gateway carries default
traffic at a time; lower-priority exits in the queue act as warm standby and
take over automatically on consecutive health failures (`auto_failover`), picking
the healthy candidate with the lowest measured RTT (falling back to configured
`exits` order on ties or when no candidate has a measured RTT). With
`auto_failback: true`, automatic mode switches back after consecutive healthy
ticks (`failover_threshold`) when a higher-priority exit is no worse in RTT or
any healthy measured exit beats the active exit beyond hysteresis (`candRTT +
max(10ms, activeRTT/5) < activeRTT`), while honoring explicit manual selections
from `SelectActiveExit` (keeping a healthy manually selected exit active, and
returning to it after an outage once it recovers). With `auto_failback: false`
(default), failover stays on the selected standby exit.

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

### Running as a macOS LaunchDaemon

To run Nebula as a root `LaunchDaemon` at boot, install
`/Library/LaunchDaemons/net.defined.nebula.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>net.defined.nebula</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/nebula</string>
        <string>-config</string>
        <string>/etc/nebula/config.yml</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ProcessType</key>
    <string>Interactive</string>
    <key>Nice</key>
    <integer>-10</integer>
    <key>StandardOutPath</key>
    <string>/var/log/nebula.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/nebula.log</string>
</dict>
</plist>
```

> **Warning:** Do **not** set `<key>ProcessType</key><string>Background</string>`
> on macOS (especially Apple Silicon). Background QoS (`PRI 4T`) pins Nebula to
> Efficiency cores and throttles it under host CPU load, causing multi-second
> scheduler stalls, UDP receive buffer drops, `path_probe`/`bulk_probe`
> timeouts, and false `exit_client` failovers.

Install, restart, reload, and verify priority with `launchctl` and `ps`:

```sh
# Initial install and start
sudo chown root:wheel /Library/LaunchDaemons/net.defined.nebula.plist
sudo chmod 644 /Library/LaunchDaemons/net.defined.nebula.plist
sudo launchctl bootstrap system /Library/LaunchDaemons/net.defined.nebula.plist

# Quick restart (without reloading the plist)
sudo launchctl kickstart -k system/net.defined.nebula

# Reload after editing the plist (bootout returns asynchronously while Nebula exits gracefully)
sudo launchctl bootout system/net.defined.nebula
sleep 2
sudo launchctl bootstrap system /Library/LaunchDaemons/net.defined.nebula.plist

# Verify scheduler priority (expect NI -10 and non-4 PRI)
ps -eo pid,ni,pri,comm | grep '[n]ebula'
```

Both `examples/service_scripts/nebula.plist` (`Interactive` + `Nice=-10`) and
`examples/service_scripts/nebula.service` (`Nice=-10`) ship with these startup
priority defaults.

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

### macOS Network-Change Auto-Rebind & Fail-Closed Interface Switching

When macOS switches Wi-Fi/Ethernet networks (`Control.RebindUDPServer`), the panel
receives a coalesced, debounced (`1s`) notification (`OnNetworkChange()`). In
addition, a **2-second physical gateway watcher** (`pollPhysicalGateway`) polls
the live default gateway whenever VPN, killswitch, IPv6 block, managed DNS, or
split routes are active. This catches silent interface-priority transitions
(such as unplugging Ethernet while Wi-Fi is already associated) and delayed DHCP
leases even when macOS does not emit an address-change event.

During interface switches, the macOS driver preserves fail-closed connectivity:

- **Missing-gateway wait (fail-closed):** If `route -n get default` temporarily
  returns no physical gateway (`errNoPhysicalGateway`), Nebula keeps the PF
  killswitch and tunnel routes active (never calling `Restore()`), marks a
  pending reapply, and retries automatically on the 2-second watcher until a
  physical gateway appears.
- **Zero-flap tunnel routes:** While active on the same `utun` device,
  reconciliation keeps existing `0.0.0.0/1`, `128.0.0.0/1`, and unchanged
  split-tunnel routes in-place so underlay switches do not flap active tunnel
  routes or drop existing VPN sessions; PF rules reload atomically via
  `pfctl -f` without disabling PF or flushing states.
- **Narrow split-tunnel routes inside `bypass_cidrs`:** Because macOS routes
  packets by longest-prefix match and PF allows all IPv4 traffic on `<tunDev>`
  (`pass quick on <tunDev> inet all keep state`), a more-specific split-tunnel
  rule (such as a `/30` or `/24` pinned `via: <exit-ip>`) cleanly overrides a
  broader `bypass_cidrs` underlay subnet (for example routing a `/30` inside a
  bypassed `/16` or `/24` LAN through Nebula).

## CLI Control (`nebula ctl vpn-*`)

All VPN control actions are also exposed over the local control socket
(`/var/run/nebula/ctl.sock`) via `nebula ctl` with both human-readable text
output and `-json` / `-pretty`. When `vpn_panel.enabled` is `false` (or
unavailable), all `nebula ctl vpn-*` commands automatically fall back to
operating directly against `exit_client` in userspace (managing default exit
state, active exit, exit queue, split routes, and external IP checks without
macOS PF/DNS integration or `desired.json` persistence).

| Command | Description |
| --- | --- |
| `nebula ctl vpn-status` | Prints VPN ON/OFF state, active exit, exit queue, protection flags, DNS, physical GW/interface, split routes, local `exit_nat`, and available exits. |
| `nebula ctl vpn-on [flags]` | Enables default VPN exit routing (`default_enabled=true`). Only explicitly passed flags overwrite existing panel settings: `-exit`, `-exits`, `-killswitch`, `-always-on`, `-ipv6-block`, `-dns`, `-dns-servers`, `-bypass`, `-auto-failover`, `-auto-failback`. |
| `nebula ctl vpn-off [-clear-split]` | Disables default VPN exit routing, killswitch, always-on, IPv6 block, and managed DNS. Preserves explicit split routes (such as LAN gateways) unless `-clear-split` is passed. |
| `nebula ctl vpn-exit <vpn_ip>` | Switches active exit node immediately in userspace without touching host routes, PF killswitch, or DNS. |
| `nebula ctl vpn-split-add -cidr <cidr> [-via <vpn_ip> \| -direct] [-comment <text>]` | Upserts a split-routing rule by normalized CIDR and applies immediately to `exit_client`, host OS routes, and `desired.json`. |
| `nebula ctl vpn-split-del <cidr>` | Deletes a matching split-routing CIDR rule and updates host OS routes and `desired.json`. |
| `nebula ctl vpn-external-ip` | Probes current external egress IP and latency (4s timeout). |

Examples:

```sh
nebula ctl vpn-status
nebula ctl vpn-status -pretty
nebula ctl vpn-on -exits 10.42.0.21,10.42.0.22 -exit 10.42.0.21 -killswitch -always-on -dns -dns-servers 1.1.1.1,8.8.8.8
nebula ctl vpn-on -exit 10.42.0.22           # keeps killswitch/always-on/dns intact
nebula ctl vpn-exit 10.42.0.21               # instant userspace exit switch
nebula ctl vpn-split-add -cidr 192.168.15.0/24 -via 10.42.0.30 -comment "d1 LAN"
nebula ctl vpn-split-del 192.168.15.0/24
nebula ctl vpn-off                           # disables default VPN, keeps split routes
nebula ctl vpn-off -clear-split              # disables everything and restores host OS
nebula ctl vpn-external-ip -json
```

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
