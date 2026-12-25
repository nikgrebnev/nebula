# Declarative Control Plane, Live Sync & Split-DNS

Dabula embeds an optional, zero-database Control Plane, signed live configuration sync, in-mesh certificate auto-renewal, split-DNS, and 1-command node enrollment directly into the single `nebula` binary.

## Control Plane (`control_plane:`)

Enable `control_plane:` on a lighthouse or management node to manage the fleet from a single `topology.yaml` using 3-layer inheritance (`defaults` -> `profiles` -> `nodes`):

```yaml
control_plane:
  enabled: true
  listen: "127.0.0.1:4299"            # Loopback or mesh IP; Admin UI + Mesh Sync
  bootstrap_listen: "0.0.0.0:4300"    # Optional isolated enrollment contour
  public_base_url: "https://cp.example.com"
  topology_path: "/etc/dabula/topology.yaml"
  signing_key_path: "/etc/dabula/cp-ed25519.key"
  ca_cert: "/etc/nebula/subca.crt"    # Optional Sub-CA (keeps root CA key offline)
  ca_key: "/etc/nebula/subca.key"
  root_ca_cert: "/etc/nebula/ca.crt"
  releases_dir: "/var/lib/dabula/releases" # Optional local BinaryMirror directory
```

Minimal `topology.yaml` structure (`10.100.0.0/24` mesh):

```yaml
version: 1
rev: 1
network:
  name: "example-mesh"
  cidr: "10.100.0.0/24"
  dns_domain: "mesh"
  control_plane:
    mesh_url: "http://10.100.0.1:4299"
    bootstrap_url: "https://cp.example.com"
defaults:
  mesh_dns:
    enabled: true
    listen: "127.0.0.1:5353"
    domain: "mesh"
profiles:
  workstation:
    role: "client"
    groups: ["workstations"]
nodes:
  - id: "lighthouse-1"
    name: "lighthouse-1"
    vpn_ip: "10.100.0.1"
    role: "lighthouse"
    am_lighthouse: true
    public_endpoints: ["cp.example.com:4242"]
  - id: "laptop-1"
    name: "laptop-1"
    vpn_ip: "10.100.0.2"
    profile: "workstation"
```

- **Zero database, atomic history:** Every save validates every compiled node config (including `nebula -test` checks) before atomically updating `topology.yaml` and writing `history/rev-NNNN.yaml`.
- **4-tab embedded Web Constructor UI (`GET /`):**
  1. **Topology & Fleet** — live node status, active revisions, force-rotate, and bootstrap tokens.
  2. **Nodes & Profiles** — visual editor for defaults, profiles, nodes, and per-node compiled YAML preview.
  3. **Groups, Domains & Policies** — exit groups, `domain_routes`, and reusable firewall policies.
  4. **Raw YAML, Diff & History** — full YAML editor, structural diff preview, revision browser, and 1-click rollback.

## Live Config Sync & 45s Dead Man's Switch (`sync_agent:`)

Managed nodes poll `/api/cp/sync/bundle`, verify the `Ed25519` signature against `control_plane_public_key`, and apply updates automatically (or hold them when `auto_apply: false`):

```yaml
sync_agent:
  enabled: true
  control_plane_url: "http://10.100.0.1:4299"
  network_id: "example-mesh"
  node_id: "laptop-1"
  control_plane_public_key: "<base64-ed25519-pubkey>"
  config_path: "/etc/nebula/config.yaml"
  state_dir: "/var/lib/dabula/sync"
  poll_interval: 30s
  rollback_timeout: 45s
  auto_apply: true
```

Before applying any structural change, `sync_agent` saves `last_known_good.yml` and writes `pending_rollback.json` (`0600`). If the node cannot re-establish control-plane reachability within `rollback_timeout` (default `45s`), or if the process crash-restarts under **Docker**, **systemd**, or **launchd**, pre-boot recovery and the Dead Man's Switch timer automatically restore `last_known_good.yml`.

## In-Mesh Certificate Auto-Renewal

Enable `auto_renew: true` under `sync_agent:` to rotate node keys and certificates in-mesh without manual re-enrollment:

```yaml
sync_agent:
  auto_renew: true
  renew_before: 336h          # Renew 14 days before certificate expiry
  renew_check_interval: 6h
```

1. The node generates a fresh keypair locally; the new private key never leaves the node.
2. It proves possession of its current private key over the canonical renewal payload (`POST /api/cp/renew`):
   - **Curve25519:** X25519 ECDH against the Control Plane's Ed25519-signed DH public key (`GET /api/cp/renew/key`) + HMAC-SHA256.
   - **Curve P-256:** ECDSA P-256 signature over the canonical payload.
3. Requests are replay-protected with timestamp skew bounds and single-use nonces. With `ca_cert` / `ca_key` / `root_ca_cert` configured on the Control Plane, signing uses a **Sub-CA** so the root CA private key remains offline.

## Opt-in Split-DNS (`mesh_dns:`)

`mesh_dns` runs an embedded `miekg/dns` UDP+TCP resolver without modifying host `/etc/resolv.conf` (disabled by default):

```yaml
mesh_dns:
  enabled: true
  listen: "127.0.0.1:5353"
  domain: "mesh"
  upstreams: ["1.1.1.1:53", "8.8.8.8:53"]
  min_ttl: 60s
  max_ttl: 1h
  domain_routes:
    - pattern: "*.internal.example.com"
      action: "direct"
    - pattern: "*.egress.example.com"
      exit_group: "egress-pool"
```

Queries under `*.mesh` resolve locally from compiled node host maps without leaking to upstream DNS. Matched `domain_routes` resolve via the configured target (`direct`, `exit_group`, or `exit_ip`) and inject TTL-bounded `/32` and `/128` entries into `exit_client`.

## Quickstart & 1-Command Node Bootstrap

1. **Generate a node keypair locally** (no separate `nebula-cert` binary required):
   ```sh
   nebula -keygen -out-key /etc/nebula/node.key -out-pub /etc/nebula/node.pub
   ```
2. **Start the Control Plane node:**
   ```sh
   nebula -config /etc/nebula/cp-config.yaml
   ```
3. **Create a one-time bootstrap token** (from the UI or Admin API) and run the 1-command installer on the target host:
   ```sh
   curl -fsSL 'https://cp.example.com/bootstrap/install.sh' | sudo sh -s -- --token '<one-time-token>'
   ```
   The installer verifies binary `SHA256SUMS`, generates keys locally via `-keygen`, posts the public key to `/api/cp/enroll`, applies the response atomically via `nebula -enroll-apply - -config-dir /etc/nebula`, and configures `systemd` or `launchd`.
4. **Desktop profile import:** In `vpn_panel`, expand **Import Desktop Profile (`dabula1:` / `dabula://`)**, paste the bootstrap payload or `dabula://import?p=...` link, review endpoints, and save the `0600` config.

## Security Model

- **Dual-contour isolation:** Admin & Mesh Sync routes run on `control_plane.listen` (loopback or mesh CIDR only unless `allow_non_loopback_admin: true`), completely separated from the optional external `bootstrap_listen` contour.
- **Admin authentication:** All `/api/cp/*` admin endpoints require `X-Dabula-Admin-Token` (auto-generated random 32-byte hex when omitted) and validate `Origin` against `Host` on state-changing requests.
- **Bootstrap & mirror hardening:** Enrollment tokens are stored as SHA-256 hashes, single-use, and short-lived; binary mirror downloads are verified against `SHA256SUMS` before execution; `-enroll-apply` validates certificates and YAML before touching `/etc/nebula`.
