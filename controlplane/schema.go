package controlplane

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// SchemaVersion is the supported topology.yaml schema version.
const SchemaVersion = 1

// Default network and service constants.
const (
	DefaultDNSDomain       = "mesh"
	DefaultMTU             = 1400
	DefaultLowMTU          = 1180
	DefaultMobileMTU       = 1280
	DefaultCertDuration    = "26280h"
	DefaultEgressProxyPort = 4289
	DefaultVPNPanelListen  = "127.0.0.1:4288"
	MaxUplinks             = 4
)

// ConfigValidator validates a compiled Nebula YAML string (for example via
// nebula.Main(c, true, ...)) without introducing a Go import cycle.
type ConfigValidator func(rawYAML string) error

// Topology is the top-level declarative topology.yaml document supporting
// 3-layer inheritance (defaults -> profiles -> nodes) plus network-level maps.
type Topology struct {
	Version          int                           `yaml:"version" json:"version"`
	Rev              uint64                        `yaml:"rev" json:"rev"`
	Network          NetworkConfig                 `yaml:"network" json:"network"`
	Defaults         DefaultsConfig                `yaml:"defaults,omitempty" json:"defaults,omitempty"`
	Profiles         map[string]NodeProfile        `yaml:"profiles,omitempty" json:"profiles,omitempty"`
	ExitGroups       map[string]ExitGroup          `yaml:"exit_groups,omitempty" json:"exit_groups,omitempty"`
	DomainRoutes     []DomainRoute                 `yaml:"domain_routes,omitempty" json:"domain_routes,omitempty"`
	FirewallPolicies map[string]FirewallPolicy     `yaml:"firewall_policies,omitempty" json:"firewall_policies,omitempty"`
	ProxyRouters     map[string]ProxyRouterProfile `yaml:"proxy_routers,omitempty" json:"proxy_routers,omitempty"`
	PairMTU          []PairMTUSpec                 `yaml:"pair_mtu,omitempty" json:"pair_mtu,omitempty"`
	RelayChains      [][]string                    `yaml:"relay_chains,omitempty" json:"relay_chains,omitempty"`
	Nodes            []NodeSpec                    `yaml:"nodes" json:"nodes"`
}

// NetworkConfig defines fleet-wide network addressing, PKI, isolation, and endpoints.
type NetworkConfig struct {
	Name                       string                 `yaml:"name" json:"name"`
	CIDR                       string                 `yaml:"cidr" json:"cidr"`
	DNSDomain                  string                 `yaml:"dns_domain,omitempty" json:"dns_domain,omitempty"`
	DefaultMTU                 int                    `yaml:"default_mtu,omitempty" json:"default_mtu,omitempty"`
	LowMTU                     int                    `yaml:"low_mtu,omitempty" json:"low_mtu,omitempty"`
	MobileMTU                  int                    `yaml:"mobile_mtu,omitempty" json:"mobile_mtu,omitempty"`
	Cipher                     string                 `yaml:"cipher,omitempty" json:"cipher,omitempty"`
	CertDuration               string                 `yaml:"cert_duration,omitempty" json:"cert_duration,omitempty"`
	CACert                     string                 `yaml:"ca_cert,omitempty" json:"ca_cert,omitempty"`
	ExtraCACerts               []string               `yaml:"extra_ca_certs,omitempty" json:"extra_ca_certs,omitempty"`
	SubCACert                  string                 `yaml:"sub_ca_cert,omitempty" json:"sub_ca_cert,omitempty"`
	SubCAKey                   string                 `yaml:"sub_ca_key,omitempty" json:"sub_ca_key,omitempty"`
	SigningKey                 string                 `yaml:"signing_key,omitempty" json:"signing_key,omitempty"`
	RevokedFingerprints        []string               `yaml:"revoked_fingerprints,omitempty" json:"revoked_fingerprints,omitempty"`
	IPv6Disabled               *bool                  `yaml:"ipv6_disabled,omitempty" json:"ipv6_disabled,omitempty"`
	PreferredRanges            []string               `yaml:"preferred_ranges,omitempty" json:"preferred_ranges,omitempty"`
	ServeDenyCIDRs             []string               `yaml:"serve_deny_cidrs,omitempty" json:"serve_deny_cidrs,omitempty"`
	IsolatedExitCIDRs          []string               `yaml:"isolated_exit_cidrs,omitempty" json:"isolated_exit_cidrs,omitempty"`
	IsolatedExitAllowedTargets []string               `yaml:"isolated_exit_allowed_targets,omitempty" json:"isolated_exit_allowed_targets,omitempty"`
	IsolatedExitDenyCIDRs      []string               `yaml:"isolated_exit_deny_cidrs,omitempty" json:"isolated_exit_deny_cidrs,omitempty"`
	PhoneVPN                   *PhoneVPNNetworkConfig `yaml:"phone_vpn,omitempty" json:"phone_vpn,omitempty"`
	ControlPlane               *ControlPlaneEndpoints `yaml:"control_plane,omitempty" json:"control_plane,omitempty"`
}

// PhoneVPNNetworkConfig configures fleet-wide phone VPN sub-CA and address pool settings.
type PhoneVPNNetworkConfig struct {
	PoolCIDR    string   `yaml:"pool_cidr,omitempty" json:"pool_cidr,omitempty"`
	AdminGroups []string `yaml:"admin_groups,omitempty" json:"admin_groups,omitempty"`
	DefaultTTL  string   `yaml:"default_ttl,omitempty" json:"default_ttl,omitempty"`
	StateFile   string   `yaml:"state_file,omitempty" json:"state_file,omitempty"`
	ExitGroup   string   `yaml:"exit_group,omitempty" json:"exit_group,omitempty"`
	Exits       []string `yaml:"exits,omitempty" json:"exits,omitempty"`
	IssuerCert  string   `yaml:"issuer_cert,omitempty" json:"issuer_cert,omitempty"`
	IssuerKey   string   `yaml:"issuer_key,omitempty" json:"issuer_key,omitempty"`
	RootCACert  string   `yaml:"root_ca_cert,omitempty" json:"root_ca_cert,omitempty"`
	PeerCACert  string   `yaml:"peer_ca_cert,omitempty" json:"peer_ca_cert,omitempty"`
}

// ControlPlaneEndpoints holds URLs and verification key for control-plane clients.
type ControlPlaneEndpoints struct {
	MeshURL      string `yaml:"mesh_url,omitempty" json:"mesh_url,omitempty"`
	BootstrapURL string `yaml:"bootstrap_url,omitempty" json:"bootstrap_url,omitempty"`
	PublicKey    string `yaml:"public_key,omitempty" json:"public_key,omitempty"`
}

// DefaultsConfig holds network-wide defaults inherited by profiles and nodes.
type DefaultsConfig struct {
	PKILayout          string                   `yaml:"pki_layout,omitempty" json:"pki_layout,omitempty"`
	PKIDir             string                   `yaml:"pki_dir,omitempty" json:"pki_dir,omitempty"`
	TunDev             string                   `yaml:"tun_dev,omitempty" json:"tun_dev,omitempty"`
	TxQueue            *int                     `yaml:"tx_queue,omitempty" json:"tx_queue,omitempty"`
	DropLocalBroadcast *bool                    `yaml:"drop_local_broadcast,omitempty" json:"drop_local_broadcast,omitempty"`
	DropMulticast      *bool                    `yaml:"drop_multicast,omitempty" json:"drop_multicast,omitempty"`
	Listen             *ListenConfig            `yaml:"listen,omitempty" json:"listen,omitempty"`
	Lighthouse         *LighthouseConfig        `yaml:"lighthouse,omitempty" json:"lighthouse,omitempty"`
	Relay              *RelayDefaultsConfig     `yaml:"relay,omitempty" json:"relay,omitempty"`
	Punchy             *PunchyConfig            `yaml:"punchy,omitempty" json:"punchy,omitempty"`
	Handshakes         *HandshakesConfig        `yaml:"handshakes,omitempty" json:"handshakes,omitempty"`
	Timers             *TimersConfig            `yaml:"timers,omitempty" json:"timers,omitempty"`
	FirewallConntrack  *FirewallConntrackConfig `yaml:"firewall_conntrack,omitempty" json:"firewall_conntrack,omitempty"`
	StatusPort         *int                     `yaml:"status_port,omitempty" json:"status_port,omitempty"`
	Stats              *StatsSpec               `yaml:"stats,omitempty" json:"stats,omitempty"`
	Logging            *LoggingSpec             `yaml:"logging,omitempty" json:"logging,omitempty"`
	MeshDNS            *MeshDNSSpec             `yaml:"mesh_dns,omitempty" json:"mesh_dns,omitempty"`
	RawOverrides       map[string]any           `yaml:"raw_overrides,omitempty" json:"raw_overrides,omitempty"`
}

// ListenConfig holds UDP socket buffer and routine defaults.
type ListenConfig struct {
	ReadBuffer  int `yaml:"read_buffer,omitempty" json:"read_buffer,omitempty"`
	WriteBuffer int `yaml:"write_buffer,omitempty" json:"write_buffer,omitempty"`
	Routines    int `yaml:"routines,omitempty" json:"routines,omitempty"`
}

// LighthouseConfig holds lighthouse cadence and roster settings.
type LighthouseConfig struct {
	Interval           int    `yaml:"interval,omitempty" json:"interval,omitempty"`
	RosterGroup        string `yaml:"roster_group,omitempty" json:"roster_group,omitempty"`
	RosterCache        string `yaml:"roster_cache,omitempty" json:"roster_cache,omitempty"`
	LinkReportInterval string `yaml:"link_report_interval,omitempty" json:"link_report_interval,omitempty"`
	MapPushInterval    string `yaml:"map_push_interval,omitempty" json:"map_push_interval,omitempty"`
}

// RelayDefaultsConfig holds relay capability defaults.
type RelayDefaultsConfig struct {
	UseRelays *bool `yaml:"use_relays,omitempty" json:"use_relays,omitempty"`
	UseMap    *bool `yaml:"use_map,omitempty" json:"use_map,omitempty"`
	UseChains *bool `yaml:"use_chains,omitempty" json:"use_chains,omitempty"`
}

// PunchyConfig holds NAT hole-punching parameters.
type PunchyConfig struct {
	Punch        *bool  `yaml:"punch,omitempty" json:"punch,omitempty"`
	Respond      *bool  `yaml:"respond,omitempty" json:"respond,omitempty"`
	Delay        string `yaml:"delay,omitempty" json:"delay,omitempty"`
	RespondDelay string `yaml:"respond_delay,omitempty" json:"respond_delay,omitempty"`
}

// HandshakesConfig holds handshake retry and packet cache tuning.
type HandshakesConfig struct {
	TryInterval   string `yaml:"try_interval,omitempty" json:"try_interval,omitempty"`
	Retries       *int   `yaml:"retries,omitempty" json:"retries,omitempty"`
	CachedPackets *int   `yaml:"cached_packets,omitempty" json:"cached_packets,omitempty"`
}

// TimersConfig holds path probing, bulk probing, relay recovery, and rehandshake timers.
type TimersConfig struct {
	PathProbeInterval        string `yaml:"path_probe_interval,omitempty" json:"path_probe_interval,omitempty"`
	PathProbeMargin          string `yaml:"path_probe_margin,omitempty" json:"path_probe_margin,omitempty"`
	PathProbeSpread          *int   `yaml:"path_probe_spread,omitempty" json:"path_probe_spread,omitempty"`
	BulkProbeGate            *bool  `yaml:"bulk_probe_gate,omitempty" json:"bulk_probe_gate,omitempty"`
	BulkProbeInterval        string `yaml:"bulk_probe_interval,omitempty" json:"bulk_probe_interval,omitempty"`
	RelayDirectRetryInterval string `yaml:"relay_direct_retry_interval,omitempty" json:"relay_direct_retry_interval,omitempty"`
	RehandshakeInterval      string `yaml:"rehandshake_interval,omitempty" json:"rehandshake_interval,omitempty"`
}

// FirewallConntrackConfig holds connection tracking timeout durations.
type FirewallConntrackConfig struct {
	TCPTimeout     string `yaml:"tcp_timeout,omitempty" json:"tcp_timeout,omitempty"`
	UDPTimeout     string `yaml:"udp_timeout,omitempty" json:"udp_timeout,omitempty"`
	DefaultTimeout string `yaml:"default_timeout,omitempty" json:"default_timeout,omitempty"`
}

// StatsSpec configures Prometheus metrics emission.
type StatsSpec struct {
	Enabled   *bool  `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Port      int    `yaml:"port,omitempty" json:"port,omitempty"`
	Path      string `yaml:"path,omitempty" json:"path,omitempty"`
	Namespace string `yaml:"namespace,omitempty" json:"namespace,omitempty"`
	Subsystem string `yaml:"subsystem,omitempty" json:"subsystem,omitempty"`
	Interval  string `yaml:"interval,omitempty" json:"interval,omitempty"`
}

// LoggingSpec configures Nebula structured logging.
type LoggingSpec struct {
	Level  string `yaml:"level,omitempty" json:"level,omitempty"`
	Format string `yaml:"format,omitempty" json:"format,omitempty"`
}

// MeshDNSSpec configures embedded mesh DNS settings.
type MeshDNSSpec struct {
	Enabled   *bool    `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Listen    string   `yaml:"listen,omitempty" json:"listen,omitempty"`
	Domain    string   `yaml:"domain,omitempty" json:"domain,omitempty"`
	Upstreams []string `yaml:"upstreams,omitempty" json:"upstreams,omitempty"`
	MinTTL    string   `yaml:"min_ttl,omitempty" json:"min_ttl,omitempty"`
	MaxTTL    string   `yaml:"max_ttl,omitempty" json:"max_ttl,omitempty"`
	HostTTL   string   `yaml:"host_ttl,omitempty" json:"host_ttl,omitempty"`
}

// ExitGroup defines a named, ordered group of exit gateways (node IDs or VPN IPs).
type ExitGroup struct {
	Label string   `yaml:"label,omitempty" json:"label,omitempty"`
	Exits []string `yaml:"exits" json:"exits"`
}

// DomainRoute maps a domain suffix/pattern to direct egress, an exit group, or a specific exit IP.
type DomainRoute struct {
	Pattern   string `yaml:"pattern" json:"pattern"`
	ExitGroup string `yaml:"exit_group,omitempty" json:"exit_group,omitempty"`
	ExitIP    string `yaml:"exit_ip,omitempty" json:"exit_ip,omitempty"`
	Action    string `yaml:"action,omitempty" json:"action,omitempty"`
}

// FirewallPolicy is a named reusable set of inbound/outbound firewall rules.
type FirewallPolicy struct {
	OutboundAction     string         `yaml:"outbound_action,omitempty" json:"outbound_action,omitempty"`
	InboundAction      string         `yaml:"inbound_action,omitempty" json:"inbound_action,omitempty"`
	ExitNatOnlyDefault *bool          `yaml:"exit_nat_only_default,omitempty" json:"exit_nat_only_default,omitempty"`
	Inbound            []FirewallRule `yaml:"inbound,omitempty" json:"inbound,omitempty"`
	Outbound           []FirewallRule `yaml:"outbound,omitempty" json:"outbound,omitempty"`
}

// FirewallRule mirrors a Nebula firewall rule entry.
type FirewallRule struct {
	Port        string   `yaml:"port,omitempty" json:"port,omitempty"`
	Code        string   `yaml:"code,omitempty" json:"code,omitempty"`
	Proto       string   `yaml:"proto" json:"proto"`
	Host        string   `yaml:"host,omitempty" json:"host,omitempty"`
	Group       string   `yaml:"group,omitempty" json:"group,omitempty"`
	Groups      []string `yaml:"groups,omitempty" json:"groups,omitempty"`
	CIDR        string   `yaml:"cidr,omitempty" json:"cidr,omitempty"`
	LocalCIDR   string   `yaml:"local_cidr,omitempty" json:"local_cidr,omitempty"`
	CAName      string   `yaml:"ca_name,omitempty" json:"ca_name,omitempty"`
	CASha       string   `yaml:"ca_sha,omitempty" json:"ca_sha,omitempty"`
	ExitNatOnly *bool    `yaml:"exit_nat_only,omitempty" json:"exit_nat_only,omitempty"`
}

// ProxyRouterProfile defines a named proxy_router template with static or dynamic pools.
type ProxyRouterProfile struct {
	Mark            string                   `yaml:"mark,omitempty" json:"mark,omitempty"`
	MaxConns        int                      `yaml:"max_conns,omitempty" json:"max_conns,omitempty"`
	DialTimeout     string                   `yaml:"dial_timeout,omitempty" json:"dial_timeout,omitempty"`
	IdleTimeout     string                   `yaml:"idle_timeout,omitempty" json:"idle_timeout,omitempty"`
	FailureCooldown string                   `yaml:"failure_cooldown,omitempty" json:"failure_cooldown,omitempty"`
	AllowCIDRs      []string                 `yaml:"allow_cidrs,omitempty" json:"allow_cidrs,omitempty"`
	DenyCIDRs       *[]string                `yaml:"deny_cidrs,omitempty" json:"deny_cidrs,omitempty"`
	Pools           map[string]ProxyPoolSpec `yaml:"pools,omitempty" json:"pools,omitempty"`
	Listeners       []ProxyListenerSpec      `yaml:"listeners,omitempty" json:"listeners,omitempty"`
}

// ProxyPoolSpec describes a proxy_router upstream pool resolved statically or dynamically by DC/groups.
type ProxyPoolSpec struct {
	Upstreams   []string `yaml:"upstreams,omitempty" json:"upstreams,omitempty"`
	NodeGroups  []string `yaml:"node_groups,omitempty" json:"node_groups,omitempty"`
	DC          string   `yaml:"dc,omitempty" json:"dc,omitempty"`
	Port        int      `yaml:"port,omitempty" json:"port,omitempty"`
	Strategy    string   `yaml:"strategy,omitempty" json:"strategy,omitempty"`
	WarmStandby *bool    `yaml:"warm_standby,omitempty" json:"warm_standby,omitempty"`
}

// ProxyListenerSpec configures one proxy_router local listener and its domain routing rules.
type ProxyListenerSpec struct {
	Listen        string            `yaml:"listen" json:"listen"`
	DefaultPool   string            `yaml:"default_pool,omitempty" json:"default_pool,omitempty"`
	DefaultAction string            `yaml:"default_action,omitempty" json:"default_action,omitempty"`
	Rules         []ProxyDomainRule `yaml:"rules,omitempty" json:"rules,omitempty"`
}

// ProxyDomainRule maps domain suffixes to a named pool or action ("direct" / "deny").
type ProxyDomainRule struct {
	Pool    string   `yaml:"pool,omitempty" json:"pool,omitempty"`
	Action  string   `yaml:"action,omitempty" json:"action,omitempty"`
	Domains []string `yaml:"domains" json:"domains"`
}

// PairMTUSpec specifies a symmetric /32 TUN route MTU override between two nodes.
type PairMTUSpec struct {
	Nodes [2]string `yaml:"nodes" json:"nodes"`
	MTU   int       `yaml:"mtu" json:"mtu"`
}

// UplinkSpec configures one multi-uplink UDP listener with optional SO_MARK.
type UplinkSpec struct {
	Name string `yaml:"name" json:"name"`
	Host string `yaml:"host,omitempty" json:"host,omitempty"`
	Port int    `yaml:"port,omitempty" json:"port,omitempty"`
	Mark string `yaml:"mark,omitempty" json:"mark,omitempty"`
}

// ExitNATSpec configures userspace exit NAT on an exit node.
type ExitNATSpec struct {
	Mode              string    `yaml:"mode,omitempty" json:"mode,omitempty"`
	Mark              string    `yaml:"mark,omitempty" json:"mark,omitempty"`
	MTU               int       `yaml:"mtu,omitempty" json:"mtu,omitempty"`
	AllowCIDRs        []string  `yaml:"allow_cidrs,omitempty" json:"allow_cidrs,omitempty"`
	DenyCIDRs         *[]string `yaml:"deny_cidrs,omitempty" json:"deny_cidrs,omitempty"`
	IsolatedDenyCIDRs *[]string `yaml:"isolated_deny_cidrs,omitempty" json:"isolated_deny_cidrs,omitempty"`
	MaxTCPConns       int       `yaml:"max_tcp_conns,omitempty" json:"max_tcp_conns,omitempty"`
	MaxUDPSessions    int       `yaml:"max_udp_sessions,omitempty" json:"max_udp_sessions,omitempty"`
	TCPDialTimeout    string    `yaml:"tcp_dial_timeout,omitempty" json:"tcp_dial_timeout,omitempty"`
	TCPIdleTimeout    string    `yaml:"tcp_idle_timeout,omitempty" json:"tcp_idle_timeout,omitempty"`
	UDPIdleTimeout    string    `yaml:"udp_idle_timeout,omitempty" json:"udp_idle_timeout,omitempty"`
	ICMPEnabled       *bool     `yaml:"icmp_enabled,omitempty" json:"icmp_enabled,omitempty"`
}

// EgressProxySpec configures the server-side overlay SOCKS5/HTTP CONNECT egress proxy.
type EgressProxySpec struct {
	Enabled          *bool     `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Port             int       `yaml:"port,omitempty" json:"port,omitempty"`
	AllowSocks5      *bool     `yaml:"allow_socks5,omitempty" json:"allow_socks5,omitempty"`
	AllowHTTPConnect *bool     `yaml:"allow_http_connect,omitempty" json:"allow_http_connect,omitempty"`
	Mark             string    `yaml:"mark,omitempty" json:"mark,omitempty"`
	AllowCIDRs       []string  `yaml:"allow_cidrs,omitempty" json:"allow_cidrs,omitempty"`
	DenyCIDRs        *[]string `yaml:"deny_cidrs,omitempty" json:"deny_cidrs,omitempty"`
	MaxConns         int       `yaml:"max_conns,omitempty" json:"max_conns,omitempty"`
	DialTimeout      string    `yaml:"dial_timeout,omitempty" json:"dial_timeout,omitempty"`
	IdleTimeout      string    `yaml:"idle_timeout,omitempty" json:"idle_timeout,omitempty"`
}

// SplitRouteSpec overrides default exit routing for one destination CIDR.
type SplitRouteSpec struct {
	CIDR    string `yaml:"cidr" json:"cidr"`
	Via     string `yaml:"via,omitempty" json:"via,omitempty"`
	Direct  bool   `yaml:"direct,omitempty" json:"direct,omitempty"`
	Comment string `yaml:"comment,omitempty" json:"comment,omitempty"`
}

// ExitClientSpec configures client-side Active-Standby exit routing.
type ExitClientSpec struct {
	DefaultEnabled        *bool            `yaml:"default_enabled,omitempty" json:"default_enabled,omitempty"`
	ExitGroup             string           `yaml:"exit_group,omitempty" json:"exit_group,omitempty"`
	Exits                 []string         `yaml:"exits,omitempty" json:"exits,omitempty"`
	PinManualExit         *bool            `yaml:"pin_manual_exit,omitempty" json:"pin_manual_exit,omitempty"`
	AutoFailover          *bool            `yaml:"auto_failover,omitempty" json:"auto_failover,omitempty"`
	AutoFailback          *bool            `yaml:"auto_failback,omitempty" json:"auto_failback,omitempty"`
	FailoverInterval      string           `yaml:"failover_interval,omitempty" json:"failover_interval,omitempty"`
	FailoverThreshold     int              `yaml:"failover_threshold,omitempty" json:"failover_threshold,omitempty"`
	StandbyWarmupInterval string           `yaml:"standby_warmup_interval,omitempty" json:"standby_warmup_interval,omitempty"`
	StandbyWarmupCount    int              `yaml:"standby_warmup_count,omitempty" json:"standby_warmup_count,omitempty"`
	SplitRoutes           []SplitRouteSpec `yaml:"split_routes,omitempty" json:"split_routes,omitempty"`
}

// VPNPanelSpec configures the local loopback web control panel.
type VPNPanelSpec struct {
	Enabled     *bool    `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Listen      string   `yaml:"listen,omitempty" json:"listen,omitempty"`
	StateDir    string   `yaml:"state_dir,omitempty" json:"state_dir,omitempty"`
	AlwaysOn    *bool    `yaml:"always_on,omitempty" json:"always_on,omitempty"`
	DNS         []string `yaml:"dns,omitempty" json:"dns,omitempty"`
	BypassCIDRs []string `yaml:"bypass_cidrs,omitempty" json:"bypass_cidrs,omitempty"`
}

// PhoneVPNNodeOverride overrides network.phone_vpn settings on a phone issuer node.
type PhoneVPNNodeOverride struct {
	Enabled     *bool    `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	PoolCIDR    string   `yaml:"pool_cidr,omitempty" json:"pool_cidr,omitempty"`
	AdminGroups []string `yaml:"admin_groups,omitempty" json:"admin_groups,omitempty"`
	DefaultTTL  string   `yaml:"default_ttl,omitempty" json:"default_ttl,omitempty"`
	StateFile   string   `yaml:"state_file,omitempty" json:"state_file,omitempty"`
	ExitGroup   string   `yaml:"exit_group,omitempty" json:"exit_group,omitempty"`
	Exits       []string `yaml:"exits,omitempty" json:"exits,omitempty"`
	IssuerCert  string   `yaml:"issuer_cert,omitempty" json:"issuer_cert,omitempty"`
	IssuerKey   string   `yaml:"issuer_key,omitempty" json:"issuer_key,omitempty"`
	RootCACert  string   `yaml:"root_ca_cert,omitempty" json:"root_ca_cert,omitempty"`
	PeerCACert  string   `yaml:"peer_ca_cert,omitempty" json:"peer_ca_cert,omitempty"`
}

// NodeProfile is a reusable template merged between defaults and nodes.
type NodeProfile struct {
	Role                    string                   `yaml:"role,omitempty" json:"role,omitempty"`
	Platform                string                   `yaml:"platform,omitempty" json:"platform,omitempty"`
	DC                      string                   `yaml:"dc,omitempty" json:"dc,omitempty"`
	Groups                  []string                 `yaml:"groups,omitempty" json:"groups,omitempty"`
	CertSubnets             []string                 `yaml:"cert_subnets,omitempty" json:"cert_subnets,omitempty"`
	PKILayout               string                   `yaml:"pki_layout,omitempty" json:"pki_layout,omitempty"`
	PKIDir                  string                   `yaml:"pki_dir,omitempty" json:"pki_dir,omitempty"`
	CertFilePrefix          string                   `yaml:"cert_file_prefix,omitempty" json:"cert_file_prefix,omitempty"`
	UseExtraCAs             *bool                    `yaml:"use_extra_cas,omitempty" json:"use_extra_cas,omitempty"`
	IssuerCert              string                   `yaml:"issuer_cert,omitempty" json:"issuer_cert,omitempty"`
	TunDev                  string                   `yaml:"tun_dev,omitempty" json:"tun_dev,omitempty"`
	MTU                     int                      `yaml:"mtu,omitempty" json:"mtu,omitempty"`
	LowMTU                  *bool                    `yaml:"low_mtu,omitempty" json:"low_mtu,omitempty"`
	TxQueue                 *int                     `yaml:"tx_queue,omitempty" json:"tx_queue,omitempty"`
	DropLocalBroadcast      *bool                    `yaml:"drop_local_broadcast,omitempty" json:"drop_local_broadcast,omitempty"`
	DropMulticast           *bool                    `yaml:"drop_multicast,omitempty" json:"drop_multicast,omitempty"`
	Listen                  *ListenConfig            `yaml:"listen,omitempty" json:"listen,omitempty"`
	BindHost                string                   `yaml:"bind_host,omitempty" json:"bind_host,omitempty"`
	Port                    *int                     `yaml:"port,omitempty" json:"port,omitempty"`
	Uplinks                 []UplinkSpec             `yaml:"uplinks,omitempty" json:"uplinks,omitempty"`
	HidePrivate             *bool                    `yaml:"hide_private,omitempty" json:"hide_private,omitempty"`
	NoDirectCIDRs           []string                 `yaml:"nodirect_cidrs,omitempty" json:"nodirect_cidrs,omitempty"`
	NoDirectHideLocal       *bool                    `yaml:"nodirect_hide_local,omitempty" json:"nodirect_hide_local,omitempty"`
	AmLighthouse            *bool                    `yaml:"am_lighthouse,omitempty" json:"am_lighthouse,omitempty"`
	NoBootstrap             *bool                    `yaml:"nobootstrap,omitempty" json:"nobootstrap,omitempty"`
	Lighthouse              *LighthouseConfig        `yaml:"lighthouse,omitempty" json:"lighthouse,omitempty"`
	AmRelay                 *bool                    `yaml:"am_relay,omitempty" json:"am_relay,omitempty"`
	UseRelays               *bool                    `yaml:"use_relays,omitempty" json:"use_relays,omitempty"`
	Relays                  []string                 `yaml:"relays,omitempty" json:"relays,omitempty"`
	UseMap                  *bool                    `yaml:"use_map,omitempty" json:"use_map,omitempty"`
	UseChains               *bool                    `yaml:"use_chains,omitempty" json:"use_chains,omitempty"`
	Timers                  *TimersConfig            `yaml:"timers,omitempty" json:"timers,omitempty"`
	Handshakes              *HandshakesConfig        `yaml:"handshakes,omitempty" json:"handshakes,omitempty"`
	Punchy                  *PunchyConfig            `yaml:"punchy,omitempty" json:"punchy,omitempty"`
	FirewallConntrack       *FirewallConntrackConfig `yaml:"firewall_conntrack,omitempty" json:"firewall_conntrack,omitempty"`
	ExitNAT                 *ExitNATSpec             `yaml:"exit_nat,omitempty" json:"exit_nat,omitempty"`
	EgressProxy             *EgressProxySpec         `yaml:"egress_proxy,omitempty" json:"egress_proxy,omitempty"`
	ProxyRouter             string                   `yaml:"proxy_router,omitempty" json:"proxy_router,omitempty"`
	ProxyRouterOverride     *ProxyRouterProfile      `yaml:"proxy_router_override,omitempty" json:"proxy_router_override,omitempty"`
	ExitClient              *ExitClientSpec          `yaml:"exit_client,omitempty" json:"exit_client,omitempty"`
	VPNPanel                *VPNPanelSpec            `yaml:"vpn_panel,omitempty" json:"vpn_panel,omitempty"`
	PhoneIssuer             *bool                    `yaml:"phone_issuer,omitempty" json:"phone_issuer,omitempty"`
	PhoneVPN                *PhoneVPNNodeOverride    `yaml:"phone_vpn,omitempty" json:"phone_vpn,omitempty"`
	MeshDNS                 *MeshDNSSpec             `yaml:"mesh_dns,omitempty" json:"mesh_dns,omitempty"`
	FirewallPolicies        []string                 `yaml:"firewall_policies,omitempty" json:"firewall_policies,omitempty"`
	FirewallInbound         []FirewallRule           `yaml:"firewall_inbound,omitempty" json:"firewall_inbound,omitempty"`
	FirewallOutbound        []FirewallRule           `yaml:"firewall_outbound,omitempty" json:"firewall_outbound,omitempty"`
	FirewallReplaceOutbound *bool                    `yaml:"firewall_replace_outbound,omitempty" json:"firewall_replace_outbound,omitempty"`
	StatusPort              *int                     `yaml:"status_port,omitempty" json:"status_port,omitempty"`
	Stats                   *StatsSpec               `yaml:"stats,omitempty" json:"stats,omitempty"`
	Logging                 *LoggingSpec             `yaml:"logging,omitempty" json:"logging,omitempty"`
	RawOverrides            map[string]any           `yaml:"raw_overrides,omitempty" json:"raw_overrides,omitempty"`
}

// NodeSpec declares one mesh node and its per-node overrides.
type NodeSpec struct {
	ID                      string                   `yaml:"id" json:"id"`
	Name                    string                   `yaml:"name" json:"name"`
	VPNIP                   string                   `yaml:"vpn_ip" json:"vpn_ip"`
	Role                    string                   `yaml:"role,omitempty" json:"role,omitempty"`
	Profile                 string                   `yaml:"profile,omitempty" json:"profile,omitempty"`
	Profiles                []string                 `yaml:"profiles,omitempty" json:"profiles,omitempty"`
	Platform                string                   `yaml:"platform,omitempty" json:"platform,omitempty"`
	DC                      string                   `yaml:"dc,omitempty" json:"dc,omitempty"`
	Groups                  []string                 `yaml:"groups,omitempty" json:"groups,omitempty"`
	CertSubnets             []string                 `yaml:"cert_subnets,omitempty" json:"cert_subnets,omitempty"`
	Offline                 bool                     `yaml:"offline,omitempty" json:"offline,omitempty"`
	Revoked                 bool                     `yaml:"revoked,omitempty" json:"revoked,omitempty"`
	RevokedCertSHA          []string                 `yaml:"revoked_cert_sha,omitempty" json:"revoked_cert_sha,omitempty"`
	PKILayout               string                   `yaml:"pki_layout,omitempty" json:"pki_layout,omitempty"`
	PKIDir                  string                   `yaml:"pki_dir,omitempty" json:"pki_dir,omitempty"`
	CertFilePrefix          string                   `yaml:"cert_file_prefix,omitempty" json:"cert_file_prefix,omitempty"`
	UseExtraCAs             *bool                    `yaml:"use_extra_cas,omitempty" json:"use_extra_cas,omitempty"`
	IssuerCert              string                   `yaml:"issuer_cert,omitempty" json:"issuer_cert,omitempty"`
	TunDev                  string                   `yaml:"tun_dev,omitempty" json:"tun_dev,omitempty"`
	MTU                     int                      `yaml:"mtu,omitempty" json:"mtu,omitempty"`
	LowMTU                  *bool                    `yaml:"low_mtu,omitempty" json:"low_mtu,omitempty"`
	TxQueue                 *int                     `yaml:"tx_queue,omitempty" json:"tx_queue,omitempty"`
	DropLocalBroadcast      *bool                    `yaml:"drop_local_broadcast,omitempty" json:"drop_local_broadcast,omitempty"`
	DropMulticast           *bool                    `yaml:"drop_multicast,omitempty" json:"drop_multicast,omitempty"`
	Listen                  *ListenConfig            `yaml:"listen,omitempty" json:"listen,omitempty"`
	PublicEndpoints         []string                 `yaml:"public_endpoints,omitempty" json:"public_endpoints,omitempty"`
	LANEndpoints            []string                 `yaml:"lan_endpoints,omitempty" json:"lan_endpoints,omitempty"`
	BindHost                string                   `yaml:"bind_host,omitempty" json:"bind_host,omitempty"`
	AdvertiseAddrs          []string                 `yaml:"advertise_addrs,omitempty" json:"advertise_addrs,omitempty"`
	Port                    *int                     `yaml:"port,omitempty" json:"port,omitempty"`
	Uplinks                 []UplinkSpec             `yaml:"uplinks,omitempty" json:"uplinks,omitempty"`
	HidePrivate             *bool                    `yaml:"hide_private,omitempty" json:"hide_private,omitempty"`
	NoDirectCIDRs           []string                 `yaml:"nodirect_cidrs,omitempty" json:"nodirect_cidrs,omitempty"`
	NoDirectHideLocal       *bool                    `yaml:"nodirect_hide_local,omitempty" json:"nodirect_hide_local,omitempty"`
	AmLighthouse            *bool                    `yaml:"am_lighthouse,omitempty" json:"am_lighthouse,omitempty"`
	NoBootstrap             *bool                    `yaml:"nobootstrap,omitempty" json:"nobootstrap,omitempty"`
	Lighthouse              *LighthouseConfig        `yaml:"lighthouse,omitempty" json:"lighthouse,omitempty"`
	SyncWith                []string                 `yaml:"sync_with,omitempty" json:"sync_with,omitempty"`
	AmRelay                 *bool                    `yaml:"am_relay,omitempty" json:"am_relay,omitempty"`
	UseRelays               *bool                    `yaml:"use_relays,omitempty" json:"use_relays,omitempty"`
	Relays                  []string                 `yaml:"relays,omitempty" json:"relays,omitempty"`
	UseMap                  *bool                    `yaml:"use_map,omitempty" json:"use_map,omitempty"`
	UseChains               *bool                    `yaml:"use_chains,omitempty" json:"use_chains,omitempty"`
	Timers                  *TimersConfig            `yaml:"timers,omitempty" json:"timers,omitempty"`
	Handshakes              *HandshakesConfig        `yaml:"handshakes,omitempty" json:"handshakes,omitempty"`
	Punchy                  *PunchyConfig            `yaml:"punchy,omitempty" json:"punchy,omitempty"`
	FirewallConntrack       *FirewallConntrackConfig `yaml:"firewall_conntrack,omitempty" json:"firewall_conntrack,omitempty"`
	ExitNAT                 *ExitNATSpec             `yaml:"exit_nat,omitempty" json:"exit_nat,omitempty"`
	EgressProxy             *EgressProxySpec         `yaml:"egress_proxy,omitempty" json:"egress_proxy,omitempty"`
	ProxyRouter             string                   `yaml:"proxy_router,omitempty" json:"proxy_router,omitempty"`
	ProxyRouterOverride     *ProxyRouterProfile      `yaml:"proxy_router_override,omitempty" json:"proxy_router_override,omitempty"`
	ExitClient              *ExitClientSpec          `yaml:"exit_client,omitempty" json:"exit_client,omitempty"`
	VPNPanel                *VPNPanelSpec            `yaml:"vpn_panel,omitempty" json:"vpn_panel,omitempty"`
	PhoneIssuer             *bool                    `yaml:"phone_issuer,omitempty" json:"phone_issuer,omitempty"`
	PhoneVPN                *PhoneVPNNodeOverride    `yaml:"phone_vpn,omitempty" json:"phone_vpn,omitempty"`
	MeshDNS                 *MeshDNSSpec             `yaml:"mesh_dns,omitempty" json:"mesh_dns,omitempty"`
	FirewallPolicies        []string                 `yaml:"firewall_policies,omitempty" json:"firewall_policies,omitempty"`
	FirewallInbound         []FirewallRule           `yaml:"firewall_inbound,omitempty" json:"firewall_inbound,omitempty"`
	FirewallOutbound        []FirewallRule           `yaml:"firewall_outbound,omitempty" json:"firewall_outbound,omitempty"`
	FirewallReplaceOutbound *bool                    `yaml:"firewall_replace_outbound,omitempty" json:"firewall_replace_outbound,omitempty"`
	StatusPort              *int                     `yaml:"status_port,omitempty" json:"status_port,omitempty"`
	Stats                   *StatsSpec               `yaml:"stats,omitempty" json:"stats,omitempty"`
	Logging                 *LoggingSpec             `yaml:"logging,omitempty" json:"logging,omitempty"`
	RawOverrides            map[string]any           `yaml:"raw_overrides,omitempty" json:"raw_overrides,omitempty"`
}

// IsActive reports whether a node participates in the active mesh topology.
func (n *NodeSpec) IsActive() bool {
	return n != nil && !n.Offline && !n.Revoked
}

// ProfileNames returns the ordered profile list applied to a node.
func (n *NodeSpec) ProfileNames() []string {
	var out []string
	if strings.TrimSpace(n.Profile) != "" {
		out = append(out, strings.TrimSpace(n.Profile))
	}
	for _, p := range n.Profiles {
		p = strings.TrimSpace(p)
		if p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// NodeByID finds a node by exact ID.
func (t *Topology) NodeByID(id string) (*NodeSpec, bool) {
	for i := range t.Nodes {
		if t.Nodes[i].ID == id {
			return &t.Nodes[i], true
		}
	}
	return nil, false
}

// ResolveNodeRef finds a node by ID or canonical VPN IP.
func (t *Topology) ResolveNodeRef(ref string) (*NodeSpec, bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, false
	}
	for i := range t.Nodes {
		if t.Nodes[i].ID == ref {
			return &t.Nodes[i], true
		}
	}
	if addr, err := netip.ParseAddr(ref); err == nil {
		u := addr.Unmap()
		for i := range t.Nodes {
			if na, err := netip.ParseAddr(strings.TrimSpace(t.Nodes[i].VPNIP)); err == nil && na.Unmap() == u {
				return &t.Nodes[i], true
			}
		}
	}
	return nil, false
}

// ResolveNodeIP resolves a node ID or literal IP address into a canonical IP string.
func (t *Topology) ResolveNodeIP(ref string) (string, bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", false
	}
	if n, ok := t.ResolveNodeRef(ref); ok {
		if addr, err := netip.ParseAddr(strings.TrimSpace(n.VPNIP)); err == nil {
			return addr.Unmap().String(), true
		}
		return strings.TrimSpace(n.VPNIP), true
	}
	if addr, err := netip.ParseAddr(ref); err == nil && addr.IsValid() && !addr.IsUnspecified() && !addr.Is4In6() {
		return addr.Unmap().String(), true
	}
	return "", false
}

// ActiveNodes returns all non-offline, non-revoked nodes in declaration order.
func (t *Topology) ActiveNodes() []*NodeSpec {
	out := make([]*NodeSpec, 0, len(t.Nodes))
	for i := range t.Nodes {
		if t.Nodes[i].IsActive() {
			out = append(out, &t.Nodes[i])
		}
	}
	return out
}

// ParseMark parses a decimal or hex ("0x...") Linux SO_MARK value in [0, math.MaxInt32].
func ParseMark(raw string) (int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(s, 0, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid mark %q: %w", raw, err)
	}
	if n < 0 || n > math.MaxInt32 {
		return 0, fmt.Errorf("mark %q out of range", raw)
	}
	return int(n), nil
}

var validRoles = map[string]struct{}{
	"lighthouse": {},
	"front":      {},
	"relay":      {},
	"exit":       {},
	"server":     {},
	"desktop":    {},
	"phone":      {},
	"container":  {},
	"worker":     {},
}

var validPKILayouts = map[string]struct{}{
	"":        {},
	"docker":  {},
	"linux":   {},
	"macos":   {},
	"windows": {},
}

// Validate performs comprehensive structural, cross-reference, and semantic validation of the topology.
func (t *Topology) Validate() error {
	if t == nil {
		return errors.New("topology is nil")
	}
	if t.Version != SchemaVersion {
		return fmt.Errorf("unsupported topology version %d (expected %d)", t.Version, SchemaVersion)
	}

	netPrefix, err := parseStrictPrefix("network.cidr", t.Network.CIDR)
	if err != nil {
		return err
	}
	if netPrefix.Bits() == 0 {
		return fmt.Errorf("network.cidr %q must not be /0", t.Network.CIDR)
	}
	if t.Network.DNSDomain != "" {
		if err := validateDNSName("network.dns_domain", t.Network.DNSDomain); err != nil {
			return err
		}
	}
	if t.Network.Cipher != "" && t.Network.Cipher != "aes" && t.Network.Cipher != "chachapoly" {
		return fmt.Errorf("network.cipher %q must be \"aes\" or \"chachapoly\"", t.Network.Cipher)
	}
	if t.Network.CertDuration != "" {
		if err := validatePosDuration("network.cert_duration", t.Network.CertDuration); err != nil {
			return err
		}
	}
	if err := validateMTUOpt("network.default_mtu", t.Network.DefaultMTU); err != nil {
		return err
	}
	if err := validateMTUOpt("network.low_mtu", t.Network.LowMTU); err != nil {
		return err
	}
	if err := validateMTUOpt("network.mobile_mtu", t.Network.MobileMTU); err != nil {
		return err
	}
	if err := validatePrefixList("network.preferred_ranges", t.Network.PreferredRanges); err != nil {
		return err
	}
	if err := validatePrefixList("network.serve_deny_cidrs", t.Network.ServeDenyCIDRs); err != nil {
		return err
	}
	if err := validatePrefixList("network.isolated_exit_cidrs", t.Network.IsolatedExitCIDRs); err != nil {
		return err
	}
	if err := validatePrefixList("network.isolated_exit_deny_cidrs", t.Network.IsolatedExitDenyCIDRs); err != nil {
		return err
	}

	var phonePool netip.Prefix
	if t.Network.PhoneVPN != nil {
		if t.Network.PhoneVPN.PoolCIDR != "" {
			phonePool, err = parsePhonePoolPrefix("network.phone_vpn.pool_cidr", t.Network.PhoneVPN.PoolCIDR)
			if err != nil {
				return err
			}
			if !prefixWithin(phonePool, netPrefix) {
				return fmt.Errorf("network.phone_vpn.pool_cidr %s must be contained within network.cidr %s", phonePool, netPrefix)
			}
		}
		if t.Network.PhoneVPN.DefaultTTL != "" {
			if err := validatePosDuration("network.phone_vpn.default_ttl", t.Network.PhoneVPN.DefaultTTL); err != nil {
				return err
			}
		}
	}

	if _, ok := validPKILayouts[t.Defaults.PKILayout]; !ok {
		return fmt.Errorf("defaults.pki_layout %q is invalid", t.Defaults.PKILayout)
	}
	if err := validateDefaults(&t.Defaults); err != nil {
		return err
	}

	for profName, prof := range t.Profiles {
		if strings.TrimSpace(profName) == "" {
			return errors.New("profiles contains an empty profile name")
		}
		if err := t.validateProfile(profName, &prof); err != nil {
			return err
		}
	}

	for fpName, fp := range t.FirewallPolicies {
		if strings.TrimSpace(fpName) == "" {
			return errors.New("firewall_policies contains an empty policy name")
		}
		if err := validateFirewallPolicy(fpName, &fp); err != nil {
			return err
		}
	}

	if len(t.Nodes) == 0 {
		return errors.New("topology must define at least one node")
	}

	seenID := make(map[string]struct{}, len(t.Nodes))
	seenName := make(map[string]struct{}, len(t.Nodes))
	seenIP := make(map[netip.Addr]struct{}, len(t.Nodes))

	for i := range t.Nodes {
		n := &t.Nodes[i]
		prefix := fmt.Sprintf("nodes[%d]", i)
		id := strings.TrimSpace(n.ID)
		if id == "" {
			return fmt.Errorf("%s.id is required", prefix)
		}
		if _, dup := seenID[id]; dup {
			return fmt.Errorf("%s: duplicate node id %q", prefix, id)
		}
		seenID[id] = struct{}{}

		name := strings.TrimSpace(n.Name)
		if name == "" {
			return fmt.Errorf("node %q: name is required", id)
		}
		if _, dup := seenName[name]; dup {
			return fmt.Errorf("node %q: duplicate node name %q", id, name)
		}
		seenName[name] = struct{}{}

		ip, err := parseStrictAddr(fmt.Sprintf("node %q vpn_ip", id), n.VPNIP)
		if err != nil {
			return err
		}
		if !netPrefix.Contains(ip) {
			return fmt.Errorf("node %q: vpn_ip %s is outside network.cidr %s", id, ip, netPrefix)
		}
		if _, dup := seenIP[ip]; dup {
			return fmt.Errorf("node %q: duplicate vpn_ip %s", id, ip)
		}
		seenIP[ip] = struct{}{}

		for _, profName := range n.ProfileNames() {
			if _, ok := t.Profiles[profName]; !ok {
				return fmt.Errorf("node %q: unknown profile %q", id, profName)
			}
		}

		if n.Port != nil && len(n.Uplinks) > 0 {
			return fmt.Errorf("node %q: port and uplinks are mutually exclusive", id)
		}
	}

	// Validate exit_groups now that node IDs/IPs are indexed.
	for egName, eg := range t.ExitGroups {
		if strings.TrimSpace(egName) == "" {
			return errors.New("exit_groups contains an empty group name")
		}
		if len(eg.Exits) == 0 {
			return fmt.Errorf("exit_groups.%s.exits must not be empty", egName)
		}
		for i, ref := range eg.Exits {
			if target, ok := t.ResolveNodeRef(ref); ok {
				if !target.IsActive() {
					return fmt.Errorf("exit_groups.%s.exits[%d] %q references offline or revoked node %q", egName, i, ref, target.ID)
				}
				continue
			}
			if _, ok := t.ResolveNodeIP(ref); !ok {
				return fmt.Errorf("exit_groups.%s.exits[%d] %q does not resolve to a valid node ID or IP", egName, i, ref)
			}
		}
	}

	// Validate network.phone_vpn references.
	if t.Network.PhoneVPN != nil {
		if t.Network.PhoneVPN.ExitGroup != "" {
			if _, ok := t.ExitGroups[t.Network.PhoneVPN.ExitGroup]; !ok {
				return fmt.Errorf("network.phone_vpn.exit_group references unknown exit_group %q", t.Network.PhoneVPN.ExitGroup)
			}
		}
		for i, ref := range t.Network.PhoneVPN.Exits {
			if _, ok := t.ResolveNodeIP(ref); !ok {
				return fmt.Errorf("network.phone_vpn.exits[%d] %q does not resolve to a valid node ID or IP", i, ref)
			}
		}
	}

	// Validate isolated_exit_allowed_targets (node ID, IP, or CIDR).
	for i, target := range t.Network.IsolatedExitAllowedTargets {
		if _, ok := t.ResolveNodeIP(target); ok {
			continue
		}
		if _, err := parseStrictPrefix(fmt.Sprintf("network.isolated_exit_allowed_targets[%d]", i), target); err != nil {
			return fmt.Errorf("network.isolated_exit_allowed_targets[%d] %q must be a valid node ID, IP, or CIDR", i, target)
		}
	}

	// Validate domain_routes.
	for i, dr := range t.DomainRoutes {
		prefix := fmt.Sprintf("domain_routes[%d]", i)
		if strings.TrimSpace(dr.Pattern) == "" {
			return fmt.Errorf("%s.pattern is required", prefix)
		}
		hasDirect := dr.Action != ""
		hasGroup := strings.TrimSpace(dr.ExitGroup) != ""
		hasIP := strings.TrimSpace(dr.ExitIP) != ""
		count := 0
		if hasDirect {
			count++
		}
		if hasGroup {
			count++
		}
		if hasIP {
			count++
		}
		if count != 1 {
			return fmt.Errorf("%s: specify exactly one of action: direct, exit_group, or exit_ip", prefix)
		}
		if hasDirect && dr.Action != "direct" {
			return fmt.Errorf("%s.action %q is invalid (only \"direct\" is allowed)", prefix, dr.Action)
		}
		if hasGroup {
			if _, ok := t.ExitGroups[dr.ExitGroup]; !ok {
				return fmt.Errorf("%s.exit_group references unknown exit_group %q", prefix, dr.ExitGroup)
			}
		}
		if hasIP {
			if _, ok := t.ResolveNodeIP(dr.ExitIP); !ok {
				return fmt.Errorf("%s.exit_ip %q does not resolve to a valid node ID or IP", prefix, dr.ExitIP)
			}
		}
	}

	// Validate named proxy_routers.
	for prName, pr := range t.ProxyRouters {
		if strings.TrimSpace(prName) == "" {
			return errors.New("proxy_routers contains an empty profile name")
		}
		if err := t.validateProxyRouter(fmt.Sprintf("proxy_routers.%s", prName), &pr); err != nil {
			return err
		}
	}

	// Resolve effective config for each node and validate node-level semantics.
	resolvedByID := make(map[string]*resolvedNode, len(t.Nodes))
	activeLighthouses := 0

	for i := range t.Nodes {
		n := &t.Nodes[i]
		rn, err := resolveNode(t, n)
		if err != nil {
			return err
		}
		resolvedByID[n.ID] = rn

		if rn.Role != "" {
			if _, ok := validRoles[rn.Role]; !ok {
				return fmt.Errorf("node %q: invalid role %q", n.ID, rn.Role)
			}
		}
		if _, ok := validPKILayouts[rn.PKILayout]; !ok {
			return fmt.Errorf("node %q: invalid pki_layout %q", n.ID, rn.PKILayout)
		}

		// Static nodes must not overlap phone_vpn.pool_cidr.
		if phonePool.IsValid() && rn.Role != "phone" {
			ip := netip.MustParseAddr(strings.TrimSpace(n.VPNIP)).Unmap()
			if phonePool.Contains(ip) {
				return fmt.Errorf("node %q: vpn_ip %s overlaps network.phone_vpn.pool_cidr %s", n.ID, ip, phonePool)
			}
		}

		if err := validateMTUOpt(fmt.Sprintf("node %q mtu", n.ID), rn.MTU); err != nil {
			return err
		}
		if rn.TxQueue < 0 {
			return fmt.Errorf("node %q: tx_queue must be >= 0, got %d", n.ID, rn.TxQueue)
		}
		if rn.StatusPort < 0 || rn.StatusPort > 65535 {
			return fmt.Errorf("node %q: status_port %d out of range 0..65535", n.ID, rn.StatusPort)
		}
		if err := validateListenConfig(fmt.Sprintf("node %q listen", n.ID), rn.Listen); err != nil {
			return err
		}
		if err := validateLighthouseConfig(fmt.Sprintf("node %q lighthouse", n.ID), rn.Lighthouse); err != nil {
			return err
		}
		if rn.BindHost != "" {
			if err := validateBindHost(fmt.Sprintf("node %q bind_host", n.ID), rn.BindHost); err != nil {
				return err
			}
		}
		if err := validatePrefixList(fmt.Sprintf("node %q cert_subnets", n.ID), rn.CertSubnets); err != nil {
			return err
		}
		if err := validatePrefixList(fmt.Sprintf("node %q nodirect_cidrs", n.ID), rn.NoDirectCIDRs); err != nil {
			return err
		}
		if err := validateEndpointList(fmt.Sprintf("node %q public_endpoints", n.ID), n.PublicEndpoints); err != nil {
			return err
		}
		if err := validateEndpointList(fmt.Sprintf("node %q lan_endpoints", n.ID), n.LANEndpoints); err != nil {
			return err
		}
		if err := validateEndpointList(fmt.Sprintf("node %q advertise_addrs", n.ID), n.AdvertiseAddrs); err != nil {
			return err
		}

		if rn.Port != nil && len(rn.Uplinks) > 0 {
			return fmt.Errorf("node %q: port and uplinks are mutually exclusive", n.ID)
		}
		if rn.Port != nil && (*rn.Port < 0 || *rn.Port > 65535) {
			return fmt.Errorf("node %q: port %d out of range 0..65535", n.ID, *rn.Port)
		}
		if len(rn.Uplinks) > 0 {
			if err := validateUplinks(fmt.Sprintf("node %q uplinks", n.ID), rn.Uplinks, rn.AmLighthouse); err != nil {
				return err
			}
		}

		for j, ref := range n.SyncWith {
			if target, ok := t.ResolveNodeRef(ref); ok {
				if !target.IsActive() {
					return fmt.Errorf("node %q sync_with[%d] %q references offline or revoked node %q", n.ID, j, ref, target.ID)
				}
				continue
			}
			if _, ok := t.ResolveNodeIP(ref); !ok {
				return fmt.Errorf("node %q sync_with[%d] %q does not resolve to a valid node ID or IP", n.ID, j, ref)
			}
		}
		for j, ref := range rn.Relays {
			if target, ok := t.ResolveNodeRef(ref); ok {
				if !target.IsActive() {
					return fmt.Errorf("node %q relays[%d] %q references offline or revoked node %q", n.ID, j, ref, target.ID)
				}
				continue
			}
			if _, ok := t.ResolveNodeIP(ref); !ok {
				return fmt.Errorf("node %q relays[%d] %q does not resolve to a valid node ID or IP", n.ID, j, ref)
			}
		}

		if rn.AmLighthouse && n.IsActive() {
			if len(n.PublicEndpoints) == 0 && len(n.LANEndpoints) == 0 && strings.TrimSpace(rn.BindHost) == "" {
				return fmt.Errorf("active lighthouse %q must define at least one endpoint (public_endpoints, lan_endpoints, or bind_host)", n.ID)
			}
			hasFixedPort := (rn.Port != nil && *rn.Port > 0) || (len(rn.Uplinks) > 0 && rn.Uplinks[0].Port > 0)
			if !hasFixedPort {
				return fmt.Errorf("active lighthouse %q must configure a fixed listen port or uplinks[0].port", n.ID)
			}
			activeLighthouses++
		}

		if err := validateExitNATForNode(n.ID, rn.ExitNAT, rn.CertSubnets); err != nil {
			return err
		}
		if err := validateEgressProxyForNode(n.ID, rn.EgressProxy); err != nil {
			return err
		}
		if rn.ProxyRouter != "" {
			if _, ok := t.ProxyRouters[rn.ProxyRouter]; !ok {
				return fmt.Errorf("node %q: unknown proxy_router %q", n.ID, rn.ProxyRouter)
			}
		}
		if rn.ProxyRouter != "" || rn.ProxyRouterOverride != nil {
			mergedPR := mergeEffectiveProxyRouter(t, rn)
			if err := t.validateProxyRouter(fmt.Sprintf("node %q effective proxy_router", n.ID), mergedPR); err != nil {
				return err
			}
		}
		if err := t.validateExitClientForNode(n.ID, rn.ExitClient); err != nil {
			return err
		}
		if err := validateVPNPanelForNode(n.ID, rn.VPNPanel); err != nil {
			return err
		}
		if err := t.validatePhoneVPNOverrideForNode(n.ID, rn.PhoneVPN, netPrefix); err != nil {
			return err
		}
		if err := validateMeshDNSForNode(fmt.Sprintf("node %q mesh_dns", n.ID), rn.MeshDNS); err != nil {
			return err
		}
		if err := validateTimers(fmt.Sprintf("node %q timers", n.ID), rn.Timers); err != nil {
			return err
		}
		if err := validateHandshakes(fmt.Sprintf("node %q handshakes", n.ID), rn.Handshakes); err != nil {
			return err
		}
		if err := validatePunchy(fmt.Sprintf("node %q punchy", n.ID), rn.Punchy); err != nil {
			return err
		}
		if err := validateConntrack(fmt.Sprintf("node %q firewall_conntrack", n.ID), rn.FirewallConntrack); err != nil {
			return err
		}
		if err := validateStats(fmt.Sprintf("node %q stats", n.ID), rn.Stats); err != nil {
			return err
		}

		// Validate firewall policies and rules, including exit_nat_only enforcement.
		for _, fpName := range rn.FirewallPolicies {
			if _, ok := t.FirewallPolicies[fpName]; !ok {
				return fmt.Errorf("node %q: unknown firewall_policy %q", n.ID, fpName)
			}
		}
		exitNatActive := rn.ExitNAT != nil && rn.ExitNAT.Mode != ""
		inRules, outRules := collectNodeFirewallRules(t, rn)
		for j, r := range inRules {
			if err := validateFirewallRule(fmt.Sprintf("node %q firewall.inbound[%d]", n.ID, j), r, true); err != nil {
				return err
			}
			if r.ExitNatOnly != nil && *r.ExitNatOnly && !exitNatActive {
				return fmt.Errorf("node %q firewall.inbound[%d]: exit_nat_only requires exit_nat to be enabled on the node", n.ID, j)
			}
		}
		for j, r := range outRules {
			if err := validateFirewallRule(fmt.Sprintf("node %q firewall.outbound[%d]", n.ID, j), r, false); err != nil {
				return err
			}
		}
	}

	if activeLighthouses == 0 {
		return errors.New("topology must have at least one active (non-offline, non-revoked) lighthouse")
	}

	// Validate dynamic proxy_router pools resolve to >=1 upstream on every active node.
	for i := range t.Nodes {
		n := &t.Nodes[i]
		if !n.IsActive() {
			continue
		}
		rn := resolvedByID[n.ID]
		if rn.ProxyRouter == "" && rn.ProxyRouterOverride == nil {
			continue
		}
		mergedPR := mergeEffectiveProxyRouter(t, rn)
		for poolName, ps := range mergedPR.Pools {
			if _, err := resolveProxyPoolUpstreams(t, poolName, ps, resolvedByID); err != nil {
				return fmt.Errorf("node %q effective proxy_router.pools.%s: %w", n.ID, poolName, err)
			}
		}
	}

	// Validate pair_mtu.
	for i, pm := range t.PairMTU {
		prefix := fmt.Sprintf("pair_mtu[%d]", i)
		if pm.MTU < 500 || pm.MTU > 65535 {
			return fmt.Errorf("%s.mtu %d must be between 500 and 65535", prefix, pm.MTU)
		}
		n0, ok0 := t.ResolveNodeRef(pm.Nodes[0])
		if !ok0 {
			return fmt.Errorf("%s.nodes[0] %q references unknown node", prefix, pm.Nodes[0])
		}
		n1, ok1 := t.ResolveNodeRef(pm.Nodes[1])
		if !ok1 {
			return fmt.Errorf("%s.nodes[1] %q references unknown node", prefix, pm.Nodes[1])
		}
		if n0.ID == n1.ID {
			return fmt.Errorf("%s: pair must reference two distinct nodes (both resolved to %q)", prefix, n0.ID)
		}
	}

	// Validate relay_chains.
	for i, chain := range t.RelayChains {
		prefix := fmt.Sprintf("relay_chains[%d]", i)
		if len(chain) < 2 {
			return fmt.Errorf("%s: relay chain must contain at least 2 nodes", prefix)
		}
		seen := make(map[string]struct{}, len(chain))
		for j, ref := range chain {
			n, ok := t.ResolveNodeRef(ref)
			if !ok {
				return fmt.Errorf("%s[%d] %q references unknown node", prefix, j, ref)
			}
			if _, dup := seen[n.ID]; dup {
				return fmt.Errorf("%s[%d]: duplicate node %q in relay chain", prefix, j, n.ID)
			}
			seen[n.ID] = struct{}{}
			if !n.IsActive() {
				return fmt.Errorf("%s[%d]: node %q is offline or revoked", prefix, j, n.ID)
			}
			rn := resolvedByID[n.ID]
			if rn == nil || !rn.AmRelay {
				return fmt.Errorf("%s[%d]: node %q does not have am_relay enabled", prefix, j, n.ID)
			}
		}
	}

	return nil
}

func (t *Topology) validateProfile(name string, p *NodeProfile) error {
	prefix := fmt.Sprintf("profiles.%s", name)
	if p.Role != "" {
		if _, ok := validRoles[p.Role]; !ok {
			return fmt.Errorf("%s.role %q is invalid", prefix, p.Role)
		}
	}
	if _, ok := validPKILayouts[p.PKILayout]; !ok {
		return fmt.Errorf("%s.pki_layout %q is invalid", prefix, p.PKILayout)
	}
	if p.TxQueue != nil && *p.TxQueue < 0 {
		return fmt.Errorf("%s.tx_queue must be >= 0, got %d", prefix, *p.TxQueue)
	}
	if p.StatusPort != nil && (*p.StatusPort < 0 || *p.StatusPort > 65535) {
		return fmt.Errorf("%s.status_port %d out of range 0..65535", prefix, *p.StatusPort)
	}
	if err := validateListenConfig(prefix+".listen", p.Listen); err != nil {
		return err
	}
	if err := validateLighthouseConfig(prefix+".lighthouse", p.Lighthouse); err != nil {
		return err
	}
	if p.BindHost != "" {
		if err := validateBindHost(prefix+".bind_host", p.BindHost); err != nil {
			return err
		}
	}
	if p.Port != nil && len(p.Uplinks) > 0 {
		return fmt.Errorf("%s: port and uplinks are mutually exclusive", prefix)
	}
	if p.Port != nil && (*p.Port < 0 || *p.Port > 65535) {
		return fmt.Errorf("%s.port %d out of range 0..65535", prefix, *p.Port)
	}
	if len(p.Uplinks) > 0 {
		amLH := p.AmLighthouse != nil && *p.AmLighthouse
		if err := validateUplinks(prefix+".uplinks", p.Uplinks, amLH); err != nil {
			return err
		}
	}
	if err := validateMTUOpt(prefix+".mtu", p.MTU); err != nil {
		return err
	}
	if err := validatePrefixList(prefix+".cert_subnets", p.CertSubnets); err != nil {
		return err
	}
	if err := validatePrefixList(prefix+".nodirect_cidrs", p.NoDirectCIDRs); err != nil {
		return err
	}
	for _, fpName := range p.FirewallPolicies {
		if _, ok := t.FirewallPolicies[fpName]; !ok {
			return fmt.Errorf("%s.firewall_policies references unknown policy %q", prefix, fpName)
		}
	}
	if p.ProxyRouter != "" {
		if _, ok := t.ProxyRouters[p.ProxyRouter]; !ok {
			return fmt.Errorf("%s.proxy_router references unknown profile %q", prefix, p.ProxyRouter)
		}
	}
	return nil
}

func validateDefaults(d *DefaultsConfig) error {
	if d.TxQueue != nil && *d.TxQueue < 0 {
		return fmt.Errorf("defaults.tx_queue must be >= 0, got %d", *d.TxQueue)
	}
	if d.StatusPort != nil && (*d.StatusPort < 0 || *d.StatusPort > 65535) {
		return fmt.Errorf("defaults.status_port %d out of range 0..65535", *d.StatusPort)
	}
	if err := validateListenConfig("defaults.listen", d.Listen); err != nil {
		return err
	}
	if err := validateLighthouseConfig("defaults.lighthouse", d.Lighthouse); err != nil {
		return err
	}
	if err := validateTimers("defaults.timers", d.Timers); err != nil {
		return err
	}
	if err := validateHandshakes("defaults.handshakes", d.Handshakes); err != nil {
		return err
	}
	if err := validatePunchy("defaults.punchy", d.Punchy); err != nil {
		return err
	}
	if err := validateConntrack("defaults.firewall_conntrack", d.FirewallConntrack); err != nil {
		return err
	}
	if err := validateStats("defaults.stats", d.Stats); err != nil {
		return err
	}
	if err := validateMeshDNSForNode("defaults.mesh_dns", d.MeshDNS); err != nil {
		return err
	}
	return nil
}

func validateListenConfig(prefix string, lc *ListenConfig) error {
	if lc == nil {
		return nil
	}
	if lc.ReadBuffer < 0 {
		return fmt.Errorf("%s.read_buffer must be >= 0, got %d", prefix, lc.ReadBuffer)
	}
	if lc.WriteBuffer < 0 {
		return fmt.Errorf("%s.write_buffer must be >= 0, got %d", prefix, lc.WriteBuffer)
	}
	if lc.Routines < 0 {
		return fmt.Errorf("%s.routines must be >= 0, got %d", prefix, lc.Routines)
	}
	return nil
}

func validateLighthouseConfig(prefix string, lh *LighthouseConfig) error {
	if lh == nil {
		return nil
	}
	if lh.Interval < 0 {
		return fmt.Errorf("%s.interval must be >= 0, got %d", prefix, lh.Interval)
	}
	if lh.LinkReportInterval != "" {
		if err := validateNonNegDuration(prefix+".link_report_interval", lh.LinkReportInterval); err != nil {
			return err
		}
	}
	if lh.MapPushInterval != "" {
		if err := validateNonNegDuration(prefix+".map_push_interval", lh.MapPushInterval); err != nil {
			return err
		}
	}
	return nil
}

func validateFirewallPolicy(name string, fp *FirewallPolicy) error {
	prefix := fmt.Sprintf("firewall_policies.%s", name)
	if fp.InboundAction != "" && fp.InboundAction != "drop" && fp.InboundAction != "reject" {
		return fmt.Errorf("%s.inbound_action %q must be \"drop\" or \"reject\"", prefix, fp.InboundAction)
	}
	if fp.OutboundAction != "" && fp.OutboundAction != "drop" && fp.OutboundAction != "reject" {
		return fmt.Errorf("%s.outbound_action %q must be \"drop\" or \"reject\"", prefix, fp.OutboundAction)
	}
	for i, r := range fp.Inbound {
		if err := validateFirewallRule(fmt.Sprintf("%s.inbound[%d]", prefix, i), r, true); err != nil {
			return err
		}
	}
	for i, r := range fp.Outbound {
		if err := validateFirewallRule(fmt.Sprintf("%s.outbound[%d]", prefix, i), r, false); err != nil {
			return err
		}
	}
	return nil
}

func validateFirewallRule(field string, r FirewallRule, inbound bool) error {
	if r.ExitNatOnly != nil && *r.ExitNatOnly && !inbound {
		return fmt.Errorf("%s: exit_nat_only is only valid on inbound rules", field)
	}
	if r.Port != "" && r.Code != "" {
		return fmt.Errorf("%s: only one of port or code may be set", field)
	}
	if r.Port != "" {
		if err := validateFirewallPort(field+".port", r.Port); err != nil {
			return err
		}
	}
	switch r.Proto {
	case "any", "tcp", "udp", "icmp":
	default:
		return fmt.Errorf("%s: invalid proto %q (must be any, tcp, udp, or icmp)", field, r.Proto)
	}
	if r.Host == "" && r.Group == "" && len(r.Groups) == 0 && r.CIDR == "" && r.LocalCIDR == "" && r.CAName == "" && r.CASha == "" {
		return fmt.Errorf("%s: at least one of host, group, groups, cidr, local_cidr, ca_name, or ca_sha is required", field)
	}
	if r.CIDR != "" && r.CIDR != "any" {
		if _, err := parseStrictPrefix(field+".cidr", r.CIDR); err != nil {
			return err
		}
	}
	if r.LocalCIDR != "" && r.LocalCIDR != "any" {
		if _, err := parseStrictPrefix(field+".local_cidr", r.LocalCIDR); err != nil {
			return err
		}
	}
	return nil
}

func validateFirewallPort(field, raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" || s == "any" || s == "fragment" {
		return nil
	}
	if strings.Contains(s, "-") {
		parts := strings.Split(s, "-")
		if len(parts) != 2 {
			return fmt.Errorf("%s %q is not a valid port range", field, raw)
		}
		start, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		end, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil || start < 0 || end > 65535 || start > end {
			return fmt.Errorf("%s %q is not a valid port range (0..65535)", field, raw)
		}
		return nil
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 0 || p > 65535 {
		return fmt.Errorf("%s %q must be \"any\", \"fragment\", port 0..65535, or start-end range", field, raw)
	}
	return nil
}

func validateUplinks(field string, ups []UplinkSpec, amLighthouse bool) error {
	if len(ups) > MaxUplinks {
		return fmt.Errorf("%s has %d entries, at most %d allowed", field, len(ups), MaxUplinks)
	}
	seenName := make(map[string]struct{}, len(ups))
	seenBind := make(map[string]struct{}, len(ups))
	for i, u := range ups {
		if strings.TrimSpace(u.Name) == "" {
			return fmt.Errorf("%s[%d]: name is required", field, i)
		}
		if _, dup := seenName[u.Name]; dup {
			return fmt.Errorf("%s[%d]: duplicate uplink name %q", field, i, u.Name)
		}
		seenName[u.Name] = struct{}{}
		if u.Port < 0 || u.Port > 65535 {
			return fmt.Errorf("%s[%d] %q: port %d out of range 0..65535", field, i, u.Name, u.Port)
		}
		if _, err := ParseMark(u.Mark); err != nil {
			return fmt.Errorf("%s[%d] %q: %w", field, i, u.Name, err)
		}
		host := strings.TrimSpace(u.Host)
		if host == "" {
			host = "0.0.0.0"
		} else if err := validateBindHost(fmt.Sprintf("%s[%d].host", field, i), host); err != nil {
			return err
		}
		if u.Port > 0 {
			bind := net.JoinHostPort(host, strconv.Itoa(u.Port))
			if _, dup := seenBind[bind]; dup {
				return fmt.Errorf("%s[%d] %q: duplicate bind %s", field, i, u.Name, bind)
			}
			seenBind[bind] = struct{}{}
		}
	}
	if amLighthouse && len(ups) > 0 && ups[0].Port == 0 {
		return fmt.Errorf("%s[0] %q: primary uplink on a lighthouse must set a fixed port", field, ups[0].Name)
	}
	return nil
}

func validateExitNATForNode(nodeID string, spec *ExitNATSpec, certSubnets []string) error {
	if spec == nil || spec.Mode == "" {
		return nil
	}
	prefix := fmt.Sprintf("node %q exit_nat", nodeID)
	switch spec.Mode {
	case "internet", "lan":
	default:
		return fmt.Errorf("%s.mode %q must be \"internet\" or \"lan\"", prefix, spec.Mode)
	}
	if _, err := ParseMark(spec.Mark); err != nil {
		return fmt.Errorf("%s.mark: %w", prefix, err)
	}
	if err := validateMTUOpt(prefix+".mtu", spec.MTU); err != nil {
		return err
	}
	if spec.MaxTCPConns < 0 {
		return fmt.Errorf("%s.max_tcp_conns must be >= 0, got %d", prefix, spec.MaxTCPConns)
	}
	if spec.MaxUDPSessions < 0 {
		return fmt.Errorf("%s.max_udp_sessions must be >= 0, got %d", prefix, spec.MaxUDPSessions)
	}
	if err := validatePrefixList(prefix+".allow_cidrs", spec.AllowCIDRs); err != nil {
		return err
	}
	if spec.DenyCIDRs != nil {
		if err := validatePrefixList(prefix+".deny_cidrs", *spec.DenyCIDRs); err != nil {
			return err
		}
	}
	if spec.IsolatedDenyCIDRs != nil {
		if err := validatePrefixList(prefix+".isolated_deny_cidrs", *spec.IsolatedDenyCIDRs); err != nil {
			return err
		}
	}
	if spec.TCPDialTimeout != "" {
		if err := validatePosDuration(prefix+".tcp_dial_timeout", spec.TCPDialTimeout); err != nil {
			return err
		}
	}
	if spec.TCPIdleTimeout != "" {
		if err := validatePosDuration(prefix+".tcp_idle_timeout", spec.TCPIdleTimeout); err != nil {
			return err
		}
	}
	if spec.UDPIdleTimeout != "" {
		if err := validatePosDuration(prefix+".udp_idle_timeout", spec.UDPIdleTimeout); err != nil {
			return err
		}
	}

	hasDefaultCertSubnet := hasDefaultRouteCIDR(certSubnets)
	hasDefaultAllow := hasDefaultRouteCIDR(spec.AllowCIDRs)

	switch spec.Mode {
	case "internet":
		if !hasDefaultCertSubnet {
			return fmt.Errorf("%s: mode \"internet\" requires \"0.0.0.0/0\" or \"::/0\" in cert_subnets", prefix)
		}
	case "lan":
		if hasDefaultCertSubnet {
			return fmt.Errorf("%s: mode \"lan\" forbids \"0.0.0.0/0\" or \"::/0\" in cert_subnets", prefix)
		}
		if hasDefaultAllow {
			return fmt.Errorf("%s: mode \"lan\" forbids \"0.0.0.0/0\" or \"::/0\" in allow_cidrs", prefix)
		}
		if len(certSubnets) == 0 && len(spec.AllowCIDRs) == 0 {
			return fmt.Errorf("%s: mode \"lan\" requires at least one explicit CIDR in cert_subnets or allow_cidrs", prefix)
		}
	}
	return nil
}

func validateEgressProxyForNode(nodeID string, spec *EgressProxySpec) error {
	if spec == nil || spec.Enabled == nil || !*spec.Enabled {
		return nil
	}
	prefix := fmt.Sprintf("node %q egress_proxy", nodeID)
	if spec.Port < 0 || spec.Port > 65535 {
		return fmt.Errorf("%s.port %d out of range", prefix, spec.Port)
	}
	if spec.MaxConns < 0 {
		return fmt.Errorf("%s.max_conns must be >= 0, got %d", prefix, spec.MaxConns)
	}
	socks := spec.AllowSocks5 == nil || *spec.AllowSocks5
	httpConn := spec.AllowHTTPConnect == nil || *spec.AllowHTTPConnect
	if !socks && !httpConn {
		return fmt.Errorf("%s: at least one of allow_socks5 or allow_http_connect must be true", prefix)
	}
	if _, err := ParseMark(spec.Mark); err != nil {
		return fmt.Errorf("%s.mark: %w", prefix, err)
	}
	if err := validatePrefixList(prefix+".allow_cidrs", spec.AllowCIDRs); err != nil {
		return err
	}
	if spec.DenyCIDRs != nil {
		if err := validatePrefixList(prefix+".deny_cidrs", *spec.DenyCIDRs); err != nil {
			return err
		}
	}
	if spec.DialTimeout != "" {
		if err := validatePosDuration(prefix+".dial_timeout", spec.DialTimeout); err != nil {
			return err
		}
	}
	if spec.IdleTimeout != "" {
		if err := validatePosDuration(prefix+".idle_timeout", spec.IdleTimeout); err != nil {
			return err
		}
	}
	return nil
}

func (t *Topology) validateProxyRouter(prefix string, pr *ProxyRouterProfile) error {
	if _, err := ParseMark(pr.Mark); err != nil {
		return fmt.Errorf("%s.mark: %w", prefix, err)
	}
	if pr.MaxConns < 0 {
		return fmt.Errorf("%s.max_conns must be >= 0, got %d", prefix, pr.MaxConns)
	}
	if err := validatePrefixList(prefix+".allow_cidrs", pr.AllowCIDRs); err != nil {
		return err
	}
	if pr.DenyCIDRs != nil {
		if err := validatePrefixList(prefix+".deny_cidrs", *pr.DenyCIDRs); err != nil {
			return err
		}
	}
	if pr.DialTimeout != "" {
		if err := validatePosDuration(prefix+".dial_timeout", pr.DialTimeout); err != nil {
			return err
		}
	}
	if pr.IdleTimeout != "" {
		if err := validatePosDuration(prefix+".idle_timeout", pr.IdleTimeout); err != nil {
			return err
		}
	}
	if pr.FailureCooldown != "" {
		if err := validatePosDuration(prefix+".failure_cooldown", pr.FailureCooldown); err != nil {
			return err
		}
	}
	for poolName, pool := range pr.Pools {
		if strings.TrimSpace(poolName) == "" {
			return fmt.Errorf("%s.pools contains an empty pool name", prefix)
		}
		if len(pool.Upstreams) == 0 && len(pool.NodeGroups) == 0 && strings.TrimSpace(pool.DC) == "" {
			return fmt.Errorf("%s.pools.%s must define upstreams or dynamic node_groups/dc", prefix, poolName)
		}
		if pool.Port < 0 || pool.Port > 65535 {
			return fmt.Errorf("%s.pools.%s.port %d out of range", prefix, poolName, pool.Port)
		}
		if pool.Strategy != "" && pool.Strategy != "lowest_rtt" && pool.Strategy != "ordered" {
			return fmt.Errorf("%s.pools.%s.strategy %q must be \"lowest_rtt\" or \"ordered\"", prefix, poolName, pool.Strategy)
		}
		for i, up := range pool.Upstreams {
			host, portStr, err := net.SplitHostPort(strings.TrimSpace(up))
			if err != nil {
				return fmt.Errorf("%s.pools.%s.upstreams[%d] %q: must be host:port", prefix, poolName, i, up)
			}
			port, err := strconv.Atoi(portStr)
			if err != nil || port <= 0 || port > 65535 {
				return fmt.Errorf("%s.pools.%s.upstreams[%d] %q: invalid port", prefix, poolName, i, up)
			}
			if _, ok := t.ResolveNodeIP(host); !ok {
				return fmt.Errorf("%s.pools.%s.upstreams[%d] %q: unknown node ID or invalid IP %q", prefix, poolName, i, up, host)
			}
		}
	}
	if len(pr.Listeners) == 0 {
		return fmt.Errorf("%s.listeners must not be empty", prefix)
	}
	seenListen := make(map[string]struct{}, len(pr.Listeners))
	for i, l := range pr.Listeners {
		lPrefix := fmt.Sprintf("%s.listeners[%d]", prefix, i)
		if err := validateHostPortLiteral(lPrefix+".listen", l.Listen); err != nil {
			return err
		}
		if _, dup := seenListen[l.Listen]; dup {
			return fmt.Errorf("%s: duplicate listen address %q", lPrefix, l.Listen)
		}
		seenListen[l.Listen] = struct{}{}
		hasPool := strings.TrimSpace(l.DefaultPool) != ""
		hasAction := strings.TrimSpace(l.DefaultAction) != ""
		if hasPool && hasAction {
			return fmt.Errorf("%s: default_pool and default_action are mutually exclusive", lPrefix)
		}
		if hasPool {
			if _, ok := pr.Pools[l.DefaultPool]; !ok {
				return fmt.Errorf("%s.default_pool references unknown pool %q", lPrefix, l.DefaultPool)
			}
		}
		if hasAction && l.DefaultAction != "direct" && l.DefaultAction != "deny" {
			return fmt.Errorf("%s.default_action %q must be \"direct\" or \"deny\"", lPrefix, l.DefaultAction)
		}
		for ri, rule := range l.Rules {
			rPrefix := fmt.Sprintf("%s.rules[%d]", lPrefix, ri)
			rHasPool := strings.TrimSpace(rule.Pool) != ""
			rHasAction := strings.TrimSpace(rule.Action) != ""
			if rHasPool == rHasAction {
				return fmt.Errorf("%s: specify exactly one of pool or action", rPrefix)
			}
			if rHasPool {
				if _, ok := pr.Pools[rule.Pool]; !ok {
					return fmt.Errorf("%s.pool references unknown pool %q", rPrefix, rule.Pool)
				}
			} else if rule.Action != "direct" && rule.Action != "deny" {
				return fmt.Errorf("%s.action %q must be \"direct\" or \"deny\"", rPrefix, rule.Action)
			}
			if len(rule.Domains) == 0 {
				return fmt.Errorf("%s.domains must not be empty", rPrefix)
			}
		}
	}
	return nil
}

func (t *Topology) validateExitClientForNode(nodeID string, ec *ExitClientSpec) error {
	if ec == nil {
		return nil
	}
	prefix := fmt.Sprintf("node %q exit_client", nodeID)
	if ec.FailoverThreshold < 0 {
		return fmt.Errorf("%s.failover_threshold must be >= 0, got %d", prefix, ec.FailoverThreshold)
	}
	if ec.StandbyWarmupCount < 0 {
		return fmt.Errorf("%s.standby_warmup_count must be >= 0, got %d", prefix, ec.StandbyWarmupCount)
	}
	if ec.ExitGroup != "" {
		if _, ok := t.ExitGroups[ec.ExitGroup]; !ok {
			return fmt.Errorf("%s.exit_group references unknown exit_group %q", prefix, ec.ExitGroup)
		}
	}
	for i, ref := range ec.Exits {
		if _, ok := t.ResolveNodeIP(ref); !ok {
			return fmt.Errorf("%s.exits[%d] %q does not resolve to a valid node ID or IP", prefix, i, ref)
		}
	}
	if ec.FailoverInterval != "" {
		if err := validatePosDuration(prefix+".failover_interval", ec.FailoverInterval); err != nil {
			return err
		}
	}
	if ec.StandbyWarmupInterval != "" && ec.StandbyWarmupInterval != "0" {
		if err := validateNonNegDuration(prefix+".standby_warmup_interval", ec.StandbyWarmupInterval); err != nil {
			return err
		}
	}
	for i, sr := range ec.SplitRoutes {
		srPrefix := fmt.Sprintf("%s.split_routes[%d]", prefix, i)
		if _, err := parseStrictPrefix(srPrefix+".cidr", sr.CIDR); err != nil {
			return err
		}
		hasVia := strings.TrimSpace(sr.Via) != ""
		if sr.Direct == hasVia {
			return fmt.Errorf("%s: specify either direct: true or via", srPrefix)
		}
		if hasVia {
			if _, ok := t.ResolveNodeIP(sr.Via); !ok {
				return fmt.Errorf("%s.via %q does not resolve to a valid node ID or IP", srPrefix, sr.Via)
			}
		}
	}
	return nil
}

func validateVPNPanelForNode(nodeID string, vp *VPNPanelSpec) error {
	if vp == nil || vp.Enabled == nil || !*vp.Enabled {
		return nil
	}
	prefix := fmt.Sprintf("node %q vpn_panel", nodeID)
	if vp.Listen != "" {
		if _, _, err := net.SplitHostPort(vp.Listen); err != nil {
			return fmt.Errorf("%s.listen %q must be host:port", prefix, vp.Listen)
		}
	}
	for i, d := range vp.DNS {
		if _, err := parseStrictAddr(fmt.Sprintf("%s.dns[%d]", prefix, i), d); err != nil {
			return err
		}
	}
	if err := validatePrefixList(prefix+".bypass_cidrs", vp.BypassCIDRs); err != nil {
		return err
	}
	return nil
}

func (t *Topology) validatePhoneVPNOverrideForNode(nodeID string, pv *PhoneVPNNodeOverride, netPrefix netip.Prefix) error {
	if pv == nil {
		return nil
	}
	prefix := fmt.Sprintf("node %q phone_vpn", nodeID)
	if pv.PoolCIDR != "" {
		p, err := parsePhonePoolPrefix(prefix+".pool_cidr", pv.PoolCIDR)
		if err != nil {
			return err
		}
		if !prefixWithin(p, netPrefix) {
			return fmt.Errorf("%s.pool_cidr %s must be contained within network.cidr %s", prefix, p, netPrefix)
		}
	}
	if pv.DefaultTTL != "" {
		if err := validatePosDuration(prefix+".default_ttl", pv.DefaultTTL); err != nil {
			return err
		}
	}
	if pv.ExitGroup != "" {
		if _, ok := t.ExitGroups[pv.ExitGroup]; !ok {
			return fmt.Errorf("%s.exit_group references unknown exit_group %q", prefix, pv.ExitGroup)
		}
	}
	for i, ref := range pv.Exits {
		if _, ok := t.ResolveNodeIP(ref); !ok {
			return fmt.Errorf("%s.exits[%d] %q does not resolve to a valid node ID or IP", prefix, i, ref)
		}
	}
	return nil
}

func validateMeshDNSForNode(prefix string, md *MeshDNSSpec) error {
	if md == nil {
		return nil
	}
	if md.Listen != "" {
		if err := validateHostPortLiteral(prefix+".listen", md.Listen); err != nil {
			return err
		}
	}
	if md.Domain != "" {
		if err := validateDNSName(prefix+".domain", md.Domain); err != nil {
			return err
		}
	}
	for i, up := range md.Upstreams {
		s := strings.TrimSpace(up)
		if s == "" {
			return fmt.Errorf("%s.upstreams[%d] must not be empty", prefix, i)
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			if addr.IsUnspecified() || addr.Is4In6() {
				return fmt.Errorf("%s.upstreams[%d] %q is not a valid upstream IP", prefix, i, up)
			}
			continue
		}
		if err := validateHostPortLiteral(fmt.Sprintf("%s.upstreams[%d]", prefix, i), s); err != nil {
			return err
		}
	}
	var minTTL, maxTTL time.Duration
	if md.MinTTL != "" {
		d, err := time.ParseDuration(strings.TrimSpace(md.MinTTL))
		if err != nil || d <= 0 {
			return fmt.Errorf("%s.min_ttl %q must be a positive duration", prefix, md.MinTTL)
		}
		minTTL = d
	}
	if md.MaxTTL != "" {
		d, err := time.ParseDuration(strings.TrimSpace(md.MaxTTL))
		if err != nil || d <= 0 {
			return fmt.Errorf("%s.max_ttl %q must be a positive duration", prefix, md.MaxTTL)
		}
		maxTTL = d
	}
	if minTTL > 0 && maxTTL > 0 && minTTL > maxTTL {
		return fmt.Errorf("%s.min_ttl (%s) must be <= max_ttl (%s)", prefix, minTTL, maxTTL)
	}
	if md.HostTTL != "" {
		if err := validatePosDuration(prefix+".host_ttl", md.HostTTL); err != nil {
			return err
		}
	}
	return nil
}

func validateTimers(prefix string, tm *TimersConfig) error {
	if tm == nil {
		return nil
	}
	if tm.PathProbeSpread != nil && *tm.PathProbeSpread < 0 {
		return fmt.Errorf("%s.path_probe_spread must be >= 0, got %d", prefix, *tm.PathProbeSpread)
	}
	for k, v := range map[string]string{
		"path_probe_interval":         tm.PathProbeInterval,
		"path_probe_margin":           tm.PathProbeMargin,
		"bulk_probe_interval":         tm.BulkProbeInterval,
		"relay_direct_retry_interval": tm.RelayDirectRetryInterval,
		"rehandshake_interval":        tm.RehandshakeInterval,
	} {
		if v != "" {
			if err := validateNonNegDuration(prefix+"."+k, v); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateHandshakes(prefix string, h *HandshakesConfig) error {
	if h == nil {
		return nil
	}
	if h.TryInterval != "" {
		if err := validatePosDuration(prefix+".try_interval", h.TryInterval); err != nil {
			return err
		}
	}
	if h.Retries != nil && *h.Retries < 0 {
		return fmt.Errorf("%s.retries must be >= 0, got %d", prefix, *h.Retries)
	}
	if h.CachedPackets != nil && *h.CachedPackets < 0 {
		return fmt.Errorf("%s.cached_packets must be >= 0, got %d", prefix, *h.CachedPackets)
	}
	return nil
}

func validatePunchy(prefix string, p *PunchyConfig) error {
	if p == nil {
		return nil
	}
	if p.Delay != "" {
		if err := validatePosDuration(prefix+".delay", p.Delay); err != nil {
			return err
		}
	}
	if p.RespondDelay != "" {
		if err := validatePosDuration(prefix+".respond_delay", p.RespondDelay); err != nil {
			return err
		}
	}
	return nil
}

func validateConntrack(prefix string, ct *FirewallConntrackConfig) error {
	if ct == nil {
		return nil
	}
	for k, v := range map[string]string{
		"tcp_timeout":     ct.TCPTimeout,
		"udp_timeout":     ct.UDPTimeout,
		"default_timeout": ct.DefaultTimeout,
	} {
		if v != "" {
			if err := validatePosDuration(prefix+"."+k, v); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateStats(prefix string, st *StatsSpec) error {
	if st == nil {
		return nil
	}
	if st.Port < 0 || st.Port > 65535 {
		return fmt.Errorf("%s.port %d out of range", prefix, st.Port)
	}
	if st.Interval != "" {
		if err := validatePosDuration(prefix+".interval", st.Interval); err != nil {
			return err
		}
	}
	return nil
}

func parseStrictPrefix(field, raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, fmt.Errorf("%s is required", field)
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%s %q: %w", field, raw, err)
	}
	if p.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("%s %q: IPv4-mapped IPv6 prefix is not allowed", field, raw)
	}
	return p.Masked(), nil
}

func prefixWithin(sub, parent netip.Prefix) bool {
	if !sub.IsValid() || !parent.IsValid() {
		return false
	}
	sub = sub.Masked()
	parent = parent.Masked()
	return sub.Addr().Is4() == parent.Addr().Is4() && parent.Bits() <= sub.Bits() && parent.Contains(sub.Addr())
}

func parsePhonePoolPrefix(field, raw string) (netip.Prefix, error) {
	p, err := parseStrictPrefix(field, raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	if p.Bits() == 0 {
		return netip.Prefix{}, fmt.Errorf("%s %q: /0 is not allowed", field, raw)
	}
	if p.Addr().Is4() && p.Bits() > 30 {
		return netip.Prefix{}, fmt.Errorf("%s %q: IPv4 pool must be /30 or larger", field, raw)
	}
	if p.Addr().Is6() && p.Bits() > 126 {
		return netip.Prefix{}, fmt.Errorf("%s %q: IPv6 pool must be /126 or larger", field, raw)
	}
	return p, nil
}

func parseStrictAddr(field, raw string) (netip.Addr, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, fmt.Errorf("%s is required", field)
	}
	a, err := netip.ParseAddr(s)
	if err != nil || !a.IsValid() || a.IsUnspecified() || a.Is4In6() {
		return netip.Addr{}, fmt.Errorf("%s %q is not a valid IP address", field, raw)
	}
	return a.Unmap(), nil
}

func validateBindHost(field, raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" || s == "[::]" {
		return nil
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		if addr.Is4In6() || addr.Zone() != "" {
			return fmt.Errorf("%s %q is not a valid bind IP", field, raw)
		}
		return nil
	}
	return validateDNSName(field, s)
}

func validateDNSName(field, raw string) error {
	s := strings.TrimSuffix(strings.TrimSpace(raw), ".")
	if s == "" || len(s) > 253 {
		return fmt.Errorf("%s %q must be a valid DNS name (1..253 chars)", field, raw)
	}
	if strings.HasPrefix(s, ".") || strings.Contains(s, "..") {
		return fmt.Errorf("%s %q contains an empty DNS label", field, raw)
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("%s %q has invalid label length", field, raw)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("%s %q has label starting or ending with '-'", field, raw)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'
			if !ok {
				return fmt.Errorf("%s %q contains invalid DNS character %q", field, raw, c)
			}
		}
	}
	return nil
}

func validatePrefixList(field string, list []string) error {
	for i, s := range list {
		if _, err := parseStrictPrefix(fmt.Sprintf("%s[%d]", field, i), s); err != nil {
			return err
		}
	}
	return nil
}

func validateEndpointList(field string, list []string) error {
	for i, ep := range list {
		host, portStr, err := net.SplitHostPort(strings.TrimSpace(ep))
		if err != nil || host == "" {
			return fmt.Errorf("%s[%d] %q must be host:port", field, i, ep)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 0 || port > 65535 {
			return fmt.Errorf("%s[%d] %q has invalid port %q", field, i, ep, portStr)
		}
	}
	return nil
}

func validateHostPortLiteral(field, raw string) error {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil || host == "" {
		return fmt.Errorf("%s %q must be ip:port", field, raw)
	}
	if _, err := netip.ParseAddr(host); err != nil {
		return fmt.Errorf("%s %q host must be a literal IP address", field, raw)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return fmt.Errorf("%s %q has invalid port %q", field, raw, portStr)
	}
	return nil
}

func validateMTUOpt(field string, mtu int) error {
	if mtu == 0 {
		return nil
	}
	if mtu < 500 || mtu > 65535 {
		return fmt.Errorf("%s %d must be between 500 and 65535", field, mtu)
	}
	return nil
}

func validatePosDuration(field, raw string) error {
	d, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("%s %q: %w", field, raw, err)
	}
	if d <= 0 {
		return fmt.Errorf("%s must be > 0, got %s", field, raw)
	}
	return nil
}

func validateNonNegDuration(field, raw string) error {
	s := strings.TrimSpace(raw)
	if s == "0" {
		return nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("%s %q: %w", field, raw, err)
	}
	if d < 0 {
		return fmt.Errorf("%s must be >= 0, got %s", field, raw)
	}
	return nil
}

func hasDefaultRouteCIDR(cidrs []string) bool {
	for _, raw := range cidrs {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err == nil && p.Masked().Bits() == 0 {
			return true
		}
	}
	return false
}
