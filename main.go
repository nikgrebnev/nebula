package nebula

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/slackhq/nebula/commands"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/cpupick"
	"github.com/slackhq/nebula/noiseutil"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/sshd"
	"github.com/slackhq/nebula/udp"
	"github.com/slackhq/nebula/util"
	"go.yaml.in/yaml/v3"
)

type m = map[string]any

// maxRoutines caps routines below the RejectHeadroom nonce gap so concurrent senders can't race the counter past wrap.
const maxRoutines = 1 << 16

// The reject headroom must exceed every sender that can be mid-reservation at once, about two per routine.
const _ = noiseutil.RejectHeadroom - 4*maxRoutines

func Main(c *config.C, configTest bool, buildVersion string, l *slog.Logger, deviceFactory overlay.DeviceFactory) (retcon *Control, reterr error) {
	ctx, cancel := context.WithCancel(context.Background())
	// The goroutines started below stop only when this context does, and only a caller holding the
	// Control can arrange that. Cancel whenever we are not handing one back, which covers an error
	// and a config test alike: a config test used to leave the lighthouse query worker, and a
	// hostname resolver per dns named static host, running for the life of the process.
	defer func() {
		if retcon == nil {
			cancel()
		}
	}()

	if buildVersion == "" {
		buildVersion = moduleVersion()
	}

	// Debug builds (-tags debug) serve pprof on :6060; a no-op otherwise.
	startPprofServer(ctx, l)

	// Print the config if in test, the exit comes later
	if configTest {
		b, err := yaml.Marshal(redactSettings(c.Settings))
		if err != nil {
			return nil, err
		}

		// Print the final config
		l.Info(string(b))
	}

	// Host DNS recovery is the one thing that touches the system this early: a previous run that crashed
	// may have left the resolver pointed at stale DNS configuration, and we want to clean that up in case
	// we're stuck in some kind of crash loop.
	//
	// A stanza that does not load is fatal, but recovery runs first: the broken stanza may be the
	// reason we are crash looping, and nothing else is going to put the host's resolver back.
	var hd *hostDNS
	var hdErr error
	if configTest {
		// Avoid actually building a manager when we're just validating the config. Doing so might
		// cause dnsconfig to log an error on unsupported hosts.
		_, hdErr = loadHostDNSConfig(c, c.GetBool("tun.disabled", false))
	} else {
		// Set up a hostDNS whether it's configured or not, so we can remove stale
		// host config in the event of a restart after an unclean shutdown.
		hd, hdErr = newHostDNSFromConfig(l, c)
		defer func() {
			if retcon == nil {
				hd.Restore()
			}
		}()
		// Start recovery before everything is up, to give us the best chance of recovering
		// in a persistent failure case.
		hd.Recover()
	}
	if hdErr != nil {
		return nil, util.ContextualizeIfNeeded("Failed to configure host DNS", hdErr)
	}

	pki, err := NewPKIFromConfig(l, c)
	if err != nil {
		return nil, util.ContextualizeIfNeeded("Failed to load PKI from config", err)
	}

	fw, err := NewFirewallFromConfig(l, pki.getCertState(), c)
	if err != nil {
		return nil, util.ContextualizeIfNeeded("Error while loading firewall rules", err)
	}
	l.Info("Firewall started", "firewallHashes", fw.GetRuleHashes())

	// The command registry is shared by every surface that exposes these commands, so a
	// command cannot reach one of them without reaching the others.
	cmdRegistry := commands.New()

	ssh, err := sshd.NewSSHServer(ctx, l.With("subsystem", "sshd"), cmdRegistry)
	if err != nil {
		return nil, util.ContextualizeIfNeeded("Error while creating SSH server", err)
	}
	wireSSHReload(l, ssh, c)
	var sshStart func()
	if c.GetBool("sshd.enabled", false) {
		sshStart, err = configSSH(l, ssh, c, nil)
		if err != nil {
			l.Warn("Failed to configure sshd, ssh debugging will not be available", "error", err)
			sshStart = nil
		}
	}

	////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
	// All non system modifying configuration consumption should live above this line
	// tun config, listeners, anything modifying the computer should be below
	////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

	var routines int

	// If `routines` is set, use that and ignore the specific values
	if routines = c.GetInt("routines", 0); routines != 0 {
		if routines < 1 {
			routines = 1
		}
	} else {
		// deprecated and undocumented
		tunQueues := c.GetInt("tun.routines", 1)
		udpQueues := c.GetInt("listen.routines", 1)
		routines = max(tunQueues, udpQueues)
		if routines != 1 {
			l.Warn("Setting tun.routines and listen.routines is deprecated. Use `routines` instead", "routines", routines)
		}
	}
	if routines > maxRoutines {
		l.Warn("Using multiple routines", "routines", maxRoutines, "clamped", true, "requestedRoutines", routines)
		routines = maxRoutines
	} else if routines > 1 {
		l.Info("Using multiple routines", "routines", routines)
	}

	// EXPERIMENTAL
	// Intentionally not documented yet while we do more testing and determine
	// a good default value.
	conntrackCacheTimeout := c.GetDuration("firewall.conntrack.routine_cache_timeout", 0)
	if routines > 1 && !c.IsSet("firewall.conntrack.routine_cache_timeout") {
		// Use a different default if we are running with multiple routines
		conntrackCacheTimeout = 1 * time.Second
	}
	if conntrackCacheTimeout > 0 {
		l.Info("Using routine-local conntrack cache", "duration", conntrackCacheTimeout)
	}

	var tun overlay.Device
	if !configTest {
		c.CatchHUP(ctx)

		if deviceFactory == nil {
			deviceFactory = overlay.NewDeviceFromConfig
		}

		tun, err = deviceFactory(c, l, pki.getCertState().myVpnNetworks, routines)
		if err != nil {
			return nil, util.ContextualizeIfNeeded("Failed to get a tun/tap device", err)
		}

		defer func() {
			if reterr != nil {
				tun.Close()
			}
		}()
	}

	// set up our UDP listener
	ups, err := parseUplinks(c, routines)
	if err != nil {
		return nil, util.ContextualizeIfNeeded("Invalid listen.uplinks", err)
	}
	udpConns := make([]udp.Conn, routines)
	var uplinks []UplinkConn

	// Callers get no handle to these until the Control is returned, release them on any error.
	defer func() {
		if reterr != nil {
			closeConns(udpConns)
			if len(uplinks) > 1 {
				for _, u := range uplinks[1:] {
					_ = u.Conn.Close()
				}
			}
		}
	}()

	if !configTest {
		udpConns, uplinks, err = openSockets(l, c, routines, ups)
		if err != nil {
			return nil, err
		}
	}

	hostMap := NewHostMapFromConfig(l, c)
	punchy := NewPunchyFromConfig(l, c, udpConns[0])
	connManager, err := newConnectionManagerFromConfig(l, c, hostMap, punchy)
	if err != nil {
		return nil, util.ContextualizeIfNeeded("Failed to initialize connection manager", err)
	}
	lightHouse, err := newLightHouseFromConfig(ctx, l, c, pki.getCertState(), udpConns[0], uplinkConnList(uplinks), punchy, configTest)
	if err != nil {
		return nil, util.ContextualizeIfNeeded("Failed to initialize lighthouse handler", err)
	}

	var messageMetrics *MessageMetrics
	if c.GetBool("stats.message_metrics", false) {
		messageMetrics = newMessageMetrics()
	} else {
		messageMetrics = newMessageMetricsOnlyRecvError()
	}

	tryInterval := c.GetDuration("handshakes.try_interval", DefaultHandshakeTryInterval)
	if tryInterval <= 0 {
		return nil, fmt.Errorf("handshakes.try_interval must be greater than 0, got: %s", tryInterval)
	}
	repairDelay, err := repairDelayFrom(c, tryInterval)
	if err != nil {
		return nil, util.ContextualizeIfNeeded("Failed to load handshake repair_delay", err)
	}
	maxPendingResponders, err := maxPendingRespondersFrom(c)
	if err != nil {
		return nil, util.ContextualizeIfNeeded("Failed to load handshake max_pending_responders", err)
	}
	maxRespondersPerPeer, err := maxRespondersPerPeerFrom(c)
	if err != nil {
		return nil, util.ContextualizeIfNeeded("Failed to load handshake max_responders_per_peer", err)
	}
	handshakeConfig := HandshakeConfig{
		tryInterval:          tryInterval,
		retries:              int64(c.GetInt("handshakes.retries", DefaultHandshakeRetries)),
		triggerBuffer:        c.GetInt("handshakes.trigger_buffer", DefaultHandshakeTriggerBuffer),
		cachedPackets:        c.GetInt("handshakes.cached_packets", DefaultHandshakeCachedPackets),
		repairDelay:          repairDelay,
		maxPendingResponders: maxPendingResponders,
		maxRespondersPerPeer: maxRespondersPerPeer,
		messageMetrics:       messageMetrics,
	}

	handshakeManager := NewHandshakeManager(l, hostMap, lightHouse, udpConns[0], handshakeConfig)
	lightHouse.handshakeTrigger = handshakeManager.trigger
	c.RegisterReloadCallback(handshakeManager.reloadRepairDelay)

	ds, err := newDnsServerFromConfig(ctx, l, pki, hostMap, c)
	if err != nil {
		l.Warn("Failed to start DNS responder", "error", err)
	}

	pinThreads := c.GetBool("tun.pin_threads", true)
	cpuAffinity := parseCpuAffinity(c, l, routines)
	if pinThreads && routines > 1 && len(cpuAffinity) == 0 && !configTest {
		// The operator didn't choose pin CPUs, so pick a default set that
		// prefers performance cores and doesn't stack co-located instances
		// onto allowed[0].

		// key is used to seed the spreading of routines->cores.
		// use PID if you want to ensure many different Nebulas in VMs or containers land on different cores
		// use port if you want to always end up on the same cores, ideal for benchmarking.
		key := uint64(os.Getpid()) //default to PID
		pinKeyStr := strings.ToLower(c.GetString("tun.pin_threads_key", ""))
		switch pinKeyStr {
		case "":
			l.Debug("tun.pin_threads_key is empty, using PID")
		case "pid":
			l.Debug("tun.pin_threads_key is PID")
		case "port":
			if ap, err := udpConns[0].LocalAddr(); err == nil && ap.Port() != 0 {
				l.Info("tun.pin_threads_key is port number")
				key = uint64(ap.Port())
			} else {
				l.Warn("Failed to get a port number for tun.pin_threads_key, falling back to PID", "error", err)
			}
		default:
			l.Warn("tun.pin_threads_key is invalid, using PID")
		}

		cpuAffinity = cpupick.Default(routines, key, l)
	}

	ifConfig := &InterfaceConfig{
		HostMap:               hostMap,
		Inside:                tun,
		Outside:               udpConns[0],
		Uplinks:               uplinks,
		pki:                   pki,
		Firewall:              fw,
		DnsServer:             ds,
		HandshakeManager:      handshakeManager,
		connectionManager:     connManager,
		lightHouse:            lightHouse,
		tryPromoteEvery:       c.GetUint32("counters.try_promote", defaultPromoteEvery),
		reQueryEvery:          c.GetUint32("counters.requery_every_packets", defaultReQueryEvery),
		reQueryWait:           c.GetDuration("timers.requery_wait_duration", defaultReQueryWait),
		DropLocalBroadcast:    c.GetBool("tun.drop_local_broadcast", false),
		DropMulticast:         c.GetBool("tun.drop_multicast", false),
		routines:              routines,
		MessageMetrics:        messageMetrics,
		version:               buildVersion,
		relayManager:          NewRelayManager(ctx, l, hostMap, c),
		punchy:                punchy,
		isolatedExit:          lightHouse.isolatedExit,
		ConntrackCacheTimeout: conntrackCacheTimeout,
		CpuAffinity:           cpuAffinity,
		PinThreads:            pinThreads,
		l:                     l,
	}

	exitNatEnabled, err := parseExitNatBool(c, "exit_nat.enabled", false)
	if err != nil {
		return nil, util.ContextualizeIfNeeded("Failed to configure exit_nat", err)
	}
	var exitNatPol *exitNatPolicy
	if exitNatEnabled {
		exitNatPol, err = parseExitNatPolicy(c)
		if err != nil {
			return nil, util.ContextualizeIfNeeded("Failed to configure exit_nat", err)
		}
	}

	egressProxyCfg, err := parseEgressProxyConfig(c, pki.getCertState().myVpnAddrs)
	if err != nil {
		return nil, util.ContextualizeIfNeeded("Failed to configure egress_proxy", err)
	}

	proxyRouterCfg, err := parseProxyRouterConfig(c, pki.getCertState().myVpnAddrs)
	if err != nil {
		return nil, util.ContextualizeIfNeeded("Failed to configure proxy_router", err)
	}

	exitClientCfg, err := parseExitClientConfig(c)
	if err != nil {
		return nil, util.ContextualizeIfNeeded("Failed to configure exit_client", err)
	}

	vpnPanelCfg, err := parseVpnPanelConfig(c)
	if err != nil {
		return nil, util.ContextualizeIfNeeded("Failed to configure vpn_panel", err)
	}

	phoneVpnCfg, err := parsePhoneVpnConfig(c)
	if err != nil {
		return nil, util.ContextualizeIfNeeded("Failed to configure phone_vpn", err)
	}

	meshDNSCfg, err := parseMeshDNSConfig(c)
	if err != nil {
		return nil, util.ContextualizeIfNeeded("Failed to configure mesh_dns", err)
	}

	controlPlaneCfg, err := parseControlPlaneRuntimeConfig(c)
	if err != nil {
		return nil, util.ContextualizeIfNeeded("Failed to configure control_plane", err)
	}

	syncAgentCfg, err := parseSyncAgentRuntimeConfig(c)
	if err != nil {
		return nil, util.ContextualizeIfNeeded("Failed to configure sync_agent", err)
	}
	var phoneIssuer *PhoneIssuer
	if phoneVpnCfg.Enabled {
		phoneIssuer, err = newPhoneIssuerFromConfig(phoneVpnCfg)
		if err != nil {
			return nil, util.ContextualizeIfNeeded("Failed to configure phone_vpn issuer", err)
		}
	}
	var vpnOS vpnOSDriver
	vpnStartupRecovered := false
	if !configTest && vpnPanelCfg.Enabled {
		vpnOS = newVpnOSDriver(l, vpnPanelCfg.StateDir)
		// Skip destructive crash recovery when Always-On desired state is active
		// so an existing PF killswitch stays fail-closed across daemon restarts.
		if !hasActiveAlwaysOnDesiredStateLogged(l, vpnPanelCfg.StateDir) {
			if err := vpnOS.Recover(); err != nil {
				l.Warn("Failed to recover leftover vpn_panel OS state", "error", err)
			}
			vpnStartupRecovered = true
		}
	}

	var ifce *Interface
	var emitStats func()
	if !configTest {
		ifce, err = NewInterface(ctx, ifConfig)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize interface: %s", err)
		}
		defer func() {
			if reterr != nil && ifce != nil {
				_ = ifce.Close()
			}
		}()

		ifce.writers = udpConns
		lightHouse.ifce = ifce

		if phoneVpnCfg.Enabled {
			phoneReg, err := newPhoneRegistry(l, phoneVpnCfg, ifce, lightHouse)
			if err != nil {
				return nil, util.ContextualizeIfNeeded("Failed to initialize phone_vpn", err)
			}
			ifce.phoneRegistry = phoneReg
			ifce.phoneIssuer = phoneIssuer
			lightHouse.phoneRegistry = phoneReg
			c.RegisterReloadCallback(phoneReg.reloadConfig)
		}

		if exitNatPol != nil {
			ifce.exitNat, err = newExitNatForInterface(ctx, l, c, ifce, exitNatPol)
			if err != nil {
				return nil, util.ContextualizeIfNeeded("Failed to start exit_nat", err)
			}
			defer func() {
				if reterr != nil && ifce.exitNat != nil {
					_ = ifce.exitNat.Close()
				}
			}()
		}

		if egressProxyCfg.Enabled {
			ifce.egressProxy, err = newEgressProxyForInterface(ctx, l, c, ifce, egressProxyCfg)
			if err != nil {
				return nil, util.ContextualizeIfNeeded("Failed to initialize egress_proxy", err)
			}
			defer func() {
				if reterr != nil && ifce.egressProxy != nil {
					_ = ifce.egressProxy.Close()
				}
			}()
		}

		if proxyRouterCfg.Enabled {
			ifce.proxyRouter, err = newProxyRouterForInterface(ctx, l, c, ifce, proxyRouterCfg)
			if err != nil {
				return nil, util.ContextualizeIfNeeded("Failed to initialize proxy_router", err)
			}
			defer func() {
				if reterr != nil && ifce.proxyRouter != nil {
					_ = ifce.proxyRouter.Close()
				}
			}()
		}

		ifce.exitClient, err = newExitClientForInterface(l, c, ifce, exitClientCfg)
		if err != nil {
			return nil, util.ContextualizeIfNeeded("Failed to initialize exit_client", err)
		}
		defer func() {
			if reterr != nil && ifce.exitClient != nil {
				_ = ifce.exitClient.Close()
			}
		}()

		ifce.RegisterConfigChangeCallbacks(c)
		// These are only read at startup
		c.RegisterReloadCallback(func(c *config.C, r *config.Reload) {
			r.RestartRequiredIfChanged(
				"routines", "tun.routines", "listen.routines", "firewall.conntrack.routine_cache_timeout",
				"listen.port", "listen.host", "listen.uplinks", "stats.message_metrics",
				"handshakes.try_interval", "handshakes.retries", "handshakes.trigger_buffer", "handshakes.cached_packets",
				// TODO: consider making responder caps reloadable (with proper shrink/drain handling).
				"handshakes.max_pending_responders", "handshakes.max_responders_per_peer",
				"tun.drop_local_broadcast", "tun.drop_multicast", "exit_nat.enabled",
				"egress_proxy.enabled", "egress_proxy.listen",
				"proxy_router.enabled",
				"vpn_panel.enabled", "vpn_panel.listen", "vpn_panel.state_dir",
				"phone_vpn.enabled", "phone_vpn.state_file",
			)
			r.RestartRequiredIfChanged(osStartupOnlyKeys...)
		})
		ifce.reloadDisconnectInvalid(c)
		ifce.reloadSendRecvError(c)
		ifce.reloadAcceptRecvError(c)

		handshakeManager.f = ifce
		if len(uplinks) > 0 {
			conns := uplinkConnList(uplinks)
			handshakeManager.SetUplinkConns(conns)
			punchy.SetUplinkConns(conns)
			lightHouse.SetUplinkCount(len(uplinks))
		}
		go handshakeManager.Run(ctx)

		punchy.Start(ctx, ifce, hostMap, lightHouse)

		// On the stats server's loop, so the gauges follow the interval it accepted
		emitStats = ifce.statsEmitter()
	}

	var promCollectors func(namespace, subsystem string) []prometheus.Collector
	if ifce != nil && ifce.exitNat != nil {
		promCollectors = func(namespace, subsystem string) []prometheus.Collector {
			return []prometheus.Collector{newExitNatPromCollector(ifce.exitNat, namespace, subsystem)}
		}
	}
	stats, err := newStatsServerFromConfig(ctx, l, c, buildVersion, configTest, emitStats, promCollectors)
	if err != nil {
		return nil, util.ContextualizeIfNeeded("Failed to start stats emitter", err)
	}

	if err := validateStatusListen(c); err != nil {
		return nil, util.ContextualizeIfNeeded("Failed to configure status listener", err)
	}

	if configTest {
		return nil, nil
	}

	attachCommands(l, c, cmdRegistry, ifce)

	networkChanges := udp.NewNetworkChangeMonitor(ctx, l, c)

	linkReporter := newLinkReporterFromConfig(l, c, hostMap, lightHouse, ifce,
		ifce.myVpnAddrs[0], ifce.relayManager.GetAmRelay, connManager.probeInterval)
	linkReporter.chainReady = ifce.relayManager.chainReady
	linkReporter.lowMTU = ifce.relayManager.GetLowMTU
	linkReporter.exitNat = func() bool {
		if ifce.exitNat == nil || ifce.pki == nil {
			return false
		}
		cs := ifce.pki.getCertState()
		if cs == nil {
			return false
		}
		crt := cs.GetDefaultCertificate()
		if crt == nil {
			return false
		}
		return ifce.exitNat.AdvertisesDefaultExit(crt.UnsafeNetworks())
	}
	linkReporter.bulkGate = connManager.bulkProbeGate.Load
	linkReporter.selfName = func() string {
		if cs := ifce.pki.getCertState(); cs != nil {
			if crt := cs.GetDefaultCertificate(); crt != nil {
				return crt.Name()
			}
		}
		return ""
	}
	ifce.relayManager.onFlagChange = linkReporter.Nudge
	// Set before ctrl.Start(), so judgePathProbe never races with this write.
	connManager.linkReporter = linkReporter

	ctrl := &Control{
		state:                  StateReady,
		f:                      ifce,
		commands:               cmdRegistry,
		l:                      l,
		ctx:                    ctx,
		cancel:                 cancel,
		sshStart:               sshStart,
		statsStart:             stats.Start,
		dnsStart:               ds.Start,
		lighthouseStart:        lightHouse.StartUpdateWorker,
		networkChangeStart:     networkChanges.Start,
		connectionManagerStart: connManager.Start,
		linkReportStart:        linkReporter.Start,
		mapPushStart:           lightHouse.StartMapPushWorker,
		exitClientStart:        ifce.exitClient.Start,
		hostDNSStart:           hd.Start,
		hostDNSRestore:         hd.Restore,
	}
	if ifce.phoneRegistry != nil {
		ctrl.phoneRegistryStart = ifce.phoneRegistry.StartPhoneRegistryWorker
	}

	status, err := newStatusServerFromConfig(ctx, l, c, ctrl, buildVersion)
	if err != nil {
		return nil, util.ContextualizeIfNeeded("Failed to start status listener", err)
	}
	ctrl.statusStart = status.Start
	ctrl.statusListen = status.listen
	ctrl.statusListenAddr = status.BoundAddr

	if ifce.egressProxy != nil {
		ctrl.egressProxyStart = func() {
			if err := ifce.egressProxy.Start(); err != nil {
				l.Error("Failed to start egress_proxy listener", "listen", egressProxyCfg.Listen, "error", err)
			}
		}
	}

	if ifce.proxyRouter != nil {
		ctrl.proxyRouterStart = func() {
			if err := ifce.proxyRouter.Start(); err != nil {
				l.Error("Failed to start proxy_router listeners", "error", err)
			}
		}
	}

	if vpnPanelCfg.Enabled {
		panel, err := newVpnPanelFromConfig(ctx, l, c, ctrl, vpnPanelCfg, vpnOS)
		if err != nil {
			return nil, util.ContextualizeIfNeeded("Failed to start vpn_panel", err)
		}
		panel.startupRecovered = vpnStartupRecovered
		panel.onNetworkReapplied = func() {
			ctrl.stateLock.Lock()
			defer ctrl.stateLock.Unlock()
			if ctrl.state != StateStarted {
				return
			}
			if ifce.outside != nil {
				if err := ifce.outside.Rebind(); err != nil {
					l.Error("Failed to rebind udp socket after vpn_panel network refresh", "error", err)
				}
			}
			for k := 1; k < len(ifce.uplinks); k++ {
				if ifce.uplinks[k].Conn != nil {
					if err := ifce.uplinks[k].Conn.Rebind(); err != nil {
						l.Error("Failed to rebind uplink udp socket after vpn_panel network refresh", "uplink", k, "error", err)
					}
				}
			}
			if ifce.lightHouse != nil {
				ifce.lightHouse.SendUpdate()
			}
			ifce.rebindEpoch.Add(1)
			ifce.ResetDirectRecoveryAndWakePathProbes()
		}
		ifce.vpnPanel = panel
		ctrl.panelListenAddr = panel.BoundAddr
		ctrl.vpnPanelStart = panel.Start
		ctrl.vpnPanelClose = func() {
			if err := panel.Close(); err != nil {
				l.Error("Failed to close vpn_panel", "error", err)
			}
		}
	}

	if err := wireControlPlaneRuntime(ctx, l, c, ifce, meshDNSCfg, controlPlaneCfg, syncAgentCfg, buildVersion, ctrl); err != nil {
		return nil, util.ContextualizeIfNeeded("Failed to initialize control_plane runtime", err)
	}

	return ctrl, nil
}

// parseCpuAffinity reads `tun.cpu_affinity` from the config — a list of
// integer CPU IDs, one per TUN reader goroutine. Empty / unset returns nil
// (listenIn falls back to spreading queues across the allowed CPU set).
// Length mismatch with `routines` is a warning, not an error: shorter lists
// are modulo-cycled across queues, longer lists' tail is ignored. Invalid
// entries (non-integer, or a CPU ID we're not allowed to run on) are also a
// warning and disable the override entirely so we don't silently pin to the
// wrong CPU. Entries are validated against the process's current affinity
// mask (util.AllowedCPUs) rather than 0..NumCPU-1: under a cgroup cpuset or
// taskset the runnable IDs are frequently not that contiguous range, and
// pinning to an unrunnable ID always fails. If the allowed set can't be
// determined we fall back to a plain non-negative check.
func parseCpuAffinity(c *config.C, l *slog.Logger, routines int) []int {
	raw := c.Get("tun.cpu_affinity")
	if raw == nil {
		return nil
	}
	rv, ok := raw.([]any)
	if !ok {
		l.Warn("tun.cpu_affinity must be a list of integers; ignoring", "value", raw)
		return nil
	}
	// allowed is the set of CPU IDs we're actually permitted to run on. A nil
	// slice (unsupported platform or lookup error) means "can't tell", so we
	// only apply the weaker non-negative check in that case.
	allowed, err := util.AllowedCPUs()
	if err != nil {
		l.Warn("could not determine allowed CPUs; validating tun.cpu_affinity against non-negative only", "error", err)
		allowed = nil
	}
	cpus := make([]int, 0, len(rv))
	for i, e := range rv {
		var cpu int
		switch v := e.(type) {
		case int:
			cpu = v
		case int64:
			cpu = int(v)
		case float64:
			cpu = int(v)
		default:
			l.Warn("tun.cpu_affinity entry not an integer; ignoring affinity",
				"index", i, "value", e)
			return nil
		}
		if cpu < 0 {
			l.Warn("tun.cpu_affinity entry out of range; ignoring affinity",
				"index", i, "cpu", cpu)
			return nil
		}
		if len(allowed) > 0 && !slices.Contains(allowed, cpu) {
			l.Warn("tun.cpu_affinity entry not in allowed CPU set; ignoring affinity",
				"index", i, "cpu", cpu, "allowed", allowed)
			return nil
		}
		cpus = append(cpus, cpu)
	}
	if len(cpus) != routines {
		l.Warn("tun.cpu_affinity length doesn't match routines; queues will modulo-cycle through the list",
			"affinityLen", len(cpus), "routines", routines)
	}
	return cpus
}

func moduleVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}

	for _, dep := range info.Deps {
		if dep.Path == "github.com/slackhq/nebula" {
			return strings.TrimPrefix(dep.Version, "v")
		}
	}

	return ""
}

// redactSettings returns a copy of settings with inline private key PEMs replaced, so the config test
// dump does not log them.
func redactSettings(settings map[string]any) map[string]any {
	settings = maps.Clone(settings)
	for _, k := range [][2]string{{"pki", "key"}, {"sshd", "host_key"}} {
		section, ok := settings[k[0]].(map[string]any)
		if !ok {
			continue
		}
		if v, _ := section[k[1]].(string); strings.Contains(v, "-----BEGIN") {
			section = maps.Clone(section)
			section[k[1]] = "<inline>"
			settings[k[0]] = section
		}
	}
	return settings
}

// uplinkConnList returns the sockets of uplinks in config order for senders
// that fan out across every uplink (handshake stage 0 and punchy).
func uplinkConnList(uplinks []UplinkConn) []udp.Conn {
	if len(uplinks) == 0 {
		return nil
	}
	conns := make([]udp.Conn, len(uplinks))
	for i, u := range uplinks {
		conns[i] = u.Conn
	}
	return conns
}

// openSockets opens the node's UDP sockets: one per routine on
// listen.host:listen.port as before, or one per entry in listen.uplinks.
// With uplinks, uplink 0 stands in for writers[0] (uplinks require routines: 1).
func openSockets(l *slog.Logger, c *config.C, routines int, ups []uplinkConfig) ([]udp.Conn, []UplinkConn, error) {
	if len(ups) == 0 {
		conns, err := openListeners(l, c, routines)
		return conns, nil, err
	}
	if c.IsSet("listen.host") || (c.IsSet("listen.port") && c.GetInt("listen.port", 0) != 0) {
		l.Warn("listen.host/listen.port are ignored when listen.uplinks is set")
	}
	conns, err := openUplinks(l, c, ups)
	if err != nil {
		return nil, nil, err
	}
	uplinks := make([]UplinkConn, len(ups))
	for i, u := range ups {
		uplinks[i] = UplinkConn{Name: u.Name, Mark: u.Mark, Conn: conns[i]}
	}
	return []udp.Conn{conns[0]}, uplinks, nil
}

// resolveListenHost resolves listen.host (or an uplink host) into a bind address.
func resolveListenHost(raw string) (netip.Addr, error) {
	if raw == "[::]" {
		// Old guidance was to provide the literal `[::]` in `listen.host` but that won't resolve.
		return netip.IPv6Unspecified(), nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(context.Background(), "ip", raw)
	if err != nil {
		return netip.Addr{}, util.ContextualizeIfNeeded("Failed to resolve listen.host", err)
	}
	if len(ips) == 0 {
		return netip.Addr{}, util.ContextualizeIfNeeded("Failed to resolve listen.host", err)
	}
	return ips[0].Unmap(), nil
}

// listenBatch returns the configured recvmmsg batch size, clamping values < 1.
func listenBatch(l *slog.Logger, c *config.C) int {
	batchSize := c.GetInt("listen.batch", 64)
	if batchSize < 1 {
		oldBatch := batchSize
		batchSize = 1
		l.Warn("listen.batch size is invalid", "provided", oldBatch, "overridden to", batchSize)
	}
	return batchSize
}

// openListeners opens one socket per routine on listen.host:listen.port.
// On error any already-opened sockets are closed.
func openListeners(l *slog.Logger, c *config.C, routines int) ([]udp.Conn, error) {
	listenHost, err := resolveListenHost(c.GetString("listen.host", "0.0.0.0"))
	if err != nil {
		return nil, err
	}
	port := c.GetInt("listen.port", 0)
	conns := make([]udp.Conn, routines)
	for i := 0; i < routines; i++ {
		listen := netip.AddrPortFrom(listenHost, uint16(port))
		l.Info("listening", "addr", listen)
		udpServer, err := udp.NewListener(l, udp.Settings{
			Listen:   listen,
			Multi:    routines > 1,
			Batch:    listenBatch(l, c),
			Offloads: c.GetBool("listen.udp_offloads", false),
		})
		if err != nil {
			closeConns(conns)
			return nil, util.NewContextualError("Failed to open udp listener", m{"queue": i}, err)
		}
		udpServer.ReloadConfig(c, nil)
		conns[i] = udpServer

		// If port is dynamic, discover it before the next pass through the for loop
		// This way all routines will use the same port correctly
		if port == 0 {
			uPort, err := udpServer.LocalAddr()
			if err != nil {
				closeConns(conns)
				return nil, util.NewContextualError("Failed to get listening port", nil, err)
			}
			port = int(uPort.Port())
		}
	}
	return conns, nil
}

// openUplinks opens one socket per uplink, closing any already-opened sockets on error.
func openUplinks(l *slog.Logger, c *config.C, ups []uplinkConfig) ([]udp.Conn, error) {
	conns := make([]udp.Conn, len(ups))
	for i, u := range ups {
		conn, err := openUplink(l, c, u)
		if err != nil {
			closeConns(conns)
			return nil, util.NewContextualError("Failed to open uplink", m{"uplink": u.Name, "index": i}, err)
		}
		conns[i] = conn
	}
	return conns, nil
}

func openUplink(l *slog.Logger, c *config.C, u uplinkConfig) (udp.Conn, error) {
	host, err := resolveListenHost(u.Host)
	if err != nil {
		return nil, err
	}
	conn, err := udp.NewListener(l, udp.Settings{
		Listen:   netip.AddrPortFrom(host, uint16(u.Port)),
		Multi:    false,
		Batch:    listenBatch(l, c),
		Offloads: c.GetBool("listen.udp_offloads", false),
		Mark:     u.Mark,
	})
	if err != nil {
		return nil, err
	}
	conn.ReloadConfig(c, nil)
	addr, err := conn.LocalAddr()
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	effectiveMark := u.Mark
	if effectiveMark == 0 {
		effectiveMark = c.GetInt("listen.so_mark", 0)
	}
	l.Info("listening", "uplink", u.Name, "addr", addr, "mark", effectiveMark)
	return conn, nil
}

func closeConns(conns []udp.Conn) {
	for _, u := range conns {
		if u != nil {
			_ = u.Close()
		}
	}
}
