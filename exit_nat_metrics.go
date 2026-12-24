package nebula

import (
	"github.com/prometheus/client_golang/prometheus"
)

// exitNatPromCollector exports per-client (node and phone) exit_nat traffic,
// active session, and identity metrics directly from exitNat atomics without
// registering dynamic series in go-metrics.
type exitNatPromCollector struct {
	exitNat *exitNat

	rxBytesDesc   *prometheus.Desc
	txBytesDesc   *prometheus.Desc
	rxPacketsDesc *prometheus.Desc
	txPacketsDesc *prometheus.Desc
	tcpActiveDesc *prometheus.Desc
	udpActiveDesc *prometheus.Desc
	infoDesc      *prometheus.Desc
}

func newExitNatPromCollector(e *exitNat, namespace, subsystem string) prometheus.Collector {
	clientLabels := []string{"client_ip", "client_kind"}
	infoLabels := []string{"client_ip", "client_kind", "client_name"}

	return &exitNatPromCollector{
		exitNat: e,
		rxBytesDesc: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, subsystem, "exit_nat_client_rx_bytes_total"),
			"Total inbound bytes accepted by exit_nat per VPN client",
			clientLabels, nil,
		),
		txBytesDesc: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, subsystem, "exit_nat_client_tx_bytes_total"),
			"Total outbound bytes sent by exit_nat per VPN client",
			clientLabels, nil,
		),
		rxPacketsDesc: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, subsystem, "exit_nat_client_rx_packets_total"),
			"Total inbound packets accepted by exit_nat per VPN client",
			clientLabels, nil,
		),
		txPacketsDesc: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, subsystem, "exit_nat_client_tx_packets_total"),
			"Total outbound packets sent by exit_nat per VPN client",
			clientLabels, nil,
		),
		tcpActiveDesc: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, subsystem, "exit_nat_client_tcp_active"),
			"Currently active proxied TCP connections in exit_nat per VPN client",
			clientLabels, nil,
		),
		udpActiveDesc: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, subsystem, "exit_nat_client_udp_active"),
			"Currently active proxied UDP sessions in exit_nat per VPN client",
			clientLabels, nil,
		),
		infoDesc: prometheus.NewDesc(
			prometheus.BuildFQName(namespace, subsystem, "exit_nat_client_info"),
			"Client identity metadata for exit_nat peers; value encodes monotonic name version",
			infoLabels, nil,
		),
	}
}

func (c *exitNatPromCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.rxBytesDesc
	ch <- c.txBytesDesc
	ch <- c.rxPacketsDesc
	ch <- c.txPacketsDesc
	ch <- c.tcpActiveDesc
	ch <- c.udpActiveDesc
	ch <- c.infoDesc
}

func (c *exitNatPromCollector) Collect(ch chan<- prometheus.Metric) {
	if c.exitNat == nil {
		return
	}
	clients := c.exitNat.snapshotClients()
	for _, cs := range clients {
		rxP := cs.rxPackets.Load()
		txP := cs.txPackets.Load()
		tcpA := cs.tcpActive.Load()
		udpA := cs.udpActive.Load()
		if rxP == 0 && txP == 0 && tcpA == 0 && udpA == 0 {
			continue
		}
		rxB := cs.rxBytes.Load()
		txB := cs.txBytes.Load()
		isolated := cs.isolated.Load()

		name, isPhone, nameVersion := c.exitNat.resolveClientInfo(cs.ip, isolated || c.exitNat.isIsolatedClient(cs.ip))
		kind := "node"
		if isPhone {
			kind = "phone"
		}
		ipStr := cs.ip.String()

		ch <- prometheus.MustNewConstMetric(c.rxBytesDesc, prometheus.CounterValue, float64(rxB), ipStr, kind)
		ch <- prometheus.MustNewConstMetric(c.txBytesDesc, prometheus.CounterValue, float64(txB), ipStr, kind)
		ch <- prometheus.MustNewConstMetric(c.rxPacketsDesc, prometheus.CounterValue, float64(rxP), ipStr, kind)
		ch <- prometheus.MustNewConstMetric(c.txPacketsDesc, prometheus.CounterValue, float64(txP), ipStr, kind)
		ch <- prometheus.MustNewConstMetric(c.tcpActiveDesc, prometheus.GaugeValue, float64(tcpA), ipStr, kind)
		ch <- prometheus.MustNewConstMetric(c.udpActiveDesc, prometheus.GaugeValue, float64(udpA), ipStr, kind)
		ch <- prometheus.MustNewConstMetric(c.infoDesc, prometheus.GaugeValue, float64(max(1, nameVersion)), ipStr, kind, name)
	}
}
