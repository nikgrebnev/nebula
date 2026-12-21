package nebula

import (
	"fmt"
	"log/slog"
	"math"
	"net"
	"strconv"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/udp"
)

// uplinkConfig is one entry of listen.uplinks: a dedicated UDP socket with
// its own bind address, port, and SO_MARK so kernel policy routing sends it
// out through its own upstream ISP/provider. Index 0 is the primary uplink.
type uplinkConfig struct {
	Name string
	Host string
	Port int
	Mark int
}

// maxUplinks bounds listen.uplinks so a misconfiguration cannot open an
// unbounded number of sockets and reader goroutines.
const maxUplinks = 4

// UplinkConn is an open uplink socket. Conn of uplink 0 is also writers[0]:
// it is the socket used by paths that do not select an explicit uplink.
type UplinkConn struct {
	Name string
	Mark int
	Conn udp.Conn
}

// parseUplinks reads listen.uplinks. An unset or empty key returns nil, nil
// and keeps the single listen.host/listen.port socket as before.
func parseUplinks(c *config.C, routines int) ([]uplinkConfig, error) {
	raw, ok := c.Get("listen.uplinks").([]any)
	if c.Get("listen.uplinks") != nil && !ok {
		return nil, fmt.Errorf("listen.uplinks must be a list, got %T", c.Get("listen.uplinks"))
	}
	if len(raw) == 0 {
		return nil, nil
	}
	if err := checkUplinksAllowed(c, routines, len(raw)); err != nil {
		return nil, err
	}
	ups := make([]uplinkConfig, 0, len(raw))
	for i, item := range raw {
		u, err := parseUplink(item)
		if err != nil {
			return nil, fmt.Errorf("listen.uplinks[%d] %q: %w", i, u.Name, err)
		}
		if err := checkUplinkUnique(ups, u); err != nil {
			return nil, fmt.Errorf("listen.uplinks[%d] %q: %w", i, u.Name, err)
		}
		ups = append(ups, u)
	}
	if c.GetBool("lighthouse.am_lighthouse", false) && ups[0].Port == 0 {
		return nil, fmt.Errorf("listen.uplinks[0] %q: primary uplink must set a fixed port on a lighthouse", ups[0].Name)
	}
	return ups, nil
}

// primaryUplinkPort reads listen.uplinks[0].port from raw config entries when
// no UDP socket is open yet (for example during configTest).
func primaryUplinkPort(raw []any) uint32 {
	if len(raw) == 0 {
		return 0
	}
	em, ok := raw[0].(map[string]any)
	if !ok {
		return 0
	}
	p, err := uplinkInt(em["port"], 10)
	if err != nil || p <= 0 || p > math.MaxUint16 {
		return 0
	}
	return uint32(p)
}

// checkUplinksAllowed refuses combinations multi-uplink sockets do not support.
// Per-uplink send batches assume a single TUN routine.
func checkUplinksAllowed(c *config.C, routines, n int) error {
	if n > maxUplinks {
		return fmt.Errorf("listen.uplinks has %d entries, at most %d allowed", n, maxUplinks)
	}
	if routines > 1 {
		return fmt.Errorf("listen.uplinks needs routines: 1, got %d", routines)
	}
	return nil
}

func parseUplink(item any) (uplinkConfig, error) {
	u := uplinkConfig{Host: "0.0.0.0"}
	em, ok := item.(map[string]any)
	if !ok {
		return u, fmt.Errorf("entry is not a map")
	}
	u.Name, _ = em["name"].(string)
	if u.Name == "" {
		return u, fmt.Errorf("name is empty")
	}
	if h, ok := em["host"]; ok {
		if u.Host, ok = h.(string); !ok || u.Host == "" {
			return u, fmt.Errorf("host %v is not a string", h)
		}
	}
	var err error
	if u.Port, err = uplinkInt(em["port"], 10); err != nil || u.Port > math.MaxUint16 {
		return u, fmt.Errorf("bad port %v", em["port"])
	}
	if u.Mark, err = uplinkInt(em["mark"], 0); err != nil {
		return u, fmt.Errorf("bad mark %v: %w", em["mark"], err)
	}
	return u, nil
}

// uplinkInt parses a YAML integer or string (such as "0x5b") so fwmarks can be
// written in the same hex form used by `ip rule`.
func uplinkInt(v any, base int) (int, error) {
	var n int64
	switch t := v.(type) {
	case nil:
		return 0, nil
	case int:
		n = int64(t)
	case string:
		var err error
		if n, err = strconv.ParseInt(t, base, 32); err != nil {
			return 0, err
		}
	default:
		return 0, fmt.Errorf("unsupported type %T", v)
	}
	if n < 0 || n > math.MaxInt32 {
		return 0, fmt.Errorf("%d is out of range", n)
	}
	return int(n), nil
}

// checkUplinkUnique rejects duplicate names and two uplinks binding the same
// fixed host:port before socket creation fails with EADDRINUSE.
func checkUplinkUnique(prev []uplinkConfig, u uplinkConfig) error {
	for j, p := range prev {
		if p.Name == u.Name {
			return fmt.Errorf("name repeats uplink %d", j)
		}
		if u.Port != 0 && p.Port == u.Port && p.Host == u.Host {
			return fmt.Errorf("%s is already used by uplink %d %q",
				net.JoinHostPort(u.Host, strconv.Itoa(u.Port)), j, p.Name)
		}
	}
	return nil
}

// warnUplinksReload tells the operator a changed list did nothing: the
// sockets are opened once at start and a reload never re-creates them.
func warnUplinksReload(l *slog.Logger) func(*config.C) {
	return func(c *config.C) {
		if !c.InitialLoad() && c.HasChanged("listen.uplinks") {
			l.Warn("listen.uplinks changed; restart nebula to apply")
		}
	}
}

// extraUplinkConns returns the uplink sockets beyond uplink 0, which is
// writers[0] and already registered, closed, and tracked through writers.
func (f *Interface) extraUplinkConns() []udp.Conn {
	if len(f.uplinks) < 2 {
		return nil
	}
	out := make([]udp.Conn, 0, len(f.uplinks)-1)
	for _, u := range f.uplinks[1:] {
		out = append(out, u.Conn)
	}
	return out
}
