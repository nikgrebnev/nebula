package nebula

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"time"
)

// mapEntry is one measured path of one origin, in the outward form of
// /map.json. Names follow statusPath: "via" is "direct" or a relay address.
type mapEntry struct {
	Peer    string  `json:"peer"`
	Via     string  `json:"via"`             // "direct" or the relay address
	Chain   string  `json:"chain,omitempty"` // second relay of a chain (block 4)
	Uplink  uint32  `json:"uplink,omitempty"`
	RttMs   float64 `json:"rttMs"`
	LossPct float64 `json:"lossPct"`
	AgeS    int     `json:"ageS"` // node's own age of the number plus time since arrival
}

type mapRow struct {
	Origin     string     `json:"origin"`
	Seq        uint64     `json:"seq"`
	AgeS       int        `json:"ageS"` // since the last accepted chunk
	AmRelay    bool       `json:"amRelay"`
	ChainReady bool       `json:"chainReady"`
	Entries    []mapEntry `json:"entries"`
}

// mapDetour is one detour this process computed for itself from the
// map (README Р14), taken from the same snapshot as status.json.
type mapDetour struct {
	Target string  `json:"target"`
	Relay  string  `json:"relay"`
	Chain  string  `json:"chain,omitempty"` // second relay of a chain (block 4)
	CostMs float64 `json:"costMs"`
}

type mapReport struct {
	Rows    []mapRow    `json:"rows"`
	Detours []mapDetour `json:"detours"`
}

// buildMapReport is split out from the handler so the shape of the answer can
// be tested without a node. Rows and Detours are never nil: `[]` in the JSON
// is easier for jq than `null`.
func buildMapReport(rows []linkRowView, detours []mapDetour, now time.Time) mapReport {
	rep := mapReport{Rows: make([]mapRow, 0, len(rows)), Detours: []mapDetour{}}
	for _, r := range rows {
		rep.Rows = append(rep.Rows, buildMapRow(r, now))
	}
	rep.Detours = append(rep.Detours, detours...)
	return rep
}

func buildMapRow(r linkRowView, now time.Time) mapRow {
	row := mapRow{
		Origin:     r.Origin.String(),
		Seq:        r.Seq,
		AgeS:       int(now.Sub(r.Updated) / time.Second),
		AmRelay:    r.Flags&linkFlagAmRelay != 0,
		ChainReady: r.Flags&linkFlagChainReady != 0,
		Entries:    make([]mapEntry, 0, len(r.Entries)),
	}
	for _, e := range r.Entries {
		row.Entries = append(row.Entries, buildMapEntry(e, now))
	}
	return row
}

func buildMapEntry(e linkEntryView, now time.Time) mapEntry {
	out := mapEntry{
		Peer:    e.Peer.String(),
		Via:     "direct",
		Uplink:  e.Uplink,
		RttMs:   roundTenth(float64(e.RttUs) / 1000),
		LossPct: roundTenth(float64(e.LossPermille) / 10),
		// The node aged the number before sending it; the lighthouse has
		// held it since it arrived. Both count.
		AgeS: int(e.AgeS) + int(now.Sub(e.At)/time.Second),
	}
	if e.Via.IsValid() {
		out.Via = e.Via.String()
	}
	if e.ChainNext.IsValid() {
		out.Chain = e.ChainNext.String()
	}
	return out
}

// linkMapView is this process's map as of now: the lighthouse's own, or the
// node's copy. ok is false only when there is no map at all.
func (c *Control) linkMapView(now time.Time) (rows []linkRowView, ok bool) {
	lm := c.f.lightHouse.routeMap()
	if lm == nil {
		return nil, false
	}
	return lm.snapshot(now), true
}

// mapDetours converts the detour snapshot to the outward form.
func mapDetours(ds []ControlDetour) []mapDetour {
	out := make([]mapDetour, 0, len(ds))
	for _, d := range ds {
		md := mapDetour{
			Target: d.Target.String(),
			Relay:  d.Relay.String(),
			CostMs: roundTenth(float64(d.CostUs) / 1000),
		}
		if d.Chain.IsValid() {
			md.Chain = d.Chain.String()
		}
		out = append(out, md)
	}
	return out
}

// mapView feeds the handler: the map and the detours of the same snapshot
// that status.json shows.
func (s *statusServer) mapView(now time.Time) (mapReport, bool) {
	rows, ok := s.ctrl.linkMapView(now)
	if !ok {
		return mapReport{}, false
	}
	return buildMapReport(rows, mapDetours(s.ctrl.Detours()), now), true
}

// mapHandler is split from statusServer so tests can feed it a map
// without a running node.
func mapHandler(l *slog.Logger, view func(time.Time) (mapReport, bool)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		rep, ok := view(time.Now())
		if !ok {
			http.NotFound(w, r)
			return
		}
		if err := writeMapJSON(w, rep); err != nil {
			l.Error("Failed to write map json", "error", err)
		}
	}
}

func writeMapJSON(w http.ResponseWriter, rep mapReport) error {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}
