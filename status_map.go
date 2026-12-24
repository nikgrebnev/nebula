package nebula

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"time"
)

// mapEntry is one measured path reported by an origin, serialized for /map.json.
type mapEntry struct {
	Peer    string  `json:"peer"`
	Via     string  `json:"via"` // "direct" or the relay address
	Chain   string  `json:"chain,omitempty"`
	Uplink  uint32  `json:"uplink,omitempty"`
	RttMs   float64 `json:"rttMs"`
	LossPct float64 `json:"lossPct"`
	AgeS    int     `json:"ageS"` // reporting node's age plus time held locally
	Active  bool    `json:"active,omitempty"`
	Bulk    string  `json:"bulk,omitempty"` // "ok", "cut", or "fail" from 32 KB bulk probe
}

type mapRow struct {
	Origin     string     `json:"origin"`
	Name       string     `json:"name,omitempty"`
	Seq        uint64     `json:"seq"`
	AgeS       int        `json:"ageS"` // seconds since the last accepted chunk
	AmRelay    bool       `json:"amRelay"`
	ChainReady bool       `json:"chainReady"`
	LowMTU     bool       `json:"lowMtu,omitempty"`
	ExitNat    bool       `json:"exitNat,omitempty"`
	Entries    []mapEntry `json:"entries"`
}

// mapDetour is one detour computed locally from the link map.
type mapDetour struct {
	Target string  `json:"target"`
	Relay  string  `json:"relay"`
	Chain  string  `json:"chain,omitempty"`
	CostMs float64 `json:"costMs"`
}

type mapReport struct {
	Rows    []mapRow    `json:"rows"`
	Detours []mapDetour `json:"detours"`
}

// buildMapReport builds a JSON-ready report with non-nil slices so consumers
// always see `[]` rather than `null`.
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
		Name:       r.Name,
		Seq:        r.Seq,
		AgeS:       int(max(now.Sub(r.Updated), 0) / time.Second),
		AmRelay:    r.Flags&linkFlagAmRelay != 0,
		ChainReady: r.Flags&linkFlagChainReady != 0,
		LowMTU:     r.Flags&linkFlagLowMTU != 0,
		ExitNat:    r.Flags&linkFlagExitNat != 0,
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
		AgeS:    int(e.AgeS) + int(max(now.Sub(e.At), 0)/time.Second),
		Active:  e.Active,
		Bulk:    bulkStateName(e.BulkState),
	}
	if e.Via.IsValid() {
		out.Via = e.Via.String()
	}
	if e.ChainNext.IsValid() {
		out.Chain = e.ChainNext.String()
	}
	return out
}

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

func (s *statusServer) mapView(now time.Time) (mapReport, bool) {
	rows, ok := s.ctrl.linkMapView(now)
	if !ok {
		return mapReport{}, false
	}
	if s.ctrl != nil && s.ctrl.f != nil {
		reg := s.ctrl.f.phoneRegistry
		for i := range rows {
			if reg != nil {
				if dn := reg.DisplayNameForIP(rows[i].Origin); dn != "" {
					rows[i].Name = dn
					continue
				}
			}
			if rows[i].Name != "" {
				continue
			}
			rows[i].Name = s.ctrl.certNameFor(rows[i].Origin)
		}
	}
	return buildMapReport(rows, mapDetours(s.ctrl.Detours()), now), true
}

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
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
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
