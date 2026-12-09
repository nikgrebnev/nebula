package nebula

// A roster rides in every HostUpdateNotificationAck, so it must stay small:
// well under one underlay packet even on the lowmtu path to fi1.
const (
	rosterMaxEntries = 16
	rosterMaxAddrs   = 4    // per lighthouse, v4 and v6 together
	rosterMaxBytes   = 1000 // encoded Roster field, all entries
)
