package nebula

import (
	"bytes"
	"testing"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_ParseUplinks(t *testing.T) {
	two := `listen:
  uplinks:
    - {name: wan1, port: 4242}
    - {name: wan2, host: 192.0.2.1, mark: "0x5b"}
`
	tests := []struct {
		name     string
		yaml     string
		routines int
		want     []uplinkConfig
		err      string
	}{
		{name: "no key", yaml: "listen: {port: 4242}", routines: 1},
		{name: "empty list", yaml: "listen: {uplinks: []}", routines: 1},
		{name: "two uplinks, one routine", yaml: two, routines: 1, want: []uplinkConfig{
			{Name: "wan1", Host: "0.0.0.0", Port: 4242},
			{Name: "wan2", Host: "192.0.2.1", Mark: 0x5b},
		}},
		{name: "two routines", yaml: two, routines: 2, err: "needs routines: 1, got 2"},
		{name: "numeric mark", yaml: "listen: {uplinks: [{name: a, mark: 101}]}", routines: 1,
			want: []uplinkConfig{{Name: "a", Host: "0.0.0.0", Mark: 101}}},
		{name: "unquoted hex mark", yaml: "listen: {uplinks: [{name: a, mark: 0x5b}]}", routines: 1,
			want: []uplinkConfig{{Name: "a", Host: "0.0.0.0", Mark: 0x5b}}},
		{name: "negative mark", yaml: "listen: {uplinks: [{name: a, mark: -1}]}", routines: 1,
			err: `listen.uplinks[0] "a": bad mark`},
		{name: "negative string mark", yaml: `listen: {uplinks: [{name: a, mark: "-0x1"}]}`, routines: 1,
			err: `listen.uplinks[0] "a": bad mark`},
		{name: "garbage mark", yaml: `listen: {uplinks: [{name: a, mark: "x"}]}`, routines: 1,
			err: `listen.uplinks[0] "a": bad mark`},
		{name: "bad port", yaml: "listen: {uplinks: [{name: a, port: 70000}]}", routines: 1,
			err: `listen.uplinks[0] "a": bad port`},
		{name: "empty name", yaml: "listen: {uplinks: [{name: a}, {port: 1}]}", routines: 1,
			err: `listen.uplinks[1] "": name is empty`},
		{name: "repeated name", yaml: "listen: {uplinks: [{name: a}, {name: a}]}", routines: 1,
			err: `listen.uplinks[1] "a": name repeats uplink 0`},
		{name: "too many", yaml: "listen: {uplinks: [{name: a}, {name: b}, {name: c}, {name: d}, {name: e}]}", routines: 1,
			err: "5 entries, at most 4"},
		{name: "same host:port", yaml: "listen: {uplinks: [{name: a, port: 4242}, {name: b, port: 4242}]}", routines: 1,
			err: `listen.uplinks[1] "b": 0.0.0.0:4242 is already used by uplink 0 "a"`},
		{name: "same host, both port 0", yaml: "listen: {uplinks: [{name: a}, {name: b}]}", routines: 1,
			want: []uplinkConfig{{Name: "a", Host: "0.0.0.0"}, {Name: "b", Host: "0.0.0.0"}}},
		{name: "lighthouse without fixed primary port", yaml: "lighthouse: {am_lighthouse: true}\nlisten: {uplinks: [{name: u0}]}", routines: 1,
			err: "primary uplink must set a fixed port on a lighthouse"},
		{name: "lighthouse with fixed u0 and random u1..u3", yaml: "lighthouse: {am_lighthouse: true}\nlisten:\n  uplinks:\n    - {name: u0, port: 4242}\n    - {name: u1, port: 0}\n    - {name: u2}\n    - {name: u3, port: 4243}\n", routines: 1,
			want: []uplinkConfig{
				{Name: "u0", Host: "0.0.0.0", Port: 4242},
				{Name: "u1", Host: "0.0.0.0", Port: 0},
				{Name: "u2", Host: "0.0.0.0", Port: 0},
				{Name: "u3", Host: "0.0.0.0", Port: 4243},
			}},
		{name: "lighthouse with too many uplinks", yaml: "lighthouse: {am_lighthouse: true}\nlisten: {uplinks: [{name: a, port: 4242}, {name: b}, {name: c}, {name: d}, {name: e}]}", routines: 1,
			err: "5 entries, at most 4"},
		{name: "lighthouse with multiple routines", yaml: "lighthouse: {am_lighthouse: true}\nlisten: {uplinks: [{name: a, port: 4242}, {name: b}]}", routines: 2,
			err: "needs routines: 1, got 2"},
		{name: "not a list", yaml: "listen: {uplinks: {name: a}}", routines: 1, err: "must be a list"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := config.NewC(test.NewLogger())
			require.NoError(t, c.LoadString(tt.yaml))
			got, err := parseUplinks(c, tt.routines)
			if tt.err != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func Test_ExtraUplinkConns(t *testing.T) {
	f := &Interface{}
	assert.Nil(t, f.extraUplinkConns(), "no uplinks")
	f.uplinks = []UplinkConn{{Name: "a"}}
	assert.Nil(t, f.extraUplinkConns(), "uplink 0 is writers[0] and never extra")
	f.uplinks = append(f.uplinks, UplinkConn{Name: "b"}, UplinkConn{Name: "c"})
	assert.Len(t, f.extraUplinkConns(), 2)
}

func Test_WarnUplinksReload(t *testing.T) {
	var buf bytes.Buffer
	l := test.NewLoggerWithOutput(&buf)
	c := config.NewC(l)
	c.RegisterReloadCallback(func(c *config.C, _ *config.Reload) {
		warnUplinksReload(l)(c)
	})

	require.NoError(t, c.LoadString("listen:\n  uplinks:\n    - {name: wan1, port: 4242}\n"))
	assert.NotContains(t, buf.String(), "listen.uplinks changed")

	res := c.ReloadConfigString("listen:\n  uplinks:\n    - {name: wan1, port: 4242}\n")
	require.NoError(t, res.Err)
	assert.NotContains(t, buf.String(), "listen.uplinks changed")

	res = c.ReloadConfigString("listen:\n  uplinks:\n    - {name: wan1, port: 4243}\n")
	require.NoError(t, res.Err)
	assert.Contains(t, buf.String(), "listen.uplinks changed; restart nebula to apply")
}
