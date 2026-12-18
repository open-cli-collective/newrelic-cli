package dashboards

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/open-cli-collective/newrelic-cli/api"
	"github.com/open-cli-collective/newrelic-cli/internal/cmd/root"
	"github.com/open-cli-collective/newrelic-cli/internal/dashcompare"
)

func newOptions(t *testing.T, format string) (*compareOptions, *bytes.Buffer) {
	t.Helper()
	out := &bytes.Buffer{}
	return &compareOptions{
		Options: &root.Options{Output: format, NoColor: true, Stdout: out, Stderr: &bytes.Buffer{}},
		since:   "7 days ago", until: "now", svg: filepath.Join(t.TempDir(), "card.svg"),
	}, out
}

func dashboard(t *testing.T, query string) dashcompare.Dashboard {
	t.Helper()
	path := filepath.Join(t.TempDir(), "d.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"name":"D","pages":[{"name":"P","widgets":[{"id":"1","title":"Declines","rawConfiguration":{"nrqlQueries":[{"query":"`+query+`"}]}}]}]}`), 0o600))
	d, err := dashcompare.Load(path)
	require.NoError(t, err)
	return d
}

// server answers every NRQL query with one row per store, and old queries with lower counts.
func server(t *testing.T) *api.Client {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := new(bytes.Buffer)
		_, _ = body.ReadFrom(r.Body)
		n := "9"
		if strings.Contains(body.String(), "WHERE old") {
			n = "2"
		}
		_, _ = w.Write([]byte(`{"data":{"actor":{"account":{"nrql":{"results":[{"facet":"first-bank","n":` + n + `}]}}}}}`))
	}))
	t.Cleanup(s.Close)
	client := api.NewWithConfig(api.ClientConfig{APIKey: "NRAK-TEST", AccountID: "1"})
	client.NerdGraphURL = s.URL
	return client
}

func TestHideReachesTheImageAndPlainOutputIsRows(t *testing.T) {
	t.Setenv("STATUS_FEED_DIR", t.TempDir())
	before := dashboard(t, "SELECT count(*) AS n FROM Payment WHERE old FACET fi")
	after := dashboard(t, "SELECT count(*) AS n FROM Payment FACET fi")
	for _, hide := range []bool{false, true} {
		o, out := newOptions(t, "plain")
		args := []string{"--svg", o.svg}
		if hide {
			args = append(args, "--hide", "^fi$")
		}
		require.NoError(t, newCompareCmdFor(o).ParseFlags(args))
		var re *regexp.Regexp
		if o.hide != "" {
			re = regexp.MustCompile(o.hide)
		}
		require.NoError(t, o.compare(server(t), before, after, time.Unix(0, 0), time.Unix(3600, 0), re))
		assert.Equal(t, "P\tDeclines\tNumbers change\n", out.String())
		card, err := os.ReadFile(o.svg)
		require.NoError(t, err)
		assert.Equal(t, !hide, strings.Contains(string(card), "first-bank"))
		assert.Equal(t, hide, strings.Contains(string(card), "fi A"))
	}
}

func TestCompareRejectsBadInputBeforeReadingCredentials(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty.json")
	require.NoError(t, os.WriteFile(empty, nil, 0o600))
	notDashboard := filepath.Join(t.TempDir(), "x.json")
	require.NoError(t, os.WriteFile(notDashboard, []byte(`{"name":"x"}`), 0o600))
	for want, args := range map[string][]string{
		"--since must be before --until":            {empty, empty, "--until", "30 days ago"},
		"invalid --since":                           {empty, empty, "--since", "whenever"},
		"invalid --hide":                            {empty, empty, "--hide", "("},
		"cannot write --svg":                        {empty, empty, "--svg", t.TempDir()},
		`expected a dashboard with a "pages" array`: {empty, notDashboard},
	} {
		o, _ := newOptions(t, "table")
		cmd := newCompareCmd(o.Options)
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		cmd.SetArgs(args)
		assert.ErrorContains(t, cmd.Execute(), want)
	}
}
