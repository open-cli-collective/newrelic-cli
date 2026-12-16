package alerts

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	statusfeed "github.com/piekstra/status-feed"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/open-cli-collective/newrelic-cli/api"
	"github.com/open-cli-collective/newrelic-cli/internal/alertreplay"
	"github.com/open-cli-collective/newrelic-cli/internal/cmd/root"
	"github.com/open-cli-collective/newrelic-cli/internal/exitcode"
)

func newOptions(t *testing.T, format string) (*compareOptions, *bytes.Buffer) {
	t.Helper()
	out := &bytes.Buffer{}
	return &compareOptions{
		Options: &root.Options{Output: format, NoColor: true, Stdout: out, Stderr: &bytes.Buffer{}},
		since:   "30 days ago", until: "now", svg: filepath.Join(t.TempDir(), "card.svg"),
	}, out
}

func changes() []alertreplay.Change {
	until := time.Date(2026, 3, 2, 0, 0, 0, 0, time.UTC)
	opened := alertreplay.Incident{Priority: "CRITICAL", Opened: until.Unix() - 600}
	cond, data := &alertreplay.Condition{Name: "Declines"}, alertreplay.Series{"": {{Start: until.Unix() - 3000, End: until.Unix() - 2940}}}
	return []alertreplay.Change{
		{
			Name: "Declines", Since: until.Add(-time.Hour), Until: until, FirstData: until.Add(-50 * time.Minute),
			Before: alertreplay.Version{Condition: cond, Series: data},
			After:  alertreplay.Version{Condition: cond, Series: data, Result: alertreplay.Result{Incidents: []alertreplay.Incident{opened}}}, OnlyAfter: []alertreplay.Incident{opened},
		},
		{Name: "Learned", Since: until.Add(-time.Hour), Until: until, Skipped: "BASELINE conditions"},
	}
}

func TestShowPlain(t *testing.T) {
	o, out := newOptions(t, "plain")
	require.NoError(t, o.show(changes()))
	assert.Equal(t, "Declines\t0\t1\t0\t1\t2026-03-01T23:00:00Z\t2026-03-02T00:00:00Z\t2026-03-01T23:10:00Z\tOpens once where today's version stays silent\n"+
		"Learned\t-\t-\t-\t-\t2026-03-01T23:00:00Z\t2026-03-02T00:00:00Z\t-\tNot replayed: BASELINE conditions\n", out.String())
	assert.FileExists(t, o.svg)
}

func TestShowTable(t *testing.T) {
	o, out := newOptions(t, "table")
	o.svg = ""
	require.NoError(t, o.show(changes()))
	assert.Contains(t, out.String(), "ONLY NEW")
}

func TestShowNothingChanged(t *testing.T) {
	o, out := newOptions(t, "table")
	require.NoError(t, os.WriteFile(o.svg, []byte("an older card"), 0o600))
	require.NoError(t, o.show(nil))
	assert.Equal(t, "No condition changed what it does\n", out.String())
	card, err := os.ReadFile(o.svg)
	require.NoError(t, err)
	assert.Contains(t, string(card), "No condition changed what it does")
}

func TestCompareRejectsBadInputBeforeReadingCredentials(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty.json")
	require.NoError(t, os.WriteFile(empty, nil, 0o600))
	for want, set := range map[string]func(*compareOptions){
		"invalid --since":                func(o *compareOptions) { o.since = "whenever" },
		"invalid --until":                func(o *compareOptions) { o.until = "whenever" },
		"--since must be before --until": func(o *compareOptions) { o.until = "60 days ago" },
	} {
		o, _ := newOptions(t, "table")
		set(o)
		assert.ErrorContains(t, runCompare(o, empty, empty), want)
	}
	for _, path := range []string{t.TempDir(), filepath.Join(t.TempDir(), "missing", "card.svg")} {
		o, _ := newOptions(t, "table")
		o.svg = path
		assert.ErrorContains(t, runCompare(o, empty, empty), "cannot write --svg")
	}
	o, _ := newOptions(t, "table")
	assert.Error(t, runCompare(o, "missing.json", empty))
}

func readFeed(t *testing.T, dir string) string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	require.NoError(t, err)
	require.Len(t, files, 1)
	feed, err := os.ReadFile(files[0])
	require.NoError(t, err)
	return string(feed)
}

func TestStatusFeedEndsWithTheExitCodeAndLeaksNothing(t *testing.T) {
	const key, name, query = "NRAK-TESTKEY", "Secret condition", "SELECT count(*) FROM SecretEvent"
	condition := filepath.Join(t.TempDir(), "c.json")
	require.NoError(t, os.WriteFile(condition, []byte(`{"name":"`+name+`","nrql":{"query":"`+query+`"},"signal":{"aggregationDelay":60},"terms":[{"priority":"CRITICAL","threshold":1,"thresholdDuration":60,"operator":"ABOVE","thresholdOccurrences":"ALL"}]}`), 0o600))
	after, err := alertreplay.Load(condition)
	require.NoError(t, err)

	for status, want := range map[int]string{http.StatusOK: `"exit":0,"state":"done"`, http.StatusUnauthorized: `"exit":4,"state":"error"`} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"data":{"actor":{"account":{"nrql":{"results":[]}}}}}`))
		}))
		dir := t.TempDir()
		t.Setenv("STATUS_FEED_DIR", dir)
		client := api.NewWithConfig(api.ClientConfig{APIKey: key, AccountID: "1"})
		client.NerdGraphURL = server.URL
		o, _ := newOptions(t, "plain")
		err := o.compare(client, nil, after, time.Unix(0, 0), time.Unix(3600, 0))
		server.Close()
		assert.Equal(t, status != http.StatusOK, err != nil)

		feed := readFeed(t, dir)
		assert.Contains(t, feed, want)
		assert.Contains(t, feed, `"progress":0`)
		for _, private := range []string{key, name, "SecretEvent"} {
			assert.NotContains(t, feed, private)
		}
	}
}

func TestStatusFeedEndsIdleWhenInterrupted(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATUS_FEED_DIR", dir)
	run, err := statusfeed.Start(statusfeed.Options{App: "nrq", Title: "test"})
	require.NoError(t, err)
	assert.Equal(t, 143, endInterrupted(run, syscall.SIGTERM))
	assert.Contains(t, readFeed(t, dir), `"exit":143,"state":"idle"`)
	run, err = statusfeed.Start(statusfeed.Options{App: "nrq", Title: "test"})
	require.NoError(t, err)
	assert.Equal(t, 130, endInterrupted(run, os.Interrupt))
}

func TestCheckWritableLeavesTheFileAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "card.svg")
	require.NoError(t, checkWritable(path))
	assert.NoFileExists(t, path)
	require.NoError(t, os.WriteFile(path, []byte("an older card"), 0o600))
	require.NoError(t, checkWritable(path))
	card, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "an older card", string(card))
}

func TestCompareFlags(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty.json")
	require.NoError(t, os.WriteFile(empty, nil, 0o600))
	for want, args := range map[string][]string{
		"--since must be before --until": {"--until", "60 days ago"},
		"invalid --since":                {"--since", "whenever"},
		"invalid --until":                {"--until", "whenever"},
		"cannot write --svg":             {"--svg", t.TempDir()},
	} {
		o, _ := newOptions(t, "table")
		cmd := newCompareCmd(o.Options)
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		cmd.SetArgs(append([]string{empty, empty}, args...))
		assert.ErrorContains(t, cmd.Execute(), want)
	}
}

func TestHideSignalNamesReachesTheImage(t *testing.T) {
	for _, hide := range []bool{false, true} {
		o, _ := newOptions(t, "table")
		args := []string{"--svg", o.svg}
		if hide {
			args = append(args, "--hide-signal-names")
		}
		require.NoError(t, bindCompare(o).ParseFlags(args))
		list := changes()
		list[0].After.Result.Incidents[0].Signal, list[0].OnlyAfter[0].Signal = "store-1", "store-1"
		require.NoError(t, o.show(list))
		card, err := os.ReadFile(o.svg)
		require.NoError(t, err)
		assert.Equal(t, !hide, strings.Contains(string(card), "store-1"))
		assert.Equal(t, hide, strings.Contains(string(card), "Signal 1"))
	}
}

func TestAFailureStillPrintsWhatFinished(t *testing.T) {
	t.Setenv("STATUS_FEED_DIR", "")
	served := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if served++; served > 1 {
			w.WriteHeader(http.StatusUnauthorized)
		}
		_, _ = w.Write([]byte(`{"data":{"actor":{"account":{"nrql":{"results":[]}}}}}`))
	}))
	defer server.Close()
	file := filepath.Join(t.TempDir(), "policy.json")
	condition := `{"name":"NAME","nrql":{"query":"SELECT count(*) FROM Log"},"signal":{"aggregationDelay":60},"terms":[{"priority":"CRITICAL","threshold":1,"thresholdDuration":60,"operator":"ABOVE","thresholdOccurrences":"ALL"}]}`
	require.NoError(t, os.WriteFile(file, []byte(`{"conditions":[`+strings.Replace(condition, "NAME", "First", 1)+","+strings.Replace(condition, "NAME", "Second", 1)+`]}`), 0o600))
	after, err := alertreplay.Load(file)
	require.NoError(t, err)
	client := api.NewWithConfig(api.ClientConfig{APIKey: "key", AccountID: "1"})
	client.NerdGraphURL = server.URL
	o, out := newOptions(t, "plain")
	err = o.compare(client, nil, after, time.Unix(0, 0), time.Unix(3600, 0))
	assert.Equal(t, exitcode.AuthError, exitcode.FromError(err))
	assert.Contains(t, out.String(), "First")
	assert.NotContains(t, out.String(), "Second")
	assert.NoFileExists(t, o.svg)
}
