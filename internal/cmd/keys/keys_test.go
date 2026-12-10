package keys

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/open-cli-collective/newrelic-cli/api"
	"github.com/open-cli-collective/newrelic-cli/internal/cmd/root"
	"github.com/open-cli-collective/newrelic-cli/internal/secretout"
	"github.com/open-cli-collective/newrelic-cli/internal/view"
)

// keyValue matches any New Relic key value: user (NRAK), license (NRAL),
// insert (NRII) and browser (NRJS) keys.
var keyValue = regexp.MustCompile(`NRAK-|NRAL|NRII-|NRJS-`)

// One key of each kind, each carrying a full value the API returns to its
// owner.
var sampleKeys = []api.ApiAccessKey{
	{ID: "user-key-id", Name: "user", Type: "USER", Key: "NRAK-USERKEYVALUE0000000000000000", Notes: "a user key"},
	{ID: "license-key-id", Name: "license", Type: "INGEST", IngestType: "LICENSE", Key: "0123456789abcdef0123456789abcdef0123NRAL"},
	{ID: "browser-key-id", Name: "browser", Type: "INGEST", IngestType: "BROWSER", Key: "NRJS-BROWSERKEYVALUE0000000"},
	{ID: "insert-key-id", Name: "insert", Type: "INGEST", Key: "NRII-INSERTKEYVALUE00000000"},
}

func newView(f view.Format) (*view.View, *bytes.Buffer) {
	var out bytes.Buffer
	v := view.New(&out, &out)
	v.Format = f
	v.NoColor = true
	return v, &out
}

var renders = map[string]func(*view.View, *api.ApiAccessKey, secretout.Sink) error{
	"get":    renderGet,
	"create": renderCreate,
	"update": func(v *view.View, k *api.ApiAccessKey, _ secretout.Sink) error { return renderUpdate(v, k) },
}

// By default no keys command prints a key's value, in either output format.
func TestRenderNeverPrintsAKeyValueByDefault(t *testing.T) {
	for _, f := range []view.Format{view.FormatTable, view.FormatPlain} {
		for i := range sampleKeys {
			key := &sampleKeys[i]
			for name, render := range renders {
				v, out := newView(f)
				require.NoError(t, render(v, key, secretout.Sink{}))
				assert.NotRegexp(t, keyValue, out.String(), "%s of %s (%s)", name, key.Name, f)
				assert.Contains(t, out.String(), key.ID, "%s of %s (%s)", name, key.Name, f)
			}
		}
		v, out := newView(f)
		require.NoError(t, renderList(v, sampleKeys))
		assert.NotRegexp(t, keyValue, out.String(), "list (%s)", f)
	}
}

// get and create show <redacted> where the value would be, and the value
// only with --reveal.
func TestRenderShowsRedactedUnlessReveal(t *testing.T) {
	key := &sampleKeys[0]
	for name, render := range map[string]func(*view.View, *api.ApiAccessKey, secretout.Sink) error{"get": renderGet, "create": renderCreate} {
		v, out := newView(view.FormatTable)
		require.NoError(t, render(v, key, secretout.Sink{}))
		assert.Contains(t, out.String(), secretout.Redacted, name)

		v, out = newView(view.FormatTable)
		require.NoError(t, render(v, key, secretout.Sink{Reveal: true}))
		assert.Contains(t, out.String(), key.Key, name)
		assert.NotContains(t, out.String(), secretout.Redacted, name)
	}

	v, out := newView(view.FormatPlain)
	require.NoError(t, renderCreate(v, key, secretout.Sink{}))
	assert.Contains(t, out.String(), secretout.Redacted, "create --output plain keeps its value column, redacted")
}

func testOptions() (*root.Options, *bytes.Buffer, *bytes.Buffer) {
	var out, errOut bytes.Buffer
	return &root.Options{Output: "table", NoColor: true, Stdout: &out, Stderr: &errOut}, &out, &errOut
}

func TestDeliverWritesTheValueToTheFileOnly(t *testing.T) {
	opts, out, errOut := testOptions()
	path := filepath.Join(t.TempDir(), "key")
	require.NoError(t, deliver(opts, secretout.Sink{File: path}, &sampleKeys[0]))

	got, err := os.ReadFile(path) //nolint:gosec // the test's own file
	require.NoError(t, err)
	assert.Equal(t, sampleKeys[0].Key, string(got), "the value with no added newline")
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
	assert.NotRegexp(t, keyValue, out.String()+errOut.String())
	assert.Contains(t, errOut.String(), "wrote the key's value to "+path)
}

func TestDeliverSendsTheValueToTheCommandOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	opts, out, errOut := testOptions()
	path := filepath.Join(t.TempDir(), "with space", "received")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	t.Setenv("OUT", path)
	require.NoError(t, deliver(opts, secretout.Sink{Command: `cat > "$OUT"`}, &sampleKeys[0]))

	got, err := os.ReadFile(path) //nolint:gosec // the test's own file
	require.NoError(t, err)
	assert.Equal(t, sampleKeys[0].Key, string(got), "the value with no added newline")
	assert.NotRegexp(t, keyValue, out.String()+errOut.String())
}

// A shortened value (a user key the caller does not own) is never revealed
// or delivered.
func TestAShortenedValueIsNeverRevealedOrDelivered(t *testing.T) {
	short := &api.ApiAccessKey{ID: "other", Type: "USER", Key: "NRAK-ABC..."}
	path := filepath.Join(t.TempDir(), "key")
	for _, sink := range []secretout.Sink{{Reveal: true}, {File: path}, {Command: "cat"}} {
		err := deliverable(sink, short)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "only to its owner")
	}
	opts, _, _ := testOptions()
	require.Error(t, deliver(opts, secretout.Sink{File: path}, short))
	_, statErr := os.Stat(path)
	assert.True(t, os.IsNotExist(statErr), "no file is written")
	assert.NoError(t, deliverable(secretout.Sink{}, short), "the default redacted view needs no value")
}

// get and create refuse more than one destination before any API call.
func TestGetAndCreateRefuseMoreThanOneDestinationUpFront(t *testing.T) {
	opts, _, _ := testOptions()
	file := filepath.Join(t.TempDir(), "key")
	for _, sink := range []secretout.Sink{
		{File: file, Command: "cat"},
		{Reveal: true, File: file},
		{Reveal: true, Command: "cat"},
	} {
		assert.ErrorIs(t, runGet(&getOptions{Options: opts, sink: sink}, "id"), secretout.ErrTwoSinks)
		assert.ErrorIs(t, runCreate(&createOptions{Options: opts, keyType: "user", name: "n", sink: sink}), secretout.ErrTwoSinks)
	}
}
