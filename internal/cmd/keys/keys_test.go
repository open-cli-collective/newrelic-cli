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
// insert (NRII) and browser (NRJS) keys, and the 40-hex license form.
var keyValue = regexp.MustCompile(`NRAK-|NRAL|NRII-|NRJS-|[0-9a-f]{36}NRAL`)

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

// No keys command prints a key's value, in either output format.
func TestRenderNeverPrintsAKeyValue(t *testing.T) {
	for _, f := range []view.Format{view.FormatTable, view.FormatPlain} {
		for i := range sampleKeys {
			key := &sampleKeys[i]
			for name, render := range map[string]func(*view.View, *api.ApiAccessKey) error{
				"get": renderGet, "create": renderCreate, "update": renderUpdate,
			} {
				v, out := newView(f)
				require.NoError(t, render(v, key))
				assert.NotRegexp(t, keyValue, out.String(), "%s of %s (%s)", name, key.Name, f)
				assert.Contains(t, out.String(), key.ID, "%s of %s (%s)", name, key.Name, f)
			}
		}
		v, out := newView(f)
		require.NoError(t, renderList(v, sampleKeys))
		assert.NotRegexp(t, keyValue, out.String(), "list (%s)", f)
	}
}

// get says whether the value can be delivered, without printing it.
func TestRenderGetSaysHowToDeliverTheValue(t *testing.T) {
	v, out := newView(view.FormatTable)
	require.NoError(t, renderGet(v, &sampleKeys[0]))
	assert.Contains(t, out.String(), "--to-file or --to-command delivers it")

	v, out = newView(view.FormatTable)
	require.NoError(t, renderGet(v, &api.ApiAccessKey{ID: "other", Type: "USER", Key: "NRAK-ABC..."}))
	assert.Contains(t, out.String(), "only to its owner")
	assert.NotContains(t, out.String(), "NRAK-ABC")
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
	assert.Equal(t, sampleKeys[0].Key, string(got))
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
	path := filepath.Join(t.TempDir(), "received")
	require.NoError(t, deliver(opts, secretout.Sink{Command: "cat > " + path}, &sampleKeys[0]))

	got, err := os.ReadFile(path) //nolint:gosec // the test's own file
	require.NoError(t, err)
	assert.Equal(t, sampleKeys[0].Key, string(got))
	assert.NotRegexp(t, keyValue, out.String()+errOut.String())
}

// A shortened value (a user key the caller does not own) is never delivered.
func TestDeliverRefusesAShortenedValue(t *testing.T) {
	opts, _, _ := testOptions()
	path := filepath.Join(t.TempDir(), "key")
	err := deliver(opts, secretout.Sink{File: path}, &api.ApiAccessKey{ID: "other", Type: "USER", Key: "NRAK-ABC..."})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "only to its owner")
	_, statErr := os.Stat(path)
	assert.True(t, os.IsNotExist(statErr), "no file is written")
}

// get and create refuse two destinations before any API call.
func TestGetAndCreateRefuseTwoDestinationsUpFront(t *testing.T) {
	opts, _, _ := testOptions()
	two := secretout.Sink{File: filepath.Join(t.TempDir(), "key"), Command: "cat"}
	assert.ErrorIs(t, runGet(&getOptions{Options: opts, sink: two}, "id"), secretout.ErrTwoSinks)
	assert.ErrorIs(t, runCreate(&createOptions{Options: opts, keyType: "user", name: "n", sink: two}), secretout.ErrTwoSinks)
}
