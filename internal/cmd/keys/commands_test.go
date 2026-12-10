package keys

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/open-cli-collective/newrelic-cli/api"
	"github.com/open-cli-collective/newrelic-cli/internal/cmd/root"
)

const ownedValue = "NRAK-OWNEDKEYVALUE000000000000000"

// fakeKeys is a keyClient that records every call.
type fakeKeys struct {
	calls []string
	key   api.ApiAccessKey
}

func (f *fakeKeys) record(c string) { f.calls = append(f.calls, c) }

func (f *fakeKeys) GetAPIAccessKey(string, string) (*api.ApiAccessKey, error) {
	f.record("get")
	k := f.key
	return &k, nil
}

func (f *fakeKeys) FindAPIAccessKey(string) (*api.ApiAccessKey, error) {
	f.record("find")
	k := f.key
	return &k, nil
}

func (f *fakeKeys) GetAccountIDInt() (int, error) { f.record("account"); return 1, nil }

func (f *fakeKeys) GetCurrentUserID() (int, error) { f.record("user"); return 2, nil }

func (f *fakeKeys) CreateUserAPIKey(int, int, string, string) (*api.ApiAccessKey, error) {
	f.record("create")
	k := f.key
	return &k, nil
}

func (f *fakeKeys) CreateIngestAPIKey(int, string, string, string) (*api.ApiAccessKey, error) {
	f.record("create-ingest")
	return nil, errors.New("not in this test")
}

// run executes `nrq keys <args>` against fake and returns stdout, stderr
// and the error.
func run(t *testing.T, fake *fakeKeys, args ...string) (string, string, error) {
	t.Helper()
	prev := newKeyClient
	newKeyClient = func(*root.Options) (keyClient, error) { return fake, nil }
	t.Cleanup(func() { newKeyClient = prev })

	var out, errOut bytes.Buffer
	opts := &root.Options{Output: "table", NoColor: true, Stdin: &bytes.Buffer{}, Stdout: &out, Stderr: &errOut}
	rootCmd := &cobra.Command{Use: "nrq", SilenceUsage: true, SilenceErrors: true}
	Register(rootCmd, opts)
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&errOut)
	rootCmd.SetArgs(append([]string{"keys"}, args...))
	err := rootCmd.Execute()
	return out.String(), errOut.String(), err
}

func owned() *fakeKeys {
	return &fakeKeys{key: api.ApiAccessKey{ID: "key-id", Name: "k", Type: "USER", Key: ownedValue}}
}

func TestGetShowsRedactedAndPrintsNoValue(t *testing.T) {
	out, errOut, err := run(t, owned(), "get", "key-id", "--type", "user")
	require.NoError(t, err)
	assert.Contains(t, out, "Key:         <redacted>")
	assert.NotRegexp(t, keyValue, out+errOut)
}

func TestGetRevealPrintsTheValue(t *testing.T) {
	out, _, err := run(t, owned(), "get", "key-id", "--type", "user", "--reveal")
	require.NoError(t, err)
	assert.Contains(t, out, ownedValue)
}

func TestGetToFileWritesOnlyTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	out, errOut, err := run(t, owned(), "get", "key-id", "--type", "user", "--to-file", path)
	require.NoError(t, err)
	got, readErr := os.ReadFile(path) //nolint:gosec // the test's own file
	require.NoError(t, readErr)
	assert.Equal(t, ownedValue, string(got))
	assert.NotRegexp(t, keyValue, out+errOut)
	assert.Contains(t, errOut, "wrote the key's value to "+path)
}

func TestCreateToCommandDeliversOnStdinOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	path := filepath.Join(t.TempDir(), "with space", "received")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	t.Setenv("OUT", path)
	fake := owned()
	out, errOut, err := run(t, fake, "create", "--type", "user", "--name", "k", "--to-command", `cat > "$OUT"`)
	require.NoError(t, err)
	got, readErr := os.ReadFile(path) //nolint:gosec // the test's own file
	require.NoError(t, readErr)
	assert.Equal(t, ownedValue, string(got))
	assert.NotRegexp(t, keyValue, out+errOut)
	assert.Contains(t, fake.calls, "create")
}

func TestCreateWithoutDestinationSaysHowToReadTheValue(t *testing.T) {
	out, errOut, err := run(t, owned(), "create", "--type", "user", "--name", "k")
	require.NoError(t, err)
	assert.Contains(t, out, "Key:  <redacted>")
	assert.Contains(t, errOut, "nrq keys get key-id --to-file <path>")
	assert.NotRegexp(t, keyValue, out+errOut)
}

// A destination that cannot be used is refused before any API call, so
// create never mints a key it cannot deliver.
func TestRefusedDestinationsMakeNoAPICall(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing")
	require.NoError(t, os.WriteFile(existing, []byte("old"), 0o600))
	for name, flags := range map[string][]string{
		"two destinations":   {"--to-file", filepath.Join(dir, "a"), "--to-command", "cat"},
		"reveal and file":    {"--reveal", "--to-file", filepath.Join(dir, "b")},
		"missing directory":  {"--to-file", filepath.Join(dir, "no-such-dir", "key")},
		"existing file":      {"--to-file", existing},
		"directory target":   {"--to-file", dir, "--overwrite"},
		"empty file":         {"--to-file", ""},
		"empty command":      {"--to-command", ""},
		"overwrite, no file": {"--overwrite"},
	} {
		for _, cmd := range [][]string{{"get", "key-id", "--type", "user"}, {"create", "--type", "user", "--name", "k"}} {
			fake := owned()
			_, _, err := run(t, fake, append(cmd, flags...)...)
			assert.Error(t, err, "%s: %s", cmd[0], name)
			assert.Empty(t, fake.calls, "%s: %s made API calls", cmd[0], name)
		}
	}
}
