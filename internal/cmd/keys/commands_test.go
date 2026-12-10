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

// run executes `nrq keys <get|create> <args>` against fake and returns
// stdout, stderr and the error. A leading "--output plain" pair sets the
// format.
func run(t *testing.T, fake *fakeKeys, args ...string) (string, string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	opts := &root.Options{Output: "table", NoColor: true, Stdin: &bytes.Buffer{}, Stdout: &out, Stderr: &errOut}
	if len(args) > 1 && args[0] == "--output" {
		opts.Output, args = args[1], args[2:]
	}
	factory := func() (keyClient, error) { return fake, nil }
	keysCmd := &cobra.Command{Use: "keys", SilenceUsage: true, SilenceErrors: true}
	keysCmd.AddCommand(newGetCmd(opts, factory), newCreateCmd(opts, factory))
	keysCmd.SetOut(&out)
	keysCmd.SetErr(&errOut)
	keysCmd.SetArgs(args)
	err := keysCmd.Execute()
	return out.String(), errOut.String(), err
}

func owned() *fakeKeys {
	return &fakeKeys{key: api.ApiAccessKey{ID: "key-id", Name: "k", Type: "USER", Key: ownedValue}}
}

func TestGetShowsRedactedAndPrintsNoValue(t *testing.T) {
	t.Parallel()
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

func TestGetRevealInPlainOutputAddsTheValueColumn(t *testing.T) {
	t.Parallel()
	out, _, err := run(t, owned(), "--output", "plain", "get", "key-id", "--type", "user", "--reveal")
	require.NoError(t, err)
	assert.Contains(t, out, ownedValue)

	out, errOut, err := run(t, owned(), "--output", "plain", "get", "key-id", "--type", "user")
	require.NoError(t, err)
	assert.Contains(t, out, "<redacted>")
	assert.NotRegexp(t, keyValue, out+errOut)
}

func TestCreatePlainOutputRedactsTheValueColumn(t *testing.T) {
	t.Parallel()
	out, errOut, err := run(t, owned(), "--output", "plain", "create", "--type", "user", "--name", "k")
	require.NoError(t, err)
	assert.Contains(t, out, "<redacted>")
	assert.NotRegexp(t, keyValue, out+errOut)
}

// When the value cannot reach its destination after the key exists, the
// error names the key and how to read it, and no value is printed.
func TestCreateThatCannotDeliverNamesTheKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	fake := owned()
	out, errOut, err := run(t, fake, "create", "--type", "user", "--name", "k", "--to-command", "exit 3")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "key key-id was created but its value was not delivered")
	assert.Contains(t, err.Error(), "status 3")
	assert.NotRegexp(t, keyValue, out+errOut+err.Error())
	assert.Contains(t, fake.calls, "create")

	short := &fakeKeys{key: api.ApiAccessKey{ID: "short-id", Name: "k", Type: "USER", Key: "NRAK-ABC..."}}
	out, errOut, err = run(t, short, "create", "--type", "user", "--name", "k", "--reveal")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "key short-id was created but its value was not delivered")
	assert.NotContains(t, out+errOut, "NRAK-ABC")
}
