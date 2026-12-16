package secretout

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const secret = "NRAK-SECRETOUT0TEST0VALUE00000000"

func TestCheckRefusesAmbiguousOrUnsafeDestinations(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing")
	require.NoError(t, os.WriteFile(existing, []byte("old"), 0o600))

	assert.ErrorIs(t, Sink{File: filepath.Join(dir, "a"), Command: "cat"}.Check(), ErrTwoSinks)
	assert.ErrorIs(t, Sink{Reveal: true, File: filepath.Join(dir, "a")}.Check(), ErrTwoSinks)
	assert.ErrorIs(t, Sink{Reveal: true, Command: "cat"}.Check(), ErrTwoSinks)
	assert.NoError(t, Sink{Reveal: true}.Check())
	assert.ErrorIs(t, Sink{Overwrite: true, Command: "cat"}.Check(), ErrOverwriteWithoutFile)
	assert.ErrorIs(t, Sink{File: existing}.Check(), ErrExists)
	assert.NoError(t, Sink{File: existing, Overwrite: true}.Check())
	assert.NoError(t, Sink{File: filepath.Join(dir, "new")}.Check())
	assert.NoError(t, Sink{}.Check(), "naming no destination is allowed; output shows <redacted>")
	assert.False(t, Sink{}.Delivers())
	assert.False(t, Sink{Reveal: true}.Delivers())
}

func TestCheckRefusesAFileItCouldNotWrite(t *testing.T) {
	dir := t.TempDir()
	assert.Error(t, Sink{File: filepath.Join(dir, "no-such-dir", "key")}.Check(), "missing parent directory")
	assert.Error(t, Sink{File: filepath.Join(dir, "no-such-dir", "key"), Overwrite: true}.Check(), "missing parent directory with --overwrite")
	assert.Error(t, Sink{File: dir, Overwrite: true}.Check(), "a directory target")
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries, "the probe leaves nothing behind")
	require.NoError(t, Sink{File: filepath.Join(dir, "key")}.Check())
	entries, err = os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries, "the probe leaves nothing behind")
}

func TestEmptyDestinationFlagsAreRefused(t *testing.T) {
	var s Sink
	for _, flag := range []string{"to-file", "to-command"} {
		v := &nonEmpty{&s.File}
		if flag == "to-command" {
			v = &nonEmpty{&s.Command}
		}
		assert.ErrorIs(t, v.Set(""), ErrEmpty, flag)
	}
}

func TestWindowsCmdLineKeepsQuotes(t *testing.T) {
	assert.Equal(t, `cmd.exe /S /C "tool store "my item" < x"`, windowsCmdLine(`tool store "my item" < x`))
}

func TestShowRedactsUnlessReveal(t *testing.T) {
	assert.Equal(t, "<redacted>", Sink{}.Show(secret))
	assert.Equal(t, "<redacted>", Sink{File: "x"}.Show(secret))
	assert.Equal(t, secret, Sink{Reveal: true}.Show(secret))
}

func TestWriteNeedsAFileOrCommand(t *testing.T) {
	assert.Error(t, Sink{}.Write([]byte(secret), &bytes.Buffer{}, &bytes.Buffer{}))
	assert.Error(t, Sink{Reveal: true}.Write([]byte(secret), &bytes.Buffer{}, &bytes.Buffer{}))
}

func TestWriteFileCreatesAnOwnerOnlyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	var out, errOut bytes.Buffer
	require.NoError(t, Sink{File: path}.Write([]byte(secret), &out, &errOut))

	got, err := os.ReadFile(path) //nolint:gosec // the test's own file
	require.NoError(t, err)
	assert.Equal(t, secret, string(got))
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
	assert.NotContains(t, out.String()+errOut.String(), secret)
}

func TestWriteFileKeepsAnExistingFileUnlessOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	require.NoError(t, os.WriteFile(path, []byte("old"), 0o600))

	err := Sink{File: path}.Write([]byte(secret), &bytes.Buffer{}, &bytes.Buffer{})
	assert.True(t, errors.Is(err, ErrExists), "err = %v", err)
	got, _ := os.ReadFile(path) //nolint:gosec // the test's own file
	assert.Equal(t, "old", string(got))

	require.NoError(t, Sink{File: path, Overwrite: true}.Write([]byte(secret), &bytes.Buffer{}, &bytes.Buffer{}))
	got, _ = os.ReadFile(path) //nolint:gosec // the test's own file
	assert.Equal(t, secret, string(got))
}

func TestWriteCommandGetsTheSecretOnStdinOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	path := filepath.Join(t.TempDir(), "with space", "received")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	t.Setenv("OUT", path)
	var out, errOut bytes.Buffer
	require.NoError(t, Sink{Command: `cat > "$OUT"; echo done`}.Write([]byte(secret), &out, &errOut))

	got, err := os.ReadFile(path) //nolint:gosec // the test's own file
	require.NoError(t, err)
	assert.Equal(t, secret, string(got))
	assert.Equal(t, "done\n", out.String())
	assert.NotContains(t, out.String()+errOut.String(), secret)
}

func TestWriteCommandReportsItsExitStatusWithoutTheSecret(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	err := Sink{Command: "exit 3"}.Write([]byte(secret), &bytes.Buffer{}, &bytes.Buffer{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "status 3")
	assert.NotContains(t, err.Error(), secret)
}
