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
	assert.ErrorIs(t, Sink{Overwrite: true, Command: "cat"}.Check(), ErrOverwriteWithoutFile)
	assert.ErrorIs(t, Sink{File: existing}.Check(), ErrExists)
	assert.NoError(t, Sink{File: existing, Overwrite: true}.Check())
	assert.NoError(t, Sink{File: filepath.Join(dir, "new")}.Check())
	assert.NoError(t, Sink{}.Check(), "naming no destination is allowed; the caller decides")
	assert.False(t, Sink{}.Named())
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
	path := filepath.Join(t.TempDir(), "received")
	var out, errOut bytes.Buffer
	require.NoError(t, Sink{Command: "cat > " + path + "; echo done"}.Write([]byte(secret), &out, &errOut))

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
