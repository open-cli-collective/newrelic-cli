//go:build windows

package secretout

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cmd.exe gets a quoted path with a space as written.
func TestWriteCommandKeepsQuotesOnWindows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "with space", "received")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	var out, errOut bytes.Buffer
	require.NoError(t, Sink{Command: `findstr "^" > "` + path + `"`}.Write([]byte(secret), &out, &errOut))
	got, err := os.ReadFile(path) //nolint:gosec // the test's own file
	require.NoError(t, err)
	assert.Equal(t, secret, strings.TrimRight(string(got), "\r\n"))
}
