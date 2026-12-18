package outfile

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckWritableLeavesTheFileAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "card.svg")
	require.NoError(t, CheckWritable(path))
	assert.NoFileExists(t, path)
	require.NoError(t, os.WriteFile(path, []byte("an older card"), 0o600))
	require.NoError(t, CheckWritable(path))
	card, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "an older card", string(card))
}
