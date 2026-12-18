package runfeed

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	statusfeed "github.com/piekstra/status-feed"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func readFeed(t *testing.T, dir string) string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	require.NoError(t, err)
	require.Len(t, files, 1)
	feed, err := os.ReadFile(files[0])
	require.NoError(t, err)
	return string(feed)
}

func TestStatusFeedEndsIdleWhenInterrupted(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATUS_FEED_DIR", dir)
	run, err := statusfeed.Start(statusfeed.Options{App: "nrq", Title: "test"})
	require.NoError(t, err)
	assert.Equal(t, 143, EndInterrupted(run, syscall.SIGTERM))
	assert.Contains(t, readFeed(t, dir), `"exit":143,"state":"idle"`)
	run, err = statusfeed.Start(statusfeed.Options{App: "nrq", Title: "test"})
	require.NoError(t, err)
	assert.Equal(t, 130, EndInterrupted(run, os.Interrupt))
}
