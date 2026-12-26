package nrql

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/open-cli-collective/newrelic-cli/internal/deeplink"
)

// TestEmitPassthroughJSON_PreservesIndentedWireShape pins the byte shape
// contract for `nrq nrql`: 2-space indent + trailing newline. The --link
// path bypasses this and emits a plain URL — that exception is by design
// and unchanged by #108.
func TestEmitPassthroughJSON_PreservesIndentedWireShape(t *testing.T) {
	var buf bytes.Buffer
	payload := map[string]interface{}{
		"results": []interface{}{
			map[string]interface{}{"count": float64(42)},
		},
	}
	require.NoError(t, emitPassthroughJSON(&buf, payload))

	out := buf.String()
	assert.True(t, strings.HasSuffix(out, "\n"), "must end in a newline")
	assert.Contains(t, out, "\n  \"results\"", "must be pretty-printed with 2-space indent")

	var got map[string]interface{}
	require.NoError(t, json.Unmarshal(buf.Bytes(), &got))
	assert.Equal(t, payload, got)
}

func TestBuildQuery(t *testing.T) {
	const query = "SELECT count(*) FROM Log SINCE 1 hour ago"
	link := deeplink.BuildNRQLDeepLink(1234567, query)

	got, account, err := buildQuery(&queryOptions{fromLink: link}, nil)
	require.NoError(t, err)
	assert.Equal(t, query, got)
	assert.Equal(t, 1234567, account)

	const moved = "SELECT count(*) FROM Log SINCE 1699996400000 UNTIL 1700000000000"
	got, _, err = buildQuery(&queryOptions{fromLink: link, at: "1700000000"}, nil)
	require.NoError(t, err)
	assert.Equal(t, moved, got)

	got, account, err = buildQuery(&queryOptions{at: "1700000000"}, []string{query})
	require.NoError(t, err)
	assert.Equal(t, moved, got)
	assert.Zero(t, account)

	got, _, err = buildQuery(&queryOptions{since: "2025-01-01", until: "2025-01-02"}, []string{"SELECT count(*) FROM Log"})
	require.NoError(t, err)
	assert.Equal(t, "SELECT count(*) FROM Log SINCE 1735689600 UNTIL 1735776000", got)

	_, _, err = buildQuery(&queryOptions{fromLink: link}, []string{query})
	assert.ErrorContains(t, err, "not both")
}

func TestParseAt(t *testing.T) {
	want := time.UnixMilli(1736951400000)
	for _, s := range []string{
		"2025-01-15T14:30Z", "2025-01-15T14:30:00Z", "2025-01-15T09:30-05:00", "2025-01-15 09:30-05:00",
		"1736951400", "1736951400.000000", "1736951400000",
	} {
		got, err := parseAt(s)
		require.NoError(t, err, s)
		assert.True(t, want.Equal(got), "%s gave %s", s, got)
	}

	got, err := parseAt("40 minutes ago")
	require.NoError(t, err)
	assert.WithinDuration(t, time.Now().Add(-40*time.Minute), got, time.Minute)

	for _, s := range []string{"2025-01-15 14:30", "2025-01-15T14:30:00", "2025-01-15", "today"} {
		_, err := parseAt(s)
		assert.ErrorContains(t, err, "time with a zone", s)
	}
	_, err = parseAt("2999-01-01T00:00Z")
	assert.ErrorContains(t, err, "future")
}
