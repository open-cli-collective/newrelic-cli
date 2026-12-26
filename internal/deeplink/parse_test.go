package deeplink

import (
	"encoding/base64"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func state(json string) string {
	return url.QueryEscape(base64.RawURLEncoding.EncodeToString([]byte(json)))
}

func TestParseNRQLLink(t *testing.T) {
	const base = "https://one.newrelic.com/launcher/"
	want := LinkQuery{NRQL: "SELECT count(*) FROM Log WHERE m LIKE '%ÿ?>%'", AccountID: 1234567}
	for name, link := range map[string]string{
		"nrq link": BuildNRQLDeepLink(want.AccountID, want.NRQL),
		"notification table": base + "unified-data-exploration.launcher?pane=" +
			state(`{"nerdletId":"unified-data-exploration.share","widget":{"rawConfiguration":{"nrqlQueries":[{"query":"`+want.NRQL+`","accountIds":[1234567]}]}}}`),
		"query builder overlay": base + "dashboards.launcher?pane=" + state(`{"nerdletId":"dashboards.list"}`) +
			"&overlay=" + state(`{"initialQueries":[{"accountId":1234567,"nrql":"`+want.NRQL+`"}]}`),
		"padded, standard alphabet, unescaped plus": base + "x?pane=" +
			base64.StdEncoding.EncodeToString([]byte(`{"accountId":1234567,"nrql":"`+want.NRQL+`"}`)),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := ParseNRQLLink(link)
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}
}

func TestParseNRQLLinkWithoutAccount(t *testing.T) {
	got, err := ParseNRQLLink("https://one.newrelic.com/x?pane=" + state(`{"nrql":"FROM Log SELECT count(*)"}`))
	require.NoError(t, err)
	assert.Equal(t, LinkQuery{NRQL: "FROM Log SELECT count(*)"}, got)
}

func TestParseNRQLLinkUsesThePagesAccountOnlyWhenTheQueryHasNone(t *testing.T) {
	const page = "https://one.newrelic.com/x?platform%5BaccountId%5D=7654321&pane="
	got, err := ParseNRQLLink(page + state(`{"nrql":"SELECT 1"}`))
	require.NoError(t, err)
	assert.Equal(t, 7654321, got.AccountID)

	got, err = ParseNRQLLink(page + state(`{"nrql":"SELECT 1","accountId":1234567}`))
	require.NoError(t, err)
	assert.Equal(t, 1234567, got.AccountID)
}

func TestParseNRQLLinkRefuses(t *testing.T) {
	for name, tc := range map[string]struct{ link, want string }{
		"other host":                {"https://newrelic.com.example.com/x?pane=" + state(`{"nrql":"SELECT 1"}`), "not a New Relic link"},
		"no query":                  {"https://radar-api.service.newrelic.com/accounts/1/issues/abc", "holds no NRQL query"},
		"log search text":           {BuildLogDeepLink(1234567, `level:"ERROR"`, 0, 0), "holds no NRQL query"},
		"cut short":                 {"https://one.newrelic.com/x?pane=" + state(`{"nrql":"SELECT 1"}`)[:12], "cut short"},
		"two queries":               {"https://one.newrelic.com/x?pane=" + state(`[{"nrql":"SELECT 1"},{"nrql":"SELECT 2"}]`), "holds 2 NRQL queries"},
		"null account":              {"https://one.newrelic.com/x?pane=" + state(`{"nrql":"SELECT 1","accountId":null}`), "not an account ID"},
		"empty account list":        {"https://one.newrelic.com/x?pane=" + state(`{"nrql":"SELECT 1","accountIds":[]}`), "not an account ID"},
		"bad page account":          {"https://one.newrelic.com/x?platform%5BaccountId%5D=abc&pane=" + state(`{"nrql":"SELECT 1"}`), "not an account ID"},
		"empty page account":        {"https://one.newrelic.com/x?platform%5BaccountId%5D=&pane=" + state(`{"nrql":"SELECT 1"}`), "not an account ID"},
		"several accounts":          {"https://one.newrelic.com/x?pane=" + state(`{"query":"SELECT 1","accountIds":[1234567,7654321]}`), "several accounts"},
		"conflicting accounts":      {"https://one.newrelic.com/x?pane=" + state(`{"nrql":"SELECT 1","accountId":1234567,"accountIds":[7654321]}`), "several accounts"},
		"text account":              {"https://one.newrelic.com/x?pane=" + state(`{"nrql":"SELECT 1","accountId":"abc"}`), "not an account ID"},
		"fractional account":        {"https://one.newrelic.com/x?pane=" + state(`{"nrql":"SELECT 1","accountId":1234567.5}`), "not an account ID"},
		"account list is one value": {"https://one.newrelic.com/x?pane=" + state(`{"nrql":"SELECT 1","accountIds":"all"}`), "not an account ID"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseNRQLLink(tc.link)
			assert.ErrorContains(t, err, tc.want)
		})
	}
}
