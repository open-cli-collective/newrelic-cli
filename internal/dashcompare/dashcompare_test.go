package dashcompare

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/open-cli-collective/newrelic-cli/api"
	"github.com/open-cli-collective/newrelic-cli/internal/nrql"
)

// fakeNRDB answers each query with the fixture whose key the query contains.
type fakeNRDB struct {
	answers map[string]string // query substring -> fixture file
	err     map[string]error
	mu      sync.Mutex
	queries []string
}

func (f *fakeNRDB) QueryLongNRQL(q string) (*api.NRQLResult, error) {
	f.mu.Lock()
	f.queries = append(f.queries, q)
	f.mu.Unlock()
	for k, err := range f.err {
		if strings.Contains(q, k) {
			return nil, err
		}
	}
	for k, file := range f.answers {
		if strings.Contains(q, k) {
			data, err := os.ReadFile("testdata/" + file)
			if err != nil {
				return nil, err
			}
			var r api.NRQLResult
			return &r, json.Unmarshal(data, &r)
		}
	}
	return &api.NRQLResult{}, nil
}

func load(t *testing.T, name string) Dashboard {
	t.Helper()
	d, err := Load("testdata/" + name)
	require.NoError(t, err)
	return d
}

func rows(t *testing.T, text string) []map[string]any {
	t.Helper()
	var r api.NRQLResult
	require.NoError(t, json.Unmarshal([]byte(text), &r))
	return r.Results
}

func TestCompareRunsOnlyChangedQueries(t *testing.T) {
	db := &fakeNRDB{answers: map[string]string{
		"FROM Order TIMESERIES": "orders-old.json", "FROM OrderPlaced": "orders-new.json",
		"AS 'Declines'": "declines-old.json", "AS 'Declined payments'": "declines-new.json",
	}}
	r, err := Compare(db, load(t, "old.json"), load(t, "new.json"), Options{Account: 1, Since: time.Unix(0, 0), Until: time.Unix(7200, 0)})
	require.NoError(t, err)
	assert.Len(t, db.queries, 4, "Refunds did not change, so it is not run")
	require.Len(t, r.Changes, 2)
	assert.Equal(t, Labels, r.Changes[0].Kind, "worst first")
	assert.Equal(t, Fixed, r.Changes[1].Kind)
	assert.Equal(t, []string{"Refund value"}, r.Added)
	assert.Equal(t, []string{"Notes"}, r.Removed)
	assert.Equal(t, "1 chart shows different results", Headline(r))
}

func TestARejectedQueryIsAFailingChartAndOtherErrorsStop(t *testing.T) {
	old, fresh := load(t, "old.json"), load(t, "new.json")
	rejected := &api.GraphQLError{Message: "Unknown function", Errors: []api.NerdGraphError{{Message: "Unknown function", Extensions: map[string]any{"errorClass": "INVALID_INPUT"}}}}
	r, err := Compare(&fakeNRDB{err: map[string]error{"OrderPlaced": rejected}}, old, fresh, Options{})
	require.NoError(t, err)
	assert.Equal(t, Fails, r.Changes[0].Kind)
	assert.Equal(t, "Unknown function", r.Changes[0].after.Failed)

	_, err = Compare(&fakeNRDB{err: map[string]error{"OrderPlaced": io.ErrUnexpectedEOF}}, old, fresh, Options{})
	assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
}

func TestAChartOnAnotherAccountIsNotRun(t *testing.T) {
	db := &fakeNRDB{}
	r, err := Compare(db, load(t, "old.json"), load(t, "new.json"), Options{Account: 2})
	require.NoError(t, err)
	assert.Empty(t, db.queries)
	assert.Equal(t, BothFail, r.Changes[0].Kind)
}

func TestPairing(t *testing.T) {
	c := func(id, page, title, q string) chart {
		w := Widget{ID: id, Title: title}
		w.RawConfiguration.NRQLQueries = []Query{{Query: q}}
		return chart{page, w}
	}
	old := []chart{c("1", "A", "Errors", "x"), c("", "A", "Latency", "SELECT average(duration) FROM Transaction FACET name"), c("", "A", "Gone", "y")}
	fresh := []chart{c("1", "A", "Error count", "x2"), c("", "A", "Latency p95", "SELECT average(duration) FROM Transaction FACET name LIMIT 20"), c("", "B", "New", "z")}
	pairs, removed, added := pair(old, fresh)
	require.Len(t, pairs, 2)
	assert.Equal(t, "Error count", pairs[0][1].Title, "by id")
	assert.Equal(t, "Latency p95", pairs[1][1].Title, "renamed with a similar query on the same page")
	assert.Equal(t, "Gone", removed[0].Title)
	assert.Equal(t, "New", added[0].Title)
}

func TestJudge(t *testing.T) {
	for want, pair := range map[Kind][2]string{
		Same:      {`{"results":[{"facet":"a","n":1}]}`, `{"results":[{"facet":"a","n":1.005}]}`},
		Labels:    {`{"results":[{"facet":"a","n":1}]}`, `{"results":[{"facet":"b","n":1}]}`},
		Blanks:    {`{"results":[{"facet":"a","n":0,"m":3}]}`, `{"results":[{"facet":"a","n":null,"m":3}]}`},
		Columns:   {`{"results":[{"facet":"a","n":1}]}`, `{"results":[{"facet":"a","n":1,"m":2}]}`},
		Measures:  {`{"results":[{"facet":"a","n":1}]}`, `{"results":[{"facet":"a","m":5}]}`},
		Numbers:   {`{"results":[{"facet":"a","n":1}]}`, `{"results":[{"facet":"a","n":2}]}`},
		Empties:   {`{"results":[{"n":1}]}`, `{"results":[{"n":0}]}`},
		Fixed:     {`{"results":[]}`, `{"results":[{"n":3}]}`},
		BothEmpty: {`{"results":[]}`, `{"results":[{"n":0}]}`},
	} {
		got, _ := judge(shape(rows(t, pair[0])), shape(rows(t, pair[1])))
		assert.Equal(t, want, got, pair)
	}
	for want, pair := range map[string][2]string{
		"Drops 2 rows":     {`{"results":[{"facet":"a","n":3},{"facet":"b","n":2},{"facet":"c","n":1}]}`, `{"results":[{"facet":"a","n":3}]}`},
		"Adds a row":       {`{"results":[{"facet":"a","n":3}]}`, `{"results":[{"facet":"a","n":3},{"facet":"b","n":2}]}`},
		"Shows other rows": {`{"results":[{"facet":"a","n":3},{"facet":"b","n":2}]}`, `{"results":[{"facet":"a","n":3},{"facet":"c","n":1}]}`},
		"Numbers change":   {`{"results":[{"facet":"a","n":3},{"facet":"b","n":2}]}`, `{"results":[{"facet":"a","n":4}]}`},
	} {
		got, text := judge(shape(rows(t, pair[0])), shape(rows(t, pair[1])))
		assert.Equal(t, Numbers, got, pair)
		assert.Equal(t, want, text, pair)
	}
	got, _ := judge(result{Failed: "x"}, result{Failed: "y"})
	assert.Equal(t, BothFail, got)
	got, text := judge(result{}, result{Failed: "y"})
	assert.Equal(t, Fails, got)
	assert.Equal(t, "The new query fails", text)
}

func TestShape(t *testing.T) {
	s := shape(rows(t, `{"results":[
		{"beginTimeSeconds":60,"facet":"a","median":{"50":4}},
		{"beginTimeSeconds":0,"facet":"a","median":{"50":2}},
		{"beginTimeSeconds":0,"facet":"b","median":{"50":6}}]}`))
	assert.Equal(t, []point{{0, 4}, {60, 4}}, s.Points, "medians are averaged across facets, in time order")
	s = shape(rows(t, `{"results":[{"facet":["prd",null],"env":"prd","p":{"50":1,"99":9}}]}`))
	assert.Equal(t, []string{"prd", "(none)"}, s.Rows[0].Facet)
	assert.Equal(t, []string{"p p50", "p p99"}, s.All, "a facet's alias is not a column")
}

func TestRenamesDoNotGuess(t *testing.T) {
	a := shape(rows(t, `{"results":[{"facet":"x","expired":8,"timeouts":0,"abandoned":0}]}`))
	b := shape(rows(t, `{"results":[{"facet":"x","claimed expired":8,"late":0,"early":0}]}`))
	assert.Equal(t, [][2]string{{"expired", "claimed expired"}, {"abandoned or timeouts", "early or late"}}, renames(a, b))
}

func TestPeriod(t *testing.T) {
	since, until := time.UnixMilli(1000), time.UnixMilli(2000)
	for _, c := range []struct{ in, want string }{
		{"SELECT count(*)\n FROM Log FACET x", "SELECT count(*)\n FROM Log FACET x\nSINCE 1000\nUNTIL 2000"},
		{"SELECT count(*) FROM Log SINCE 1 day ago UNTIL 1 hour ago TIMESERIES", "SELECT count(*) FROM Log SINCE 1 day ago TIMESERIES\nUNTIL 2000"},
		{"SELECT count(*) FROM Log UNTIL 1 hour ago SINCE 1 day ago", "SELECT count(*) FROM Log SINCE 1 day ago\nUNTIL 2000"},
		{"SELECT count(*) FROM Log WHERE message LIKE '%since%'", "SELECT count(*) FROM Log WHERE message LIKE '%since%'\nSINCE 1000\nUNTIL 2000"},
		{"SELECT filter(count(*), WHERE a = 1) FROM Log UNTIL now WHERE b = 'x  y'", "SELECT filter(count(*), WHERE a = 1) FROM Log WHERE b = 'x  y'\nSINCE 1000\nUNTIL 2000"},
		{`SELECT count(*) FROM Log WHERE m LIKE '%can\'t%' SINCE 1 day ago UNTIL 1 hour ago`, "SELECT count(*) FROM Log WHERE m LIKE '%can\\'t%' SINCE 1 day ago\nUNTIL 2000"},
		{"SELECT count(*) FROM Log -- don't\nSINCE 1 day ago", "SELECT count(*) FROM Log -- don't\nSINCE 1 day ago\nUNTIL 2000"},
		{"SELECT count(*) FROM Log -- errors only", "SELECT count(*) FROM Log -- errors only\nSINCE 1000\nUNTIL 2000"},
		{"SELECT count(*) FROM Log FACET fi -- x\n", "SELECT count(*) FROM Log FACET fi -- x\nSINCE 1000\nUNTIL 2000"},
	} {
		got := Period(c.in, since, until)
		assert.Equal(t, c.want, got, c.in)
		words := clauseWords(got)
		assert.Contains(t, words, "SINCE", c.in)
		assert.Equal(t, "UNTIL", words[len(words)-1], c.in)
	}
}

// clauseWords returns the clause keywords the shared reader finds, so a test can see that a
// comment did not hide one.
func clauseWords(q string) []string {
	var w []string
	for _, c := range nrql.Clauses(q) {
		w = append(w, c.Word)
	}
	return w
}

func TestFill(t *testing.T) {
	d := Dashboard{Variables: []Variable{{Name: "env", ReplacementStrategy: "STRING"}, {Name: "n", ReplacementStrategy: "NUMBER"}}}
	d.Variables[0].DefaultValues = append(d.Variables[0].DefaultValues, struct {
		Value struct {
			String string `json:"string"`
		} `json:"value"`
	}{})
	d.Variables[0].DefaultValues[0].Value.String = "it's"
	assert.Equal(t, `x = 'it\'s' AND y LIKE '%'`, d.fill("x = {{env}} AND y IN ({{ n }})"))
	assert.Equal(t, "y LIKE '%'", Dashboard{}.fill("y IN ({{all}})"))
}

func TestFacetNames(t *testing.T) {
	for _, c := range []struct {
		q    string
		want [][]string
	}{
		{"SELECT count(*) FROM Log FACET capture(host, r'(?P<env>[a-z]+)-.*') AS 'Env', context.Fi, route",
			[][]string{{"Env"}, {"Fi", "context.Fi"}, {"route"}}},
		{"SELECT count(*) FROM Log FACET fi WHERE appName = 'x'", [][]string{{"fi"}}},
		{"SELECT count(*) FROM Log FACET fi EXTRAPOLATE", [][]string{{"fi"}}},
		{"SELECT count(*) FROM Log FACET customerName AS 'Name' LIMIT 5", [][]string{{"Name", "customerName"}}},
		{"SELECT count(*) FROM Log WHERE message = 'no FACET here' FACET fi", [][]string{{"fi"}}},
		{"SELECT count(*) FROM Log FACET CASES(WHERE a = 1 AS 'one', WHERE a = 2 AS 'two')", [][]string{{"cases"}}},
		{"SELECT count(*) FROM Log FACET capture(host, r'(?P<env>[a-z]+)')", [][]string{nil}},
		{"SELECT count(*) FROM Log", nil},
		{`SELECT count(*) FROM Log WHERE m = 'it\'s' FACET fi`, [][]string{{"fi"}}},
		{"SELECT count(*) FROM Log FACET {{groupBy}}", [][]string{nil}},
	} {
		assert.Equal(t, c.want, facetNames(c.q), c.q)
	}
}

func TestAVariableFacetIsNamedByItsDefault(t *testing.T) {
	d := Dashboard{Variables: []Variable{{Name: "groupBy", ReplacementStrategy: "IDENTIFIER"}, {Name: "who", ReplacementStrategy: "STRING"}}}
	for i, v := range []string{"tenantId", "O'Brien"} {
		d.Variables[i].DefaultValues = append(d.Variables[i].DefaultValues, struct {
			Value struct {
				String string `json:"string"`
			} `json:"value"`
		}{})
		d.Variables[i].DefaultValues[0].Value.String = v
	}
	q := d.fill("SELECT count(*) FROM Log WHERE who = {{who}} FACET {{groupBy}} SINCE 1 day ago")
	assert.Equal(t, [][]string{{"tenantId"}}, facetNames(q))
	assert.Equal(t, "tenantId A", newLabeler(regexp.MustCompile(`(?i)^tenantid$`)).of(q)([]string{"acme"}))
	assert.Equal(t, `SELECT count(*) FROM Log WHERE who = 'O\'Brien' FACET tenantId SINCE 1 day ago`+"\nUNTIL 2000", Period(q, time.UnixMilli(1000), time.UnixMilli(2000)))
}

func TestLabelerHidesMatchingFacetsAndWhatItCannotName(t *testing.T) {
	q := "SELECT count(*) FROM Log FACET capture(host, r'(?P<env>[a-z]+)-.*') AS 'Env', context.Fi, route"
	l := newLabeler(regexp.MustCompile(`(?i)^fi$`))
	label := l.of(q)
	assert.Equal(t, "prd, Fi A, /orders", label([]string{"prd", "first-bank", "/orders"}))
	assert.Equal(t, "prd, Fi B, /orders", label([]string{"prd", "second-bank", "/orders"}))
	assert.Equal(t, "prd, Fi A, /refunds", label([]string{"prd", "first-bank", "/refunds"}))
	assert.True(t, l.used)
	assert.Equal(t, "prd, first-bank", newLabeler(nil).of(q)([]string{"prd", "first-bank"}))

	l = newLabeler(regexp.MustCompile(`^customer$`))
	assert.Equal(t, "customer A", l.of("SELECT count(*) FROM Log FACET customer")([]string{"acme"}))
	assert.Equal(t, "gold", l.of("SELECT count(*) FROM Log FACET CASES(WHERE x > 1) AS tier")([]string{"gold"}))
	assert.Equal(t, "facet A, facet B", l.of("SELECT count(*) FROM Log")([]string{"acme", "globex"}))
	assert.Equal(t, "customer A, facet B", l.of("SELECT count(*) FROM Log FACET customer")([]string{"acme", "globex"}))
}

func TestCard(t *testing.T) {
	db := &fakeNRDB{answers: map[string]string{
		"FROM Order TIMESERIES": "orders-old.json", "FROM OrderPlaced": "orders-new.json",
		"AS 'Declines'": "declines-old.json", "AS 'Declined payments'": "declines-new.json",
	}}
	r, err := Compare(db, load(t, "old.json"), load(t, "new.json"), Options{Account: 1, Since: time.Unix(0, 0), Until: time.Unix(7200, 0)})
	require.NoError(t, err)
	svg := Card(r, CardOptions{})
	dec := xml.NewDecoder(strings.NewReader(svg))
	for {
		if _, err := dec.Token(); err != nil {
			require.True(t, errors.Is(err, io.EOF), err)
			break
		}
	}
	assert.Contains(t, svg, ">Declines<")
	assert.Contains(t, svg, ">Declined payments<")
	assert.Contains(t, svg, "Was empty, now shows data")
	assert.Contains(t, svg, "Added: Refund value")

	dropped := Report{Changes: []Change{{Title: "By store", Kind: Numbers, Text: "Drops 2 rows",
		before: shape(rows(t, `{"results":[{"facet":"a","n":9},{"facet":"b","n":8},{"facet":"c","n":7},{"facet":"d","n":6},{"facet":"x","n":2},{"facet":"y","n":1}]}`)),
		after:  shape(rows(t, `{"results":[{"facet":"a","n":9},{"facet":"b","n":8},{"facet":"c","n":7},{"facet":"d","n":6}]}`))}}}
	card := Card(dropped, CardOptions{})
	assert.Contains(t, card, "2 → no row", "a dropped row is drawn before the rows that did not change")
	assert.Contains(t, card, "1 → no row")
	assert.Less(t, strings.Index(card, "→ no row"), strings.Index(card, ">a<"), "dropped rows come before the rows both versions have")
	assert.NotContains(t, svg, "their own SINCE")
	r.Changes[0].newQuery += " SINCE 1 day ago"
	assert.Contains(t, Card(r, CardOptions{}), "Charts with their own SINCE keep it.")

	r.Changes[0].Kind, r.Changes[0].Text = Numbers, "Numbers change"
	r.Changes[0].after.Rows[0].Values["Declines"] = 9.0
	r.Changes[0].before.All, r.Changes[0].after.All = []string{"Declines"}, []string{"Declines"}
	r.Changes[0].before.Cols, r.Changes[0].after.Cols = []string{"Declines"}, []string{"Declines"}
	assert.Contains(t, Card(r, CardOptions{}), "North &lt;1&gt;")
	assert.NotContains(t, Card(r, CardOptions{Hide: regexp.MustCompile("store")}), "North")
}
