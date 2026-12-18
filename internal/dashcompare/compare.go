package dashcompare

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/open-cli-collective/newrelic-cli/api"
	"github.com/open-cli-collective/newrelic-cli/internal/nrql"
)

// Querier runs NRQL.
type Querier interface {
	QueryLongNRQL(nrql string) (*api.NRQLResult, error)
}

// Options says what period to read and how to report progress.
type Options struct {
	Account      int
	Since, Until time.Time
	Step         func(n, of int) // called before each chart is compared
}

// Change is one chart whose query changed.
type Change struct {
	Page, Title string
	Kind        Kind
	Text        string // what the change does, in a few words
	// The queries as run, and what they returned; each query's FACET names its own result's facet values.
	oldQuery, newQuery string
	before, after      result
}

// Report is everything a change does to a dashboard.
type Report struct {
	Name           string
	Since, Until   time.Time
	Changes        []Change // charts whose query changed, worst first
	Added, Removed []string // chart titles
}

// Counts returns how many changed charts are of each kind.
func (r Report) Counts() map[Kind]int {
	out := map[Kind]int{}
	for _, c := range r.Changes {
		out[c.Kind]++
	}
	return out
}

const parallel = 3

// Compare runs both versions of every chart whose query changed over the same period. A query that
// New Relic rejects counts as a failing chart; any other error stops the comparison.
func Compare(q Querier, before, after Dashboard, o Options) (Report, error) {
	r := Report{Name: after.Name, Since: o.Since, Until: o.Until}
	if r.Name == "" {
		r.Name = before.Name
	}
	pairs, removed, added := pair(before.charts(), after.charts())
	for _, c := range added {
		r.Added = append(r.Added, c.name())
	}
	for _, c := range removed {
		r.Removed = append(r.Removed, c.name())
	}
	var todo [][2]chart
	for _, p := range pairs {
		if p[0].query() != p[1].query() && p[0].query() != "" && p[1].query() != "" {
			todo = append(todo, p)
		}
	}
	r.Changes = make([]Change, len(todo))
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
		done     int
	)
	sem := make(chan struct{}, parallel)
	for i, p := range todo {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			mu.Lock()
			if firstErr != nil {
				mu.Unlock()
				return
			}
			done++
			if o.Step != nil {
				o.Step(done, len(todo))
			}
			mu.Unlock()
			c, err := compareChart(q, before, after, p, o)
			mu.Lock()
			defer mu.Unlock()
			if err != nil && firstErr == nil {
				firstErr = fmt.Errorf("%s: %w", p[1].name(), err)
			}
			r.Changes[i] = c
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return r, firstErr
	}
	sort.SliceStable(r.Changes, func(i, j int) bool { return r.Changes[i].Kind < r.Changes[j].Kind })
	return r, nil
}

func compareChart(q Querier, before, after Dashboard, p [2]chart, o Options) (Change, error) {
	c := Change{Page: p[1].Page, Title: p[1].name(), oldQuery: before.fill(p[0].query()), newQuery: after.fill(p[1].query())}
	run := func(d Dashboard, w chart) (result, error) {
		for _, nq := range w.RawConfiguration.NRQLQueries {
			if nq.AccountID != 0 && o.Account != 0 && nq.AccountID != o.Account {
				return result{Failed: fmt.Sprintf("it reads account %d, and nrq is set to another", nq.AccountID)}, nil
			}
		}
		res, err := q.QueryLongNRQL(Period(d.fill(w.query()), o.Since, o.Until))
		var gql *api.GraphQLError
		if errors.As(err, &gql) && !api.IsQueryTooLarge(err) {
			return result{Failed: gql.Message}, nil
		}
		if err != nil {
			return result{}, err
		}
		return shape(res.Results), nil
	}
	var err error
	if c.before, err = run(before, p[0]); err != nil {
		return c, err
	}
	if c.after, err = run(after, p[1]); err != nil {
		return c, err
	}
	c.Kind, c.Text = judge(c.before, c.after)
	return c, nil
}

// Period makes a query read [since, until). A query with its own SINCE keeps it, so a chart of the
// last hour stays a chart of the last hour, ending at until.
func Period(q string, since, until time.Time) string {
	var b strings.Builder
	last, hasSince := 0, false
	for _, c := range nrql.Clauses(q) {
		switch c.Word {
		case "SINCE":
			hasSince = true
		case "UNTIL":
			b.WriteString(q[last:c.Start])
			last = c.End
		}
	}
	b.WriteString(q[last:])
	q = strings.TrimSpace(b.String())
	if !hasSince {
		q += fmt.Sprintf("\nSINCE %d", since.UnixMilli())
	}
	// Each clause goes on its own line, so a line comment at the end of the query cannot hide it.
	return q + fmt.Sprintf("\nUNTIL %d", until.UnixMilli())
}

// similar reports whether at least 80% of two queries' words are shared (the Dice coefficient).
func similar(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	words := func(s string) map[string]bool {
		out := map[string]bool{}
		for _, w := range strings.Fields(s) {
			out[w] = true
		}
		return out
	}
	x, y := words(a), words(b)
	both := 0
	for w := range x {
		if y[w] {
			both++
		}
	}
	return 2*float64(both) >= 0.8*float64(len(x)+len(y))
}

// pair matches each chart of the old version to one of the new: by widget id, then by page and
// title, then by title, then by an identical query, then by a similar query on the same page. What is left was removed or added.
func pair(old, fresh []chart) (pairs [][2]chart, removed, added []chart) {
	tests := []func(a, b chart) bool{
		func(a, b chart) bool { return a.ID != "" && a.ID == b.ID },
		func(a, b chart) bool { return a.Page == b.Page && a.Title == b.Title },
		func(a, b chart) bool { return a.Title != "" && a.Title == b.Title },
		func(a, b chart) bool { return a.query() != "" && a.query() == b.query() },
		func(a, b chart) bool { return a.Page == b.Page && similar(a.query(), b.query()) },
	}
	left, right := append([]chart{}, old...), append([]chart{}, fresh...)
	for _, test := range tests {
		for i := 0; i < len(left); i++ {
			for j := 0; j < len(right); j++ {
				if test(left[i], right[j]) {
					pairs = append(pairs, [2]chart{left[i], right[j]})
					left = append(left[:i], left[i+1:]...)
					right = append(right[:j], right[j+1:]...)
					i--
					break
				}
			}
		}
	}
	return pairs, left, right
}
