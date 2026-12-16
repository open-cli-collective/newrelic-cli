package alertreplay

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/open-cli-collective/newrelic-cli/api"
)

// Window is one aggregation window of one signal. Times are Unix seconds.
type Window struct {
	Start, End  int64
	Value       float64
	Null        bool
	First, Last int64
	filled      bool // New Relic's gap filling made it once later data arrived
}

// Series is each signal's windows that have data, in order. A condition has one signal per facet value.
type Series map[string][]Window

// Querier runs NRQL.
type Querier interface {
	QueryLongNRQL(nrql string) (*api.NRQLResult, error)
}

const (
	maxBuckets = 366 // New Relic's limit on TIMESERIES buckets in one query
	parallel   = 4
	splits     = 3
)

// Fetch reads a condition's windows that start in [since, until).
func Fetch(q Querier, c Condition, since, until time.Time) (Series, error) {
	step := c.step()
	from := since.Unix() / step * step
	to := until.Unix() / step * step
	if c.windowsPerQuery() < 1 {
		return nil, errors.New("the windows slide too finely to read")
	}
	span := c.windowsPerQuery() * step

	var starts []int64
	for t := from; t < to; t += span {
		starts = append(starts, t)
	}
	rows := make([][]map[string]any, len(starts))
	errs := make([]error, len(starts))
	gate := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	var failed atomic.Bool
	for i, start := range starts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			gate <- struct{}{}
			defer func() { <-gate }()
			if failed.Load() {
				return
			}
			rows[i], errs[i] = fetchSpan(q, c, start, min(start+span, to), splits)
			if errs[i] != nil {
				failed.Store(true)
			}
		}()
	}
	wg.Wait()

	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	series := Series{}
	for i := range starts {
		for _, row := range rows[i] {
			for _, col := range []string{"beginTimeSeconds", "endTimeSeconds", colEvents} {
				if _, ok := row[col].(float64); !ok {
					return nil, fmt.Errorf("a window came back without %s", col)
				}
			}
			w := Window{Start: whole(row["beginTimeSeconds"]), End: whole(row["endTimeSeconds"])}
			if w.End-w.Start != c.Signal.Window || whole(row[colEvents]) == 0 {
				continue
			}
			w.First, w.Last = whole(row[colFirst])/1000, whole(row[colLast])/1000
			value, aliased := row[colValue]
			if !aliased || value == nil {
				value = row["result"] // New Relic ignores the alias of an if() or an arithmetic expression
			}
			w.Value, w.Null = number(value)
			name := facetName(row["facet"])
			series[name] = append(series[name], w)
		}
	}
	for _, ws := range series {
		sort.Slice(ws, func(a, b int) bool { return ws[a].Start < ws[b].Start })
	}
	return series, nil
}

// fetchSpan reads the windows that start in [start, end). A query that New Relic
// cannot finish is retried as two halves.
func fetchSpan(q Querier, c Condition, start, end int64, splitsLeft int) ([]map[string]any, error) {
	step := c.step()
	query, err := windowQuery(c, time.Unix(start, 0), time.Unix(end+c.Signal.Window-step, 0))
	if err != nil {
		return nil, err
	}
	result, err := q.QueryLongNRQL(query)
	if err != nil {
		half := start + (end-start)/step/2*step
		if splitsLeft == 0 || half == start || !api.IsQueryTooLarge(err) {
			return nil, err
		}
		first, err := fetchSpan(q, c, start, half, splitsLeft-1)
		if err != nil {
			return nil, err
		}
		second, err := fetchSpan(q, c, half, end, splitsLeft-1)
		return append(first, second...), err
	}
	var rows []map[string]any
	for _, row := range result.Results {
		if whole(row["beginTimeSeconds"]) < end {
			rows = append(rows, row)
		}
	}
	return rows, nil
}

func whole(v any) int64 {
	f, _ := v.(float64)
	return int64(f)
}

// number reads a value; percentile() returns its one value inside an object.
func number(v any) (value float64, null bool) {
	switch v := v.(type) {
	case float64:
		return v, false
	case bool:
		if v {
			return 1, false
		}
		return 0, false
	case map[string]any:
		if len(v) == 1 {
			for _, inner := range v {
				return number(inner)
			}
		}
	}
	return 0, true
}

func facetName(v any) string {
	switch v := v.(type) {
	case nil:
		return ""
	case []any:
		parts := make([]string, len(v))
		for i, p := range v {
			parts[i] = fmt.Sprint(p)
		}
		return strings.Join(parts, ", ")
	}
	return fmt.Sprint(v)
}
