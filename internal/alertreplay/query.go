package alertreplay

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/open-cli-collective/newrelic-cli/internal/nrql"
)

const (
	colValue  = "nrq_value"
	colEvents = "nrq_events"
	colFirst  = "nrq_first"
	colLast   = "nrq_last"
)

// facetClause returns a query's FACET clause with its spacing normalized, or "".
func facetClause(q string) string {
	start, end := -1, len(q)
	for _, w := range nrql.Words(q) {
		if w.Depth > 0 {
			continue
		}
		if start >= 0 && slices.Contains([]string{"SELECT", "FROM", "WHERE", "WITH", "EXTRAPOLATE"}, w.Text) {
			end = w.Start
			break
		}
		if w.Text == "FACET" {
			start = w.End
		}
	}
	if start < 0 {
		return ""
	}
	return nrql.Normalize(q[start:end])
}

// windowQuery rewrites a condition's query to return, for each window, the value the condition
// judges, how many events are in the window, and the first and last event's time.
func windowQuery(c Condition, since, until time.Time) (string, error) {
	q := strings.TrimSpace(c.NRQL.Query)
	ws := nrql.Words(q)
	if len(ws) == 0 || ws[0].Text != "SELECT" && ws[0].Text != "FROM" {
		return "", errors.New("the query does not start with SELECT or FROM")
	}
	sel, end, alias, faceted := -1, len(q), -1, false
	for _, w := range ws {
		if w.Text == "SELECT" && (w.Depth > 0 || sel >= 0) {
			return "", errors.New("the query has a subquery")
		}
		if w.Depth > 0 {
			continue
		}
		switch w.Text {
		case "SELECT":
			sel = w.End
		case "SINCE", "UNTIL", "TIMESERIES", "LIMIT", "COMPARE":
			return "", fmt.Errorf("the query has a %s clause, which conditions cannot use", w.Text)
		case "FACET":
			faceted = true
			fallthrough
		case "FROM", "WHERE", "WITH", "EXTRAPOLATE":
			if sel >= 0 && end == len(q) {
				end = w.Start
			}
		case "AS":
			if sel >= 0 && end == len(q) && alias < 0 {
				alias = w.Start
			}
		case ",":
			if sel >= 0 && end == len(q) {
				return "", errors.New("the query selects more than one value")
			}
		}
	}
	if sel < 0 {
		return "", errors.New("the query has no SELECT")
	}
	exprEnd := end
	if alias >= 0 {
		exprEnd = alias
	}
	limit := ""
	if faceted {
		limit = "LIMIT MAX "
	}
	slide := ""
	if c.Signal.SlideBy > 0 {
		slide = fmt.Sprintf(" SLIDE BY %d seconds", c.Signal.SlideBy)
	}
	// Each piece goes on its own line, so a line comment in the query cannot hide it.
	return fmt.Sprintf("%s %s\nAS %s, count(*) AS %s, earliest(timestamp) AS %s, latest(timestamp) AS %s %s\n%sSINCE %d UNTIL %d TIMESERIES %d seconds%s",
		q[:sel], strings.TrimSpace(q[sel:exprEnd]), colValue, colEvents, colFirst, colLast, q[end:], limit,
		since.Unix(), until.Unix(), c.Signal.Window, slide), nil
}
