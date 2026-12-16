package alertreplay

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	colValue  = "nrq_value"
	colEvents = "nrq_events"
	colFirst  = "nrq_first"
	colLast   = "nrq_last"
)

type word struct {
	text       string
	start, end int
	depth      int
}

// words returns the bare words and top-level commas of a query, skipping quoted text and comments.
func words(q string) []word {
	var out []word
	depth := 0
	for i := 0; i < len(q); {
		ch := q[i]
		switch {
		case ch == '\'' || ch == '"' || ch == '`':
			i++
			for i < len(q) && q[i] != ch {
				if q[i] == '\\' {
					i++
				}
				i++
			}
			i++
		case strings.HasPrefix(q[i:], "--") || strings.HasPrefix(q[i:], "//"):
			for i < len(q) && q[i] != '\n' {
				i++
			}
		case strings.HasPrefix(q[i:], "/*"):
			end := strings.Index(q[i+2:], "*/")
			if end < 0 {
				return out
			}
			i += end + 4
		case ch == '(':
			depth++
			i++
		case ch == ')':
			depth--
			i++
		case ch == ',':
			out = append(out, word{",", i, i + 1, depth})
			i++
		case isWord(ch):
			start := i
			for i < len(q) && isWord(q[i]) {
				i++
			}
			out = append(out, word{strings.ToUpper(q[start:i]), start, i, depth})
		default:
			i++
		}
	}
	return out
}

func isWord(c byte) bool {
	return c == '_' || c == '.' || c == ':' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// facetClause returns a query's FACET clause with its spacing normalized, or "".
func facetClause(q string) string {
	start, end := -1, len(q)
	for _, w := range words(q) {
		if w.depth > 0 {
			continue
		}
		if start >= 0 && slices.Contains([]string{"SELECT", "FROM", "WHERE", "WITH", "EXTRAPOLATE"}, w.text) {
			end = w.start
			break
		}
		if w.text == "FACET" {
			start = w.end
		}
	}
	if start < 0 {
		return ""
	}
	return strings.Join(strings.Fields(q[start:end]), " ")
}

// windowQuery rewrites a condition's query to return, for each window, the value the condition
// judges, how many events are in the window, and the first and last event's time.
func windowQuery(c Condition, since, until time.Time) (string, error) {
	q := strings.TrimSpace(c.NRQL.Query)
	ws := words(q)
	if len(ws) == 0 || ws[0].text != "SELECT" && ws[0].text != "FROM" {
		return "", errors.New("the query does not start with SELECT or FROM")
	}
	sel, end, alias, faceted := -1, len(q), -1, false
	for _, w := range ws {
		if w.text == "SELECT" && (w.depth > 0 || sel >= 0) {
			return "", errors.New("the query has a subquery")
		}
		if w.depth > 0 {
			continue
		}
		switch w.text {
		case "SELECT":
			sel = w.end
		case "SINCE", "UNTIL", "TIMESERIES", "LIMIT", "COMPARE":
			return "", fmt.Errorf("the query has a %s clause, which conditions cannot use", w.text)
		case "FACET":
			faceted = true
			fallthrough
		case "FROM", "WHERE", "WITH", "EXTRAPOLATE":
			if sel >= 0 && end == len(q) {
				end = w.start
			}
		case "AS":
			if sel >= 0 && end == len(q) && alias < 0 {
				alias = w.start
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
