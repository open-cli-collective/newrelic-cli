package nrql

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// defaultWindow is the range New Relic uses for a query that gives none.
const defaultWindow = time.Hour

var (
	agoValue      = regexp.MustCompile(`(?i)^\s+(\d+)\s+(second|minute|hour|day|week|month|year)s?\s+ago\b`)
	nowValue      = regexp.MustCompile(`(?i)^\s+now\b`)
	absoluteValue = regexp.MustCompile(`^\s+(?:'[^']*'|"[^"]*"|\d{10,13}\b)`)
)

// level is one SELECT of a query, the outer one or a subquery, with its time clauses.
type level struct {
	depth        int
	since, until *Word
}

type edit struct {
	start, end int
	text       string
}

// At rewrites q to return what it would have returned at the given time: every "1 hour ago" and
// "now", in subqueries too, becomes the moment it stood for then. Absolute times stay as they are.
// It fails on a range it cannot place, rather than leave part of the query running as of today.
func At(q string, at time.Time) (string, error) {
	at = at.UTC()
	var edits []edit
	for _, l := range levels(q) {
		if l.since == nil {
			if l.depth > 0 {
				return "", fmt.Errorf("a subquery has no SINCE, so its time range cannot be moved")
			}
			if l.until != nil {
				return "", fmt.Errorf("the query has UNTIL but no SINCE, so its time range cannot be moved")
			}
			added := fmt.Sprintf("\nSINCE %d UNTIL %d", at.Add(-defaultWindow).UnixMilli(), at.UnixMilli())
			edits = append(edits, edit{-1, -1, added})
			continue
		}
		since, err := moveValue(q, l.since, at)
		if err != nil {
			return "", err
		}
		if l.until == nil {
			since.text += fmt.Sprintf(" UNTIL %d", at.UnixMilli())
		} else {
			until, err := moveValue(q, l.until, at)
			if err != nil {
				return "", err
			}
			edits = append(edits, until)
		}
		edits = append(edits, since)
	}
	return apply(q, edits), nil
}

// levels finds each SELECT of q. Words at the same depth belong together until the query closes
// the parentheses around them.
func levels(q string) []*level {
	var all, open []*level
	for _, w := range Words(q) {
		for len(open) > 0 && open[len(open)-1].depth > w.Depth {
			open = open[:len(open)-1]
		}
		var current *level
		if n := len(open); n > 0 && open[n-1].depth == w.Depth {
			current = open[n-1]
		}
		switch w.Text {
		case "SELECT", "FROM":
			if current == nil {
				current = &level{depth: w.Depth}
				all, open = append(all, current), append(open, current)
			}
		case "SINCE":
			if current != nil {
				current.since = &w
			}
		case "UNTIL":
			if current != nil {
				current.until = &w
			}
		}
	}
	return all
}

// moveValue returns the edit that fixes the time after a SINCE or UNTIL to what it meant at the
// given time.
func moveValue(q string, clause *Word, at time.Time) (edit, error) {
	rest := q[clause.End:]
	keep := func(m string) edit { return edit{clause.End, clause.End + len(m), m} }
	if m := absoluteValue.FindString(rest); m != "" {
		return keep(m), nil
	}
	moved := at
	m := nowValue.FindString(rest)
	if m == "" {
		parts := agoValue.FindStringSubmatch(rest)
		if parts == nil {
			value, _, _ := strings.Cut(strings.TrimSpace(rest), "\n")
			return edit{}, fmt.Errorf("cannot move %s %.40q to another time", clause.Text, value)
		}
		n, err := strconv.Atoi(parts[1])
		if err != nil {
			return edit{}, fmt.Errorf("cannot read %s %q: %w", clause.Text, parts[0], err)
		}
		m, moved = parts[0], ago(at, n, strings.ToLower(parts[2]))
	}
	e := keep(m)
	e.text = fmt.Sprintf(" %d", moved.UnixMilli())
	return e, nil
}

func ago(at time.Time, n int, unit string) time.Time {
	switch unit {
	case "second":
		return at.Add(-time.Duration(n) * time.Second)
	case "minute":
		return at.Add(-time.Duration(n) * time.Minute)
	case "hour":
		return at.Add(-time.Duration(n) * time.Hour)
	case "week":
		return at.AddDate(0, 0, -7*n)
	case "month":
		return at.AddDate(0, -n, 0)
	case "year":
		return at.AddDate(-n, 0, 0)
	default:
		return at.AddDate(0, 0, -n)
	}
}

// apply makes the edits, which never overlap. A negative start appends to the query.
func apply(q string, edits []edit) string {
	var out strings.Builder
	from := 0
	for from <= len(q) {
		next := edit{start: len(q) + 1}
		for _, e := range edits {
			if e.start >= from && e.start < next.start {
				next = e
			}
		}
		if next.start > len(q) {
			break
		}
		out.WriteString(q[from:next.start] + next.text)
		from = next.end
	}
	out.WriteString(q[from:])
	for _, e := range edits {
		if e.start < 0 {
			out.WriteString(e.text)
		}
	}
	return out.String()
}
