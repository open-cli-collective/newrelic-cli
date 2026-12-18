package alertreplay

import (
	"bytes"
	"fmt"
	"math"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/open-cli-collective/newrelic-cli/internal/nrql"
)

// maxQueries bounds how much history one version of one condition may read, not counting the extra
// queries that split one New Relic could not finish. A short window over a
// long period needs many queries, so Compare shortens the period instead.
const maxQueries = 60

// Version is one side of a comparison. Condition is nil when that side does not have it.
type Version struct {
	Condition *Condition
	Series    Series
	Result    Result
}

// Change is one condition that differs between two policy files, replayed on both sides.
type Change struct {
	Name          string
	Before, After Version
	Since, Until  time.Time
	FirstData     time.Time // start of the earliest window with data on either side; zero when there is none
	Skipped       string    // why it was not replayed
	OnlyBefore    []Incident
	OnlyAfter     []Incident
	Both          int
}

// Options says what data a comparison reads.
type Options struct {
	Account      int
	Since, Until time.Time
	// Step, when set, is told which changed condition is about to be read, counting from 1.
	Step func(n, of int)
}

// Compare replays every condition that differs between two sets over the period in o. With an error
// it also returns the conditions it finished first.
func Compare(q Querier, before, after []Condition, o Options) ([]Change, error) {
	pairs := slices.DeleteFunc(pair(before, after), func(p [2]*Condition) bool {
		return p[0] != nil && p[1] != nil && sameBehavior(*p[0], *p[1])
	})
	var changes []Change
	for n, p := range pairs {
		if o.Step != nil {
			o.Step(n+1, len(pairs))
		}
		c := Change{Before: Version{Condition: p[0]}, After: Version{Condition: p[1]}, Since: o.Since, Until: o.Until}
		step := sharedStep(p[0], p[1])
		c.Until = time.Unix(o.Until.Unix()/step*step, 0).UTC()
		until := c.Until
		for _, v := range []*Version{&c.Before, &c.After} {
			if v.Condition == nil {
				continue
			}
			c.Name = v.Condition.Name
			if why := v.Condition.Unsupported(o.Account); why != "" {
				c.Skipped = why
			}
			longest := time.Duration(maxQueries*max(1, v.Condition.windowsPerQuery())*v.Condition.step()) * time.Second
			if s := until.Add(-longest); s.After(c.Since) {
				c.Since = s
			}
		}
		c.Since = time.Unix((c.Since.Unix()+step-1)/step*step, 0).UTC()
		if c.Skipped == "" && !c.Since.Before(until) {
			c.Skipped = "the period is shorter than " + Span(step) + ", the time both versions' windows take to line up"
		}
		if c.Skipped == "" {
			for _, v := range []*Version{&c.Before, &c.After} {
				if err := v.run(q, c.Since, until); err != nil {
					return changes, fmt.Errorf("%s: %w", c.Name, err)
				}
				for _, ws := range v.Series {
					if t := time.Unix(ws[0].Start, 0).UTC(); c.FirstData.IsZero() || t.Before(c.FirstData) {
						c.FirstData = t
					}
				}
			}
			c.match()
		}
		changes = append(changes, c)
	}
	return changes, nil
}

// sharedStep returns the shortest time after which windows of every version start together. A period
// that starts and ends on it gives each version the same events. Otherwise the events one version
// has not read look the same as a signal that stopped.
func sharedStep(versions ...*Condition) int64 {
	step := int64(1)
	for _, c := range versions {
		if c != nil {
			a, b := step, c.step()
			for b != 0 {
				a, b = b, a%b
			}
			step = step / a * c.step()
		}
	}
	return step
}

func (v *Version) run(q Querier, since, until time.Time) error {
	if v.Condition == nil || !v.Condition.enabled() {
		return nil
	}
	var err error
	if v.Series, err = Fetch(q, *v.Condition, since, until); err != nil {
		return err
	}
	v.Result = Replay(*v.Condition, v.Series, until.Unix())
	return nil
}

// pair lines up the two versions of each condition, by id and then by name, in the new order.
func pair(before, after []Condition) [][2]*Condition {
	used := make([]bool, len(before))
	find := func(match func(Condition) bool) *Condition {
		for i := range before {
			if !used[i] && match(before[i]) {
				used[i] = true
				return &before[i]
			}
		}
		return nil
	}
	out := make([][2]*Condition, len(after))
	for i := range after {
		out[i][1] = &after[i]
		if hasID(after[i]) {
			out[i][0] = find(func(c Condition) bool { return bytes.Equal(c.ID, after[i].ID) })
		}
	}
	for i := range out {
		if out[i][0] == nil {
			out[i][0] = find(func(c Condition) bool { return c.Name == after[i].Name })
		}
	}
	for i := range before {
		if !used[i] {
			out = append(out, [2]*Condition{&before[i], nil})
		}
	}
	return out
}

func hasID(c Condition) bool {
	id := string(c.ID)
	return id != "" && id != "null" && id != `""`
}

// sameBehavior compares everything Replay reads.
func sameBehavior(a, b Condition) bool {
	behavior := func(c Condition) Condition {
		on := c.enabled()
		c.ID, c.Name, c.Enabled = nil, "", &on
		if c.Signal.Method == "EVENT_TIMER" {
			c.Signal.Delay = 0
		} else {
			c.Signal.Timer = 0
		}
		if c.Signal.Fill == "" {
			c.Signal.Fill = "NONE"
		}
		if c.Signal.Fill != "STATIC" {
			c.Signal.FillValue = nil
		} else if c.Signal.FillValue == nil {
			c.Signal.FillValue = new(float64)
		}
		c.Terms = slices.Clone(c.Terms)
		slices.SortFunc(c.Terms, func(a, b Term) int { return strings.Compare(fmt.Sprint(a), fmt.Sprint(b)) })
		for i := range c.Terms {
			if math.IsNaN(c.Terms[i].Threshold) {
				c.Terms[i].Threshold, c.Terms[i].Operator = 0, "no threshold" // NaN never equals itself
			}
		}
		c.NRQL.Query = nrql.Normalize(c.NRQL.Query)
		return c
	}
	return reflect.DeepEqual(behavior(a), behavior(b))
}

// Differences describes, in words, every setting that changes what a condition does.
func Differences(a, b Condition) []string {
	var out []string
	add := func(label, from, to string) {
		if from != to {
			out = append(out, fmt.Sprintf("%s: %s → %s", label, from, to))
		}
	}
	onOff := map[bool]string{true: "on", false: "off"}
	add("Condition", onOff[a.enabled()], onOff[b.enabled()])
	if nrql.Normalize(a.NRQL.Query) != nrql.Normalize(b.NRQL.Query) {
		out = append(out, "Query changed")
	}
	add("Type", a.Type, b.Type)
	add("Account", strconv.Itoa(a.NRQL.AccountID), strconv.Itoa(b.NRQL.AccountID))
	add("Limit", limits(a), limits(b))
	add("Window", windowText(a.Signal), windowText(b.Signal))
	add("Judged", judgedText(a.Signal), judgedText(b.Signal))
	add("Empty windows", fillText(a.Signal), fillText(b.Signal))
	add("When data stops", lossText(a.Expiration), lossText(b.Expiration))
	add("Closes by itself after", Span(a.TimeLimit), Span(b.TimeLimit))
	if len(out) == 0 && !sameBehavior(a, b) {
		out = append(out, "A setting changed that these lines do not show")
	}
	return out
}

var symbols = map[string]string{"ABOVE": "above", "ABOVE_OR_EQUALS": "at least", "BELOW": "below", "BELOW_OR_EQUALS": "at most", "EQUALS": "equal to", "NOT_EQUALS": "other than"}

func limits(c Condition) string {
	terms := slices.Clone(c.Terms)
	sort.SliceStable(terms, func(a, b int) bool { return terms[a].Priority < terms[b].Priority })
	parts := make([]string, len(terms))
	for i, t := range terms {
		parts[i] = strings.ToLower(t.Priority) + " " + t.text(c)
	}
	return strings.Join(parts, ", ")
}

func (t Term) text(c Condition) string {
	s := symbols[t.Operator] + " " + Num(t.Threshold)
	if t.Duration > c.Signal.Window {
		if strings.EqualFold(t.Occurrences, "ALL") {
			s += " for " + Span(t.Duration)
		} else {
			s += " once in " + Span(t.Duration)
		}
	}
	return s
}

func windowText(s Signal) string {
	if s.SlideBy > 0 {
		return Span(s.Window) + ", every " + Span(s.SlideBy)
	}
	return Span(s.Window)
}

func judgedText(s Signal) string {
	switch strings.ToUpper(s.Method) {
	case "CADENCE":
		return "by the clock, " + Span(s.Delay) + " after the window"
	case "EVENT_TIMER":
		return Span(s.Timer) + " after the last event"
	}
	return "when a later event arrives, " + Span(s.Delay) + " or more after the window"
}

func fillText(s Signal) string {
	switch strings.ToUpper(s.Fill) {
	case "STATIC":
		if s.FillValue == nil {
			return "count as 0"
		}
		return "count as " + Num(*s.FillValue)
	case "LAST_VALUE":
		return "repeat the last value"
	}
	return "ignored"
}

func lossText(e Expiration) string {
	var does []string
	if e.Open {
		does = append(does, "opens")
	}
	if e.Close {
		does = append(does, "closes")
	}
	if len(does) == 0 || e.Duration == 0 {
		return "nothing"
	}
	return strings.Join(does, " and ") + " after " + Span(e.Duration)
}

// Num formats a value for reading.
func Num(v float64) string {
	if v == float64(int64(v)) {
		return strconv.FormatInt(int64(v), 10)
	}
	return strconv.FormatFloat(v, 'g', 6, 64)
}

// Span formats a number of seconds for reading.
func Span(s int64) string {
	if s == unset {
		return "an unset time"
	}
	for _, u := range []struct {
		n    int64
		unit string
	}{{86400, "day"}, {3600, "hour"}, {60, "minute"}} {
		if s >= u.n && s%u.n == 0 {
			if s == u.n {
				return "1 " + u.unit
			}
			return fmt.Sprintf("%d %ss", s/u.n, u.unit)
		}
	}
	return fmt.Sprintf("%d seconds", s)
}

// match sorts the incidents into those only one version opens and those both do. Two incidents are
// the same when they are for one signal and priority and their breaches or open times overlap. When
// the versions facet differently, no signal name is shared, so priority and time alone decide.
func (c *Change) match() {
	end := c.Until.Unix()
	sameSignals := c.Before.Condition == nil || c.After.Condition == nil ||
		facetClause(c.Before.Condition.NRQL.Query) == facetClause(c.After.Condition.NRQL.Query)
	span := func(i Incident) (int64, int64) {
		if i.Closed == 0 {
			return i.Start, end
		}
		return i.Start, max(i.Closed, i.Opened)
	}
	overlaps := func(i Incident, others []Incident) bool {
		from, to := span(i)
		return slices.ContainsFunc(others, func(o Incident) bool {
			a, b := span(o)
			return (o.Signal == i.Signal || !sameSignals) && o.Priority == i.Priority && a <= to && from <= b
		})
	}
	for _, i := range c.Before.Result.Incidents {
		if !overlaps(i, c.After.Result.Incidents) {
			c.OnlyBefore = append(c.OnlyBefore, i)
		}
	}
	for _, i := range c.After.Result.Incidents {
		if overlaps(i, c.Before.Result.Incidents) {
			c.Both++
		} else {
			c.OnlyAfter = append(c.OnlyAfter, i)
		}
	}
}

// Headline says in one sentence what the change does.
func (c Change) Headline() string {
	b, a := len(c.Before.Result.Incidents), len(c.After.Result.Incidents)
	switch {
	case c.Skipped != "":
		return "Not replayed: " + c.Skipped
	case c.FirstData.IsZero() && (c.Before.reads() || c.After.reads()):
		return "Nothing to judge: no events matched in this period"
	case c.Before.reads() && c.After.reads() && len(c.After.Series) == 0:
		return "The new version's query matched no events, and today's does"
	case c.Before.reads() && c.After.reads() && len(c.Before.Series) == 0:
		return "Today's query matched no events; the new version " + wouldHaveOpened(a)
	case c.Before.Condition == nil:
		return "New condition: " + wouldHaveOpened(a)
	case c.After.Condition == nil:
		return "Removed condition: " + wouldHaveOpened(b)
	case len(c.OnlyAfter) == 0 && len(c.OnlyBefore) == 0 && a == 0 && b == 0:
		return "Neither version would have opened"
	case len(c.OnlyAfter) == 0 && len(c.OnlyBefore) == 0:
		return "Both versions open for the same problems"
	case len(c.OnlyBefore) == 0:
		return "Opens " + times(len(c.OnlyAfter)) + " where today's version stays silent"
	case len(c.OnlyAfter) == 0:
		return "Stays silent " + times(len(c.OnlyBefore)) + " where today's version opens"
	}
	return fmt.Sprintf("Opens %s that today's version misses, and no longer opens %s", times(len(c.OnlyAfter)), times(len(c.OnlyBefore)))
}

func (v Version) reads() bool { return v.Condition != nil && v.Condition.enabled() }

func wouldHaveOpened(n int) string {
	if n == 0 {
		return "would not have opened"
	}
	return "would have opened " + times(n)
}

func times(n int) string {
	switch n {
	case 1:
		return "once"
	case 2:
		return "twice"
	}
	return fmt.Sprintf("%d times", n)
}
