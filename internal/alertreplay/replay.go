package alertreplay

import (
	"sort"
	"strings"
)

// Incident is one time a condition would have opened for one signal. Times are Unix seconds.
type Incident struct {
	Signal   string
	Priority string
	Value    float64
	Start    int64 // start of the first window that broke the threshold
	Reached  int64 // end of the window that completed the threshold
	Opened   int64 // when New Relic could first judge that window
	Closed   int64 // 0 while still open at the end of the period
	Lost     bool  // opened because the signal stopped
}

// Missed is a threshold that was broken but never judged, because no later event closed the window.
type Missed struct {
	Signal   string
	Priority string
	Value    float64
	Start    int64
	Reached  int64
}

// Result is what one version of a condition would have done.
type Result struct {
	Incidents []Incident
	Missed    []Missed
}

var operators = map[string]func(a, b float64) bool{
	"ABOVE":           func(a, b float64) bool { return a > b },
	"ABOVE_OR_EQUALS": func(a, b float64) bool { return a >= b },
	"BELOW":           func(a, b float64) bool { return a < b },
	"BELOW_OR_EQUALS": func(a, b float64) bool { return a <= b },
	"EQUALS":          func(a, b float64) bool { return a == b },
	"NOT_EQUALS":      func(a, b float64) bool { return a != b },
}

// judged is a window with the time New Relic evaluates it. at is 0 when that has not happened by
// the end of the period, and never is true when only a later event could still make it happen.
type judged struct {
	Window
	at    int64
	never bool
}

// Replay runs a condition over its windows. until is the end of the period.
func Replay(c Condition, series Series, until int64) Result {
	var r Result
	if !c.enabled() {
		return r
	}
	names := make([]string, 0, len(series))
	for name := range series {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ws := judge(c, series[name], until)
		for _, t := range c.Terms {
			replayTerm(c, t, name, ws, until, &r)
		}
		replayLoss(c, name, series[name], until, &r)
	}
	sort.SliceStable(r.Incidents, func(a, b int) bool { return r.Incidents[a].Opened < r.Incidents[b].Opened })
	sort.SliceStable(r.Missed, func(a, b int) bool { return r.Missed[a].Reached < r.Missed[b].Reached })
	return r
}

func judge(c Condition, ws []Window, until int64) []judged {
	ws = fill(c, ws)
	out := make([]judged, len(ws))
	var prev int64
	for i, w := range ws {
		out[i].Window = w
		var at int64
		switch strings.ToUpper(c.Signal.Method) {
		case "CADENCE":
			at = w.End + c.Signal.Delay
			if w.filled {
				at = max(at, w.First)
			}
		case "EVENT_TIMER":
			at = w.Last + c.Signal.Timer
		default:
			at = firstEventFrom(ws[i:], w.End+c.Signal.Delay)
			out[i].never = at == 0 && w.End+c.Signal.Delay <= until
		}
		if at == 0 || at > until {
			continue
		}
		prev = max(prev, at)
		out[i].at = prev
	}
	return out
}

// firstEventFrom returns the first known event at or after t, or 0. When the only windows that reach
// t hold earlier events too, the event is somewhere after t, and t is the earliest it can be.
// Sliding windows overlap, so a later one that still covers t can give the exact event.
func firstEventFrom(ws []Window, t int64) int64 {
	var earliest int64
	for _, w := range ws {
		switch {
		case w.First >= t && (earliest == 0 || w.Start <= t):
			return w.First
		case w.First >= t:
			return earliest
		case w.Last >= t:
			earliest = t
		}
	}
	return earliest
}

// fill adds the windows New Relic fills between two that have data.
func fill(c Condition, ws []Window) []Window {
	opt := strings.ToUpper(c.Signal.Fill)
	if opt != "STATIC" && opt != "LAST_VALUE" {
		return ws
	}
	var out []Window
	last := Window{Null: true} // the last window with a value
	for i, w := range ws {
		if i > 0 {
			gap := w.Start - ws[i-1].End
			if c.Expiration.Duration == 0 || gap <= c.Expiration.Duration {
				for t := ws[i-1].Start + c.step(); t < w.Start; t += c.step() {
					f := Window{Start: t, End: t + c.Signal.Window, Value: last.Value, Null: last.Null, First: w.First, Last: w.First, filled: true}
					if opt == "STATIC" {
						f.Value, f.Null = 0, false
						if c.Signal.FillValue != nil {
							f.Value = *c.Signal.FillValue
						}
					}
					out = append(out, f)
				}
			}
		}
		out = append(out, w)
		if !w.Null {
			last = w
		}
	}
	return out
}

func replayTerm(c Condition, t Term, name string, ws []judged, until int64, r *Result) {
	breaks := operators[t.Operator]
	step := c.step()
	need := max(1, (t.Duration+step-1)/step)
	all := strings.EqualFold(t.Occurrences, "ALL")
	var open *Incident
	var bad, good int64
	var badStart, goodStart, prevStart int64
	var value float64
	for i, w := range ws {
		if prevStart != 0 && w.Start != prevStart+step {
			bad, good = 0, 0 // an empty window restarts both counts
		}
		if open != nil && i > 0 && c.Expiration.Close && c.Expiration.Duration > 0 {
			if lost := max(ws[i-1].Last+c.Expiration.Duration, open.Opened); lost < w.First {
				open.Closed = min(lost, open.Reached+c.TimeLimit)
				r.Incidents = append(r.Incidents, *open)
				open, bad = nil, 0
			}
		}
		prevStart = w.Start
		if open != nil && w.at != 0 && w.End > open.Reached+c.TimeLimit {
			open.Closed = open.Reached + c.TimeLimit
			r.Incidents = append(r.Incidents, *open)
			open, bad = nil, 0
		}
		if w.Null || !breaks(w.Value, t.Threshold) {
			bad = 0
			if good == 0 {
				goodStart = w.Start
			}
			good++
			if open != nil && good >= need && w.at != 0 {
				open.Closed = max(goodStart, open.Opened)
				r.Incidents = append(r.Incidents, *open)
				open = nil
			}
			continue
		}
		good = 0
		if bad == 0 {
			badStart, value = w.Start, w.Value
		}
		bad++
		if open != nil || all && bad < need {
			continue
		}
		if w.at == 0 {
			if w.never {
				r.Missed = append(r.Missed, Missed{name, t.Priority, value, badStart, w.End})
			}
			bad = 0
			continue
		}
		open = &Incident{Signal: name, Priority: t.Priority, Value: w.Value, Start: badStart, Reached: w.End, Opened: w.at}
	}
	if open != nil {
		end := open.Reached + c.TimeLimit
		if c.Expiration.Close && c.Expiration.Duration > 0 {
			end = min(end, max(ws[len(ws)-1].Last+c.Expiration.Duration, open.Opened))
		}
		if end < until {
			open.Closed = end
		}
		r.Incidents = append(r.Incidents, *open)
	}
}

func replayLoss(c Condition, name string, ws []Window, until int64, r *Result) {
	if !c.Expiration.Open || c.Expiration.Duration == 0 {
		return
	}
	for i, w := range ws {
		next := until
		if i+1 < len(ws) {
			next = min(ws[i+1].First, until) // a sliding condition's last windows reach past the end
		}
		if lost := w.Last + c.Expiration.Duration; lost < next {
			inc := Incident{Signal: name, Priority: "CRITICAL", Start: w.Last, Reached: lost, Opened: lost, Lost: true}
			if end := min(next, lost+c.TimeLimit); end < until {
				inc.Closed = end
			}
			r.Incidents = append(r.Incidents, inc)
		}
	}
}
