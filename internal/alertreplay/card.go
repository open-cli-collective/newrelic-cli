package alertreplay

import (
	"fmt"
	"html"
	"sort"
	"strings"
	"time"
)

const (
	cardWidth = 1000
	plotLeft  = 210
	plotRight = 970
	maxRows   = 6
	maxNotes  = 6
)

const cardStyle = `text{font:14px system-ui,-apple-system,"Segoe UI",Helvetica,Arial,sans-serif;fill:#1f2328}
.h{font-size:21px;font-weight:650}.n{font-size:14px;fill:#59636e}.b{font-weight:600}.m{font-size:12px;fill:#59636e}
.grid{stroke:#e4e8ec}.limit{stroke:#9a6700;stroke-dasharray:5 4}.lane{fill:#f3f5f7}
.open{fill:#cf222e}.warn{fill:#d4a72c}.miss{fill:none;stroke:#59636e;stroke-width:1.6;stroke-dasharray:3 2}.dot{fill:#8c959f}.hit{fill:#cf222e}
.sep{stroke:#d1d9e0}`

type card struct {
	strings.Builder
	y     float64
	names map[string]string // what to write for each signal; nil writes its name
}

func (c *card) text(x, y float64, class, anchor, s string) {
	fmt.Fprintf(c, `<text x="%.1f" y="%.1f" class="%s" text-anchor="%s">%s</text>`, x, y, class, anchor, html.EscapeString(s))
}

// CardOptions changes what a card shows.
type CardOptions struct {
	HideSignalNames bool // number the signals instead, for a card read by people who may not see them
}

// Card draws the changes as one SVG image.
func Card(changes []Change, o CardOptions) string {
	c := &card{y: 14}
	if len(changes) == 0 {
		c.y += 26
		c.text(24, c.y, "h", "start", "No condition changed what it does")
	}
	for i, ch := range changes {
		if i > 0 {
			c.y += 18
			fmt.Fprintf(c, `<line x1="24" x2="976" y1="%.1f" y2="%.1f" class="sep"/>`, c.y, c.y)
			c.y += 8
		}
		if o.HideSignalNames {
			c.names = map[string]string{}
			for _, name := range ch.signals() {
				if name != "" {
					c.names[name] = fmt.Sprintf("Signal %d", len(c.names)+1)
				}
			}
		}
		c.change(ch)
	}
	c.y += 20
	return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %.0f" width="%d" height="%.0f" role="img"><style>%s</style><rect width="100%%" height="100%%" fill="#fff"/>%s</svg>`+"\n",
		cardWidth, c.y, cardWidth, c.y, cardStyle, c.String())
}

// signal is how the card writes a signal's name.
func (c *card) signal(name string) string {
	if c.names == nil {
		return name
	}
	return c.names[name]
}

func (c *card) change(ch Change) {
	c.y += 26
	c.text(24, c.y, "h", "start", clip(ch.Headline(), 86))
	c.y += 22
	c.text(24, c.y, "n", "start", clip(ch.Name, 125))
	c.y += 10
	if ch.Before.Condition != nil && ch.After.Condition != nil {
		for _, d := range Differences(*ch.Before.Condition, *ch.After.Condition) {
			c.y += 20
			c.text(24, c.y, "", "start", "• "+clip(d, 130))
		}
		c.y += 8
	}
	if ch.Skipped != "" {
		return
	}
	names := ch.signals()
	for _, name := range names[:min(len(names), maxRows)] {
		if name != "" {
			c.y += 26
			c.text(24, c.y, "b", "start", clip(c.signal(name), 110))
		}
		for _, side := range []struct {
			label string
			v     Version
		}{{"Today", ch.Before}, {"With this change", ch.After}} {
			switch {
			case side.v.Condition == nil:
			case len(names) == 1:
				c.values(ch, side.label, name, side.v)
			default:
				c.lane(ch, side.label, name, side.v)
			}
		}
	}
	if len(names) > 0 {
		c.axis(ch)
	}
	if extra := len(names) - maxRows; extra > 0 {
		c.y += 20
		c.text(24, c.y, "m", "start", fmt.Sprintf("%d more signals opened and are not drawn", extra))
	}
	c.notes(ch)
}

// signals returns the signals worth drawing: those that differ first, then the busiest.
func (ch Change) signals() []string {
	weight := map[string]int{}
	for _, v := range []Version{ch.Before, ch.After} {
		for _, i := range v.Result.Incidents {
			weight[i.Signal]++
		}
		for _, m := range v.Result.Missed {
			weight[m.Signal]++
		}
		if len(v.Series) == 1 {
			for name := range v.Series {
				weight[name]++
			}
		}
	}
	for _, i := range append(append([]Incident{}, ch.OnlyBefore...), ch.OnlyAfter...) {
		weight[i.Signal] += 1000
	}
	names := make([]string, 0, len(weight))
	for n := range weight {
		names = append(names, n)
	}
	sort.Slice(names, func(a, b int) bool {
		if weight[names[a]] != weight[names[b]] {
			return weight[names[a]] > weight[names[b]]
		}
		return names[a] < names[b]
	})
	return names
}

func (ch Change) x(t int64) float64 {
	a, b := ch.Since.Unix(), ch.Until.Unix()
	return plotLeft + float64(min(max(t, a), b)-a)/float64(b-a)*(plotRight-plotLeft)
}

func (c *card) lane(ch Change, label, name string, v Version) {
	c.y += 8
	c.text(plotLeft-12, c.y+14, "m", "end", label)
	fmt.Fprintf(c, `<rect x="%d" y="%.1f" width="%d" height="20" rx="3" class="lane"/>`, plotLeft, c.y, plotRight-plotLeft)
	c.marks(ch, name, v, c.y+2, 16)
	c.y += 20
}

func (c *card) marks(ch Change, name string, v Version, y, h float64) {
	for _, m := range v.Result.Missed {
		if m.Signal == name {
			fmt.Fprintf(c, `<rect x="%.1f" y="%.1f" width="7" height="%.1f" rx="2" class="miss"><title>%s</title></rect>`, ch.x(m.Start), y, h, stamp(m.Start)+" broke the limit, never judged")
		}
	}
	for _, class := range []string{"warn", "open"} {
		for _, i := range v.Result.Incidents {
			if i.Signal != name || (class == "open") != strings.EqualFold(i.Priority, "CRITICAL") {
				continue
			}
			end := i.Closed
			if end == 0 {
				end = ch.Until.Unix()
			}
			fmt.Fprintf(c, `<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="2" class="%s"><title>%s</title></rect>`,
				ch.x(i.Opened), y, max(5, ch.x(end)-ch.x(i.Opened)), h, class, "opened "+stamp(i.Opened))
		}
	}
}

// values draws every window's value against the limit, with the open incidents below it.
func (c *card) values(ch Change, label, name string, v Version) {
	const height = 86.0
	ws := v.Series[name]
	if len(v.Condition.Terms) == 0 || len(ws) == 0 {
		c.lane(ch, label, name, v)
		return
	}
	term := v.Condition.Terms[0]
	for _, t := range v.Condition.Terms {
		if strings.EqualFold(t.Priority, "CRITICAL") {
			term = t
		}
	}
	lo, hi := term.Threshold, term.Threshold
	for _, w := range ws {
		if !w.Null {
			lo, hi = min(lo, w.Value), max(hi, w.Value)
		}
	}
	if hi == lo {
		hi = lo + 1
	}
	c.y += 12
	top := c.y
	y := func(val float64) float64 { return top + 6 + (hi-val)/(hi-lo)*(height-12) }
	fmt.Fprintf(c, `<rect x="%d" y="%.1f" width="%d" height="%.1f" rx="3" class="lane"/>`, plotLeft, top, plotRight-plotLeft, height)
	fmt.Fprintf(c, `<line x1="%d" x2="%d" y1="%.1f" y2="%.1f" class="limit"/>`, plotLeft, plotRight, y(term.Threshold), y(term.Threshold))
	c.text(24, top+16, "b", "start", label)
	c.text(24, top+34, "m", "start", "opens "+clip(term.text(*v.Condition), 26))
	for _, p := range thin(ws, ch, operators[term.Operator], term.Threshold) {
		class, r := "dot", 2.0
		if operators[term.Operator](p.Value, term.Threshold) {
			class, r = "hit", 3.5
		}
		fmt.Fprintf(c, `<circle cx="%.1f" cy="%.1f" r="%.1f" class="%s"/>`, ch.x((p.Start+p.End)/2), y(p.Value), r, class)
	}
	outcome := "never opened"
	if n := opened(v, name); n > 0 {
		outcome = "opened " + times(n)
	}
	c.text(24, top+52, "m", "start", outcome)
	c.y = top + height + 4
	c.marks(ch, name, v, c.y, 12)
	c.labels(ch, name, v, c.y+11)
	c.y += 12
}

func opened(v Version, name string) int {
	n := 0
	for _, i := range v.Result.Incidents {
		if i.Signal == name {
			n++
		}
	}
	return n
}

// labels names each mark under a chart when there are few enough to read.
func (c *card) labels(ch Change, name string, v Version, y float64) {
	type mark struct {
		from, to float64
		text     string
	}
	var marks []mark
	for _, i := range v.Result.Incidents {
		if i.Signal != name {
			continue
		}
		end := ch.Until.Unix()
		if i.Closed != 0 {
			end = i.Closed
		}
		marks = append(marks, mark{ch.x(i.Opened), max(ch.x(i.Opened)+5, ch.x(end)), "opened " + time.Unix(i.Opened, 0).UTC().Format("Jan 2 15:04")})
	}
	for _, m := range v.Result.Missed {
		if m.Signal == name {
			marks = append(marks, mark{ch.x(m.Start), ch.x(m.Start) + 7, "never judged"})
		}
	}
	const width = 130
	sort.Slice(marks, func(a, b int) bool { return marks[a].from < marks[b].from })
	for i, m := range marks {
		switch {
		case m.to+width < plotRight && (i+1 == len(marks) || m.to+width < marks[i+1].from):
			c.text(m.to+5, y, "m", "start", m.text)
		case i == 0 && m.from-width > plotLeft:
			c.text(m.from-5, y, "m", "end", m.text)
		}
	}
}

// thin keeps the lowest and highest value for each pixel column, so a long series stays small. It also
// keeps a value that breaks the limit when neither of those does, as with EQUALS.
func thin(ws []Window, ch Change, breaks func(a, b float64) bool, limit float64) []Window {
	var out []Window
	type pick struct{ lo, hi, hit int }
	columns := map[int]*pick{}
	var order []int
	for i, w := range ws {
		if w.Null {
			continue
		}
		x := int(ch.x((w.Start+w.End)/2)) / 2
		p := columns[x]
		if p == nil {
			p = &pick{i, i, -1}
			columns[x] = p
			order = append(order, x)
		}
		if p.hit < 0 && breaks(w.Value, limit) {
			p.hit = i
		}
		if w.Value < ws[p.lo].Value {
			p.lo = i
		}
		if w.Value > ws[p.hi].Value {
			p.hi = i
		}
	}
	for _, x := range order {
		p := columns[x]
		out = append(out, ws[p.lo])
		if p.hi != p.lo {
			out = append(out, ws[p.hi])
		}
		if p.hit >= 0 && !breaks(ws[p.lo].Value, limit) && !breaks(ws[p.hi].Value, limit) {
			out = append(out, ws[p.hit])
		}
	}
	sort.SliceStable(out, func(a, b int) bool { return !breaks(out[a].Value, limit) && breaks(out[b].Value, limit) })
	return out
}

func (c *card) axis(ch Change) {
	span := ch.Until.Sub(ch.Since)
	step, layout := 24*time.Hour, "Jan 2"
	if span <= 36*time.Hour {
		step, layout = time.Hour, "15:04"
	}
	for span/step > 8 {
		step *= 2
	}
	c.y += 18
	for t := ch.Since.UTC().Truncate(24 * time.Hour); t.Before(ch.Until); t = t.Add(step) {
		if x := ch.x(t.Unix()); !t.Before(ch.Since) && x < plotRight-20 {
			c.text(x, c.y, "m", "middle", t.Format(layout))
		}
	}
	if !ch.FirstData.IsZero() && ch.FirstData.Sub(ch.Since) > span/10 {
		c.y += 18
		c.text(plotLeft, c.y, "m", "start", "No data before "+ch.FirstData.Format("Jan 2 15:04")+" UTC")
	}
}

func (c *card) notes(ch Change) {
	var lines []string
	line := func(i Incident, what string) string {
		who := ""
		if i.Signal != "" {
			who = clip(c.signal(i.Signal), 50) + ": "
		}
		why := "value " + Num(i.Value)
		if i.Lost {
			why = "data stopped"
		}
		return fmt.Sprintf("%s  %s%s, %s (%s)", stamp(i.Opened), who, what, why, strings.ToLower(i.Priority))
	}
	if ch.Before.Condition != nil && ch.After.Condition != nil {
		for _, i := range ch.OnlyAfter {
			lines = append(lines, line(i, "only the new version opens"))
		}
		for _, i := range ch.OnlyBefore {
			lines = append(lines, line(i, "only today's version opens"))
		}
	}
	if len(lines) > 0 {
		c.y += 8
	}
	for n, l := range lines {
		c.y += 20
		if n == maxNotes {
			c.text(24, c.y, "m", "start", fmt.Sprintf("and %d more", len(lines)-maxNotes))
			break
		}
		c.text(24, c.y, "", "start", l)
	}
	for _, s := range []struct {
		label string
		v     Version
	}{{"Today's version", ch.Before}, {"The new version", ch.After}} {
		if n := len(s.v.Result.Missed); n > 0 {
			c.y += 20
			c.text(24, c.y, "", "start", fmt.Sprintf("%s misses %d: over the limit, but no later event came for that signal, so it was never judged", s.label, n))
		}
	}
}

func stamp(t int64) string { return time.Unix(t, 0).UTC().Format("Jan 2 15:04") + " UTC" }

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
