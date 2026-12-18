package dashcompare

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/open-cli-collective/newrelic-cli/internal/nrql"

	"github.com/open-cli-collective/newrelic-cli/internal/svgcard"
)

// CardOptions changes what a card shows.
type CardOptions struct {
	// Hide replaces the values of each FACET whose name it matches with the facet's name and a
	// letter, such as "fi A", for a card read by people who may not see them.
	Hide *regexp.Regexp
}

const (
	cardWidth = 1000
	left      = 24
	plotLeft  = 380
	plotWidth = cardWidth - left - plotLeft
	maxShown  = 8
)

const cardStyle = svgcard.BaseStyle + `
.h{font-size:22px;font-weight:650}.t{font-weight:600}.m{fill:#59636e;font-size:12.5px}
.bad{fill:#b3261e;font-weight:600}.good{fill:#1a7f37;font-weight:600}.chg{fill:#9a6700;font-weight:600}
.old{fill:#afb8c1}.new{fill:#2a78d6}.lo{stroke:#afb8c1;stroke-width:2;fill:none}.ln{stroke:#2a78d6;stroke-width:2;fill:none}
.ax{stroke:#d1d9e0}.sep{stroke:#eaeef2}`

type card struct {
	svgcard.Canvas
	y     float64
	names *labeler
}

func (c *card) rect(x, y, w, h float64, class string) {
	fmt.Fprintf(c, `<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="1.5" class="%s"/>`, x, y, math.Max(w, 0), h, class)
}

// Card draws a report as one SVG image.
func Card(r Report, o CardOptions) string {
	c := &card{y: 40, names: newLabeler(o.Hide)}
	counts := r.Counts()
	c.Text(left, c.y, "h", "start", Headline(r))
	var other []string
	if n := len(r.Added); n > 0 {
		other = append(other, fmt.Sprintf("%d added", n))
	}
	if n := len(r.Removed); n > 0 {
		other = append(other, fmt.Sprintf("%d removed", n))
	}
	if n := counts[Same]; n > 0 {
		other = append(other, fmt.Sprintf("%d rewritten with the same result", n))
	}
	if n := counts[Fixed]; n > 0 && total(counts, Kind.broken) > 0 {
		other = append(other, fmt.Sprintf("%d fixed", n))
	}
	if len(other) > 0 {
		c.y += 24
		c.Text(left, c.y, "m", "start", "Other charts: "+strings.Join(other, ", "))
	}
	// Fixed charts are left to the summary line when broken ones need the room.
	crowded := total(counts, Kind.broken) > 0 && len(r.Changes) > maxShown
	var shown []Change
	for _, ch := range r.Changes {
		if ch.Kind.shown() && (ch.Kind != Fixed || !crowded) {
			shown = append(shown, ch)
		}
	}
	if slices.ContainsFunc(shown[:min(len(shown), maxShown)], plotted) {
		c.y += 20
		c.rect(cardWidth-left-60, c.y-9, 10, 10, "old")
		c.Text(cardWidth-left, c.y, "m", "end", "today")
		c.rect(cardWidth-left-196, c.y-9, 10, 10, "new")
		c.Text(cardWidth-left-80, c.y, "m", "end", "with this change")
	}
	for i, ch := range shown {
		if i == maxShown {
			var rest []string
			for _, s := range shown[maxShown:] {
				rest = append(rest, s.Title)
			}
			c.y += 26
			c.Text(left, c.y, "m", "start", svgcard.Clip(fmt.Sprintf("and %d more: %s", len(rest), strings.Join(rest, ", ")), 120))
			break
		}
		c.change(ch)
	}
	for _, s := range []struct {
		label, class string
		list         []string
	}{{"Added: ", "m", r.Added}, {"Removed: ", "bad", r.Removed}} {
		if len(s.list) > 0 {
			c.y += 26
			c.Text(left, c.y, s.class, "start", svgcard.Clip(s.label+strings.Join(s.list, ", "), 118))
		}
	}
	c.y += 28
	note := fmt.Sprintf("Both versions read %s to %s UTC.", r.Since.UTC().Format("Jan 2 15:04"), r.Until.UTC().Format("Jan 2 15:04"))
	if slices.ContainsFunc(shown, ownSince) {
		note += " Charts with their own SINCE keep it."
	}
	if c.names.used {
		note += " Some facet values are replaced by letters."
	}
	c.Text(left, c.y, "m", "start", note)
	c.y += 16
	out := fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %.0f" width="%d" height="%.0f" role="img"><style>%s</style><rect width="100%%" height="100%%" fill="#fff"/>%s</svg>`+"\n",
		cardWidth, c.y, cardWidth, c.y, cardStyle, c.String())
	return out
}

// Headline says in one sentence what the change does to the dashboard.
func Headline(r Report) string {
	n := r.Counts()
	charts := func(k int, one, many string) string {
		if k == 1 {
			return "1 chart " + one
		}
		return fmt.Sprintf("%d charts %s", k, many)
	}
	changed, broken := total(n, Kind.changed), total(n, Kind.broken)
	switch {
	case broken > 0:
		return charts(broken, "stops showing data", "stop showing data")
	case n[Fixed] > 0 && changed == 0:
		return charts(n[Fixed], "that was empty now shows data", "that were empty now show data")
	case changed > 0:
		return charts(changed, "shows different results", "show different results")
	case len(r.Added)+len(r.Removed) > 0:
		return "Existing charts are unchanged"
	}
	return "Nothing on the dashboard looks different"
}

// total adds up the charts whose kind is.
func total(n map[Kind]int, is func(Kind) bool) int {
	t := 0
	for k, c := range n {
		if is(k) {
			t += c
		}
	}
	return t
}

func class(k Kind) string {
	switch {
	case k.broken():
		return "bad"
	case k == Fixed:
		return "good"
	}
	return "chg"
}

func (c *card) change(ch Change) {
	c.y += 14
	fmt.Fprintf(c, `<line x1="%d" x2="%d" y1="%.0f" y2="%.0f" class="sep"/>`, left, cardWidth-left, c.y, c.y)
	top := c.y + 8
	c.Text(left, top+18, "t", "start", svgcard.Clip(ch.Title, 44))
	for i, l := range wrap(ch.Text, 40) {
		c.Text(left, top+40+float64(i)*18, class(ch.Kind), "start", l)
	}
	oldLabel, label := c.names.of(ch.oldQuery), c.names.of(ch.newQuery)
	a, b := ch.before, ch.after
	height := 48.0
	switch drawingOf(ch) {
	case failure:
		c.Text(plotLeft, top+18, "m", "start", svgcard.Clip(b.Failed, 80))
	case lines:
		height = c.lines(a, b, top)
	case labelPairs:
		height = c.labels(a, b, oldLabel, label, top)
	case columnLists:
		height = c.columns(a, b, label, top)
	case bars:
		height = c.bars(a, b, label, top)
	}
	c.y = top + math.Max(height, 48)
}

// ownSince reports whether either version of a chart's query sets its own SINCE.
func ownSince(ch Change) bool {
	return slices.ContainsFunc([]string{ch.oldQuery, ch.newQuery}, func(q string) bool {
		return slices.ContainsFunc(nrql.Clauses(q), func(c nrql.Clause) bool { return c.Word == "SINCE" })
	})
}

// drawing is how a change is drawn on the card.
type drawing int

const (
	failure drawing = iota
	lines
	labelPairs
	columnLists
	bars
)

func drawingOf(ch Change) drawing {
	switch {
	case ch.Kind == Fails:
		return failure
	case ch.before.series || ch.after.series:
		return lines
	case ch.Kind == Labels:
		return labelPairs
	case ch.Kind == Measures || ch.Kind == Columns:
		return columnLists
	}
	return bars
}

// plotted reports whether a change is drawn as bars or lines, which the legend explains.
func plotted(ch Change) bool {
	d := drawingOf(ch)
	return d == lines || d == bars
}

func (c *card) lines(a, b result, top float64) float64 {
	const h = 70.0
	top += 16
	peak := 1e-9
	start, end := int64(math.MaxInt64), int64(math.MinInt64)
	for _, r := range []result{a, b} {
		for _, p := range r.Points {
			peak = math.Max(peak, p.Value)
			start, end = min(start, p.At), max(end, p.At)
		}
	}
	fmt.Fprintf(c, `<line x1="%d" x2="%d" y1="%.0f" y2="%.0f" class="ax"/>`, plotLeft, cardWidth-left, top+h, top+h)
	for _, s := range []struct {
		r     result
		class string
	}{{a, "lo"}, {b, "ln"}} {
		if len(s.r.Points) == 0 || s.r.empty() {
			continue
		}
		pts := make([]string, len(s.r.Points))
		for i, p := range s.r.Points {
			x := float64(plotLeft)
			if end > start {
				x += float64(p.At-start) / float64(end-start) * plotWidth
			}
			pts[i] = fmt.Sprintf("%.1f,%.1f", x, top+h-(h-6)*p.Value/peak)
		}
		fmt.Fprintf(c, `<polyline points="%s" class="%s"/>`, strings.Join(pts, " "), s.class)
	}
	c.Text(cardWidth-left, top-6, "m", "end", "max "+num(peak))
	if !a.series || a.empty() {
		c.Text(plotLeft, top-6, "m", "start", "today: "+nothing(a))
	}
	return h + 16
}

func nothing(r result) string {
	if r.Failed != "" {
		return "the query fails"
	}
	return "no data"
}

func (c *card) labels(a, b result, oldLabel, label func([]string) string, top float64) float64 {
	var pairs [][2]string
	for i := range a.Rows {
		if a.Rows[i].key() != b.Rows[i].key() {
			pairs = append(pairs, [2]string{oldLabel(a.Rows[i].Facet), label(b.Rows[i].Facet)})
		}
	}
	if len(pairs) == 0 {
		pairs = renames(a, b)
	}
	y := top + 16
	for _, p := range pairs[:min(len(pairs), 3)] {
		c.Text(plotLeft, y, "m", "start", svgcard.Clip(p[0], 30))
		c.Text(plotLeft+235, y, "m", "start", "→")
		c.Text(plotLeft+255, y, "", "start", svgcard.Clip(p[1], 45))
		y += 20
	}
	if len(pairs) > 3 {
		c.Text(plotLeft, y, "m", "start", fmt.Sprintf("and %d more", len(pairs)-3))
		y += 20
	}
	return y - top
}

func (c *card) columns(a, b result, label func([]string) string, top float64) float64 {
	y := top + 16
	if added := minus(b.All, a.All); len(added) > 0 {
		c.Text(plotLeft, y, "good", "start", svgcard.Clip("+ "+strings.Join(added, ", "), 70))
		y += 22
	}
	if dropped := minus(a.All, b.All); len(dropped) > 0 {
		c.Text(plotLeft, y, "bad", "start", svgcard.Clip("− "+strings.Join(dropped, ", "), 70))
		y += 22
	}
	var rows []string
	for _, r := range b.Rows[:min(len(b.Rows), 4)] {
		rows = append(rows, svgcard.Clip(label(r.Facet), 22))
	}
	if len(rows) > 0 {
		c.Text(plotLeft, y, "m", "start", "rows: "+strings.Join(rows, ", "))
		y += 16
	}
	return y - top
}

// bars draws the first column both versions have, one pair of bars per row, rows that differ first.
func (c *card) bars(a, b result, label func([]string) string, top float64) float64 {
	cols := common(a.Cols, b.Cols)
	if len(cols) == 0 {
		cols = b.Cols
	}
	if len(cols) == 0 {
		return 30
	}
	col := cols[0]
	for _, d := range differing(a, b) {
		col = d.Column
		break
	}
	old := map[string]row{}
	for _, r := range a.Rows {
		old[r.key()] = r
	}
	var keys [][]string
	seen := map[string]bool{}
	for _, d := range differing(a, b) {
		if d.Column == col && !seen[strings.Join(d.Facet, "\x00")] {
			seen[strings.Join(d.Facet, "\x00")] = true
			keys = append(keys, d.Facet)
		}
	}
	// Then the rows only one version has, so a change that drops or adds rows draws them.
	for _, k := range append(onlyIn(a, b), onlyIn(b, a)...) {
		if !seen[strings.Join(k, "\x00")] {
			seen[strings.Join(k, "\x00")] = true
			keys = append(keys, k)
		}
	}
	for _, r := range b.Rows {
		if !seen[r.key()] {
			seen[r.key()] = true
			keys = append(keys, r.Facet)
		}
	}
	keys = keys[:min(len(keys), 4)]
	value := func(rs []row, k []string) any {
		for _, r := range rs {
			if r.key() == strings.Join(k, "\x00") {
				return r.Values[col]
			}
		}
		return noRow{}
	}
	peak := 1e-9
	for _, k := range keys {
		for _, v := range []any{value(a.Rows, k), value(b.Rows, k)} {
			if f, ok := v.(float64); ok {
				peak = math.Max(peak, math.Abs(f))
			}
		}
	}
	c.Text(cardWidth-left, top+14, "m", "end", svgcard.Clip(col, 50))
	y := top + 22
	width := float64(plotWidth - 330)
	for _, k := range keys {
		c.Text(plotLeft, y+13, "m", "start", svgcard.Clip(label(k), 26))
		for i, v := range []any{value(a.Rows, k), value(b.Rows, k)} {
			f, _ := v.(float64)
			c.rect(plotLeft+200, y+2+float64(i)*9, width*math.Abs(f)/peak, 7, []string{"old", "new"}[i])
		}
		c.Text(cardWidth-left, y+18, "m", "end", show(value(a.Rows, k))+" → "+show(value(b.Rows, k)))
		y += 24
	}
	return y - top
}

// noRow stands for the value of a row a version does not have.
type noRow struct{}

func show(v any) string {
	if f, ok := v.(float64); ok {
		return num(f)
	}
	if _, ok := v.(noRow); ok {
		return "no row"
	}
	return "blank"
}

// labeler writes a row's facet values: as they are, or as the facet's name and a letter when
// any name of the facet matches hide. A value whose facet has no name it can read is replaced too,
// so a query the parser misreads hides more, never less.
type labeler struct {
	hide    *regexp.Regexp
	letters map[string]string
	count   map[string]int
	used    bool
}

func newLabeler(hide *regexp.Regexp) *labeler {
	return &labeler{hide: hide, letters: map[string]string{}, count: map[string]int{}}
}

// of returns how to write the facet values of a result of query.
func (l *labeler) of(query string) func([]string) string {
	names := facetNames(query)
	return func(values []string) string {
		if len(values) == 0 {
			return "total"
		}
		out := make([]string, len(values))
		for i, v := range values {
			out[i] = v
			if l.hide == nil || v == "(none)" {
				continue
			}
			name, hidden := "facet", true
			if i < len(names) && len(names[i]) > 0 {
				name, hidden = names[i][0], slices.ContainsFunc(names[i], l.hide.MatchString)
			}
			if !hidden {
				continue
			}
			key := name + "\x00" + v
			if _, ok := l.letters[key]; !ok {
				l.letters[key] = name + " " + string(rune('A'+l.count[name]%26))
				l.count[name]++
			}
			out[i] = l.letters[key]
			l.used = true
		}
		return strings.Join(out, ", ")
	}
}

func num(v float64) string {
	a := math.Abs(v)
	switch {
	case a >= 1e12:
		return strconv.FormatFloat(v/1e12, 'g', 3, 64) + "T"
	case a >= 1e9:
		return strconv.FormatFloat(v/1e9, 'g', 3, 64) + "B"
	case a >= 1e6:
		return strconv.FormatFloat(v/1e6, 'g', 3, 64) + "M"
	case a >= 1e4:
		return strconv.FormatFloat(v/1e3, 'g', 3, 64) + "k"
	case v == math.Trunc(v) || a >= 100:
		return strconv.FormatFloat(v, 'f', 0, 64)
	case a < 0.001:
		return "~0"
	}
	return strconv.FormatFloat(v, 'g', 3, 64)
}

func wrap(s string, n int) []string {
	out := []string{""}
	for _, w := range strings.Fields(s) {
		if len(out[len(out)-1])+len(w) > n {
			out = append(out, "")
		}
		out[len(out)-1] = strings.TrimSpace(out[len(out)-1] + " " + w)
	}
	return out
}
