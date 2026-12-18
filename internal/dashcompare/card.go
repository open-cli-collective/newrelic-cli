package dashcompare

import (
	"fmt"
	"html"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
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

const cardStyle = `text{font:14px system-ui,-apple-system,"Segoe UI",Helvetica,Arial,sans-serif;fill:#1f2328}
.h{font-size:22px;font-weight:650}.t{font-weight:600}.m{fill:#59636e;font-size:12.5px}
.bad{fill:#b3261e;font-weight:600}.good{fill:#1a7f37;font-weight:600}.chg{fill:#9a6700;font-weight:600}
.old{fill:#afb8c1}.new{fill:#2a78d6}.lo{stroke:#afb8c1;stroke-width:2;fill:none}.ln{stroke:#2a78d6;stroke-width:2;fill:none}
.ax{stroke:#d1d9e0}.sep{stroke:#eaeef2}`

type card struct {
	strings.Builder
	y float64
	// lettered is set once a hidden facet value is drawn, so the footer mentions it only then.
	lettered bool
}

func (c *card) text(x, y float64, class, anchor, s string) {
	fmt.Fprintf(c, `<text x="%.0f" y="%.0f" class="%s" text-anchor="%s">%s</text>`, x, y, class, anchor, html.EscapeString(s))
}

func (c *card) rect(x, y, w, h float64, class string) {
	fmt.Fprintf(c, `<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="1.5" class="%s"/>`, x, y, math.Max(w, 0), h, class)
}

// Card draws a report as one SVG image.
func Card(r Report, o CardOptions) string {
	c := &card{y: 40}
	counts := r.Counts()
	c.text(left, c.y, "h", "start", Headline(r))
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
	if n := counts[Fixed]; n > 0 && counts[Fails]+counts[Empties] > 0 {
		other = append(other, fmt.Sprintf("%d fixed", n))
	}
	if len(other) > 0 {
		c.y += 24
		c.text(left, c.y, "m", "start", "Other charts: "+strings.Join(other, ", "))
	}
	// Fixed charts are left to the summary line when broken ones need the room.
	crowded := counts[Fails]+counts[Empties] > 0 && len(r.Changes) > maxShown
	var shown []Change
	for _, ch := range r.Changes {
		if ch.Kind < Same && (ch.Kind != Fixed || !crowded) {
			shown = append(shown, ch)
		}
	}
	if slices.ContainsFunc(shown[:min(len(shown), maxShown)], plotted) {
		c.y += 20
		c.rect(cardWidth-left-60, c.y-9, 10, 10, "old")
		c.text(cardWidth-left, c.y, "m", "end", "today")
		c.rect(cardWidth-left-196, c.y-9, 10, 10, "new")
		c.text(cardWidth-left-80, c.y, "m", "end", "with this change")
	}
	for i, ch := range shown {
		if i == maxShown {
			var rest []string
			for _, s := range shown[maxShown:] {
				rest = append(rest, s.Title)
			}
			c.y += 26
			c.text(left, c.y, "m", "start", clip(fmt.Sprintf("and %d more: %s", len(rest), strings.Join(rest, ", ")), 120))
			break
		}
		c.change(ch, o)
	}
	for _, s := range []struct {
		label, class string
		list         []string
	}{{"Added: ", "m", r.Added}, {"Removed: ", "bad", r.Removed}} {
		if len(s.list) > 0 {
			c.y += 26
			c.text(left, c.y, s.class, "start", clip(s.label+strings.Join(s.list, ", "), 118))
		}
	}
	c.y += 28
	note := fmt.Sprintf("Both versions read %s to %s UTC.", r.Since.UTC().Format("Jan 2 15:04"), r.Until.UTC().Format("Jan 2 15:04"))
	if c.lettered {
		note += " Some facet values are replaced by letters."
	}
	c.text(left, c.y, "m", "start", note)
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
	changed := n[Measures] + n[Columns] + n[Numbers] + n[Blanks] + n[Labels]
	switch {
	case n[Fails]+n[Empties] > 0:
		return charts(n[Fails]+n[Empties], "stops showing data", "stop showing data")
	case n[Fixed] > 0 && changed == 0:
		return charts(n[Fixed], "that was empty now shows data", "that were empty now show data")
	case changed > 0:
		return charts(changed, "shows different results", "show different results")
	case len(r.Added)+len(r.Removed) > 0:
		return "Existing charts are unchanged"
	}
	return "Nothing on the dashboard looks different"
}

func class(k Kind) string {
	switch k {
	case Fails, Empties:
		return "bad"
	case Fixed:
		return "good"
	}
	return "chg"
}

func (c *card) change(ch Change, o CardOptions) {
	c.y += 14
	fmt.Fprintf(c, `<line x1="%d" x2="%d" y1="%.0f" y2="%.0f" class="sep"/>`, left, cardWidth-left, c.y, c.y)
	top := c.y + 8
	c.text(left, top+18, "t", "start", clip(ch.Title, 44))
	for i, l := range wrap(ch.Text, 40) {
		c.text(left, top+40+float64(i)*18, class(ch.Kind), "start", l)
	}
	label := labeler(ch.Query, o.Hide, &c.lettered)
	a, b := ch.Old, ch.New
	height := 48.0
	switch {
	case ch.Kind == Fails:
		c.text(plotLeft, top+18, "m", "start", clip(b.Failed, 80))
	case a.series || b.series:
		height = c.lines(a, b, top)
	case ch.Kind == Labels:
		height = c.labels(a, b, label, top)
	case ch.Kind == Measures || ch.Kind == Columns:
		height = c.columns(a, b, label, top)
	default:
		height = c.bars(a, b, label, top)
	}
	c.y = top + math.Max(height, 48)
}

// plotted reports whether a change is drawn as bars or lines, which the legend explains.
func plotted(ch Change) bool {
	return ch.Kind != Fails && (ch.Old.series || ch.New.series || (ch.Kind != Labels && ch.Kind != Measures && ch.Kind != Columns))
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
	c.text(cardWidth-left, top-6, "m", "end", "max "+num(peak))
	if !a.series || a.empty() {
		c.text(plotLeft, top-6, "m", "start", "today: "+nothing(a))
	}
	return h + 16
}

func nothing(r result) string {
	if r.Failed != "" {
		return "the query fails"
	}
	return "no data"
}

func (c *card) labels(a, b result, label func([]string) string, top float64) float64 {
	var pairs [][2]string
	for i := range a.Rows {
		if a.Rows[i].key() != b.Rows[i].key() {
			pairs = append(pairs, [2]string{label(a.Rows[i].Facet), label(b.Rows[i].Facet)})
		}
	}
	if len(pairs) == 0 {
		pairs = renames(a, b)
	}
	y := top + 16
	for _, p := range pairs[:min(len(pairs), 3)] {
		c.text(plotLeft, y, "m", "start", clip(p[0], 30))
		c.text(plotLeft+235, y, "m", "start", "→")
		c.text(plotLeft+255, y, "", "start", clip(p[1], 45))
		y += 20
	}
	if len(pairs) > 3 {
		c.text(plotLeft, y, "m", "start", fmt.Sprintf("and %d more", len(pairs)-3))
		y += 20
	}
	return y - top
}

func (c *card) columns(a, b result, label func([]string) string, top float64) float64 {
	y := top + 16
	if added := minus(b.All, a.All); len(added) > 0 {
		c.text(plotLeft, y, "good", "start", clip("+ "+strings.Join(added, ", "), 70))
		y += 22
	}
	if dropped := minus(a.All, b.All); len(dropped) > 0 {
		c.text(plotLeft, y, "bad", "start", clip("− "+strings.Join(dropped, ", "), 70))
		y += 22
	}
	var rows []string
	for _, r := range b.Rows[:min(len(b.Rows), 4)] {
		rows = append(rows, clip(label(r.Facet), 22))
	}
	if len(rows) > 0 {
		c.text(plotLeft, y, "m", "start", "rows: "+strings.Join(rows, ", "))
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
		return nil
	}
	peak := 1e-9
	for _, k := range keys {
		for _, v := range []any{value(a.Rows, k), value(b.Rows, k)} {
			if f, ok := v.(float64); ok {
				peak = math.Max(peak, math.Abs(f))
			}
		}
	}
	c.text(cardWidth-left, top+14, "m", "end", clip(col, 50))
	y := top + 22
	width := float64(plotWidth - 330)
	for _, k := range keys {
		c.text(plotLeft, y+13, "m", "start", clip(label(k), 26))
		for i, v := range []any{value(a.Rows, k), value(b.Rows, k)} {
			f, _ := v.(float64)
			c.rect(plotLeft+200, y+2+float64(i)*9, width*math.Abs(f)/peak, 7, []string{"old", "new"}[i])
		}
		c.text(cardWidth-left, y+18, "m", "end", show(value(a.Rows, k))+" → "+show(value(b.Rows, k)))
		y += 24
	}
	return y - top
}

func show(v any) string {
	if f, ok := v.(float64); ok {
		return num(f)
	}
	return "blank"
}

// labeler returns how the card writes a row's facet values: as they are, or as the facet's name
// and a letter when its name matches hide.
func labeler(query string, hide *regexp.Regexp, used *bool) func([]string) string {
	names := facetNames(query)
	letters := map[string]string{}
	count := map[string]int{}
	return func(values []string) string {
		if len(values) == 0 {
			return "total"
		}
		out := make([]string, len(values))
		for i, v := range values {
			out[i] = v
			if hide == nil || i >= len(names) || !hide.MatchString(names[i]) || v == "(none)" {
				continue
			}
			key := names[i] + "\x00" + v
			if _, ok := letters[key]; !ok {
				letters[key] = names[i] + " " + string(rune('A'+count[names[i]]%26))
				count[names[i]]++
			}
			out[i] = letters[key]
			*used = true
		}
		return strings.Join(out, ", ")
	}
}

var facetClause = regexp.MustCompile(`(?is)\bFACET\b(.*?)(\bLIMIT\b|\bSINCE\b|\bUNTIL\b|\bTIMESERIES\b|\bCOMPARE\b|\bORDER\b|$)`)

// facetNames returns the name of each FACET item: its alias, or the attribute without a prefix.
func facetNames(query string) []string {
	m := facetClause.FindStringSubmatch(query)
	if m == nil {
		return nil
	}
	var items []string
	depth, cur := 0, ""
	for _, r := range m[1] {
		switch {
		case r == '(' || r == '[':
			depth++
		case r == ')' || r == ']':
			depth--
		case r == ',' && depth == 0:
			items, cur = append(items, cur), ""
			continue
		}
		cur += string(r)
	}
	items = append(items, cur)
	alias := regexp.MustCompile(`(?i)\bAS\s+['"` + "`" + `]?([^'"` + "`" + `]+)['"` + "`" + `]?\s*$`)
	var out []string
	for _, it := range items {
		it = strings.TrimSpace(it)
		if it == "" {
			continue
		}
		if a := alias.FindStringSubmatch(it); a != nil {
			out = append(out, strings.TrimSpace(a[1]))
			continue
		}
		it = strings.Trim(it, "`")
		out = append(out, it[strings.LastIndex(it, ".")+1:])
	}
	return out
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

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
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
