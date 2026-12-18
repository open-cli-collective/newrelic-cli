package dashcompare

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
)

// result is what one query returned, reduced to what a comparison needs.
type result struct {
	Failed string // the error New Relic gave; empty when the query ran
	Points []point
	Rows   []row
	Cols   []string // numeric columns, in the order they first appear
	All    []string // every column that is not a facet value
	series bool
}

type point struct {
	At    int64
	Value float64
}

type row struct {
	Facet  []string
	Values map[string]any
}

func (r row) key() string { return strings.Join(r.Facet, "\x00") }

func (r result) empty() bool {
	if r.Failed != "" {
		return false
	}
	if r.series {
		for _, p := range r.Points {
			if p.Value != 0 {
				return false
			}
		}
		return true
	}
	for _, x := range r.Rows {
		for _, v := range x.Values {
			if f, ok := v.(float64); ok && f != 0 {
				return false
			}
			if _, ok := v.(string); ok {
				return false
			}
		}
	}
	return true
}

var skipped = map[string]bool{"beginTimeSeconds": true, "endTimeSeconds": true, "facet": true, "cases": true, "timestamp": true}

var averaged = regexp.MustCompile(`(?i)median|percentile|average|\bp\d+`)

// shape reduces NRQL results to rows of numbers. A time series becomes one total per bucket,
// averaged across facets when the value is itself an average or percentile.
func shape(results []map[string]any) result {
	var r result
	seenCol, seenAll := map[string]bool{}, map[string]bool{}
	buckets := map[int64][]float64{}
	for _, res := range results {
		x := row{Facet: facetOf(res), Values: map[string]any{}}
		facetValue := map[string]bool{}
		for _, f := range x.Facet {
			facetValue[f] = true
		}
		keys := make([]string, 0, len(res))
		for k := range res {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := res[k]
			if skipped[k] {
				continue
			}
			if s, ok := v.(string); ok && facetValue[s] {
				continue
			}
			if m, ok := v.(map[string]any); ok {
				inner := make([]string, 0, len(m))
				for q := range m {
					inner = append(inner, q)
				}
				sort.Strings(inner)
				for _, q := range inner {
					name := k
					if len(m) > 1 {
						name = k + " p" + q
					}
					x.Values[name] = m[q]
				}
				continue
			}
			x.Values[k] = v
		}
		for _, k := range sortedKeys(x.Values) {
			if !seenAll[k] {
				seenAll[k] = true
				r.All = append(r.All, k)
			}
			if _, ok := x.Values[k].(float64); ok && !seenCol[k] {
				seenCol[k] = true
				r.Cols = append(r.Cols, k)
			}
		}
		if at, ok := res["beginTimeSeconds"].(float64); ok {
			r.series = true
			v := 0.0
			for _, k := range sortedKeys(x.Values) {
				if f, ok := x.Values[k].(float64); ok {
					v = f
					break
				}
			}
			buckets[int64(at)] = append(buckets[int64(at)], v)
			continue
		}
		r.Rows = append(r.Rows, x)
	}
	if r.series {
		avg := len(r.Cols) > 0 && averaged.MatchString(r.Cols[0])
		for at, vs := range buckets {
			sum := 0.0
			for _, v := range vs {
				sum += v
			}
			if avg {
				sum /= float64(len(vs))
			}
			r.Points = append(r.Points, point{at, sum})
		}
		sort.Slice(r.Points, func(i, j int) bool { return r.Points[i].At < r.Points[j].At })
	}
	return r
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func facetOf(res map[string]any) []string {
	f, ok := res["facet"]
	if !ok {
		return nil
	}
	list, ok := f.([]any)
	if !ok {
		list = []any{f}
	}
	out := make([]string, len(list))
	for i, v := range list {
		if v == nil {
			out[i] = "(none)"
		} else {
			out[i] = fmt.Sprint(v)
		}
	}
	return out
}

// near treats values within 1% as equal, since New Relic estimates percentiles and unique counts.
func near(a, b any) bool {
	x, okA := a.(float64)
	y, okB := b.(float64)
	if !okA || !okB {
		return a == b
	}
	return x == y || math.Abs(x-y) <= 0.01*math.Max(math.Abs(x), math.Abs(y))
}

// Kind is what a change does to one chart.
type Kind int

// The kinds, worst first.
const (
	Fails     Kind = iota // the new query fails
	Empties               // the chart shows nothing anymore
	Measures              // it measures something else
	Columns               // it adds or drops columns
	Numbers               // its numbers change
	Blanks                // some 0s become blank, or the reverse
	Labels                // the same numbers under new labels
	Fixed                 // it was empty or failing, and now shows data
	Same                  // the rewritten query gives the same result
	BothEmpty             // empty before and after
	BothFail              // the query fails both ways
)

// broken reports whether the chart stops showing data.
func (k Kind) broken() bool { return k == Fails || k == Empties }

// changed reports whether the chart shows something different that still works.
func (k Kind) changed() bool { return k >= Measures && k <= Labels }

// shown reports whether the card draws the chart rather than only counting it.
func (k Kind) shown() bool { return k < Same }

// judge decides what a change does to a chart, and says it in a few words.
func judge(a, b result) (Kind, string) {
	switch {
	case a.Failed != "" && b.Failed != "":
		return BothFail, "The query fails before and after"
	case b.Failed != "":
		return Fails, "The new query fails"
	case a.empty() && b.empty():
		return BothEmpty, "Empty before and after"
	case b.empty():
		return Empties, "Shows nothing anymore"
	case a.Failed != "" || a.empty():
		return Fixed, "Was empty, now shows data"
	}
	if a.series || b.series {
		if a.series && b.series && len(a.Points) == len(b.Points) {
			same := true
			for i := range a.Points {
				same = same && near(a.Points[i].Value, b.Points[i].Value)
			}
			if same {
				return Same, ""
			}
		}
		if a.series != b.series {
			return Measures, "Now drawn another way"
		}
		return Numbers, "Numbers change"
	}
	if sameValues(a, b) {
		if sameLabels(a, b) {
			return Same, ""
		}
		return Labels, "Same numbers, new labels"
	}
	if len(common(a.All, b.All)) == 0 {
		return Measures, "Now measures something else"
	}
	added, dropped := minus(b.All, a.All), minus(a.All, b.All)
	if len(added) > 0 || len(dropped) > 0 {
		var parts []string
		if len(added) > 0 {
			parts = append(parts, plural(len(added), "adds a column", "adds columns"))
		}
		if len(dropped) > 0 {
			parts = append(parts, plural(len(dropped), "drops a column", "drops columns"))
		}
		s := strings.Join(parts, ", ")
		return Columns, strings.ToUpper(s[:1]) + s[1:]
	}
	if differing(a, b) == nil {
		if text := rowChange(len(onlyIn(a, b)), len(onlyIn(b, a))); text != "" {
			return Numbers, text
		}
	}
	if len(a.Rows) == len(b.Rows) {
		changed := differing(a, b)
		blank := len(changed) > 0
		for _, d := range changed {
			blank = blank && isZeroOrBlank(d.Old) && isZeroOrBlank(d.New)
		}
		if blank {
			for _, d := range changed {
				if d.New == nil {
					return Blanks, "Some 0s now show as blank"
				}
			}
			return Blanks, "Some blanks now show as 0"
		}
	}
	return Numbers, "Numbers change"
}

// rowChange says how the rows changed when the rows both versions have show the same numbers.
func rowChange(dropped, added int) string {
	switch {
	case dropped > 0 && added > 0:
		return "Shows other rows"
	case dropped > 0:
		return plural(dropped, "Drops a row", fmt.Sprintf("Drops %d rows", dropped))
	case added > 0:
		return plural(added, "Adds a row", fmt.Sprintf("Adds %d rows", added))
	}
	return ""
}

// onlyIn returns the facet values of the rows a has and b does not.
func onlyIn(a, b result) [][]string {
	in := map[string]bool{}
	for _, r := range b.Rows {
		in[r.key()] = true
	}
	var out [][]string
	for _, r := range a.Rows {
		if !in[r.key()] {
			out = append(out, r.Facet)
		}
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func isZeroOrBlank(v any) bool { return v == nil || v == 0.0 }

// sameValues reports whether the rows hold the same numbers in the same order, whatever their
// labels and column names.
func sameValues(a, b result) bool {
	if len(a.Rows) != len(b.Rows) {
		return false
	}
	for i := range a.Rows {
		x, y := numbers(a.Rows[i]), numbers(b.Rows[i])
		if len(x) != len(y) {
			return false
		}
		for j := range x {
			if !near(x[j], y[j]) {
				return false
			}
		}
	}
	return true
}

func numbers(r row) []float64 {
	var out []float64
	for _, v := range r.Values {
		if f, ok := v.(float64); ok {
			out = append(out, f)
		}
	}
	sort.Float64s(out)
	return out
}

func sameLabels(a, b result) bool {
	if strings.Join(a.All, "\x00") != strings.Join(b.All, "\x00") {
		return false
	}
	for i := range a.Rows {
		if a.Rows[i].key() != b.Rows[i].key() {
			return false
		}
	}
	return true
}

type difference struct {
	Facet    []string
	Column   string
	Old, New any
}

// differing lists the values that changed in rows and columns both versions have.
func differing(a, b result) []difference {
	byKey := map[string]row{}
	for _, r := range b.Rows {
		byKey[r.key()] = r
	}
	var out []difference
	for _, r := range a.Rows {
		other, ok := byKey[r.key()]
		if !ok {
			continue
		}
		for _, c := range common(a.All, b.All) {
			if !near(r.Values[c], other.Values[c]) {
				out = append(out, difference{r.Facet, c, r.Values[c], other.Values[c]})
			}
		}
	}
	return out
}

func common(a, b []string) []string {
	in := map[string]bool{}
	for _, x := range b {
		in[x] = true
	}
	var out []string
	for _, x := range a {
		if in[x] {
			out = append(out, x)
		}
	}
	return out
}

func minus(a, b []string) []string {
	in := map[string]bool{}
	for _, x := range b {
		in[x] = true
	}
	var out []string
	for _, x := range a {
		if !in[x] {
			out = append(out, x)
		}
	}
	return out
}

// renames pairs the columns each version has alone by their values. A column whose values fit
// more than one new column is not guessed; those are returned together as one pair.
func renames(a, b result) [][2]string {
	old, fresh := minus(a.All, b.All), minus(b.All, a.All)
	column := func(r result, c string) []any {
		out := make([]any, len(r.Rows))
		for i, x := range r.Rows {
			out[i] = x.Values[c]
		}
		return out
	}
	var pairs [][2]string
	var left []string
	for _, c := range old {
		var fits []string
		for _, d := range fresh {
			x, y := column(a, c), column(b, d)
			ok := len(x) == len(y)
			for i := 0; ok && i < len(x); i++ {
				ok = near(x[i], y[i])
			}
			if ok {
				fits = append(fits, d)
			}
		}
		if len(fits) == 1 {
			pairs = append(pairs, [2]string{c, fits[0]})
			fresh = minus(fresh, fits)
		} else {
			left = append(left, c)
		}
	}
	if len(left) > 0 && len(fresh) > 0 {
		pairs = append(pairs, [2]string{strings.Join(left, " or "), strings.Join(fresh, " or ")})
	}
	return pairs
}
