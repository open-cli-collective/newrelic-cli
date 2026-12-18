package dashcompare

import (
	"regexp"
	"strings"
	"unicode"
)

// clauseWords are the NRQL keywords that start a clause.
var clauseWords = map[string]bool{
	"SELECT": true, "FROM": true, "WHERE": true, "FACET": true, "SINCE": true, "UNTIL": true,
	"LIMIT": true, "TIMESERIES": true, "COMPARE": true, "ORDER": true, "WITH": true,
	"EXTRAPOLATE": true, "OFFSET": true, "SLIDE": true,
}

// clause is one clause of a query: its keyword, and where it starts and ends in the query.
type clause struct {
	word       string
	start, end int
}

// clauses splits a query at its clause keywords, skipping quoted text and anything in brackets,
// so a keyword inside a string, a function call or a subquery does not start a clause.
func clauses(q string) []clause {
	var out []clause
	depth := 0
	var quote byte
	for i := 0; i < len(q); i++ {
		ch := q[i]
		switch {
		case quote != 0:
			if ch == quote {
				quote = 0
			}
			continue
		case ch == '\'' || ch == '"' || ch == '`':
			quote = ch
			continue
		case ch == '(' || ch == '[':
			depth++
			continue
		case ch == ')' || ch == ']':
			depth--
			continue
		}
		if depth != 0 || !isWord(ch) || (i > 0 && (isWord(q[i-1]) || q[i-1] == '.')) {
			continue
		}
		j := i
		for j < len(q) && isWord(q[j]) {
			j++
		}
		if w := strings.ToUpper(q[i:j]); clauseWords[w] {
			if len(out) > 0 {
				out[len(out)-1].end = i
			}
			out = append(out, clause{word: w, start: i, end: len(q)})
		}
		i = j - 1
	}
	return out
}

func isWord(ch byte) bool {
	return ch == '_' || unicode.IsLetter(rune(ch)) || unicode.IsDigit(rune(ch))
}

var alias = regexp.MustCompile("(?is)\\bAS\\s+['\"`]?([^'\"`]+?)['\"`]?\\s*$")

// facetNames returns the names of each FACET item, so a pattern can match whichever the reader
// knows it by: its alias, its attribute without a prefix, and the attribute. The first is the one
// to show.
func facetNames(query string) [][]string {
	var items []string
	for _, c := range clauses(query) {
		if c.word != "FACET" {
			continue
		}
		depth, cur := 0, ""
		var quote rune
		for _, r := range query[c.start+len("FACET") : c.end] {
			switch {
			case quote != 0:
				if r == quote {
					quote = 0
				}
			case r == '\'' || r == '"' || r == '`':
				quote = r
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
		break
	}
	var out [][]string
	for _, it := range items {
		it = strings.TrimSpace(it)
		if it == "" {
			continue
		}
		var names []string
		if a := alias.FindStringSubmatchIndex(it); a != nil {
			names = append(names, strings.TrimSpace(it[a[2]:a[3]]))
			it = strings.TrimSpace(it[:a[0]])
		}
		if attr := strings.Trim(it, "`"); attr != "" && !strings.ContainsAny(attr, "( ") {
			if i := strings.LastIndex(attr, "."); i >= 0 {
				names = append(names, attr[i+1:])
			}
			names = append(names, attr)
		}
		out = append(out, names)
	}
	return out
}
