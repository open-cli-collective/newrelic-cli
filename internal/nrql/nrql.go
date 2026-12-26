// Package nrql reads NRQL queries: where quoted text and comments are, which words are
// keywords, and where each clause starts and ends.
package nrql

import "strings"

// Word is a bare word or a top-level comma of a query, upper-cased, with where it is, how
// many parentheses it sits inside, and which pair is the innermost: Scope is the same for words
// directly inside the same pair, and 0 outside them all.
type Word struct {
	Text       string
	Start, End int
	Depth      int
	Scope      int
}

// Opaque returns where the quoted text or comment that starts at i ends, or i when none does.
func Opaque(q string, i int) (end int, comment bool) {
	until := func(mark string, from int) int {
		if n := strings.Index(q[from:], mark); n >= 0 {
			return from + n + len(mark)
		}
		return len(q)
	}
	switch {
	case q[i] == '\'' || q[i] == '"' || q[i] == '`':
		for j := i + 1; j < len(q); j++ {
			switch q[j] {
			case '\\':
				j++
			case q[i]:
				return j + 1, false
			}
		}
		return len(q), false
	case strings.HasPrefix(q[i:], "--"), strings.HasPrefix(q[i:], "//"):
		return until("\n", i), true
	case strings.HasPrefix(q[i:], "/*"):
		return until("*/", i+2), true
	}
	return i, false
}

// Normalize removes comments and evens out the spacing outside quotes.
func Normalize(q string) string {
	var out strings.Builder
	space := false
	for i := 0; i < len(q); {
		end, comment := Opaque(q, i)
		if comment || end == i && strings.ContainsRune(" \t\r\n", rune(q[i])) {
			space = true
			i = max(end, i+1)
			continue
		}
		if space && out.Len() > 0 {
			out.WriteByte(' ')
		}
		space = false
		end = max(end, i+1)
		out.WriteString(q[i:end])
		i = end
	}
	return out.String()
}

// Words returns the bare words and top-level commas of a query, skipping quoted text and comments.
func Words(q string) []Word {
	var out []Word
	depth := 0
	scopes := []int{0}
	for i := 0; i < len(q); {
		if end, _ := Opaque(q, i); end > i {
			i = end
			continue
		}
		ch := q[i]
		switch {
		case ch == '(':
			depth++
			scopes = append(scopes, i+1)
			i++
		case ch == ')':
			depth--
			if len(scopes) > 1 {
				scopes = scopes[:len(scopes)-1]
			}
			i++
		case ch == ',':
			out = append(out, Word{",", i, i + 1, depth, scopes[len(scopes)-1]})
			i++
		case isWord(ch):
			start := i
			for i < len(q) && isWord(q[i]) {
				i++
			}
			out = append(out, Word{strings.ToUpper(q[start:i]), start, i, depth, scopes[len(scopes)-1]})
		default:
			i++
		}
	}
	return out
}

func isWord(c byte) bool {
	return c == '_' || c == '.' || c == ':' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// clauseWords are the keywords that start a clause.
var clauseWords = map[string]bool{
	"SELECT": true, "FROM": true, "WHERE": true, "FACET": true, "SINCE": true, "UNTIL": true,
	"LIMIT": true, "TIMESERIES": true, "COMPARE": true, "ORDER": true, "WITH": true,
	"EXTRAPOLATE": true, "OFFSET": true, "SLIDE": true,
}

// Clause is one clause of a query: its keyword, where it starts, and where the next clause does.
type Clause struct {
	Word       string
	Start, End int
}

// Clauses splits a query at the clause keywords outside quotes, comments and parentheses.
func Clauses(q string) []Clause {
	var out []Clause
	for _, w := range Words(q) {
		if w.Depth != 0 || !clauseWords[w.Text] {
			continue
		}
		if len(out) > 0 {
			out[len(out)-1].End = w.Start
		}
		out = append(out, Clause{Word: w.Text, Start: w.Start, End: len(q)})
	}
	return out
}

// Items splits q[start:end] at its top-level commas, such as the items of a FACET clause.
func Items(q string, start, end int) []string {
	var out []string
	from := start
	for _, w := range Words(q[:end]) {
		if w.Text == "," && w.Depth == 0 && w.Start >= start {
			out = append(out, q[from:w.Start])
			from = w.End
		}
	}
	return append(out, q[from:end])
}
