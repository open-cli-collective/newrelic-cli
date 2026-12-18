package dashcompare

import (
	"regexp"
	"strings"

	"github.com/open-cli-collective/newrelic-cli/internal/nrql"
)

var cases = regexp.MustCompile(`(?i)^cases\s*\(`)

var alias = regexp.MustCompile("(?is)\\bAS\\s+['\"`]?([^'\"`]+?)['\"`]?\\s*$")

// facetNames returns the names of each FACET item, so a pattern can match whichever the reader
// knows it by: its alias, its attribute without a prefix, and the attribute. The first is the one
// to show. CASES without an alias is named "cases": its values are the labels written in the
// query, not data. Any other item with no name it can read, such as an unaliased function or an
// unfilled variable, has none.
func facetNames(query string) [][]string {
	var out [][]string
	for _, c := range nrql.Clauses(query) {
		if c.Word != "FACET" {
			continue
		}
		for _, it := range nrql.Items(query, c.Start+len("FACET"), c.End) {
			it = strings.TrimSpace(nrql.Normalize(it))
			if it == "" {
				continue
			}
			var names []string
			if a := alias.FindStringSubmatchIndex(it); a != nil {
				names = append(names, strings.TrimSpace(it[a[2]:a[3]]))
				it = strings.TrimSpace(it[:a[0]])
			}
			if len(names) == 0 && cases.MatchString(it) {
				names = append(names, "cases")
			}
			if attr := strings.Trim(it, "`"); attr != "" && !strings.ContainsAny(attr, "( {") {
				if i := strings.LastIndex(attr, "."); i >= 0 {
					names = append(names, attr[i+1:])
				}
				names = append(names, attr)
			}
			out = append(out, names)
		}
		break
	}
	return out
}
