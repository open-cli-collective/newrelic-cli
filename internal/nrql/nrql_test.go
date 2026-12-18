package nrql

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestClausesSkipQuotesCommentsAndParentheses(t *testing.T) {
	q := "SELECT filter(count(*), WHERE a = 1) FROM Log WHERE m = 'it\\'s FACET' -- SINCE\nFACET fi LIMIT 5"
	var got []string
	for _, c := range Clauses(q) {
		got = append(got, c.Word+":"+q[c.Start:c.End])
	}
	assert.Equal(t, []string{
		"SELECT:SELECT filter(count(*), WHERE a = 1) ",
		"FROM:FROM Log ",
		"WHERE:WHERE m = 'it\\'s FACET' -- SINCE\n",
		"FACET:FACET fi ",
		"LIMIT:LIMIT 5",
	}, got)
}

func TestItemsSplitAtTopLevelCommas(t *testing.T) {
	q := "FACET capture(host, r'(a,b)'), `a,b`, route"
	assert.Equal(t, []string{" capture(host, r'(a,b)')", " `a,b`", " route"}, Items(q, len("FACET"), len(q)))
}
