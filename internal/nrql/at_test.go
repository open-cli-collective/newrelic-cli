package nrql

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAtMovesEveryRelativeTime(t *testing.T) {
	at := time.UnixMilli(1700000000000)
	for name, tc := range map[string]struct{ in, want string }{
		"open end": {
			"SELECT count(*) FROM Log SINCE 1 hour ago LIMIT 50",
			"SELECT count(*) FROM Log SINCE 1699996400000 UNTIL 1700000000000 LIMIT 50",
		},
		"both ends": {
			"FROM Log SELECT count(*) since 30 minutes ago until 10 minutes ago",
			"FROM Log SELECT count(*) since 1699998200000 until 1699999400000",
		},
		"until now": {
			"SELECT count(*) FROM Log SINCE 1 day ago UNTIL now FACET host",
			"SELECT count(*) FROM Log SINCE 1699913600000 UNTIL 1700000000000 FACET host",
		},
		"no range": {
			"SELECT count(*) FROM Log",
			"SELECT count(*) FROM Log\nSINCE 1699996400000 UNTIL 1700000000000",
		},
		"no range, trailing comment": {
			"SELECT count(*) FROM Log -- all",
			"SELECT count(*) FROM Log -- all\nSINCE 1699996400000 UNTIL 1700000000000",
		},
		"sibling and nested subqueries": {
			"SELECT count(*) FROM Log WHERE a IN (SELECT uniques(a) FROM Log WHERE b IN (SELECT uniques(b) FROM Log SINCE 2 hours ago) SINCE 1 hour ago) AND c IN (FROM Log SELECT uniques(c) SINCE 1 hour ago) SINCE 1 hour ago",
			"SELECT count(*) FROM Log WHERE a IN (SELECT uniques(a) FROM Log WHERE b IN (SELECT uniques(b) FROM Log SINCE 1699992800000 UNTIL 1700000000000) SINCE 1699996400000 UNTIL 1700000000000) AND c IN (FROM Log SELECT uniques(c) SINCE 1699996400000 UNTIL 1700000000000) SINCE 1699996400000 UNTIL 1700000000000",
		},
		"subqueries with only an operator between": {
			"SELECT (SELECT count(*) FROM Log SINCE 1 hour ago) / (SELECT count(*) FROM Log SINCE 2 hours ago) FROM Log SINCE 1 hour ago",
			"SELECT (SELECT count(*) FROM Log SINCE 1699996400000 UNTIL 1700000000000) / (SELECT count(*) FROM Log SINCE 1699992800000 UNTIL 1700000000000) FROM Log SINCE 1699996400000 UNTIL 1700000000000",
		},
		"absolute times stay": {
			"SELECT count(*) FROM Log SINCE '2023-11-01 00:00:00' UNTIL 1698900000000",
			"SELECT count(*) FROM Log SINCE '2023-11-01 00:00:00' UNTIL 1698900000000",
		},
		"quoted words are not clauses": {
			"SELECT count(*) AS 'SINCE 1 hour ago' FROM Log SINCE 1 hour ago",
			"SELECT count(*) AS 'SINCE 1 hour ago' FROM Log SINCE 1699996400000 UNTIL 1700000000000",
		},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := At(tc.in, at)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestAtRefusesARangeItCannotPlace(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"calendar range":               {"SELECT count(*) FROM Log SINCE last week", `cannot move SINCE "last week"`},
		"until without since":          {"SELECT count(*) FROM Log UNTIL 1 hour ago", "UNTIL but no SINCE"},
		"subquery without since":       {"SELECT count(*) FROM Log WHERE a IN (SELECT uniques(a) FROM Log) SINCE 1 hour ago", "subquery has no SINCE"},
		"second operand without since": {"SELECT (SELECT count(*) FROM Log SINCE 1 hour ago) / (SELECT count(*) FROM Log) FROM Log SINCE 1 hour ago", "subquery has no SINCE"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := At(tc.in, time.UnixMilli(1700000000000))
			assert.ErrorContains(t, err, tc.want)
		})
	}
}
