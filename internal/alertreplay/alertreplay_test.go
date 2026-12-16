package alertreplay

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/open-cli-collective/newrelic-cli/api"
)

func static(method string, window, duration int64, occurrences string) Condition {
	c := Condition{Signal: Signal{Method: method, Window: window, Delay: 120, Timer: 60}}
	c.Terms = []Term{{Threshold: 2, Duration: duration, Occurrences: occurrences, Operator: "ABOVE", Priority: "CRITICAL"}}
	c.setDefaults()
	return c
}

// at builds one window per value, starting at 0; NaN-like gaps are written as -1.
func at(window int64, values ...float64) []Window {
	var ws []Window
	for i, v := range values {
		if v >= 0 {
			s := int64(i) * window
			ws = append(ws, Window{Start: s, End: s + window, Value: v, First: s + 1, Last: s + window - 1})
		}
	}
	return ws
}

func replay(c Condition, ws []Window, until int64) Result {
	return Replay(c, Series{"a": ws}, until)
}

func TestEventFlowWaitsForALaterEventOfTheSameSignal(t *testing.T) {
	c := static("EVENT_FLOW", 3600, 3600, "ALL")
	burst := Window{Start: 0, End: 3600, Value: 5, First: 60, Last: 70}

	r := Replay(c, Series{"a": {burst}, "b": at(3600, 0, 0, 0)}, 20000)
	assert.Empty(t, r.Incidents)
	require.Len(t, r.Missed, 1)
	assert.Equal(t, Missed{"a", "CRITICAL", 5, 0, 3600}, r.Missed[0])

	later := Window{Start: 7200, End: 10800, Value: 1, First: 8000, Last: 8000}
	r = replay(c, []Window{burst, later}, 20000)
	require.Len(t, r.Incidents, 1)
	assert.Equal(t, int64(8000), r.Incidents[0].Opened)
}

func TestCadenceJudgesByTheClock(t *testing.T) {
	r := replay(static("CADENCE", 3600, 3600, "ALL"), []Window{{Start: 0, End: 3600, Value: 5, First: 60, Last: 70}}, 20000)
	require.Len(t, r.Incidents, 1)
	assert.Equal(t, int64(3720), r.Incidents[0].Opened)
}

func TestEventTimerJudgesAfterTheLastEvent(t *testing.T) {
	r := replay(static("EVENT_TIMER", 60, 60, "AT_LEAST_ONCE"), []Window{{Start: 0, End: 60, Value: 5, First: 10, Last: 50}}, 20000)
	require.Len(t, r.Incidents, 1)
	assert.Equal(t, int64(110), r.Incidents[0].Opened)
}

func TestAllNeedsConsecutiveWindows(t *testing.T) {
	c := static("CADENCE", 60, 180, "ALL")
	assert.Empty(t, replay(c, at(60, 5, 5, 0, 5, 5), 1000).Incidents)
	assert.Empty(t, replay(c, at(60, 5, 5, -1, 5, 5), 1000).Incidents, "an empty window starts the count again")

	r := replay(c, at(60, 5, 5, 5, 0, 0, 0), 1000)
	require.Len(t, r.Incidents, 1)
	assert.Equal(t, int64(180), r.Incidents[0].Reached)
	assert.Equal(t, int64(300), r.Incidents[0].Closed, "closing is backdated to the first good window, but never before the opening")
}

func TestAtLeastOnceNeedsOneWindow(t *testing.T) {
	c := static("CADENCE", 60, 180, "AT_LEAST_ONCE")
	assert.Len(t, replay(c, at(60, 0, 5, 0, 0, 0, 5), 1000).Incidents, 2)
	assert.Len(t, replay(c, at(60, 0, 5, 0, 5, 0, 0, 0), 1000).Incidents, 1, "recovery needs the whole duration")
}

func TestGapFilling(t *testing.T) {
	c := static("CADENCE", 60, 60, "ALL")
	c.Terms[0].Operator, c.Terms[0].Threshold = "BELOW", 1
	ws := at(60, 5, -1, 5)
	assert.Empty(t, replay(c, ws, 1000).Incidents)
	c.Signal.Fill = "STATIC"
	r := replay(c, ws, 1000)
	require.Len(t, r.Incidents, 1)
	assert.Equal(t, int64(60), r.Incidents[0].Start)
	c.Signal.Fill = "LAST_VALUE"
	assert.Empty(t, replay(c, ws, 1000).Incidents)
	assert.Empty(t, replay(c, at(60, 5, -1, -1), 1000).Incidents, "a gap with nothing after it is not filled")

	ws = at(60, 5, 0, -1, -1, 5)
	ws[1].Null = true
	assert.Empty(t, replay(c, ws, 1000).Incidents, "a null is not repeated as 0")

	c.Signal.Fill = "STATIC"
	c.Expiration.Duration = 60
	assert.Len(t, replay(c, at(60, 5, -1, 5), 1000).Incidents, 1)
	assert.Empty(t, replay(c, at(60, 5, -1, -1, 5), 1000).Incidents, "a gap longer than the expiration is not filled")

	seven := 7.0
	c.Signal.FillValue, c.Terms[0].Operator, c.Terms[0].Threshold = &seven, "ABOVE", 6
	assert.Len(t, replay(c, at(60, 5, -1, 5), 1000).Incidents, 1)
}

func TestANullBreaksNoThreshold(t *testing.T) {
	c := static("CADENCE", 60, 60, "ALL")
	c.Terms[0].Operator, c.Terms[0].Threshold = "BELOW", 1
	ws := at(60, 0)
	assert.Len(t, replay(c, ws, 1000).Incidents, 1)
	ws[0].Null = true
	assert.Empty(t, replay(c, ws, 1000).Incidents)
}

func TestWindowsAreJudgedInOrder(t *testing.T) {
	c := static("EVENT_TIMER", 60, 60, "ALL")
	ws := []Window{{Start: 0, End: 60, Value: 0, First: 1, Last: 119}, {Start: 60, End: 120, Value: 5, First: 61, Last: 62}}
	r := replay(c, ws, 1000)
	require.Len(t, r.Incidents, 1)
	assert.Equal(t, int64(179), r.Incidents[0].Opened)
}

func TestAFilledGapIsJudgedWhenDataReturns(t *testing.T) {
	values := make([]float64, 62)
	for i := range values {
		values[i] = -1
	}
	values[0], values[61] = 5, 5
	for method, opened := range map[string]int64{"CADENCE": 3661, "EVENT_FLOW": 3661, "EVENT_TIMER": 3721} {
		c := static(method, 60, 60, "ALL")
		c.Terms[0].Operator, c.Terms[0].Threshold, c.Signal.Fill = "BELOW", 1, "STATIC"
		r := replay(c, at(60, values...), 10000)
		require.Len(t, r.Incidents, 1, method)
		assert.Equal(t, opened, r.Incidents[0].Opened, method)
	}
}

func TestCardWithManySignals(t *testing.T) {
	cond := static("CADENCE", 60, 60, "ALL")
	old, changed := cond, cond
	changed.Terms = []Term{{Threshold: 1, Duration: 60, Occurrences: "ALL", Operator: "ABOVE", Priority: "CRITICAL"}}
	c := Change{Name: "A", Since: time.Unix(0, 0), Until: time.Unix(36000, 0), FirstData: time.Unix(0, 0), Before: Version{Condition: &old}, After: Version{Condition: &changed}}
	for i := range maxRows + 2 {
		inc := Incident{Signal: fmt.Sprintf("store-%d", i), Priority: "CRITICAL", Start: 60, Opened: 240, Closed: 600}
		c.After.Result.Incidents = append(c.After.Result.Incidents, inc)
		if i != 5 {
			c.Before.Result.Incidents = append(c.Before.Result.Incidents, inc)
		}
	}
	c.match()
	svg := Card([]Change{c}, CardOptions{})
	first := svg[strings.Index(svg, ">store-"):strings.Index(svg, ">store-0<")]
	assert.True(t, strings.HasPrefix(first, ">store-5<"))
	today, change, ok := strings.Cut(first, ">With this change<")
	require.True(t, ok)
	assert.Contains(t, today, ">Today<")
	assert.NotContains(t, today, `class="open"`)
	assert.Contains(t, change, `class="open"`)
	assert.Contains(t, svg, "2 more signals opened and are not drawn")

	hidden := Card([]Change{c}, CardOptions{HideSignalNames: true})
	assert.NotContains(t, hidden, "store-")
	assert.Contains(t, hidden, ">Signal 1<", "the row for the signal that differs")
	assert.Contains(t, hidden, "Signal 1: only the new version opens", "its note uses the same number")
}

func TestHiddenNamesAreNumberedFromOneWhenAFacetIsAdded(t *testing.T) {
	cond := static("CADENCE", 60, 60, "ALL")
	all := Incident{Priority: "CRITICAL", Start: 60, Opened: 240, Closed: 600}
	one := all
	one.Signal = "store-1"
	c := Change{Name: "A", Since: time.Unix(0, 0), Until: time.Unix(36000, 0), Before: Version{Condition: &cond, Result: Result{Incidents: []Incident{all}}}, After: Version{Condition: &cond, Result: Result{Incidents: []Incident{one}}}}
	svg := Card([]Change{c}, CardOptions{HideSignalNames: true})
	assert.Contains(t, svg, ">Signal 1<")
	assert.NotContains(t, svg, "Signal 2")
}

func TestHiddenNamesLeaveAnUnfacetedSignalUnnamed(t *testing.T) {
	inc := Incident{Priority: "CRITICAL", Start: 60, Opened: 240, Closed: 600}
	cond := static("CADENCE", 60, 60, "ALL")
	c := Change{Name: "A", Since: time.Unix(0, 0), Until: time.Unix(36000, 0), Before: Version{Condition: &cond}, After: Version{Condition: &cond, Result: Result{Incidents: []Incident{inc}}}, OnlyAfter: []Incident{inc}}
	assert.Equal(t, Card([]Change{c}, CardOptions{}), Card([]Change{c}, CardOptions{HideSignalNames: true}))
}

func TestTimeLimitReopensWhatIsStillWrong(t *testing.T) {
	c := static("CADENCE", 60, 60, "ALL")
	c.TimeLimit = 300
	r := replay(c, at(60, 5, 5, 5, 5, 5, 5, 5, 5), 480+120)
	require.Len(t, r.Incidents, 2)
	assert.Equal(t, int64(360), r.Incidents[0].Closed)
	assert.Equal(t, int64(360), r.Incidents[1].Start)
	assert.Zero(t, r.Incidents[1].Closed)
}

func TestLostSignal(t *testing.T) {
	c := static("CADENCE", 60, 60, "ALL")
	c.Expiration = Expiration{Duration: 600, Close: true}
	ws := []Window{{Start: 0, End: 60, Value: 5, First: 1, Last: 59}, {Start: 1200, End: 1260, Value: 5, First: 1201, Last: 1259}}
	r := replay(c, ws, 5000)
	require.Len(t, r.Incidents, 2)
	assert.Equal(t, int64(659), r.Incidents[0].Closed)
	assert.Equal(t, int64(1859), r.Incidents[1].Closed)

	c.Expiration = Expiration{Duration: 600, Open: true}
	r = replay(c, at(60, 0), 5000)
	require.Len(t, r.Incidents, 1)
	assert.True(t, r.Incidents[0].Lost)
	assert.Equal(t, int64(659), r.Incidents[0].Opened)
}

func TestDisabledConditionNeverOpens(t *testing.T) {
	c, off := static("CADENCE", 60, 60, "ALL"), false
	c.Enabled = &off
	assert.Empty(t, replay(c, at(60, 5), 1000).Incidents)
}

func TestWindowQuery(t *testing.T) {
	tail := "\nSINCE 0 UNTIL 60 TIMESERIES 60 seconds"
	extra := "\nAS nrq_value, count(*) AS nrq_events, earliest(timestamp) AS nrq_first, latest(timestamp) AS nrq_last "
	limited := "\nLIMIT MAX" + strings.Replace(tail, "\n", " ", 1)
	for query, want := range map[string]string{
		"SELECT count(*) // n\nFROM Log -- errors only":                  "SELECT count(*) // n" + extra + "FROM Log -- errors only" + tail,
		"SELECT count(*) FROM Log":                                       "SELECT count(*)" + extra + "FROM Log" + tail,
		"SELECT max(a) AS 'x' FROM Log WHERE m LIKE '%, FROM %' FACET b": "SELECT max(a)" + extra + "FROM Log WHERE m LIKE '%, FROM %' FACET b" + limited,
		"FROM Log SELECT latest(a) as 'x y' FACET b WHERE c = 1":         "FROM Log SELECT latest(a)" + extra + "FACET b WHERE c = 1" + limited,
		"SELECT filter(count(*), WHERE a = 1) FROM Log":                  "SELECT filter(count(*), WHERE a = 1)" + extra + "FROM Log" + tail,
	} {
		c := static("CADENCE", 60, 60, "ALL")
		c.NRQL.Query = query
		got, err := windowQuery(c, time.Unix(0, 0), time.Unix(60, 0))
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}
	for _, query := range []string{
		"", "SHOW EVENT TYPES", "SELECT count(*) FROM (SELECT count(*) FROM Log FACET a)",
		"SELECT count(*), max(a) FROM Log", "SELECT count(*) FROM Log SINCE 1 day ago",
	} {
		c := static("CADENCE", 60, 60, "ALL")
		c.NRQL.Query = query
		assert.NotEmpty(t, c.Unsupported(1), query)
	}
	c := static("CADENCE", 60, 60, "ALL")
	c.Type = "BASELINE"
	assert.Contains(t, c.Unsupported(1), "BASELINE")
}

// fakeNRDB answers a window query from events, the way NRDB buckets them.
type fakeNRDB struct {
	mu      sync.Mutex
	events  map[string][]int64
	maxSpan int64
	queries int
}

var bounds = regexp.MustCompile(`SINCE (\d+) UNTIL (\d+) TIMESERIES (\d+) seconds(?: SLIDE BY (\d+))?`)

func (f *fakeNRDB) QueryLongNRQL(q string) (*api.NRQLResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries++
	m := bounds.FindStringSubmatch(q)
	n := make([]int64, 4)
	for i := range n {
		n[i], _ = strconv.ParseInt(m[i+1], 10, 64)
	}
	since, until, window, step := n[0], n[1], n[2], n[3]
	if step == 0 {
		step = window
	}
	if f.maxSpan > 0 && until-since > f.maxSpan {
		return nil, &api.GraphQLError{Message: "query timed out", Errors: []api.NerdGraphError{{Extensions: map[string]any{"errorClass": "TIMEOUT"}}}}
	}
	out := &api.NRQLResult{}
	for facet, events := range f.events {
		for s := since; s+window <= until; s += step {
			var first, last, count float64
			for _, e := range events {
				if e >= s && e < s+window {
					if count == 0 {
						first = float64(e * 1000)
					}
					last = float64(e * 1000)
					count++
				}
			}
			out.Results = append(out.Results, map[string]any{"beginTimeSeconds": float64(s), "endTimeSeconds": float64(s + window),
				"facet": facet, colValue: count, colEvents: count, colFirst: first, colLast: last})
		}
	}
	return out, nil
}

func TestFetchReadsEveryWindowOnceAndSplitsSlowQueries(t *testing.T) {
	c := static("CADENCE", 600, 600, "ALL")
	c.Signal.SlideBy = 300
	c.NRQL.Query = "SELECT count(*) FROM Log FACET store"
	var events []int64
	for e := int64(0); e < 800*300; e += 300 {
		events = append(events, e+1)
	}
	db := &fakeNRDB{events: map[string][]int64{"a": events}}
	want, err := Fetch(db, c, time.Unix(0, 0), time.Unix(700*300, 0))
	require.NoError(t, err)
	require.Len(t, want["a"], 700)
	for i, w := range want["a"] {
		require.Equal(t, int64(i)*300, w.Start)
	}
	assert.Equal(t, 2, db.queries)

	db.maxSpan = 60000
	got, err := Fetch(db, c, time.Unix(0, 0), time.Unix(700*300, 0))
	require.NoError(t, err)
	assert.Equal(t, want, got)

	db.maxSpan = 1
	_, err = Fetch(db, c, time.Unix(0, 0), time.Unix(700*300, 0))
	assert.ErrorContains(t, err, "timed out")
}

func TestNumber(t *testing.T) {
	v, null := number(map[string]any{"95": 1.5})
	assert.False(t, null)
	assert.InDelta(t, 1.5, v, 0)
	_, null = number(nil)
	assert.True(t, null)
}

func TestCompareABurstThatOnlyTheNewVersionJudges(t *testing.T) {
	before, err := Load("testdata/old.json")
	require.NoError(t, err)
	after, err := Load("testdata/new.json")
	require.NoError(t, err)
	day := time.Date(2026, 3, 2, 0, 0, 0, 0, time.UTC)
	burst := day.Add(7*time.Hour + time.Minute).Unix()
	db := &fakeNRDB{events: map[string][]int64{"North <1>": {burst, burst + 1, burst + 2, burst + 3, burst + 4}}}

	changes, err := Compare(db, before, after, Options{Since: day, Until: day.Add(24 * time.Hour)})
	require.NoError(t, err)
	require.Len(t, changes, 1, "a condition whose description alone changed is not replayed")
	c := changes[0]
	assert.Equal(t, "Opens once where today's version stays silent", c.Headline())
	require.Len(t, c.OnlyAfter, 1)
	assert.Equal(t, day.Add(7*time.Hour+7*time.Minute).Unix(), c.OnlyAfter[0].Opened)
	assert.Len(t, c.Before.Result.Missed, 1)
	assert.Equal(t, []string{
		"Window: 1 hour → 1 hour, every 5 minutes",
		"Judged: when a later event arrives, 2 minutes or more after the window → by the clock, 2 minutes after the window",
		"When data stops: nothing → closes after 1 hour",
	}, Differences(*c.Before.Condition, *c.After.Condition))

	svg := Card(changes, CardOptions{})
	dec := xml.NewDecoder(strings.NewReader(svg))
	for {
		_, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
	}
	assert.Contains(t, svg, "North &lt;1&gt;")
	assert.Contains(t, svg, "opened Mar 2 07:07")
	assert.Contains(t, svg, "never judged")
}

func TestCompareAddedRemovedAndSkipped(t *testing.T) {
	a := static("CADENCE", 60, 60, "ALL")
	a.Name, a.NRQL.Query = "A", "SELECT count(*) FROM Log"
	b := a
	b.Name, b.Type = "B", "BASELINE"
	db := &fakeNRDB{events: map[string][]int64{"": {89 * 86400}}}
	changes, err := Compare(db, []Condition{a}, []Condition{b}, Options{Since: time.Unix(0, 0), Until: time.Unix(90*86400, 0)})
	require.NoError(t, err)
	require.Len(t, changes, 2)
	assert.Contains(t, changes[0].Headline(), "Not replayed: BASELINE")
	assert.Equal(t, "Removed condition: would not have opened", changes[1].Headline())
	assert.LessOrEqual(t, db.queries, maxQueries, "a short window shortens the period")
	assert.True(t, changes[1].Since.After(time.Unix(0, 0)))
	assert.NotEmpty(t, Card(changes, CardOptions{}))
}

func TestLoad(t *testing.T) {
	none, err := Load("/dev/null")
	require.NoError(t, err)
	assert.Empty(t, none)
	_, err = Load("alertreplay_test.go")
	assert.Error(t, err)
}

func TestABreachStillWaitingToBeJudgedIsNotMissed(t *testing.T) {
	for _, method := range []string{"CADENCE", "EVENT_TIMER", "EVENT_FLOW"} {
		r := replay(static(method, 60, 60, "ALL"), at(60, 0, 5), 121)
		assert.Empty(t, r.Incidents, method)
		assert.Empty(t, r.Missed, method)
	}
	assert.Len(t, replay(static("EVENT_FLOW", 60, 60, "ALL"), at(60, 0, 5), 240).Missed, 1)
}

func TestTimeLimitClosesAfterTheDataStops(t *testing.T) {
	c := static("CADENCE", 60, 60, "ALL")
	month := int64(30 * 86400)
	r := replay(c, at(60, 5), month)
	require.Len(t, r.Incidents, 1)
	assert.Equal(t, int64(60+defaultTimeLimit), r.Incidents[0].Closed)

	c.Expiration = Expiration{Duration: 600, Open: true}
	r = replay(c, at(60, 0), month)
	require.Len(t, r.Incidents, 1)
	assert.Equal(t, int64(659+defaultTimeLimit), r.Incidents[0].Closed)
}

func TestReopeningNeedsTheWholeDurationAgain(t *testing.T) {
	c := static("CADENCE", 60, 300, "ALL")
	c.TimeLimit = 600
	values := make([]float64, 25)
	for i := range values {
		values[i] = 5
	}
	r := replay(c, at(60, values...), 25*60+120)
	require.Len(t, r.Incidents, 2)
	assert.Equal(t, int64(900), r.Incidents[0].Closed)
	assert.Equal(t, int64(1200), r.Incidents[1].Reached)
}

func TestFetchAlignsWindows(t *testing.T) {
	for _, slide := range []int64{0, 300} {
		c := static("CADENCE", 3600, 3600, "ALL")
		c.Signal.SlideBy, c.NRQL.Query = slide, "SELECT count(*) FROM Log"
		s, err := Fetch(&fakeNRDB{events: map[string][]int64{"a": {10000, 20000}}}, c, time.Unix(1234, 0), time.Unix(40007, 0))
		require.NoError(t, err)
		require.NotEmpty(t, s["a"])
		for _, w := range s["a"] {
			assert.Zero(t, w.Start%c.step())
		}
	}
}

type failing struct{ calls atomic.Int64 }

func (f *failing) QueryLongNRQL(string) (*api.NRQLResult, error) {
	f.calls.Add(1)
	return nil, api.ErrUnauthorized
}

func TestFetchStopsAtAnErrorSplittingCannotFix(t *testing.T) {
	c := static("CADENCE", 60, 60, "ALL")
	c.NRQL.Query = "SELECT count(*) FROM Log"
	f := &failing{}
	_, err := Fetch(f, c, time.Unix(0, 0), time.Unix(30*86400, 0))
	require.ErrorIs(t, err, api.ErrUnauthorized)
	assert.LessOrEqual(t, f.calls.Load(), int64(parallel))
}

func TestWindowsThatSlideTooFinelyAreNotReplayed(t *testing.T) {
	c := static("CADENCE", 6*3600, 60, "ALL")
	c.Signal.SlideBy, c.NRQL.Query = 30, "SELECT count(*) FROM Log"
	changes, err := Compare(&fakeNRDB{}, nil, []Condition{c}, Options{Since: time.Unix(0, 0), Until: time.Unix(86400, 0)})
	require.NoError(t, err)
	assert.Contains(t, changes[0].Headline(), "Not replayed")
	_, err = Fetch(&fakeNRDB{}, c, time.Unix(0, 0), time.Unix(86400, 0))
	assert.Error(t, err)
}

func TestEverySettingReplayReadsCountsAsAChange(t *testing.T) {
	base := static("EVENT_FLOW", 60, 60, "AT_LEAST_ONCE")
	base.NRQL.Query = "SELECT count(*) FROM Log"
	off, zero, five := false, 0.0, 5.0
	for name, change := range map[string]func(*Condition){
		"enabled":     func(c *Condition) { c.Enabled = &off },
		"type":        func(c *Condition) { c.Type = "BASELINE" },
		"query":       func(c *Condition) { c.NRQL.Query += " WHERE a = 1" },
		"method":      func(c *Condition) { c.Signal.Method = "CADENCE" },
		"window":      func(c *Condition) { c.Signal.Window = 120 },
		"delay":       func(c *Condition) { c.Signal.Delay = 60 },
		"slide":       func(c *Condition) { c.Signal.SlideBy = 30 },
		"fill":        func(c *Condition) { c.Signal.Fill = "STATIC" },
		"fill value":  func(c *Condition) { c.Signal.Fill, c.Signal.FillValue = "STATIC", &five },
		"threshold":   func(c *Condition) { c.Terms[0].Threshold = 2.0000001 },
		"duration":    func(c *Condition) { c.Terms[0].Duration = 180 },
		"occurrences": func(c *Condition) { c.Terms[0].Occurrences = "ALL" },
		"operator":    func(c *Condition) { c.Terms[0].Operator = "BELOW" },
		"expiration":  func(c *Condition) { c.Expiration.Duration = 60 },
		"account":     func(c *Condition) { c.NRQL.AccountID = 7 },
		"eval delay":  func(c *Condition) { c.Signal.EvaluationDelay = 60 },
		"expected":    func(c *Condition) { c.Expiration.IgnoreExpected = true },
		"direction":   func(c *Condition) { c.BaselineDirection = "UPPER_ONLY" },
		"seasonality": func(c *Condition) { c.Seasonality = "DAILY" },
		"prediction":  func(c *Condition) { c.Terms[0].Prediction = map[string]any{"predictBy": 3600.0} },
		"time limit":  func(c *Condition) { c.TimeLimit = 600 },
	} {
		c := base
		c.Terms = slices.Clone(base.Terms)
		change(&c)
		assert.False(t, sameBehavior(base, c), name)
		assert.NotEmpty(t, Differences(base, c), name)
	}
	renamed := base
	renamed.Name, renamed.Type, renamed.NRQL.Query = "new name", "STATIC", "SELECT  count(*)\nFROM Log"
	renamed.Signal.Fill, renamed.Signal.FillValue = "NONE", &zero
	assert.True(t, sameBehavior(base, renamed))
	warning := Term{Threshold: 1, Duration: 60, Occurrences: "ALL", Operator: "ABOVE", Priority: "WARNING"}
	two, swapped := base, base
	two.Terms = []Term{base.Terms[0], warning}
	swapped.Terms = []Term{warning, base.Terms[0]}
	assert.True(t, sameBehavior(two, swapped))
	for a, b := range map[string]string{
		"SELECT count(*) FROM Log WHERE m = 'a  b'":    "SELECT count(*) FROM Log WHERE m = 'a b'",
		"SELECT count(*) FROM Log -- all\nWHERE a = 1": "SELECT count(*) FROM Log -- all WHERE a = 1",
	} {
		x, y := base, base
		x.NRQL.Query, y.NRQL.Query = a, b
		assert.False(t, sameBehavior(x, y), a)
		assert.Equal(t, []string{"Query changed"}, Differences(x, y))
	}
	commented := base
	commented.NRQL.Query = "SELECT /* all */ count(*) // n\n FROM Log"
	assert.True(t, sameBehavior(base, commented))
	assert.Equal(t, warning, swapped.Terms[0], "the caller's order is kept")
	assert.Empty(t, Differences(base, renamed))
}

func TestPair(t *testing.T) {
	named := func(id, name string) Condition { return Condition{ID: json.RawMessage(id), Name: name} }
	names := func(ps [][2]*Condition) (out []string) {
		for _, p := range ps {
			s := []string{"-", "-"}
			for i, c := range p {
				if c != nil {
					s[i] = c.Name
				}
			}
			out = append(out, strings.Join(s, ">"))
		}
		return out
	}
	assert.Equal(t, []string{"B>B", "A>A"}, names(pair([]Condition{named("null", "A"), named("null", "B")}, []Condition{named("null", "B"), named("null", "A")})))
	assert.Equal(t, []string{"A>renamed", "->new", "gone>-"}, names(pair([]Condition{named("1", "A"), named("2", "gone")}, []Condition{named("1", "renamed"), named("", "new")})))
}

func TestSettingsTheReplayCannotHonorAreReported(t *testing.T) {
	c := static("CADENCE", 60, 60, "ALL")
	c.NRQL.Query, c.NRQL.AccountID = "SELECT count(*) FROM Log", 7
	assert.Empty(t, c.Unsupported(7))
	assert.Contains(t, c.Unsupported(8), "account 7")
	c.Signal.EvaluationDelay = 60
	assert.Contains(t, c.Unsupported(7), "evaluationDelay")
}

func TestMatchAndHeadline(t *testing.T) {
	inc := func(signal, priority string, start, closed int64) Incident {
		return Incident{Signal: signal, Priority: priority, Start: start, Opened: start + 10, Closed: closed}
	}
	a := inc("a", "CRITICAL", 100, 200)
	for name, tc := range map[string]struct {
		before, after          []Incident
		both, oldOnly, newOnly int
		headline               string
	}{
		"overlap":           {[]Incident{a}, []Incident{inc("a", "CRITICAL", 150, 300)}, 1, 0, 0, "Both versions open for the same problems"},
		"other signal":      {[]Incident{a}, []Incident{inc("b", "CRITICAL", 100, 200)}, 0, 1, 1, "Opens once that today's version misses, and no longer opens once"},
		"other priority":    {[]Incident{a}, []Incident{inc("a", "WARNING", 100, 200)}, 0, 1, 1, "Opens once that today's version misses, and no longer opens once"},
		"other time":        {[]Incident{a}, []Incident{inc("a", "CRITICAL", 300, 400)}, 0, 1, 1, "Opens once that today's version misses, and no longer opens once"},
		"still open at end": {[]Incident{inc("a", "CRITICAL", 100, 0)}, []Incident{inc("a", "CRITICAL", 800, 900)}, 1, 0, 0, "Both versions open for the same problems"},
		"only old":          {[]Incident{a, inc("a", "CRITICAL", 500, 600)}, nil, 0, 2, 0, "Stays silent twice where today's version opens"},
		"only new":          {nil, []Incident{a}, 0, 0, 1, "Opens once where today's version stays silent"},
		"neither":           {nil, nil, 0, 0, 0, "Neither version would have opened"},
	} {
		cond, data := static("CADENCE", 60, 60, "ALL"), Series{"a": at(60, 1)}
		c := Change{Until: time.Unix(1000, 0), FirstData: time.Unix(60, 0),
			Before: Version{&cond, data, Result{Incidents: tc.before}}, After: Version{&cond, data, Result{Incidents: tc.after}}}
		c.match()
		assert.Equal(t, []int{tc.both, tc.oldOnly, tc.newOnly}, []int{c.Both, len(c.OnlyBefore), len(c.OnlyAfter)}, name)
		assert.Equal(t, tc.headline, c.Headline(), name)
	}
}

func TestNoDataIsNotAVerdict(t *testing.T) {
	a := static("CADENCE", 60, 60, "ALL")
	a.Name, a.NRQL.Query = "A", "SELECT count(*) FROM Log"
	b := a
	b.Signal.Delay = 60
	changes, err := Compare(&fakeNRDB{}, []Condition{a}, []Condition{b}, Options{Since: time.Unix(0, 0), Until: time.Unix(3600, 0)})
	require.NoError(t, err)
	assert.Equal(t, "Nothing to judge: no events matched in this period", changes[0].Headline())

	c := changes[0]
	c.Before.Series, c.FirstData = Series{"a": at(60, 1)}, time.Unix(60, 0)
	assert.Equal(t, "The new version's query matched no events, and today's does", c.Headline())
}

type canned []map[string]any

func (c canned) QueryLongNRQL(string) (*api.NRQLResult, error) {
	return &api.NRQLResult{Results: c}, nil
}

func TestFetchReadsTheValueWhenNewRelicDropsTheAlias(t *testing.T) {
	c := static("CADENCE", 60, 60, "ALL")
	c.NRQL.Query = "SELECT if(count(*) > 1, 0.5, NULL) FROM Log"
	row := func(start float64, extra string, v any) map[string]any {
		return map[string]any{"beginTimeSeconds": start, "endTimeSeconds": start + 60, colEvents: 1.0, extra: v}
	}
	s, err := Fetch(canned{row(0, "result", 0.5), row(60, "other", 1.0)}, c, time.Unix(0, 0), time.Unix(120, 0))
	require.NoError(t, err)
	require.Len(t, s[""], 2)
	assert.InDelta(t, 0.5, s[""][0].Value, 0)
	assert.True(t, s[""][1].Null)

	_, err = Fetch(canned{{"count": 1.0}}, c, time.Unix(0, 0), time.Unix(120, 0))
	assert.ErrorContains(t, err, "without beginTimeSeconds")
}

func TestForAtLeastCountsOneWindowPerSlide(t *testing.T) {
	c := static("CADENCE", 3600, 3600, "ALL")
	c.Signal.SlideBy = 300
	slides := func(bad, good int) (ws []Window) {
		for i := range int64(bad + good) {
			w := Window{Start: i * 300, End: i*300 + 3600, First: i*300 + 1, Last: i*300 + 3599}
			if i < int64(bad) {
				w.Value = 5
			}
			ws = append(ws, w)
		}
		return ws
	}
	assert.Empty(t, replay(c, slides(11, 12), 100000).Incidents)
	r := replay(c, slides(12, 11), 100000)
	require.Len(t, r.Incidents, 1)
	assert.Zero(t, r.Incidents[0].Closed, "recovery takes the same count")
	assert.NotZero(t, replay(c, slides(12, 12), 100000).Incidents[0].Closed)
}

func TestSettingsWithNoClearMeaningAreNotReplayed(t *testing.T) {
	for want, text := range map[string]string{
		"aggregationDelay":         `{"signal":{"aggregationMethod":"CADENCE"}}`,
		"aggregationTimer":         `{"signal":{"aggregationMethod":"EVENT_TIMER","aggregationDelay":60}}`,
		"aggregationMethod":        `{"signal":{"aggregationMethod":"EVENT_TIMR","aggregationDelay":60}}`,
		"fillOption":               `{"signal":{"aggregationDelay":60,"fillOption":"ZERO"}}`,
		"thresholdOccurrences":     `{"signal":{"aggregationDelay":60},"terms":[{"priority":"CRITICAL","operator":"ABOVE","threshold":1,"thresholdDuration":60}]}`,
		"thresholdDuration":        `{"signal":{"aggregationDelay":60},"terms":[{"priority":"CRITICAL","operator":"ABOVE","threshold":1,"thresholdOccurrences":"ALL"}]}`,
		"no threshold":             `{"signal":{"aggregationDelay":60}}`,
		"threshold is not set":     `{"signal":{"aggregationDelay":60},"terms":[{"priority":"CRITICAL","operator":"ABOVE","thresholdOccurrences":"ALL"}]}`,
		"priority is \"critical\"": `{"signal":{"aggregationDelay":60},"terms":[{"priority":"critical","operator":"ABOVE","threshold":1,"thresholdDuration":60,"thresholdOccurrences":"ALL"}]}`,
		"priority is \"\"":         `{"signal":{"aggregationDelay":60},"terms":[{"operator":"ABOVE","threshold":1,"thresholdDuration":60,"thresholdOccurrences":"ALL"}]}`,
		"":                         `{"signal":{"aggregationDelay":0,"aggregationTimer":null},"terms":[{"priority":"CRITICAL","operator":"ABOVE","threshold":0,"thresholdDuration":60,"thresholdOccurrences":"ALL"}]}`,
	} {
		var c Condition
		require.NoError(t, json.Unmarshal([]byte(text), &c))
		c.NRQL.Query = "SELECT count(*) FROM Log"
		c.setDefaults()
		assert.True(t, sameBehavior(c, c), "a condition equals itself")
		if want == "" {
			assert.Empty(t, c.Unsupported(1))
		} else {
			assert.Contains(t, c.Unsupported(1), want)
		}
	}
}

func TestADifferentFacetPairsByTime(t *testing.T) {
	a := static("CADENCE", 60, 60, "ALL")
	a.Name, a.NRQL.Query = "A", "SELECT count(*) FROM Log WHERE x = 'FACET y'"
	b := a
	b.NRQL.Query += " FACET host"
	i := Incident{Priority: "CRITICAL", Start: 60, Opened: 180, Closed: 240}
	j := i
	j.Signal = "web-1"
	c := Change{Before: Version{Condition: &a, Result: Result{Incidents: []Incident{i}}}, After: Version{Condition: &b, Result: Result{Incidents: []Incident{j}}}}
	c.match()
	assert.Equal(t, 1, c.Both)
	assert.Empty(t, c.OnlyBefore)
	assert.Equal(t, "host, b", facetClause("SELECT count(*) FROM Log FACET host,  b WHERE c = 1"))
}

func TestAPeriodThatEndsInsideAWindow(t *testing.T) {
	flow := static("EVENT_FLOW", 3600, 3600, "ALL")
	flow.Name, flow.NRQL.Query = "A", "SELECT count(*) FROM Log"
	other := flow
	other.Signal.Delay = 60
	compare := func(a, b Condition, events []int64, until int64) Change {
		changes, err := Compare(&fakeNRDB{events: map[string][]int64{"": events}}, []Condition{a}, []Condition{b}, Options{Since: time.Unix(0, 0), Until: time.Unix(until, 0)})
		require.NoError(t, err)
		return changes[0]
	}
	c := compare(flow, other, []int64{10, 20, 30, 4200, 5000, 6000}, 6600)
	assert.Equal(t, int64(3600), c.Until.Unix())
	assert.Empty(t, c.Before.Result.Missed)
	assert.Len(t, compare(flow, other, []int64{10, 20, 30, 4200, 5000, 6000}, 7200).Before.Result.Incidents, 1)

	flow.Terms[0].Threshold, other.Terms = 1e6, flow.Terms
	flow.Expiration = Expiration{Duration: 900, Open: true}
	var steady []int64
	for e := int64(0); e < 7200; e += 60 {
		steady = append(steady, e)
	}
	assert.Empty(t, compare(flow, other, steady, 6600).Before.Result.Incidents)

	fast := other
	fast.Signal.Window = 480
	assert.Equal(t, int64(7200), sharedStep(&flow, &fast))
}

func TestThePeriodStartsAndEndsWhereBothVersionsWindowsLineUp(t *testing.T) {
	minute := static("CADENCE", 60, 60, "ALL")
	minute.Name, minute.NRQL.Query = "A", "SELECT count(*) FROM Log"
	minute.Terms[0].Threshold = 0
	hour := minute
	hour.Signal.Window = 3600
	events := map[string][]int64{"": {36010, 36070, 36130, 50000}}
	run := func(since, until int64) Change {
		changes, err := Compare(&fakeNRDB{events: events}, []Condition{minute}, []Condition{hour}, Options{Since: time.Unix(since, 0), Until: time.Unix(until, 0)})
		require.NoError(t, err)
		return changes[0]
	}
	c := run(39000, 60000)
	assert.Equal(t, int64(39600), c.Since.Unix())
	assert.Equal(t, int64(57600), c.Until.Unix())
	assert.Equal(t, "Both versions open for the same problems", c.Headline())
	assert.Contains(t, run(36100, 39000).Headline(), "Not replayed: the period is shorter than 1 hour")
}

func TestALossThatCompletesAfterThePeriodDoesNotOpen(t *testing.T) {
	plain := static("CADENCE", 3600, 3600, "ALL")
	plain.Name, plain.NRQL.Query = "A", "SELECT count(*) FROM Log"
	plain.Terms[0].Threshold = 1e6
	plain.Expiration = Expiration{Duration: 3600, Open: true}
	sliding := plain
	sliding.Signal.SlideBy = 300
	var events []int64
	for e := int64(0); e < 43200; e += 60 {
		if e < 35000 || e >= 39000 {
			events = append(events, e)
		}
	}
	changes, err := Compare(&fakeNRDB{events: map[string][]int64{"": events}}, []Condition{plain}, []Condition{sliding}, Options{Since: time.Unix(0, 0), Until: time.Unix(36000, 0)})
	require.NoError(t, err)
	assert.Equal(t, "Neither version would have opened", changes[0].Headline())
}

func TestALossInsideOneWindowIsNotReplayed(t *testing.T) {
	c := static("CADENCE", 3600, 3600, "ALL")
	c.NRQL.Query = "SELECT count(*) FROM Log"
	c.Expiration = Expiration{Duration: 600, Open: true}
	assert.Contains(t, c.Unsupported(1), "lost inside one window")
	c.Expiration.Duration = 3600
	assert.Empty(t, c.Unsupported(1))
	c.Expiration = Expiration{Duration: 600}
	assert.Empty(t, c.Unsupported(1))
}

func TestEveryOperator(t *testing.T) {
	for operator, opens := range map[string][3]bool{ // below, equal to and above the threshold
		"ABOVE":           {false, false, true},
		"ABOVE_OR_EQUALS": {false, true, true},
		"BELOW":           {true, false, false},
		"BELOW_OR_EQUALS": {true, true, false},
		"EQUALS":          {false, true, false},
		"NOT_EQUALS":      {true, false, true},
	} {
		c := static("CADENCE", 60, 60, "ALL")
		c.Terms[0].Operator = operator
		for i, value := range []float64{1, 2, 3} {
			assert.Equal(t, opens[i], len(replay(c, at(60, value), 1000).Incidents) == 1, "%s %v", operator, value)
		}
	}
}

type failsOn struct {
	*fakeNRDB
	text string
}

func (f failsOn) QueryLongNRQL(q string) (*api.NRQLResult, error) {
	if strings.Contains(q, f.text) {
		return nil, api.ErrUnauthorized
	}
	return f.fakeNRDB.QueryLongNRQL(q)
}

func TestCompareKeepsWhatItFinishedBeforeAnError(t *testing.T) {
	a := static("CADENCE", 60, 60, "ALL")
	a.Name, a.NRQL.Query = "A", "SELECT count(*) FROM Log"
	b := a
	b.Name, b.NRQL.Query = "B", "SELECT count(*) FROM Broken"
	changes, err := Compare(failsOn{&fakeNRDB{}, "Broken"}, nil, []Condition{a, b}, Options{Since: time.Unix(0, 0), Until: time.Unix(3600, 0)})
	require.ErrorIs(t, err, api.ErrUnauthorized)
	assert.ErrorContains(t, err, "B: ")
	require.Len(t, changes, 1)
	assert.Equal(t, "A", changes[0].Name)
}

func TestASlidingWindowWaitsForTheNextRealEvent(t *testing.T) {
	c := static("EVENT_FLOW", 3600, 300, "AT_LEAST_ONCE")
	c.NRQL.Query = "SELECT count(*) FROM Log"
	for _, slide := range []int64{0, 300} {
		c.Signal.SlideBy = slide
		s, err := Fetch(&fakeNRDB{events: map[string][]int64{"": {2000, 2001, 2002, 5000}}}, c, time.Unix(0, 0), time.Unix(14400, 0))
		require.NoError(t, err)
		r := Replay(c, s, 14400)
		require.NotEmpty(t, r.Incidents)
		assert.Equal(t, int64(5000), r.Incidents[0].Opened, "slide %d", slide)
	}
}

func TestThinKeepsWhatMatters(t *testing.T) {
	ch := Change{Since: time.Unix(0, 0), Until: time.Unix(30*86400, 0)}
	drawn := func(operator string, limit float64, values ...float64) (out []float64) {
		for _, w := range thin(at(60, values...), ch, operators[operator], limit) {
			out = append(out, w.Value)
		}
		return out
	}
	assert.ElementsMatch(t, []float64{1, 90}, drawn("ABOVE", 50, 5, 90, 1, 6))
	assert.ElementsMatch(t, []float64{1, 9}, drawn("BELOW", 2, 5, 9, 1, 6))
	assert.ElementsMatch(t, []float64{1, 5, 9}, drawn("EQUALS", 5, 1, 5, 9, 5))
	assert.Equal(t, []float64{5}, drawn("EQUALS", 5, 5))
}
