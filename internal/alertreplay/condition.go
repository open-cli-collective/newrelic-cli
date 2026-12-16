// Package alertreplay replays NRQL alert conditions over past data to show when they would have opened.
package alertreplay

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// Condition is a NRQL alert condition, with the field names NerdGraph uses.
type Condition struct {
	ID      json.RawMessage `json:"id"`
	Name    string          `json:"name"`
	Type    string          `json:"type"`
	Enabled *bool           `json:"enabled"`
	NRQL    struct {
		Query     string `json:"query"`
		AccountID int    `json:"dataAccountId"`
	} `json:"nrql"`
	Signal     Signal     `json:"signal"`
	Terms      []Term     `json:"terms"`
	Expiration Expiration `json:"expiration"`
	TimeLimit  int64      `json:"violationTimeLimitSeconds"`
}

// Signal is how a condition turns events into windows.
type Signal struct {
	Method    string   `json:"aggregationMethod"`
	Window    int64    `json:"aggregationWindow"`
	Delay     int64    `json:"aggregationDelay"`
	Timer     int64    `json:"aggregationTimer"`
	SlideBy   int64    `json:"slideBy"`
	Fill      string   `json:"fillOption"`
	FillValue *float64 `json:"fillValue"`
	// EvaluationDelay holds back a new signal. The replay does not know when a signal was new.
	EvaluationDelay int64 `json:"evaluationDelay"`
}

// Term is one threshold.
type Term struct {
	Threshold   float64 `json:"threshold"`
	Duration    int64   `json:"thresholdDuration"`
	Occurrences string  `json:"thresholdOccurrences"`
	Operator    string  `json:"operator"`
	Priority    string  `json:"priority"`
}

// Expiration is what a condition does when its signal stops.
type Expiration struct {
	Duration int64 `json:"expirationDuration"`
	Open     bool  `json:"openViolationOnExpiration"`
	Close    bool  `json:"closeViolationsOnExpiration"`
	// IgnoreExpected skips opening for a signal tagged as expected to end. The replay does not read tags.
	IgnoreExpected bool `json:"ignoreOnExpectedTermination"`
}

const defaultTimeLimit = 3 * 24 * 3600

// Load reads a policy file with a "conditions" array, or a file that holds one condition.
func Load(path string) ([]Condition, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	var policy struct {
		Conditions *[]Condition `json:"conditions"`
	}
	if err := json.Unmarshal(data, &policy); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	conditions := []Condition{}
	if policy.Conditions != nil {
		conditions = *policy.Conditions
	} else {
		var one Condition
		if err := json.Unmarshal(data, &one); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if one.NRQL.Query == "" {
			return nil, fmt.Errorf("%s: expected a policy with a \"conditions\" array, or one NRQL condition", path)
		}
		conditions = append(conditions, one)
	}
	for i := range conditions {
		conditions[i].setDefaults()
	}
	return conditions, nil
}

func (c *Condition) setDefaults() {
	if c.Type == "" {
		c.Type = "STATIC"
	}
	if c.Signal.Window == 0 {
		c.Signal.Window = 60
	}
	if c.Signal.Method == "" {
		c.Signal.Method = "EVENT_FLOW"
	}
	if c.TimeLimit == 0 {
		c.TimeLimit = defaultTimeLimit
	}
}

func (c Condition) enabled() bool { return c.Enabled == nil || *c.Enabled }

func (c Condition) step() int64 {
	if c.Signal.SlideBy > 0 {
		return c.Signal.SlideBy
	}
	return c.Signal.Window
}

// windowsPerQuery is how many windows one query can return in full. A sliding query also returns
// the slides of its last window.
func (c Condition) windowsPerQuery() int64 {
	return maxBuckets - c.Signal.Window/c.step()
}

// Unsupported says why a condition cannot be replayed against an account's data, or returns "".
func (c Condition) Unsupported(account int) string {
	switch {
	case c.NRQL.AccountID != 0 && c.NRQL.AccountID != account:
		return fmt.Sprintf("it reads account %d, and nrq is set to another", c.NRQL.AccountID)
	case c.Signal.EvaluationDelay != 0:
		return "evaluationDelay is not supported"
	case c.Expiration.Open && c.Expiration.IgnoreExpected:
		return "ignoreOnExpectedTermination is not supported"
	}
	if c.Type != "STATIC" {
		return c.Type + " conditions compare against a model New Relic does not expose"
	}
	if c.windowsPerQuery() < 1 {
		return "its windows slide too finely to read"
	}
	for _, t := range c.Terms {
		if _, ok := operators[t.Operator]; !ok {
			return "unknown operator " + t.Operator
		}
	}
	if _, err := windowQuery(c, time.Unix(0, 0), time.Unix(1, 0)); err != nil {
		return err.Error()
	}
	return ""
}
