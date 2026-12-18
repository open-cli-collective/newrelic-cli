// Package dashcompare runs the queries of two versions of a New Relic dashboard over the same
// period and finds the charts whose results differ.
package dashcompare

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// Dashboard is the part of a dashboard definition that decides what its charts show, using
// NerdGraph's field names.
type Dashboard struct {
	Name      string     `json:"name"`
	Pages     []Page     `json:"pages"`
	Variables []Variable `json:"variables"`
}

// Page is one page of a dashboard.
type Page struct {
	Name    string   `json:"name"`
	Widgets []Widget `json:"widgets"`
}

// Widget is one chart, table or text block.
type Widget struct {
	ID            string `json:"id"`
	Title         string `json:"title"`
	Visualization struct {
		ID string `json:"id"`
	} `json:"visualization"`
	RawConfiguration struct {
		NRQLQueries []Query `json:"nrqlQueries"`
	} `json:"rawConfiguration"`
}

// Query is one NRQL query of a widget.
type Query struct {
	AccountID int    `json:"accountId"`
	Query     string `json:"query"`
}

// Variable is a dashboard filter that queries name as {{name}}.
type Variable struct {
	Name          string `json:"name"`
	DefaultValues []struct {
		Value struct {
			String string `json:"string"`
		} `json:"value"`
	} `json:"defaultValues"`
	ReplacementStrategy string `json:"replacementStrategy"`
}

// Load reads a dashboard file. An empty file is a dashboard with no charts, for a side that does
// not exist.
func Load(path string) (Dashboard, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Dashboard{}, err
	}
	var d Dashboard
	if strings.TrimSpace(string(data)) == "" {
		return d, nil
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return d, fmt.Errorf("%s: %w", path, err)
	}
	if d.Pages == nil {
		return d, fmt.Errorf("%s: expected a dashboard with a \"pages\" array", path)
	}
	return d, nil
}

// chart is a widget with the page it is on.
type chart struct {
	Page string
	Widget
}

func (d Dashboard) charts() []chart {
	var out []chart
	for _, p := range d.Pages {
		for _, w := range p.Widgets {
			out = append(out, chart{p.Name, w})
		}
	}
	return out
}

func (c chart) query() string {
	if len(c.RawConfiguration.NRQLQueries) == 0 {
		return ""
	}
	return c.RawConfiguration.NRQLQueries[0].Query
}

func (c chart) name() string {
	if c.Title != "" {
		return c.Title
	}
	if c.query() == "" {
		return "text"
	}
	return "untitled"
}

var variableRef = regexp.MustCompile(`\{\{\s*(\w+)\s*\}\}`)

// fill replaces each {{variable}} with its default value. A filter whose default is every value
// matches everything.
func (d Dashboard) fill(q string) string {
	values := map[string]Variable{}
	for _, v := range d.Variables {
		values[v.Name] = v
	}
	all := func(v Variable) bool {
		return len(v.DefaultValues) == 0 || (len(v.DefaultValues) == 1 && v.DefaultValues[0].Value.String == "*")
	}
	q = regexp.MustCompile(`(?i)\bIN\s*\(\s*\{\{\s*(\w+)\s*\}\}\s*\)`).ReplaceAllStringFunc(q, func(m string) string {
		if v := values[variableRef.FindStringSubmatch(m)[1]]; all(v) {
			return "LIKE '%'"
		}
		return m
	})
	return variableRef.ReplaceAllStringFunc(q, func(m string) string {
		v := values[variableRef.FindStringSubmatch(m)[1]]
		quote := v.ReplacementStrategy != "IDENTIFIER" && v.ReplacementStrategy != "NUMBER"
		if all(v) {
			if quote {
				return "'%'"
			}
			return "%"
		}
		parts := make([]string, 0, len(v.DefaultValues))
		for _, dv := range v.DefaultValues {
			s := dv.Value.String
			if quote {
				s = "'" + strings.ReplaceAll(s, "'", `\'`) + "'"
			}
			parts = append(parts, s)
		}
		return strings.Join(parts, ",")
	})
}
