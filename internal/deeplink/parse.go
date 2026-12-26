package deeplink

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"

	"github.com/open-cli-collective/newrelic-cli/internal/nrql"
)

// LinkQuery is the NRQL query a New Relic link opens. AccountID is 0 when the link names none.
type LinkQuery struct {
	NRQL      string
	AccountID int
}

// ParseNRQLLink reads the query out of a New Relic link: one that BuildNRQLDeepLink made, or one
// from an alert notification. It only decodes the link and never opens it.
func ParseNRQLLink(link string) (LinkQuery, error) {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil {
		return LinkQuery{}, fmt.Errorf("not a valid link: %w", err)
	}
	if host := u.Hostname(); host != "newrelic.com" && !strings.HasSuffix(host, ".newrelic.com") {
		return LinkQuery{}, fmt.Errorf("not a New Relic link: its host is %q", host)
	}
	params, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return LinkQuery{}, fmt.Errorf("cannot read the link's parameters: %w", err)
	}

	var found []LinkQuery
	for _, name := range []string{"pane", "overlay"} {
		for _, encoded := range params[name] {
			state, err := decodeState(encoded)
			if err != nil {
				return LinkQuery{}, fmt.Errorf("cannot decode the link's %s; it may be cut short: %w", name, err)
			}
			if err := collect(state, &found); err != nil {
				return LinkQuery{}, err
			}
		}
	}
	switch len(found) {
	case 0:
		return LinkQuery{}, fmt.Errorf("the link holds no NRQL query; a shortened link (onenr.io) or an issue link does not carry one")
	case 1:
		query := found[0]
		// A query with no account of its own runs in the one the page is opened for.
		if page := params.Get("platform[accountId]"); query.AccountID == 0 && params.Has("platform[accountId]") {
			id, err := strconv.ParseInt(page, 10, 32)
			if err != nil || id < 1 {
				return LinkQuery{}, fmt.Errorf("the link names an account that is not an account ID: %q", page)
			}
			query.AccountID = int(id)
		}
		return query, nil
	default:
		return LinkQuery{}, fmt.Errorf("the link holds %d NRQL queries; expected one", len(found))
	}
}

// decodeState reads a base64 JSON parameter, in either alphabet, with or without padding.
func decodeState(encoded string) (any, error) {
	plain := strings.NewReplacer(" ", "+", "-", "+", "_", "/").Replace(strings.TrimRight(encoded, "="))
	raw, err := base64.RawStdEncoding.DecodeString(plain)
	if err != nil {
		return nil, err
	}
	var state any
	err = json.Unmarshal(raw, &state)
	return state, err
}

// collect adds every NRQL query in state to found, with the account named beside it.
func collect(state any, found *[]LinkQuery) error {
	switch v := state.(type) {
	case []any:
		for _, item := range v {
			if err := collect(item, found); err != nil {
				return err
			}
		}
	case map[string]any:
		for key, value := range v {
			text, isText := value.(string)
			switch {
			case !isText:
				if err := collect(value, found); err != nil {
					return err
				}
			case (key == "nrql" || key == "query" || key == "initialNrqlValue") && isNRQL(text):
				account, err := accountOf(v)
				if err != nil {
					return err
				}
				*found = append(*found, LinkQuery{NRQL: text, AccountID: account})
			}
		}
	}
	return nil
}

func isNRQL(text string) bool {
	words := nrql.Words(text)
	return len(words) > 0 && (words[0].Text == "SELECT" || words[0].Text == "FROM" || words[0].Text == "WITH")
}

// accountOf returns the one account a query is for, or 0 when the link names none. Anything else
// is an error, since the query would otherwise run against the wrong data.
func accountOf(query map[string]any) (int, error) {
	var named []any
	for _, key := range []string{"accountId", "initialAccountId"} {
		if id, ok := query[key]; ok {
			named = append(named, id)
		}
	}
	if value, ok := query["accountIds"]; ok {
		ids, isList := value.([]any)
		if !isList || len(ids) == 0 {
			ids = []any{value}
		}
		named = append(named, ids...)
	}

	account := 0
	for _, value := range named {
		id, ok := value.(float64)
		if !ok || id < 1 || id > math.MaxInt32 || id != math.Trunc(id) {
			return 0, fmt.Errorf("the link names an account that is not an account ID: %v", value)
		}
		if account != 0 && account != int(id) {
			return 0, fmt.Errorf("the link's query covers several accounts (%d and %d); nrq runs a query in one", account, int(id))
		}
		account = int(id)
	}
	return account, nil
}
