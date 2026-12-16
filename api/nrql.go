package api

import "time"

// maxNRQLSeconds is the longest NerdGraph lets one NRQL query run.
const maxNRQLSeconds = 70

// QueryNRQL executes an NRQL query with NerdGraph's default time limit.
func (c *Client) QueryNRQL(nrql string) (*NRQLResult, error) {
	return c.queryNRQL(nrql, nil)
}

// QueryLongNRQL executes an NRQL query with the longest time limit NerdGraph allows.
func (c *Client) QueryLongNRQL(nrql string) (*NRQLResult, error) {
	return c.forLongQuery().queryNRQL(nrql, maxNRQLSeconds)
}

// forLongQuery returns a copy of the client that waits longer than NerdGraph does.
func (c *Client) forLongQuery() *Client {
	long, http := *c, *c.HTTPClient
	http.Timeout = max(http.Timeout, (maxNRQLSeconds+10)*time.Second)
	long.HTTPClient = &http
	return &long
}

func (c *Client) queryNRQL(nrql string, timeout any) (*NRQLResult, error) {
	if err := c.RequireAccountID(); err != nil {
		return nil, err
	}

	query := `
	query($accountId: Int!, $nrql: Nrql!, $timeout: Seconds) {
		actor {
			account(id: $accountId) {
				nrql(query: $nrql, timeout: $timeout) {
					results
				}
			}
		}
	}`

	accountID, err := c.GetAccountIDInt()
	if err != nil {
		return nil, err
	}
	variables := map[string]interface{}{
		"accountId": accountID,
		"nrql":      nrql,
		"timeout":   timeout,
	}

	result, err := c.NerdGraphQuery(query, variables)
	if err != nil {
		return nil, err
	}

	actor, ok := safeMap(result["actor"])
	if !ok {
		return nil, &ResponseError{Message: "unexpected response format: missing actor"}
	}
	account, ok := safeMap(actor["account"])
	if !ok {
		return nil, &ResponseError{Message: "unexpected response format: missing account"}
	}
	nrqlResult, ok := safeMap(account["nrql"])
	if !ok {
		return nil, &ResponseError{Message: "unexpected response format: missing nrql"}
	}
	results, ok := safeSlice(nrqlResult["results"])
	if !ok {
		return nil, &ResponseError{Message: "unexpected response format: missing results"}
	}

	nrqlResults := &NRQLResult{
		Results: make([]map[string]interface{}, len(results)),
	}
	for i, r := range results {
		if m, ok := safeMap(r); ok {
			nrqlResults.Results[i] = m
		}
	}

	return nrqlResults, nil
}
