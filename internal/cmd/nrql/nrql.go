package nrql

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/open-cli-collective/newrelic-cli/api"
	"github.com/open-cli-collective/newrelic-cli/internal/cmd/root"
	"github.com/open-cli-collective/newrelic-cli/internal/deeplink"
	nrqltext "github.com/open-cli-collective/newrelic-cli/internal/nrql"
)

// emitPassthroughJSON is the passthrough wire contract for `nrq nrql`:
// pretty-printed JSON with 2-space indent and a trailing newline.
// Extracted so the byte shape can be pinned without a stubbed API client.
// The --link path bypasses this — it emits a plain URL via Println.
func emitPassthroughJSON(w io.Writer, result interface{}) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}

type queryOptions struct {
	*root.Options
	client   func() (*api.Client, error)
	since    string
	until    string
	link     bool
	fromLink string
	at       string
	print    bool
}

func (o *queryOptions) addFlags(cmd *cobra.Command) {
	f := cmd.Flags()
	f.StringVar(&o.since, "since", "", "Time range start (e.g., '7 days ago', '2025-01-01')")
	f.StringVar(&o.until, "until", "", "Time range end (e.g., 'now', '2025-01-15')")
	f.BoolVar(&o.link, "link", false, "Output a New Relic deep link URL instead of executing the query")
	f.StringVar(&o.fromLink, "from-link", "", "Run the query inside a New Relic link, such as an alert's View Query link")
	f.StringVar(&o.at, "at", "", "Run the query as of a past time, moving every relative time in it (e.g., '2025-01-15T14:30Z', '40 minutes ago', a Unix or Slack timestamp)")
	f.BoolVar(&o.print, "print", false, "Print the final query instead of executing it")
	cmd.MarkFlagsMutuallyExclusive("at", "since")
	cmd.MarkFlagsMutuallyExclusive("at", "until")
	cmd.MarkFlagsMutuallyExclusive("link", "print")
}

// Register adds the nrql commands to the root command
func Register(rootCmd *cobra.Command, opts *root.Options) {
	register(rootCmd, &queryOptions{Options: opts, client: opts.APIClient})
}

func register(rootCmd *cobra.Command, queryOpts *queryOptions) {

	nrqlCmd := &cobra.Command{
		Use:   "nrql [query]",
		Short: "Execute NRQL queries",
		Long: `Execute NRQL queries against your New Relic account.

You can run a query directly with 'nrql "<query>"' or use 'nrql query "<query>"'.

Time ranges can be specified either in the query itself (SINCE/UNTIL clauses)
or via --since and --until flags which will be appended to your query.

Supported time formats:
  - Relative: "7 days ago", "1 hour ago", "30 minutes ago"
  - Special: "now", "today", "yesterday"
  - Absolute: "2025-01-01", "2025-01-01T00:00:00Z"

--from-link takes the query from a New Relic link instead of an argument. The
link is only decoded, never opened. Quote it: it contains '&'.

A query that says "SINCE 1 hour ago" returns different rows each time it runs.
--at runs it as if it were an earlier time, in every subquery too. A date and
time given to --at must name its time zone.`,
		Example: `  # Direct query (shortcut)
  nrq nrql "SELECT count(*) FROM Transaction SINCE 1 hour ago"

  # Using query subcommand
  nrq nrql query "SELECT count(*) FROM Transaction"

  # Using --since flag (appends to query)
  nrq nrql "SELECT count(*) FROM Transaction" --since "7 days ago"

  # Using both --since and --until
  nrq nrql "SELECT * FROM Log" --since "2025-01-01" --until "2025-01-15"

  # Generate a deep link to open the query in New Relic
  nrq nrql --link "SELECT count(*) FROM Transaction SINCE 1 hour ago"

  # Rerun the query behind an alert's link as of when the alert was sent
  nrq nrql --from-link "https://one.newrelic.com/launcher/..." --at "2025-01-15T14:30Z"

  # Read the query behind a link without running it
  nrq nrql --from-link "https://one.newrelic.com/launcher/..." --print`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := rejectEmptyFlags(cmd); err != nil {
				return err
			}
			if len(args) == 0 && queryOpts.fromLink == "" {
				return fmt.Errorf("query is required\n\nUsage:\n  nrq nrql \"<query>\"\n  nrq nrql query \"<query>\"\n\nDid you mean: nrq nrql query \"<your-query>\"?")
			}
			return runQuery(queryOpts, args)
		},
	}

	queryOpts.addFlags(nrqlCmd)

	// Add query subcommand for compatibility
	nrqlCmd.AddCommand(newQueryCmd(queryOpts))

	rootCmd.AddCommand(nrqlCmd)
}

func newQueryCmd(opts *queryOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "query [nrql]",
		Short: "Execute an NRQL query",
		Long: `Execute an NRQL query against your New Relic account.

Time ranges can be specified either in the query itself (SINCE/UNTIL clauses)
or via --since and --until flags which will be appended to your query.`,
		Example: `  nrq nrql query "SELECT count(*) FROM Transaction SINCE 1 hour ago"
  nrq nrql query "SELECT * FROM Log LIMIT 10"
  nrq nrql query "SELECT count(*) FROM Transaction" --since "7 days ago"
  nrq nrql query --link "SELECT count(*) FROM Transaction SINCE 1 hour ago"`,
		Args: func(cmd *cobra.Command, args []string) error {
			if opts.fromLink != "" {
				return cobra.MaximumNArgs(1)(cmd, args)
			}
			return cobra.ExactArgs(1)(cmd, args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := rejectEmptyFlags(cmd); err != nil {
				return err
			}
			return runQuery(opts, args)
		},
	}

	opts.addFlags(cmd)

	return cmd
}

// rejectEmptyFlags stops a script whose variable is unset, as in --at "$SENT_AT", from quietly
// running a different query from the one it meant.
func rejectEmptyFlags(cmd *cobra.Command) error {
	for _, name := range []string{"at", "from-link"} {
		if f := cmd.Flags().Lookup(name); f.Changed && strings.TrimSpace(f.Value.String()) == "" {
			return fmt.Errorf("--%s is empty", name)
		}
	}
	return nil
}

func runQuery(opts *queryOptions, args []string) error {
	query, linkAccount, err := buildQuery(opts, args)
	if err != nil {
		return err
	}
	if opts.print {
		opts.View().Println(query)
		return nil
	}

	client, err := opts.client()
	if err != nil {
		return err
	}
	if opts.link || linkAccount != 0 {
		accountID, err := client.GetAccountIDInt()
		if err != nil {
			return err
		}
		if linkAccount != 0 && linkAccount != accountID {
			return fmt.Errorf("the link is for account %d, but nrq is set to account %d; to use the link's account, set NEWRELIC_ACCOUNT_ID=%d", linkAccount, accountID, linkAccount)
		}
		if opts.link {
			opts.View().Println(deeplink.BuildNRQLDeepLink(accountID, query))
			return nil
		}
	}

	result, err := client.QueryNRQL(query)
	if err != nil {
		return err
	}
	return emitPassthroughJSON(opts.Stdout, result)
}

// buildQuery returns the query to run, from the argument or the link, with the time flags applied,
// and the account the link names, or 0.
func buildQuery(opts *queryOptions, args []string) (query string, linkAccount int, err error) {
	if opts.fromLink != "" {
		if len(args) > 0 {
			return "", 0, fmt.Errorf("give a query or --from-link, not both")
		}
		found, err := deeplink.ParseNRQLLink(opts.fromLink)
		if err != nil {
			return "", 0, fmt.Errorf("invalid --from-link value: %w", err)
		}
		query, linkAccount = found.NRQL, found.AccountID
	} else {
		query = args[0]
	}

	if opts.at != "" {
		at, err := parseAt(opts.at)
		if err != nil {
			return "", 0, fmt.Errorf("invalid --at value: %w", err)
		}
		if query, err = nrqltext.At(query, at); err != nil {
			return "", 0, fmt.Errorf("cannot apply --at: %w", err)
		}
		return query, linkAccount, nil
	}

	// Each flag is appended only when the query does not have that clause already.
	original := query
	if opts.since != "" && !containsClause(original, "SINCE") {
		since, err := api.ParseFlexibleTime(opts.since)
		if err != nil {
			return "", 0, fmt.Errorf("invalid --since value: %w", err)
		}
		// Use Unix timestamp for precision
		query += fmt.Sprintf(" SINCE %d", since.Unix())
	}
	if opts.until != "" && !containsClause(original, "UNTIL") {
		until, err := api.ParseFlexibleTime(opts.until)
		if err != nil {
			return "", 0, fmt.Errorf("invalid --until value: %w", err)
		}
		query += fmt.Sprintf(" UNTIL %d", until.Unix())
	}
	return query, linkAccount, nil
}

var (
	unixTime  = regexp.MustCompile(`^\d{10}(\.\d+)?$|^\d{13}$`)
	zonedForm = []string{time.RFC3339, "2006-01-02T15:04Z07:00", "2006-01-02 15:04:05Z07:00", "2006-01-02 15:04Z07:00"}
)

// parseAt reads a past moment. Unlike --since, it refuses a date and time with no zone: a time
// copied from a chat message is local, and reading it as UTC would quietly return the wrong rows.
func parseAt(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	var at time.Time
	if unixTime.MatchString(s) {
		n, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return time.Time{}, err
		}
		if !strings.Contains(s, ".") && len(s) == 13 {
			n /= 1000
		}
		at = time.UnixMilli(int64(math.Round(n * 1000)))
	} else if strings.HasSuffix(strings.ToLower(s), " ago") {
		var err error
		if at, err = api.ParseFlexibleTime(s); err != nil {
			return time.Time{}, err
		}
	} else {
		for _, form := range zonedForm {
			if t, err := time.Parse(form, s); err == nil {
				at = t
				break
			}
		}
	}
	if at.IsZero() {
		return time.Time{}, fmt.Errorf("%q is not a time with a zone, such as 2025-01-15T14:30Z or 2025-01-15T09:30-05:00", s)
	}
	if at.After(time.Now()) {
		return time.Time{}, fmt.Errorf("%s is in the future", at.Format(time.RFC3339))
	}
	return at, nil
}

// containsClause checks if the NRQL query already contains a specific clause
func containsClause(nrql, clause string) bool {
	upper := strings.ToUpper(nrql)
	return strings.Contains(upper, " "+clause+" ") || strings.HasSuffix(upper, " "+clause)
}
