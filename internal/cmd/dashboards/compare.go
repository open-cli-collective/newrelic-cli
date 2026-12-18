package dashboards

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"time"

	statusfeed "github.com/piekstra/status-feed"
	"github.com/spf13/cobra"

	"github.com/open-cli-collective/newrelic-cli/api"
	"github.com/open-cli-collective/newrelic-cli/internal/cmd/root"
	"github.com/open-cli-collective/newrelic-cli/internal/dashcompare"
	"github.com/open-cli-collective/newrelic-cli/internal/exitcode"
	"github.com/open-cli-collective/newrelic-cli/internal/outfile"
	"github.com/open-cli-collective/newrelic-cli/internal/runfeed"
	"github.com/open-cli-collective/newrelic-cli/internal/version"
)

type compareOptions struct {
	*root.Options
	since, until, svg, hide string
}

func newCompareCmd(opts *root.Options) *cobra.Command {
	return newCompareCmdFor(&compareOptions{Options: opts})
}

func newCompareCmdFor(o *compareOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "compare <old.json> <new.json>",
		Short: "Run two versions of a dashboard's queries and show which charts change",
		Long: `Run the queries of two versions of a dashboard over the same period and show which
charts would look different. Nothing in New Relic changes.

Each file holds a dashboard using NerdGraph's field names (pages, widgets,
rawConfiguration.nrqlQueries, variables). Use an empty file (or /dev/null) for a
side that does not exist. Charts are matched by widget id, then by page and
title, then by title, then by an identical query, then by a similar
query on the same page. Only charts whose query
changed are run, each version once.

A chart with its own SINCE keeps it, ending at --until. Dashboard filters
({{name}}) take their default value. Values within 1% count as the same,
because New Relic estimates percentiles and unique counts. Only each chart's
first query is compared.

The image names each row by its FACET values, such as a host or a customer.
--hide replaces the values of every FACET whose name matches it with that name
and a letter, such as "fi A".`,
		Example: `  nrq dashboards compare old.json new.json
  nrq dashboards compare old.json new.json --svg card.svg --hide '(?i)^(fi|tenant|user)$'
  git show main:dashboard.json > old.json && nrq dashboards compare old.json dashboard.json`,
		Args: cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, args []string) error { return runCompare(o, args[0], args[1]) },
	}
	cmd.Flags().StringVar(&o.since, "since", "7 days ago", "Start of the period to read")
	cmd.Flags().StringVar(&o.until, "until", "now", "End of the period to read")
	cmd.Flags().StringVar(&o.svg, "svg", "", "Also draw the result as an SVG image in this file")
	cmd.Flags().StringVar(&o.hide, "hide", "", "Replace the values of FACETs whose name matches this regular expression in the image")
	return cmd
}

func runCompare(o *compareOptions, oldPath, newPath string) error {
	before, err := dashcompare.Load(oldPath)
	if err != nil {
		return err
	}
	after, err := dashcompare.Load(newPath)
	if err != nil {
		return err
	}
	since, err := api.ParseFlexibleTime(o.since)
	if err != nil {
		return fmt.Errorf("invalid --since value: %w", err)
	}
	until, err := api.ParseFlexibleTime(o.until)
	if err != nil {
		return fmt.Errorf("invalid --until value: %w", err)
	}
	if !since.Before(until) {
		return fmt.Errorf("--since must be before --until")
	}
	var hide *regexp.Regexp
	if o.hide != "" {
		if hide, err = regexp.Compile(o.hide); err != nil {
			return fmt.Errorf("invalid --hide value: %w", err)
		}
	}
	if err := outfile.CheckWritable(o.svg); err != nil {
		return fmt.Errorf("cannot write --svg: %w", err)
	}
	client, err := o.APIClient()
	if err != nil {
		return err
	}
	return o.compare(client, before, after, since.UTC(), until.UTC(), hide)
}

func (o *compareOptions) compare(client *api.Client, before, after dashcompare.Dashboard, since, until time.Time, hide *regexp.Regexp) error {
	account, err := client.GetAccountIDInt()
	if err != nil {
		return err
	}
	run, err := statusfeed.Start(statusfeed.Options{App: "nrq", Version: version.Version, Title: "compare dashboard queries"})
	if err != nil {
		return err
	}
	defer runfeed.EndOnSignal(run)()
	report, err := dashcompare.Compare(client, before, after, dashcompare.Options{Account: account, Since: since, Until: until, Step: func(n, of int) {
		_ = run.Status(statusfeed.Record{State: statusfeed.Working, Progress: statusfeed.Percent(n-1, of), Msg: fmt.Sprintf("Comparing chart %d of %d", n, of)})
	}})
	if err == nil {
		err = o.show(report, hide)
	}
	end := statusfeed.End{State: statusfeed.Done, Msg: fmt.Sprintf("Compared %d changed charts", len(report.Changes))}
	if err != nil {
		end = statusfeed.End{Exit: exitcode.FromError(err), State: statusfeed.Error, Msg: "The comparison failed"}
	}
	return errors.Join(err, run.End(end))
}

func (o *compareOptions) show(r dashcompare.Report, hide *regexp.Regexp) error {
	v := o.View()
	if o.Output != "plain" {
		v.Println(dashcompare.Headline(r))
	}
	rows := make([][]string, 0, len(r.Changes)+len(r.Added)+len(r.Removed))
	for _, c := range r.Changes {
		text := c.Text
		if c.Kind == dashcompare.Same {
			text = "Same result"
		}
		rows = append(rows, []string{c.Page, c.Title, text})
	}
	for _, t := range r.Added {
		rows = append(rows, []string{"", t, "Added"})
	}
	for _, t := range r.Removed {
		rows = append(rows, []string{"", t, "Removed"})
	}
	if len(rows) > 0 {
		if err := v.Render([]string{"PAGE", "CHART", "RESULT"}, rows); err != nil {
			return err
		}
	}
	if o.svg == "" {
		return nil
	}
	return os.WriteFile(o.svg, []byte(dashcompare.Card(r, dashcompare.CardOptions{Hide: hide})), 0o600)
}
