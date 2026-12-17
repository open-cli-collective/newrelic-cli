package alerts

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	statusfeed "github.com/piekstra/status-feed"
	"github.com/spf13/cobra"

	"github.com/open-cli-collective/newrelic-cli/api"
	"github.com/open-cli-collective/newrelic-cli/internal/alertreplay"
	"github.com/open-cli-collective/newrelic-cli/internal/cmd/root"
	"github.com/open-cli-collective/newrelic-cli/internal/exitcode"
	"github.com/open-cli-collective/newrelic-cli/internal/version"
)

type compareOptions struct {
	*root.Options
	since, until, svg string
	hideSignalNames   bool
}

func newCompareCmd(opts *root.Options) *cobra.Command {
	return bindCompare(&compareOptions{Options: opts})
}

func bindCompare(o *compareOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "compare <old.json> <new.json>",
		Short: "Replay two versions of NRQL alert conditions over past data",
		Long: `Replay two versions of a policy's NRQL alert conditions over past data and show
when each would have opened. Nothing in New Relic changes.

Each file holds a policy with a "conditions" array, or one condition, using
NerdGraph's field names (nrql.query, signal, terms, expiration). Conditions are
matched by id, then by name, and only those whose behavior differs are replayed.
Use an empty file (or /dev/null) for a side that does not exist.

The replay reads each aggregation window's value and works out when New Relic
would have judged it. It starts and ends where both versions' windows line up. Opening times leave out the delay before events reach New
Relic, which can be minutes for metrics polled from a cloud provider. It does not
cover BASELINE conditions, queries with subqueries, muting, or an event timer
that runs out before its window ends. For sliding windows with a "for at least"
threshold, it counts one window per slide, which New Relic does not document. A
condition with a short window reads less history than --since asks for; the
period used is shown.

The image names each signal by its FACET value, such as a host or a customer. Use
--hide-signal-names when its readers should not see those; each condition's
signals are then numbered from 1.`,
		Example: `  nrq alerts compare old.json new.json
  nrq alerts compare old.json new.json --since "7 days ago" --svg card.svg
  git show main:policy.json > old.json && nrq alerts compare old.json policy.json`,
		Args: cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, args []string) error { return runCompare(o, args[0], args[1]) },
	}
	cmd.Flags().StringVar(&o.since, "since", "30 days ago", "Start of the period to replay")
	cmd.Flags().StringVar(&o.until, "until", "now", "End of the period to replay")
	cmd.Flags().StringVar(&o.svg, "svg", "", "Also draw the result as an SVG image in this file")
	cmd.Flags().BoolVar(&o.hideSignalNames, "hide-signal-names", false, "Number the signals in the image instead of naming them")
	return cmd
}

func runCompare(o *compareOptions, oldPath, newPath string) error {
	before, err := alertreplay.Load(oldPath)
	if err != nil {
		return err
	}
	after, err := alertreplay.Load(newPath)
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
	if err := checkWritable(o.svg); err != nil {
		return fmt.Errorf("cannot write --svg: %w", err)
	}
	client, err := o.APIClient()
	if err != nil {
		return err
	}
	return o.compare(client, before, after, since.UTC(), until.UTC())
}

func (o *compareOptions) compare(client *api.Client, before, after []alertreplay.Condition, since, until time.Time) error {
	account, err := client.GetAccountIDInt()
	if err != nil {
		return err
	}
	run, err := statusfeed.Start(statusfeed.Options{App: "nrq", Version: version.Version, Title: "replay alert conditions"})
	if err != nil {
		return err
	}
	defer endOnSignal(run)()
	changes, err := alertreplay.Compare(client, before, after, alertreplay.Options{Account: account, Since: since, Until: until, Step: func(n, of int) {
		_ = run.Status(statusfeed.Record{State: statusfeed.Working, Progress: statusfeed.Percent(n-1, of), Msg: fmt.Sprintf("Replaying condition %d of %d", n, of)})
	}})
	if err == nil {
		err = o.show(changes)
	} else if len(changes) > 0 {
		err = errors.Join(err, o.table(changes)) // no card: it would look complete
	}
	end := statusfeed.End{State: statusfeed.Done, Msg: fmt.Sprintf("Replayed %d changed conditions", len(changes))}
	if err != nil {
		end = statusfeed.End{Exit: exitcode.FromError(err), State: statusfeed.Error, Msg: "The replay failed"}
	}
	if endErr := run.End(end); err == nil {
		err = endErr
	}
	return err
}

// endOnSignal ends the feed as interrupted when the process is told to stop. The returned function
// stops listening.
func endOnSignal(run *statusfeed.Run) func() {
	signals, done := make(chan os.Signal, 1), make(chan struct{})
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go func() {
		select {
		case s := <-signals:
			os.Exit(endInterrupted(run, s))
		case <-done:
		}
	}()
	return func() {
		signal.Stop(signals)
		close(done)
	}
}

func endInterrupted(run *statusfeed.Run, s os.Signal) int {
	code := 128 + int(syscall.SIGINT)
	if s == syscall.SIGTERM {
		code = 128 + int(syscall.SIGTERM)
	}
	_ = run.End(statusfeed.End{Exit: code, State: statusfeed.Idle, Msg: "Interrupted"})
	return code
}

func (o *compareOptions) show(changes []alertreplay.Change) error {
	v := o.View()
	if len(changes) == 0 {
		v.Println("No condition changed what it does")
		return o.draw(changes)
	}
	if err := o.table(changes); err != nil {
		return err
	}
	return o.draw(changes)
}

func (o *compareOptions) table(changes []alertreplay.Change) error {
	rows := make([][]string, len(changes))
	for i, c := range changes {
		count := func(n int) string {
			if c.Skipped != "" {
				return "-"
			}
			return fmt.Sprint(n)
		}
		firstData := "-"
		if !c.FirstData.IsZero() {
			firstData = c.FirstData.Format(time.RFC3339)
		}
		rows[i] = []string{
			c.Name, count(len(c.Before.Result.Incidents)), count(len(c.After.Result.Incidents)),
			count(len(c.OnlyBefore)), count(len(c.OnlyAfter)), c.Since.Format(time.RFC3339), c.Until.Format(time.RFC3339), firstData, c.Headline(),
		}
	}
	return o.View().Render([]string{"CONDITION", "OLD OPENS", "NEW OPENS", "ONLY OLD", "ONLY NEW", "SINCE", "UNTIL", "FIRST DATA", "RESULT"}, rows)
}

// checkWritable fails when a file cannot be written, and leaves the file as it was.
func checkWritable(path string) error {
	if path == "" {
		return nil
	}
	_, statErr := os.Stat(path)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil || statErr == nil {
		return err
	}
	return os.Remove(path)
}

func (o *compareOptions) draw(changes []alertreplay.Change) error {
	if o.svg == "" {
		return nil
	}
	return os.WriteFile(o.svg, []byte(alertreplay.Card(changes, alertreplay.CardOptions{HideSignalNames: o.hideSignalNames})), 0o600)
}
