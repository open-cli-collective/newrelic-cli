// Package runfeed ends a status feed run when the process is told to stop.
package runfeed

import (
	"os"
	"os/signal"
	"syscall"

	statusfeed "github.com/piekstra/status-feed"
)

// EndOnSignal ends the feed as interrupted when the process is told to stop. The returned function
// stops listening.
func EndOnSignal(run *statusfeed.Run) func() {
	signals, done := make(chan os.Signal, 1), make(chan struct{})
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go func() {
		select {
		case s := <-signals:
			os.Exit(EndInterrupted(run, s))
		case <-done:
		}
	}()
	return func() {
		signal.Stop(signals)
		close(done)
	}
}

// EndInterrupted ends the feed as interrupted by s and returns the exit code for it.
func EndInterrupted(run *statusfeed.Run, s os.Signal) int {
	code := 128 + int(syscall.SIGINT)
	if s == syscall.SIGTERM {
		code = 128 + int(syscall.SIGTERM)
	}
	_ = run.End(statusfeed.End{Exit: code, State: statusfeed.Idle, Msg: "Interrupted"})
	return code
}
