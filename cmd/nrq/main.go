package main

import (
	"os"

	"github.com/open-cli-collective/newrelic-cli/internal/exitcode"
)

func main() {
	rootCmd, _ := buildRootCommand()

	if err := rootCmd.Execute(); err != nil {
		// Migration emits its stderr signal synchronously during the
		// migration itself (keychain/migrate.go, after the Phase 4 success
		// boundary), so a non-zero exit needs no extra flushing.

		os.Exit(exitcode.FromError(err))
	}
}
