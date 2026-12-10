//go:build !windows

package secretout

import "os/exec"

// shellCommand runs command through sh -c.
func shellCommand(command string) *exec.Cmd {
	return exec.Command("sh", "-c", command) //nolint:gosec // running the caller's own command is the purpose of --to-command
}
