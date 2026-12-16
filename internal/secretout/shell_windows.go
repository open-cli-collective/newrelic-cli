//go:build windows

package secretout

import (
	"os/exec"
	"syscall"
)

// shellCommand runs command through cmd.exe. Go's argument escaping follows
// CommandLineToArgvW, which cmd.exe does not, so quotes inside command would
// arrive as \"; the os/exec documentation names cmd.exe as the case for
// setting the command line directly.
func shellCommand(command string) *exec.Cmd {
	cmd := exec.Command("cmd.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: windowsCmdLine(command)}
	return cmd
}
