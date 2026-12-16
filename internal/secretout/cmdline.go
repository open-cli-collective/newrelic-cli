package secretout

// windowsCmdLine is the cmd.exe command line that runs command unchanged: /S
// strips only the outer quotes this adds, so quotes inside command reach
// cmd.exe as written.
func windowsCmdLine(command string) string {
	return `cmd.exe /S /C "` + command + `"`
}
