// Package secretout delivers a secret to a destination the caller names: a
// file created for the owner alone, or the stdin of a command. A secret never
// goes to nrq's own stdout or stderr. A terminal check cannot tell an agent
// transcript or a CI log from a pipe into a secret store, so the destination
// has to be explicit.
package secretout

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/spf13/cobra"
)

// The ways a destination can be wrong. Each is the caller's to fix.
var (
	// ErrTwoSinks: both a file and a command were named.
	ErrTwoSinks = errors.New("two destinations for the secret; pass one of --to-file or --to-command")
	// ErrOverwriteWithoutFile: overwrite was asked for with no file.
	ErrOverwriteWithoutFile = errors.New("--overwrite goes with --to-file")
	// ErrExists: the file exists and overwrite was not asked for.
	ErrExists = errors.New("file exists; pass --overwrite to replace it")
)

// Sink is the destination of a secret. The zero Sink names none.
type Sink struct {
	// File is a path to create with mode 0600.
	File string
	// Overwrite lets File replace an existing file.
	Overwrite bool
	// Command is a shell command that receives the secret on stdin.
	Command string
}

// AddFlags registers the flags that name where a secret goes.
func AddFlags(cmd *cobra.Command, s *Sink) {
	cmd.Flags().StringVar(&s.File, "to-file", "", "Write the key's value to this path, created with mode 0600")
	cmd.Flags().BoolVar(&s.Overwrite, "overwrite", false, "Let --to-file replace an existing file")
	cmd.Flags().StringVar(&s.Command, "to-command", "", "Run this shell command with the key's value on its stdin")
}

// Named reports whether the caller named a destination.
func (s Sink) Named() bool { return s.File != "" || s.Command != "" }

// Check validates the sink before anything is read or created, so a mistake
// costs no API call: at most one destination, and a file that may be
// written.
func (s Sink) Check() error {
	switch {
	case s.File != "" && s.Command != "":
		return ErrTwoSinks
	case s.Overwrite && s.File == "":
		return ErrOverwriteWithoutFile
	}
	if s.File != "" && !s.Overwrite {
		if _, err := os.Lstat(s.File); err == nil {
			return fmt.Errorf("%s: %w", s.File, ErrExists)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Write delivers secret to the sink. The command's own stdout and stderr go
// to stdout and stderr; the secret is only ever on the command's stdin.
func (s Sink) Write(secret []byte, stdout, stderr io.Writer) error {
	if err := s.Check(); err != nil {
		return err
	}
	if s.File != "" {
		return writeFile(s.File, secret, s.Overwrite)
	}
	return runCommand(s.Command, secret, stdout, stderr)
}

// Describe names the destination for a confirmation line, never the secret.
func (s Sink) Describe() string {
	if s.File != "" {
		return "wrote the key's value to " + s.File
	}
	return "sent the key's value to the --to-command command"
}

// writeFile writes secret to a temporary file in path's directory with mode
// 0600 and moves it into place, so a reader never sees a partial secret and a
// failure leaves no file behind. Without overwrite the move is a hard link,
// which fails when path exists, so a file created after Check is not replaced.
func writeFile(path string, secret []byte, overwrite bool) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(secret); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if overwrite {
		return os.Rename(tmp.Name(), path)
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s: %w", path, ErrExists)
		}
		return err
	}
	return nil
}

func runCommand(command string, secret []byte, stdout, stderr io.Writer) error {
	shell, flag := "sh", "-c"
	if runtime.GOOS == "windows" {
		shell, flag = "cmd", "/C"
	}
	cmd := exec.Command(shell, flag, command) //nolint:gosec // running the caller's own command is the purpose of --to-command
	cmd.Stdin = bytes.NewReader(secret)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return fmt.Errorf("the --to-command command exited with status %d", exit.ExitCode())
		}
		return fmt.Errorf("the --to-command command could not run: %w", err)
	}
	return nil
}
