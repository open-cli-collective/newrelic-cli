// Package secretout decides where a secret goes. By default it goes nowhere
// and output shows <redacted>; the caller names at most one destination:
// --reveal prints it, --to-file writes a file created for the owner alone,
// and --to-command hands it to a command on stdin. A terminal check cannot
// tell an agent transcript or a CI log from a person, so printing is never
// the default.
//
// This package is to be replaced by the shared secretout package in
// cli-common once that is published; an owner-only Windows ACL for --to-file
// belongs there, not here.
package secretout

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
)

// The ways a destination can be wrong. Each is the caller's to fix.
var (
	// ErrTwoSinks: more than one destination was named.
	ErrTwoSinks = errors.New("more than one destination for the secret; pass one of --reveal, --to-file or --to-command")
	// ErrOverwriteWithoutFile: overwrite was asked for with no file.
	ErrOverwriteWithoutFile = errors.New("--overwrite goes with --to-file")
	// ErrExists: the file exists and overwrite was not asked for.
	ErrExists = errors.New("file exists; pass --overwrite to replace it")
	// ErrEmpty: a destination flag was passed an empty value.
	ErrEmpty = errors.New("needs a non-empty value")
)

// Redacted is what output shows in place of a secret.
const Redacted = "<redacted>"

// Sink is the destination of a secret. The zero Sink names none.
type Sink struct {
	// Reveal prints the secret in the command's own output.
	Reveal bool
	// File is a path to create with mode 0600.
	File string
	// Overwrite lets File replace an existing file.
	Overwrite bool
	// Command is a shell command that receives the secret on stdin.
	Command string
}

// AddFlags registers the flags that name where a secret goes. --to-file and
// --to-command refuse an empty value, so an unset variable in a script
// fails instead of silently naming no destination.
func AddFlags(cmd *cobra.Command, s *Sink) {
	cmd.Flags().BoolVar(&s.Reveal, "reveal", false, "Print the key's value instead of "+Redacted)
	cmd.Flags().Var(&nonEmpty{&s.File}, "to-file", "Write the key's value to this new file, created with mode 0600 (on Windows it takes its directory's permissions)")
	cmd.Flags().BoolVar(&s.Overwrite, "overwrite", false, "Let --to-file replace an existing file")
	cmd.Flags().Var(&nonEmpty{&s.Command}, "to-command", "Run this shell command with the key's value on its stdin")
}

// nonEmpty is a string flag that refuses "".
type nonEmpty struct{ p *string }

func (n *nonEmpty) String() string {
	if n.p == nil {
		return ""
	}
	return *n.p
}

func (n *nonEmpty) Set(v string) error {
	if v == "" {
		return ErrEmpty
	}
	*n.p = v
	return nil
}

func (n *nonEmpty) Type() string { return "string" }

// Delivers reports whether the secret goes to a file or a command.
func (s Sink) Delivers() bool { return s.File != "" || s.Command != "" }

// Show is what output prints for secret: the value with --reveal, otherwise
// Redacted.
func (s Sink) Show(secret string) string {
	if s.Reveal {
		return secret
	}
	return Redacted
}

// Check validates the sink before anything is read or created, so a mistake
// costs no API call and leaves no credential behind: at most one
// destination, and a file destination that can be written as Write will
// write it (the directory exists and is writable, the target is not a
// directory, and without --overwrite the file does not exist and the
// filesystem takes the hard link Write moves it into place with).
func (s Sink) Check() error {
	named := 0
	for _, on := range []bool{s.Reveal, s.File != "", s.Command != ""} {
		if on {
			named++
		}
	}
	switch {
	case named > 1:
		return ErrTwoSinks
	case s.Overwrite && s.File == "":
		return ErrOverwriteWithoutFile
	case s.File == "":
		return nil
	}
	if info, err := os.Lstat(s.File); err == nil {
		if info.IsDir() {
			return fmt.Errorf("%s is a directory", s.File)
		}
		if !s.Overwrite {
			return fmt.Errorf("%s: %w", s.File, ErrExists)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return probeDir(filepath.Dir(s.File), !s.Overwrite)
}

// probeDir creates and removes a file in dir, and a hard link to it when
// link is set, so a destination that Write cannot use fails up front.
func probeDir(dir string, link bool) error {
	f, err := os.CreateTemp(dir, ".secretout-probe-*")
	if err != nil {
		return fmt.Errorf("cannot write a file in %s: %w", dir, err)
	}
	name := f.Name()
	_ = f.Close()
	defer func() { _ = os.Remove(name) }()
	if link {
		if err := os.Link(name, name+".link"); err != nil {
			return fmt.Errorf("cannot create a file in %s without replacing one (the filesystem refused a hard link): %w", dir, err)
		}
		_ = os.Remove(name + ".link")
	}
	return nil
}

// Write delivers secret, exactly as given with no added newline, to a file or
// command sink. The command's own stdout and stderr go to stdout and stderr;
// the secret is only ever on the command's stdin.
func (s Sink) Write(secret []byte, stdout, stderr io.Writer) error {
	if err := s.Check(); err != nil {
		return err
	}
	if !s.Delivers() {
		return errors.New("no file or command to deliver the secret to")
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
	cmd := shellCommand(command)
	cmd.Stdin = bytes.NewReader(secret)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		var exit interface{ ExitCode() int }
		if errors.As(err, &exit) {
			return fmt.Errorf("the --to-command command exited with status %d", exit.ExitCode())
		}
		return fmt.Errorf("the --to-command command could not run: %w", err)
	}
	return nil
}
