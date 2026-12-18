// Package outfile checks output files before work starts.
package outfile

import "os"

// CheckWritable fails when a file cannot be written, and leaves the file as it was.
func CheckWritable(path string) error {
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
