//go:build !windows
// +build !windows

package wslcli

import (
	"bytes"
	"errors"
	"os/exec"
)

// ErrNoConsoleUser exists on every platform so callers can reference it. On
// non-Windows platforms wsl.exe is never impersonated.
var ErrNoConsoleUser = errors.New("no interactive user is logged in to the active console session")

// runWSL runs wsl.exe in the current security context.
func runWSL(args ...string) ([]byte, error) {
	cmd := exec.Command("wsl.exe", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return stdout, &CommandError{ExitCode: exitErr.ExitCode(), Stderr: stderr.String()}
		}
		return nil, err
	}
	return stdout, nil
}
