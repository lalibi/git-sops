// Package tty reads secrets from the controlling terminal. Git filters receive file
// content on stdin, so prompts must talk to the console device directly.
package tty

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/term"
)

// ErrNoTerminal is returned when no interactive terminal is attached.
var ErrNoTerminal = errors.New("no interactive terminal is available")

// Attached reports whether a person is likely watching: stderr is a terminal.
// IDEs and GUI Git clients run Git with redirected stderr, and a prompt there
// would block forever on a hidden console.
func Attached() bool {
	return term.IsTerminal(int(os.Stderr.Fd()))
}

// ReadPassword prints prompt to the terminal and reads a line without echo.
func ReadPassword(prompt string) ([]byte, error) {
	if !Attached() {
		return nil, ErrNoTerminal
	}
	in, out, err := open()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoTerminal, err)
	}
	defer in.Close()
	if out != in {
		defer out.Close()
	}
	fmt.Fprint(out, prompt)
	pass, err := term.ReadPassword(int(in.Fd()))
	fmt.Fprintln(out)
	return pass, err
}
