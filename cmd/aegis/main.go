// Command aegis is a local, offline password manager for the terminal.
package main

import (
	"fmt"
	"io"
	"os"
)

func main() {
	if err := run(os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "aegis:", err)
		os.Exit(1)
	}
}

func run(out io.Writer) error {
	_, err := fmt.Fprintln(out, "Aegis is experimental and has not been audited. It cannot store passwords yet.")
	return err
}
