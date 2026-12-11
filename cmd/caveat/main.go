// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

// Command caveat re-checks the excuses behind security exceptions.
package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/uddeshya-world/caveat/internal/cli"
)

func main() {
	if err := cli.Execute(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		var ee *cli.ExitError
		if errors.As(err, &ee) {
			if ee.Err != nil {
				fmt.Fprintf(os.Stderr, "caveat: %v\n", ee.Err)
			}
			os.Exit(ee.Code)
		}
		fmt.Fprintf(os.Stderr, "caveat: %v\n", err)
		os.Exit(3)
	}
}
