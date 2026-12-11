// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

// Package buildinfo holds the version string, set at release with -ldflags.
package buildinfo

// Version is "dev" for source builds; release builds set it with
// -ldflags "-X github.com/uddeshya-world/caveat/internal/buildinfo.Version=0.1.0".
var Version = "dev"

// Tool is the tool identifier written into reports.
func Tool() string { return "caveat/" + Version }
