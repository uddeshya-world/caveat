// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/uddeshya-world/caveat/internal/bench"
)

func newBench(stdout io.Writer) *cobra.Command {
	var strict bool
	cmd := &cobra.Command{
		Use:   "bench CORPUS.yaml",
		Short: "Run a seeded break/benign scenario corpus; exit 1 on any false HOLDS",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := bench.Load(args[0])
			if err != nil {
				return usageErr(err)
			}
			tmp, err := os.MkdirTemp("", "caveat-bench-")
			if err != nil {
				return usageErr(err)
			}
			defer os.RemoveAll(tmp)
			res, err := bench.Run(c, tmp)
			if err != nil {
				return usageErr(err)
			}
			fmt.Fprintf(stdout, "%s\n\n%s", c.Name, res.Format())
			if res.FalseHolds > 0 {
				return &ExitError{Code: 1, Err: fmt.Errorf("%d break scenario(s) judged HOLDS", res.FalseHolds)}
			}
			if strict && res.Exact != len(res.Outcomes) {
				return &ExitError{Code: 1, Err: fmt.Errorf("%d scenario(s) with a status mismatch", len(res.Outcomes)-res.Exact)}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&strict, "strict", false, "also fail on any status mismatch or false reopen")
	return cmd
}

const starter = `# Caveat register. Every security exception lists the premises its excuse
# rests on. Run: caveat lint && caveat check
# Premise kinds: caveat kinds   Schema: caveat schema
apiVersion: caveat/v1alpha1
metadata:
  name: my-risk-register
  owner: security@example.com
defaults:
  grace: 72h
  severity_if_broken: high

sources:
  # terraform show -json tfplan > evidence/terraform.plan.json
  - id: tf
    type: terraform
    path: evidence/terraform.plan.json
    max_age: 7d
  # curl -o evidence/kev.json https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  - id: kev
    type: kev
    path: evidence/kev.json
    max_age: 7d

exceptions:
  - id: RA-001
    title: SSH open on bastion
    type: waiver
    finding: {type: rule, id: open-ssh-port, asset: bastion, tool: prowler}
    owner: platform@example.com
    approved_by: ciso@example.com
    approved_at: 2026-12-01
    expires_at: 2027-03-31
    severity_if_broken: high
    justification: SSH on the bastion is only reachable from the corporate VPN (10.8.0.0/16).
    premises:
      - id: P-BASTION-VPN-ONLY
        kind: tf.sg_no_public_ingress
        source: tf
        params:
          security_group: aws_security_group.bastion
          ports: [22]
          allowed_cidrs: [10.8.0.0/16]
`

func newInit(stdout io.Writer) *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "init [DIR]",
		Short: "Write a starter caveat.yaml",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := "."
			if len(args) == 1 {
				dir = args[0]
			}
			p := filepath.Join(dir, "caveat.yaml")
			if _, err := os.Stat(p); err == nil && !force {
				return usageErr(fmt.Errorf("%s exists (use --force to overwrite)", p))
			}
			if err := os.MkdirAll(filepath.Join(dir, "evidence"), 0o755); err != nil {
				return usageErr(err)
			}
			if err := os.WriteFile(p, []byte(starter), 0o644); err != nil {
				return usageErr(err)
			}
			fmt.Fprintf(stdout, "wrote %s\nnext: put evidence files in %s, then run caveat lint and caveat check\n", filepath.ToSlash(p), filepath.ToSlash(filepath.Join(dir, "evidence")))
			return nil
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "overwrite an existing caveat.yaml")
	return cmd
}
