// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

// Package cli is the Cobra front end. Evaluation lives in internal/engine.
//
// Exit codes: 0 every exception stands; 1 a premise is broken or an
// exception expired (or diff found a blocking change); 2 an exception is
// unverified past its grace period; 3 usage, register or I/O error.
package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/uddeshya-world/caveat/internal/buildinfo"
	"github.com/uddeshya-world/caveat/internal/enforce"
	"github.com/uddeshya-world/caveat/internal/engine"
	"github.com/uddeshya-world/caveat/internal/premise"
	"github.com/uddeshya-world/caveat/internal/register"
	"github.com/uddeshya-world/caveat/internal/report"
	"github.com/uddeshya-world/caveat/schema"
)

// ExitError carries a process exit code. Err may be nil when the output
// already explains the result.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("exit %d", e.Code)
	}
	return e.Err.Error()
}

// Execute runs the CLI.
func Execute(args []string, stdout, stderr io.Writer) error {
	root := newRoot(stdout, stderr)
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)
	return root.Execute()
}

type common struct {
	registerPath string
	now          string
	sources      []string
	statePath    string
	color        string
}

func (c *common) bind(cmd *cobra.Command) {
	cmd.Flags().StringVarP(&c.registerPath, "register", "r", "caveat.yaml", "register file")
	cmd.Flags().StringVar(&c.now, "now", "", "evaluation time, RFC 3339 or YYYY-MM-DD (default: current time); fix it for reproducible receipts")
	cmd.Flags().StringArrayVar(&c.sources, "source", nil, "replace a source path: id=path (repeatable)")
	cmd.Flags().StringVar(&c.statePath, "state", "", "state file recording when each exception last held (enables grace periods)")
}

func (c *common) load() (*register.Register, time.Time, map[string]string, *engine.State, error) {
	r, err := register.Load(c.registerPath)
	if err != nil {
		return nil, time.Time{}, nil, nil, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	if c.now != "" {
		now, err = register.ParseTime(c.now)
		if err != nil {
			return nil, time.Time{}, nil, nil, fmt.Errorf("--now: %w", err)
		}
	}
	ov := map[string]string{}
	for _, s := range c.sources {
		id, path, ok := strings.Cut(s, "=")
		if !ok || id == "" || path == "" {
			return nil, time.Time{}, nil, nil, fmt.Errorf("--source %q: want id=path", s)
		}
		ov[id] = path
	}
	var st *engine.State
	if c.statePath != "" {
		st, err = engine.LoadState(c.statePath)
		if err != nil {
			return nil, time.Time{}, nil, nil, err
		}
	}
	return r, now, ov, st, nil
}

func usageErr(err error) error { return &ExitError{Code: 3, Err: err} }

func newRoot(stdout, stderr io.Writer) *cobra.Command {
	root := &cobra.Command{
		Use:   "caveat",
		Short: "Re-check the excuses behind your security exceptions",
		Long: `Every waiver, risk acceptance, VEX not_affected statement and suppressed
alert rests on an excuse: "it's behind the VPN", "only admins can reach it",
"the EDR rule catches it". Caveat turns each excuse into a typed premise
bound to local evidence (Terraform plan or state, IdP group exports, SBOMs,
the CISA KEV catalog, detection rules, any JSON), evaluates it with
fail-closed three-valued logic, and reopens the risk when the excuse dies.

Core evaluation reads local files only. It opens no network connection and
calls no model.

Exit codes: 0 all exceptions stand · 1 a premise broke or an exception
expired · 2 unverified past grace · 3 usage or input error.`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(newCheck(stdout), newDiff(stdout), newReport(stdout), newEnforce(stdout, stderr),
		newExplain(stdout), newLint(stdout), newInit(stdout), newKinds(stdout), newBench(stdout), newVersion(stdout), newSchema(stdout))
	return root
}

func style(cmd *cobra.Command, mode string, verbose bool, w io.Writer) report.Style {
	color := false
	switch mode {
	case "always":
		color = true
	case "never":
	default:
		if f, ok := w.(*os.File); ok && os.Getenv("NO_COLOR") == "" {
			if fi, err := f.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
				color = true
			}
		}
	}
	return report.Style{Color: color, Verbose: verbose}
}

func writeOut(path string, stdout io.Writer, b []byte) error {
	if path == "" || path == "-" {
		_, err := stdout.Write(b)
		return err
	}
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, b, 0o644)
}

func newCheck(stdout io.Writer) *cobra.Command {
	var c common
	var format, failOn string
	var verbose, updateState bool
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Evaluate every exception: HOLDS, BROKEN, UNVERIFIED or EXPIRED",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			r, now, ov, st, err := c.load()
			if err != nil {
				return usageErr(err)
			}
			if register.SeverityRank(failOn) < 0 {
				return usageErr(fmt.Errorf("--fail-on %q: want low, medium, high or critical", failOn))
			}
			rep, err := engine.Evaluate(r, engine.Options{Now: now, Overrides: ov, State: st})
			if err != nil {
				return usageErr(err)
			}
			switch format {
			case "text":
				report.Text(stdout, rep, style(cmd, c.color, verbose, stdout))
			case "json":
				b, err := report.JSON(rep)
				if err != nil {
					return usageErr(err)
				}
				stdout.Write(b)
			case "md", "markdown":
				report.Markdown(stdout, rep)
			default:
				return usageErr(fmt.Errorf("--format %q: want text, json or md", format))
			}
			if updateState {
				if c.statePath == "" {
					return usageErr(fmt.Errorf("--update-state needs --state"))
				}
				if st == nil {
					st, _ = engine.LoadState(c.statePath)
				}
				st.Update(rep)
				if err := st.Save(c.statePath); err != nil {
					return usageErr(err)
				}
			}
			if code := rep.ExitCode(failOn); code != 0 {
				return &ExitError{Code: code}
			}
			return nil
		},
	}
	c.bind(cmd)
	cmd.Flags().StringVar(&format, "format", "text", "text, json or md")
	cmd.Flags().StringVar(&failOn, "fail-on", "low", "lowest severity_if_broken that makes the exit code non-zero")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "show evidence for premises that hold too")
	cmd.Flags().BoolVar(&updateState, "update-state", false, "record exceptions that hold in --state (starts their grace window)")
	cmd.Flags().StringVar(&c.color, "color", "auto", "auto, always or never")
	return cmd
}

func newDiff(stdout io.Writer) *cobra.Command {
	var c common
	var plan, sourceID, failOn, format, out string
	cmd := &cobra.Command{
		Use:   "diff --tf-plan plan.json",
		Short: "Show which exceptions a pending Terraform change would break (PR gate)",
		Long: `diff evaluates the register twice: once with the current evidence and once
with the Terraform source replaced by the plan JSON of a pending change
(terraform show -json tfplan). It lists premises whose value changes and
every exception resting on them. Exit 1 when the change newly breaks or
makes unverifiable an exception at or above --fail-on (default high).`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if plan == "" {
				return usageErr(fmt.Errorf("--tf-plan is required"))
			}
			r, now, ov, st, err := c.load()
			if err != nil {
				return usageErr(err)
			}
			if register.SeverityRank(failOn) < 0 {
				return usageErr(fmt.Errorf("--fail-on %q", failOn))
			}
			var tfIDs []string
			for _, s := range r.Sources {
				if s.Type == "terraform" {
					tfIDs = append(tfIDs, s.ID)
				}
			}
			if sourceID == "" {
				if len(tfIDs) != 1 {
					return usageErr(fmt.Errorf("register has %d terraform sources; pick one with --source-id", len(tfIDs)))
				}
				sourceID = tfIDs[0]
			}
			base, err := engine.Evaluate(r, engine.Options{Now: now, Overrides: ov, State: st})
			if err != nil {
				return usageErr(err)
			}
			ov2 := map[string]string{}
			for k, v := range ov {
				ov2[k] = v
			}
			ov2[sourceID] = plan
			cand, err := engine.Evaluate(r, engine.Options{Now: now, Overrides: ov2, State: st})
			if err != nil {
				return usageErr(err)
			}
			d := engine.Compare(base, cand, []string{sourceID + "=" + filepath.ToSlash(plan)}, failOn)
			var b strings.Builder
			switch format {
			case "text":
				report.DiffText(&b, d, style(cmd, c.color, false, stdout))
			case "md", "markdown":
				report.DiffMarkdown(&b, d)
			case "json":
				j, err := report.JSON(d)
				if err != nil {
					return usageErr(err)
				}
				b.Write(j)
			default:
				return usageErr(fmt.Errorf("--format %q: want text, md or json", format))
			}
			if err := writeOut(out, stdout, []byte(b.String())); err != nil {
				return usageErr(err)
			}
			if d.Blocking {
				return &ExitError{Code: 1}
			}
			return nil
		},
	}
	c.bind(cmd)
	cmd.Flags().StringVar(&plan, "tf-plan", "", "plan JSON of the pending change (terraform show -json tfplan)")
	cmd.Flags().StringVar(&sourceID, "source-id", "", "terraform source the plan replaces (default: the only one)")
	cmd.Flags().StringVar(&failOn, "fail-on", "high", "lowest severity_if_broken that blocks")
	cmd.Flags().StringVar(&format, "format", "text", "text, md or json")
	cmd.Flags().StringVarP(&out, "out", "o", "", "write to a file instead of stdout")
	cmd.Flags().StringVar(&c.color, "color", "auto", "auto, always or never")
	return cmd
}

func newReport(stdout io.Writer) *cobra.Command {
	var c common
	var format, out, outDir, author string
	cmd := &cobra.Command{
		Use:   "report",
		Short: "Write the evaluation as Markdown, JSON, SARIF or OpenVEX",
		Long: `report writes one format to --out (or stdout), or every format to --out-dir:
report.md, report.json, caveat.sarif and, when any exception has a vex block,
caveat.openvex.json. OpenVEX keeps not_affected only while the premises
hold and flips the statement to under_investigation when they break.
report always exits 0 when it could write output; use check for gating.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			r, now, ov, st, err := c.load()
			if err != nil {
				return usageErr(err)
			}
			rep, err := engine.Evaluate(r, engine.Options{Now: now, Overrides: ov, State: st})
			if err != nil {
				return usageErr(err)
			}
			if author == "" {
				author = firstNonEmpty(r.Metadata.Owner, "caveat")
			}
			render := func(f string) ([]byte, error) {
				switch f {
				case "md", "markdown":
					var b strings.Builder
					report.Markdown(&b, rep)
					return []byte(b.String()), nil
				case "json":
					return report.JSON(rep)
				case "sarif":
					return report.SARIF(rep)
				case "openvex":
					b, err := report.OpenVEX(rep, author)
					if err != nil {
						return nil, err
					}
					if err := schema.ValidateOpenVEX(b); err != nil {
						return nil, err
					}
					return b, nil
				}
				return nil, fmt.Errorf("--format %q: want md, json, sarif or openvex", f)
			}
			if outDir != "" {
				files := map[string]string{"md": "report.md", "json": "report.json", "sarif": "caveat.sarif"}
				if report.HasVEX(rep) {
					files["openvex"] = "caveat.openvex.json"
				}
				keys := []string{"md", "json", "sarif", "openvex"}
				for _, k := range keys {
					name, ok := files[k]
					if !ok {
						continue
					}
					b, err := render(k)
					if err != nil {
						return usageErr(err)
					}
					p := filepath.Join(outDir, name)
					if err := writeOut(p, stdout, b); err != nil {
						return usageErr(err)
					}
					fmt.Fprintf(stdout, "wrote %s\n", filepath.ToSlash(p))
				}
				return nil
			}
			b, err := render(format)
			if err != nil {
				return usageErr(err)
			}
			return writeOutOrErr(out, stdout, b)
		},
	}
	c.bind(cmd)
	cmd.Flags().StringVar(&format, "format", "md", "md, json, sarif or openvex")
	cmd.Flags().StringVarP(&out, "out", "o", "", "output file (default stdout)")
	cmd.Flags().StringVar(&outDir, "out-dir", "", "write every format into this directory")
	cmd.Flags().StringVar(&author, "author", "", "OpenVEX author label (default: metadata.owner)")
	return cmd
}

func writeOutOrErr(out string, stdout io.Writer, b []byte) error {
	if err := writeOut(out, stdout, b); err != nil {
		return usageErr(err)
	}
	return nil
}

func newEnforce(stdout, stderr io.Writer) *cobra.Command {
	var registerPath, as, out string
	var only []string
	cmd := &cobra.Command{
		Use:   "enforce [--premise ID]... --as rego",
		Short: "Turn premises into an OPA Rego guardrail for Terraform plans",
		Long: `enforce emits a policy that denies any Terraform plan which would break a
supported premise, so the excuse is enforced before merge instead of only
watched. Supported kinds in v0.1: tf.sg_no_public_ingress,
tf.resource_private, tf.attr_equals. Other premises are listed as skipped.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if as != "rego" {
				return usageErr(fmt.Errorf("--as %q: v0.1 supports rego only (SCP and Kyverno are on the roadmap)", as))
			}
			r, err := register.Load(registerPath)
			if err != nil {
				return usageErr(err)
			}
			res, err := enforce.Rego(r, only, buildinfo.Version)
			if err != nil {
				return usageErr(err)
			}
			if err := writeOut(out, stdout, []byte(res.Rego)); err != nil {
				return usageErr(err)
			}
			fmt.Fprintf(stderr, "enforced: %s\n", strings.Join(res.Emitted, ", "))
			for _, s := range res.Skipped {
				fmt.Fprintf(stderr, "skipped:  %s\n", s)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&registerPath, "register", "r", "caveat.yaml", "register file")
	cmd.Flags().StringVar(&as, "as", "rego", "guardrail format (rego)")
	cmd.Flags().StringArrayVar(&only, "premise", nil, "premise id to enforce (repeatable; default all supported)")
	cmd.Flags().StringVarP(&out, "out", "o", "", "output file (default stdout)")
	return cmd
}

func newExplain(stdout io.Writer) *cobra.Command {
	var c common
	cmd := &cobra.Command{
		Use:   "explain EXCEPTION_ID",
		Short: "Show the full evidence trail and receipt for one exception",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			r, now, ov, st, err := c.load()
			if err != nil {
				return usageErr(err)
			}
			rep, err := engine.Evaluate(r, engine.Options{Now: now, Overrides: ov, State: st})
			if err != nil {
				return usageErr(err)
			}
			for _, x := range rep.Exceptions {
				if x.ID == args[0] {
					b, err := report.JSON(x)
					if err != nil {
						return usageErr(err)
					}
					stdout.Write(b)
					return nil
				}
			}
			return usageErr(fmt.Errorf("no exception %q", args[0]))
		},
	}
	c.bind(cmd)
	return cmd
}

func newLint(stdout io.Writer) *cobra.Command {
	var strict bool
	cmd := &cobra.Command{
		Use:   "lint [REGISTER]...",
		Short: "Validate registers against the schema and Caveat's evidence rules",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				args = []string{"caveat.yaml"}
			}
			failed := false
			for _, path := range args {
				r, err := register.Load(path)
				if err != nil {
					failed = true
					fmt.Fprintf(stdout, "✘ %s\n", path)
					for _, e := range register.Errors(err) {
						fmt.Fprintf(stdout, "    %s\n", strings.TrimPrefix(e.Error(), path+": "))
					}
					continue
				}
				warns := Warnings(r)
				if strict && len(warns) > 0 {
					failed = true
				}
				fmt.Fprintf(stdout, "✔ %s: %d exception(s), %d premise(s), %d source(s)\n", path, len(r.Exceptions), len(r.PremiseByID()), len(r.Sources))
				for _, w := range warns {
					fmt.Fprintf(stdout, "    warning: %s\n", w)
				}
			}
			if failed {
				return &ExitError{Code: 3}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&strict, "strict", false, "treat warnings as errors")
	return cmd
}

// Warnings are lint findings that do not make a register invalid.
func Warnings(r *register.Register) []string {
	var out []string
	for _, s := range r.Sources {
		p := s.Path
		if !filepath.IsAbs(p) {
			p = filepath.Join(r.Dir, p)
		}
		if _, err := os.Stat(p); err != nil {
			out = append(out, fmt.Sprintf("source %s: %s does not exist yet (premises on it will be UNVERIFIED)", s.ID, s.Path))
		}
	}
	defs := r.PremiseByID()
	ids := make([]string, 0, len(defs))
	for id := range defs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		p := defs[id]
		if p.Provenance == "model" && p.RatifiedBy == "" {
			out = append(out, fmt.Sprintf("premise %s was drafted by a model and is not ratified; it evaluates as unknown until a human sets ratified_by", id))
		}
	}
	for _, x := range r.Exceptions {
		if x.ExpiresAt == "" {
			out = append(out, fmt.Sprintf("exception %s has no expires_at", x.ID))
		}
		onlyAttest := true
		for _, p := range x.Premises {
			if defs[p.RefID()].Kind != "attest.human" {
				onlyAttest = false
			}
		}
		if onlyAttest {
			out = append(out, fmt.Sprintf("exception %s rests only on human attestation; add a checkable premise if one exists", x.ID))
		}
	}
	return out
}

func newKinds(stdout io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "kinds",
		Short: "List the premise kinds this build can check",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			for _, n := range premise.Names() {
				k, _ := premise.Get(n)
				src := k.SourceType
				if src == "" {
					src = "(none)"
				}
				rego := ""
				if enforce.Supported(n) {
					rego = "  [enforce: rego]"
				}
				fmt.Fprintf(stdout, "%-26s source: %-16s%s\n    %s\n", n, src, rego, k.Summary)
			}
			return nil
		},
	}
}

func newVersion(stdout io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the version",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			fmt.Fprintf(stdout, "github.com/uddeshya-world/caveat %s\n", buildinfo.Version)
		},
	}
}

func newSchema(stdout io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "schema",
		Short: "Print the register JSON Schema",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			stdout.Write(schema.RegisterJSON)
		},
	}
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}
