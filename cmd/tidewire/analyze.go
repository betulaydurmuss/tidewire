package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/betulaydurmuss/tidewire/internal/capture"
	"github.com/betulaydurmuss/tidewire/internal/flow"
	"github.com/betulaydurmuss/tidewire/internal/report"
)

func init() {
	register(command{"analyze", "report on every TCP connection in captures", analyzeCmd})
	register(command{"flow", "show one connection in full", flowCmd})
}

// load reads one capture file, "-" meaning standard input.
func load(ctx context.Context, name string, stdin io.Reader) (*capture.Capture, error) {
	r := stdin
	label := "stdin"
	if name != "-" {
		f, err := os.Open(name) //nolint:gosec // reading the file the user named is the point
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
		label = filepath.Base(name)
	}
	c := capture.New("1", label, name, flow.Config{})
	if err := c.ReadFrom(ctx, r); err != nil {
		if c.Info().Format == "" {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		// A capture cut short still says something; keep what was read.
		c.SetError(err)
	}
	return c, nil
}

func analyzeCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("analyze", stderr, "capture.pcap[ng]... (- for stdin)")
	format := fs.String("format", "table", "output: table, json or markdown")
	minGrade := fs.String("min-grade", "", "list only flows graded this letter or worse (A..F)")
	sortBy := fs.String("sort", "score", "order: score (worst first), start, bytes or rtt")
	limit := fs.Int("limit", 0, "list at most this many flows (0 for all)")
	failUnder := fs.String("fail-under", "", "exit 1 when any flow grades worse than this letter")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errUsage
	}
	for _, g := range []string{*minGrade, *failUnder} {
		if g != "" && !validGrade(g) {
			return fmt.Errorf("grade %q: want a letter from A to F", g)
		}
	}
	names, err := expand(fs.Args())
	if err != nil {
		return err
	}
	failed := false
	for i, name := range names {
		c, err := load(context.Background(), name, os.Stdin)
		if err != nil {
			return err
		}
		v := c.View()
		if v.Info.Error != "" {
			fmt.Fprintf(stderr, "tidewire: %s: stopped early: %s\n", name, v.Info.Error)
		}
		if i > 0 && *format != report.JSON {
			fmt.Fprintln(stdout)
		}
		if err := report.Capture(stdout, v, report.Options{Format: *format, MinGrade: strings.ToUpper(*minGrade), Sort: *sortBy, Limit: *limit}); err != nil {
			return err
		}
		if *failUnder != "" {
			for _, r := range v.Rows {
				if r.Grade > strings.ToUpper(*failUnder) {
					failed = true
				}
			}
		}
	}
	if failed {
		return errFailed
	}
	return nil
}

func validGrade(g string) bool {
	g = strings.ToUpper(g)
	return len(g) == 1 && g >= "A" && g <= "F" && g != "E"
}

func flowCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("flow", stderr, "capture.pcap[ng]")
	id := fs.Int("id", 0, "flow number, as analyze lists it")
	format := fs.String("format", "table", "output: table or json")
	events := fs.Int("events", 50, "list at most this many events (0 for all)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 || *id <= 0 {
		fs.Usage()
		return errUsage
	}
	c, err := load(context.Background(), fs.Arg(0), os.Stdin)
	if err != nil {
		return err
	}
	d, ok := c.Detail(*id)
	if !ok {
		return errors.New("no such flow; run analyze to list them")
	}
	return report.Flow(stdout, d, *format, *events)
}
