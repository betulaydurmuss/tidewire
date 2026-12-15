package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/betulaydurmuss/tidewire/internal/capture"
	"github.com/betulaydurmuss/tidewire/internal/demo"
	"github.com/betulaydurmuss/tidewire/internal/flow"
	"github.com/betulaydurmuss/tidewire/internal/logging"
	"github.com/betulaydurmuss/tidewire/internal/pcap"
	"github.com/betulaydurmuss/tidewire/internal/server"
)

func init() {
	register(command{"serve", "explore captures in the browser", serveCmd})
	register(command{"demo", "write the demo capture to a file", demoCmd})
}

func serveCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("serve", stderr, "[capture.pcap[ng]...]")
	addr := fs.String("addr", "127.0.0.1:8760", "panel listen address")
	listenAny := fs.Bool("listen-any", false, "permit a panel address other than loopback")
	token := fs.String("token", os.Getenv("TIDEWIRE_TOKEN"), "API token (default $TIDEWIRE_TOKEN)")
	follow := fs.Bool("follow", false, "keep reading the files as they grow, as tcpdump -w writes them")
	demoMode := fs.Bool("demo", false, "play the built-in demo capture live")
	speed := fs.Float64("speed", 1, "demo playback speed")
	maxUpload := fs.Int64("max-upload", 256<<20, "largest capture the panel may upload, in bytes (0 turns uploads off)")
	logFormat := fs.String("log-format", "text", "log format: text or json")
	logLevel := fs.String("log-level", "info", "log level")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := checkListen(*addr, *listenAny); err != nil {
		return err
	}
	if *listenAny && *token == "" {
		return errors.New("-listen-any needs -token (or $TIDEWIRE_TOKEN): a capture holds addresses and traffic patterns")
	}
	if *follow && fs.NArg() == 0 {
		return errors.New("-follow needs at least one capture file")
	}
	log, err := logging.New(stderr, *logFormat, *logLevel)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	set := capture.NewSet()
	cfg := flow.Config{}
	mode := "files"
	if *demoMode {
		mode = "demo"
		c := set.Add("demo", "built-in demo", cfg)
		c.SetLive(true)
		go func() {
			demo.Replay(ctx, *speed, c.Add)
			c.SetLive(false)
		}()
	}
	if *follow {
		mode = "follow"
	}
	names, err := expand(fs.Args())
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := open(ctx, set, name, *follow, cfg, log); err != nil {
			return err
		}
	}

	srv := &http.Server{
		Handler: server.New(server.Options{
			Set: set, Log: log, Token: *token, MaxUpload: *maxUpload, Flow: cfg,
			Meta: server.Meta{Version: version, Started: time.Now().UTC(), Mode: mode},
		}),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	link := panelURL(ln.Addr().String(), *token)
	log.Info("panel", "url", link, "captures", len(set.Infos()), "mode", mode)
	fmt.Fprintf(stdout, "panel: %s\n", link)
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err = <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}

// open adds a capture file to the set. A followed file is read in the
// background for as long as the server runs; any other file is read now.
func open(ctx context.Context, set *capture.Set, name string, follow bool, cfg flow.Config, log *slog.Logger) error {
	f, err := os.Open(name) //nolint:gosec // reading the file the user named is the point
	if err != nil {
		return err
	}
	c := set.Add(filepath.Base(name), name, cfg)
	if !follow {
		defer f.Close()
		if err := c.ReadFrom(ctx, f); err != nil {
			if c.Info().Format == "" {
				return fmt.Errorf("%s: %w", name, err)
			}
			c.SetError(err)
			log.Warn("capture stopped early", "file", name, "err", err)
		}
		return nil
	}
	c.SetLive(true)
	go func() {
		defer f.Close()
		err := c.ReadFrom(ctx, pcap.Follow(ctx, f, 250*time.Millisecond))
		if err != nil {
			c.SetError(err)
			log.Warn("follow stopped", "file", name, "err", err)
		}
		c.SetLive(false)
	}()
	return nil
}

// expand resolves glob patterns itself, for shells and containers that do
// not; a pattern that matches nothing is an error.
func expand(args []string) ([]string, error) {
	var out []string
	for _, a := range args {
		if !strings.ContainsAny(a, "*?[") {
			out = append(out, a)
			continue
		}
		m, err := filepath.Glob(a)
		if err != nil {
			return nil, err
		}
		if len(m) == 0 {
			return nil, fmt.Errorf("%s: no files match", a)
		}
		out = append(out, m...)
	}
	return out, nil
}

func demoCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("demo", stderr, "")
	out := fs.String("o", "tidewire-demo.pcap", "file to write")
	if err := fs.Parse(args); err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	n, err := demo.WritePcap(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "wrote %d packets to %s\n", n, *out)
	return err
}

// checkListen refuses an address outside loopback unless allowed.
func checkListen(addr string, anyAddr bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen address %q: %w", addr, err)
	}
	if anyAddr || strings.EqualFold(host, "localhost") {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("refusing to listen on %q: use a loopback address or pass -listen-any", addr)
}

func panelURL(addr, token string) string {
	u := url.URL{Scheme: "http", Host: addr, Path: "/"}
	if token != "" {
		u.RawQuery = url.Values{"token": {token}}.Encode()
	}
	return u.String()
}
