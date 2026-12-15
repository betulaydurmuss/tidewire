package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/betulaydurmuss/tidewire/internal/demo"
)

func call(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func demoFile(t *testing.T) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "demo.pcap")
	f, err := os.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := demo.WritePcap(f); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestUsage(t *testing.T) {
	if code, _, stderr := call(); code != 2 || !strings.Contains(stderr, "analyze") || !strings.Contains(stderr, "never sends a packet") {
		t.Fatalf("%d %s", code, stderr)
	}
	if code, out, _ := call("version"); code != 0 || out != "tidewire dev\n" {
		t.Fatal(out)
	}
	if code, _, _ := call("nope"); code != 2 {
		t.Fatal("unknown command")
	}
	if code, _, _ := call("analyze"); code != 2 {
		t.Fatal("analyze without files")
	}
	if code, _, _ := call("flow", "x.pcap"); code != 2 {
		t.Fatal("flow without -id")
	}
}

func TestAnalyze(t *testing.T) {
	file := demoFile(t)
	code, out, _ := call("analyze", file)
	if code != 0 || !strings.Contains(out, "demo.pcap  pcap/ethernet") || !strings.Contains(out, "Connection refused") {
		t.Fatalf("%d\n%s", code, out)
	}
	code, out, _ = call("analyze", "-format", "json", "-limit", "1", file)
	var v struct{ Flows []struct{ Grade string } }
	if code != 0 || json.Unmarshal([]byte(out), &v) != nil || len(v.Flows) != 1 || v.Flows[0].Grade == "A" {
		t.Fatalf("%d %s", code, out)
	}
	if code, _, _ := call("analyze", "-fail-under", "D", file); code != 0 {
		t.Fatal("nothing is worse than D")
	}
	if code, _, _ := call("analyze", "-fail-under", "B", file); code != 1 {
		t.Fatal("C and D flows should fail -fail-under B")
	}
	if code, _, stderr := call("analyze", "-min-grade", "Z", file); code != 1 || !strings.Contains(stderr, "grade") {
		t.Fatalf("%d %s", code, stderr)
	}
	code, out, _ = call("analyze", "-format", "markdown", file, filepath.Join(filepath.Dir(file), "*.pcap"))
	if code != 0 || strings.Count(out, "# TCP behaviour") != 2 {
		t.Fatalf("two files: %d", code)
	}
}

func TestAnalyzeBadFiles(t *testing.T) {
	dir := t.TempDir()
	text := filepath.Join(dir, "notes.txt")
	_ = os.WriteFile(text, []byte("these are not packets"), 0o600)
	if code, _, stderr := call("analyze", text); code != 1 || !strings.Contains(stderr, "not a pcap") {
		t.Fatalf("%d %s", code, stderr)
	}
	if code, _, stderr := call("analyze", filepath.Join(dir, "*.nothing")); code != 1 || !strings.Contains(stderr, "no files match") {
		t.Fatal(stderr)
	}
	if code, _, _ := call("analyze", filepath.Join(dir, "missing.pcap")); code != 1 {
		t.Fatal("missing file")
	}
	// A cut-off capture still reports, with a warning.
	data, _ := os.ReadFile(demoFile(t))
	cut := filepath.Join(dir, "cut.pcap")
	_ = os.WriteFile(cut, data[:len(data)/3], 0o600)
	code, out, stderr := call("analyze", cut)
	if code != 0 || !strings.Contains(stderr, "stopped early") || !strings.Contains(out, "GRADE") {
		t.Fatalf("%d %s", code, stderr)
	}
}

func TestFlow(t *testing.T) {
	file := demoFile(t)
	code, out, _ := call("flow", "-id", "1", "-events", "3", file)
	if code != 0 || !strings.Contains(out, "flow 1 ") || !strings.Contains(out, "more") {
		t.Fatalf("%d\n%s", code, out)
	}
	if code, out, _ := call("flow", "-id", "1", "-format", "json", file); code != 0 || !json.Valid([]byte(out)) {
		t.Fatal("json")
	}
	if code, _, stderr := call("flow", "-id", "999", file); code != 1 || !strings.Contains(stderr, "no such flow") {
		t.Fatal(stderr)
	}
}

func TestDemo(t *testing.T) {
	out := filepath.Join(t.TempDir(), "d.pcap")
	code, stdout, _ := call("demo", "-o", out)
	if code != 0 || !strings.Contains(stdout, "packets to") {
		t.Fatal(stdout)
	}
	if st, err := os.Stat(out); err != nil || st.Size() < 100_000 {
		t.Fatal(err)
	}
}

func TestServeChecks(t *testing.T) {
	if code, _, stderr := call("serve", "-addr", "0.0.0.0:0"); code != 1 || !strings.Contains(stderr, "loopback") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("serve", "-addr", "0.0.0.0:0", "-listen-any"); code != 1 || !strings.Contains(stderr, "-token") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("serve", "-follow"); code != 1 || !strings.Contains(stderr, "-follow needs") {
		t.Fatal(stderr)
	}
	if code, _, _ := call("serve", "-addr", "127.0.0.1:0", filepath.Join(t.TempDir(), "missing.pcap")); code != 1 {
		t.Fatal("missing file")
	}
}

func TestCheckListenAndURL(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:1", "[::1]:1", "localhost:1"} {
		if err := checkListen(ok, false); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	if checkListen("nonsense", true) == nil {
		t.Fatal("bad address accepted")
	}
	if got := panelURL("127.0.0.1:8760", "a b"); got != "http://127.0.0.1:8760/?token=a+b" {
		t.Fatal(got)
	}
	if !validGrade("c") || validGrade("E") || validGrade("AB") {
		t.Fatal("validGrade")
	}
}
