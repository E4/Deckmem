package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestMain doubles as a fake scanmem binary when DECKMEM_FAKE_SCANMEM=1, so
// the session I/O can be tested without root or a real scanmem install.
func TestMain(m *testing.M) {
	if os.Getenv("DECKMEM_FAKE_SCANMEM") == "1" {
		fakeScanmem()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func fakeScanmem() {
	fmt.Println("scanmem version 0.17-fake")
	fmt.Fprintln(os.Stderr, "info: maps file located at /proc/1/maps opened.")
	n := 0
	valOffset := 0
	in := bufio.NewScanner(os.Stdin)
	for {
		fmt.Printf("%d> ", n)
		if !in.Scan() {
			return
		}
		line := strings.TrimSpace(in.Text())
		switch {
		case line == "exit":
			return
		case line == "snapshot":
			n = 1000
			fmt.Println("info: we currently have 1000 matches.")
		case line == "update":
			valOffset++
			fmt.Printf("info: we currently have %d matches.\n", n)
		case line == "list":
			for i := 0; i < min(n, 3); i++ {
				fmt.Printf("[%2d] %16x, %2d + %12x, %5s, %d, [I32 I16 ]\n", i, 0x55d6c0f4a010+i*4, 0, 0x12a010+i*4, "heap", 100+i+valOffset)
			}
		case line == "sleep":
			time.Sleep(2 * time.Second)
		case strings.HasPrefix(line, "option scan_data_type "):
		case strings.HasPrefix(line, "set "):
			fmt.Println("info: setting *0x55d6c0f4a010 to 0x63...")
		default:
			if _, err := strconv.ParseFloat(line, 64); err == nil {
				n /= 10
				fmt.Printf("info: we currently have %d matches.\n", n)
			} else {
				fmt.Fprintf(os.Stderr, "error: unknown command %q\n", line)
			}
		}
	}
}

func testConfig(t *testing.T) *Config {
	t.Helper()
	t.Setenv("DECKMEM_FAKE_SCANMEM", "1")
	return &Config{ScanmemPath: os.Args[0], CmdTimeout: 5 * time.Second, MaxSessions: 2}
}

func TestSessionLifecycle(t *testing.T) {
	cfg := testConfig(t)
	mgr := NewManager(cfg)
	defer mgr.CloseAll()
	ctx := context.Background()

	s, res, err := mgr.Create(ctx, os.Getpid(), "Health")
	if err != nil {
		t.Fatalf("create: %v (output %v)", err, res)
	}
	if !strings.Contains(res.Output, "fake") || res.Matches != 0 {
		t.Fatalf("unexpected startup result: %+v", res)
	}

	r, err := s.Exec(ctx, "snapshot", time.Second)
	if err != nil || r.Matches != 1000 {
		t.Fatalf("snapshot: %v %+v", err, r)
	}
	if r, err = s.Exec(ctx, "100", time.Second); err != nil || r.Matches != 100 {
		t.Fatalf("exact: %v %+v", err, r)
	}
	r, err = s.Exec(ctx, "list", time.Second)
	if err != nil || len(r.ParsedList) != 3 {
		t.Fatalf("list: %v %+v", err, r)
	}
	if e := r.ParsedList[1]; e.Index != 1 || e.Address != "55d6c0f4a014" || e.Value != "101" || e.Type != "I32 I16" || e.Region != "heap" {
		t.Fatalf("bad entry: %+v", e)
	}
	if _, err = s.Exec(ctx, "update", time.Second); err != nil {
		t.Fatalf("update: %v", err)
	}
	if r, err = s.Exec(ctx, "list", time.Second); err != nil || len(r.ParsedList) != 3 || r.ParsedList[1].Value != "102" {
		t.Fatalf("list after update: %v %+v", err, r)
	}
	if isGamePID(os.Getpid()) {
		t.Fatal("test process should not classify as a game")
	}
	if r, err = s.Exec(ctx, "bogus", time.Second); err != nil || len(r.Errors) != 1 {
		t.Fatalf("bogus: %v %+v", err, r)
	}
	if _, err = s.Exec(ctx, "option scan_data_type int32", time.Second); err != nil || s.Info().DataType != "int32" {
		t.Fatalf("datatype: %v %+v", err, s.Info())
	}

	// Timeout, then recovery once the slow command finishes.
	if _, err = s.Exec(ctx, "sleep", 300*time.Millisecond); !errors.Is(err, ErrTimeout) {
		t.Fatalf("expected timeout, got %v", err)
	}
	if r, err = s.Exec(ctx, "list", time.Second); err != nil || len(r.ParsedList) != 3 {
		t.Fatalf("after timeout: %v %+v", err, r)
	}

	if got := len(mgr.List()); got != 1 {
		t.Fatalf("expected 1 session, got %d", got)
	}
	if !mgr.Remove(s.ID) {
		t.Fatal("remove failed")
	}
	if s.Alive() {
		t.Fatal("session still alive after Remove")
	}
	if _, err := s.Exec(ctx, "list", time.Second); !errors.Is(err, ErrSessionDead) {
		t.Fatalf("expected dead session, got %v", err)
	}
}

func TestStartFailure(t *testing.T) {
	cfg := &Config{ScanmemPath: "/nonexistent/scanmem", CmdTimeout: time.Second, MaxSessions: 1}
	if _, _, err := NewManager(cfg).Create(context.Background(), os.Getpid(), "x"); err == nil {
		t.Fatal("expected error for missing binary")
	}
}

func TestParseListFormats(t *testing.T) {
	out := strings.Join([]string{
		"[ 0]      7f2b5c3a1e48,  2 +       1e48,  heap, 100, [I32 I16 I8 ]",
		"[ 1] 7ffd0a3c, 12, [I32 ]",
		"[12]      55d6c0f4a010,  0 +     12a010,  exe, 3.5, [F32 ]",
		"info: noise",
	}, "\n")
	got := parseList(out)
	if len(got) != 3 {
		t.Fatalf("expected 3 entries, got %+v", got)
	}
	if got[0].Value != "100" || got[0].Type != "I32 I16 I8" || got[0].Offset != "1e48" {
		t.Errorf("entry 0: %+v", got[0])
	}
	if got[1].Address != "7ffd0a3c" || got[1].Value != "12" || got[1].Region != "" {
		t.Errorf("entry 1: %+v", got[1])
	}
	if got[2].Index != 12 || got[2].Value != "3.5" || got[2].Region != "exe" {
		t.Errorf("entry 2: %+v", got[2])
	}
}

func TestPromptRegex(t *testing.T) {
	cases := map[string]string{"> ": "", "42> ": "42", "info: x\n7> ": "7", "0>": "0"}
	for in, want := range cases {
		m := promptRe.FindStringSubmatch(cleanOutput(in))
		if m == nil || m[1] != want {
			t.Errorf("%q: got %v want %q", in, m, want)
		}
	}
	for _, in := range []string{"value > 5\n", "info: 3> x", ""} {
		if promptRe.MatchString(in) {
			t.Errorf("%q should not match", in)
		}
	}
	if got := cleanOutput("\x1b[?1034h12> \r"); got != "12> " {
		t.Errorf("cleanOutput: %q", got)
	}
}

func TestSanitizeCommand(t *testing.T) {
	ok := []string{"snapshot", " 100 ", "option scan_data_type int32", `" hello`, "set 3=99", "write i32 7ffd0a3c 5"}
	for _, c := range ok {
		if _, err := sanitizeCommand(c); err != nil {
			t.Errorf("%q rejected: %v", c, err)
		}
	}
	bad := []string{"", "shell id", "SHELL id", "dump 0 1 /etc/passwd", "watch 1", "pid 1", "exit", "list\nshell id", "!ls"}
	for _, c := range bad {
		if _, err := sanitizeCommand(c); err == nil {
			t.Errorf("%q accepted", c)
		}
	}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		name, comm, cmd string
		game, hidden    bool
	}{
		{"Game.exe", "Game.exe", `Z:\home\deck\.local\share\Steam\steamapps\common\Game\Game.exe`, true, false},
		{"services.exe", "services.exe", `C:\windows\system32\services.exe`, false, true},
		{"python3", "python3", "python3 /home/deck/.steam/steam/steamapps/common/Proton 8.0/proton waitforexitandrun x.exe", false, true},
		{"Celeste", "Celeste", "/home/deck/.steam/steam/steamapps/common/Celeste/Celeste", true, false},
		{"systemd-journald", "systemd-journal", "/usr/lib/systemd/systemd-journald", false, true},
		{"firefox", "firefox", "/usr/lib/firefox/firefox", false, false},
	}
	for _, c := range cases {
		g, h := classify(c.name, c.comm, c.cmd)
		if g != c.game || h != c.hidden {
			t.Errorf("%s: got game=%v hidden=%v", c.name, g, h)
		}
	}
}

func TestCheatStore(t *testing.T) {
	path := t.TempDir() + "/cheats.json"
	cs, err := NewCheatStore(path)
	if err != nil {
		t.Fatal(err)
	}
	c, err := cs.Upsert(Cheat{Label: "HP", Address: "0x00007FFD0A3C", Type: "I32", LastValue: "100", Process: "Game.exe"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Address != "7ffd0a3c" || c.Type != "i32" || c.ID == "" {
		t.Fatalf("normalization failed: %+v", c)
	}
	if _, err := cs.Upsert(Cheat{Address: "zz", Type: "i32"}); err == nil {
		t.Fatal("bad address accepted")
	}
	if _, err := cs.Upsert(Cheat{Address: "10", Type: "int"}); err == nil {
		t.Fatal("bad type accepted")
	}
	if err := cs.SetLastValue(c.ID, "999"); err != nil {
		t.Fatal(err)
	}
	cs2, err := NewCheatStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cs2.List("game.exe"); len(got) != 1 || got[0].LastValue != "999" {
		t.Fatalf("reload: %+v", got)
	}
	if ok, err := cs2.Delete(c.ID); !ok || err != nil {
		t.Fatalf("delete: %v %v", ok, err)
	}
	if len(cs2.List("")) != 0 {
		t.Fatal("cheat not deleted")
	}
}

func TestEnsureCert(t *testing.T) {
	dir := t.TempDir()
	ci, err := ensureCert(dir+"/cert.pem", dir+"/key.pem")
	if err != nil || !ci.Generated {
		t.Fatalf("generate: %v %+v", err, ci)
	}
	if ci.NotAfter.Before(time.Now().AddDate(9, 11, 0)) {
		t.Errorf("validity too short: %s", ci.NotAfter)
	}
	foundLocal := false
	for _, ip := range ci.IPs {
		if ip.String() == "127.0.0.1" {
			foundLocal = true
		}
	}
	if !foundLocal || ci.DNSNames[0] != "localhost" {
		t.Errorf("missing SANs: %v %v", ci.IPs, ci.DNSNames)
	}
	ci2, err := ensureCert(dir+"/cert.pem", dir+"/key.pem")
	if err != nil || ci2.Generated || ci2.Fingerprint != ci.Fingerprint {
		t.Fatalf("reload: %v %+v", err, ci2)
	}
	if st, _ := os.Stat(dir + "/key.pem"); st.Mode().Perm() != 0o600 {
		t.Errorf("key perms %v", st.Mode().Perm())
	}
}
