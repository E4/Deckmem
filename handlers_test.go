package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
)

func newTestAppWithAllow(t *testing.T, allow func(int) bool) http.Handler {
	t.Helper()
	cfg := testConfig(t)
	cfg.User, cfg.Pass = "deck", "secret"
	cs, err := NewCheatStore(t.TempDir() + "/cheats.json")
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(cfg)
	t.Cleanup(mgr.CloseAll)
	h, err := (&App{cfg: cfg, mgr: mgr, cheats: cs, pidAllowed: allow}).routes()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func newTestApp(t *testing.T) http.Handler {
	return newTestAppWithAllow(t, func(int) bool { return true })
}

func do(t *testing.T, h http.Handler, method, path, body string, mod func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.SetBasicAuth("deck", "secret")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if mod != nil {
		mod(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestHTTPRoutes(t *testing.T) {
	h := newTestApp(t)

	if rec := do(t, h, "GET", "/", "", func(r *http.Request) { r.Header.Del("Authorization") }); rec.Code != 401 || rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("no auth: %d", rec.Code)
	}
	if rec := do(t, h, "GET", "/", "", nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), "Deckmem") {
		t.Fatalf("index: %d", rec.Code)
	}
	if rec := do(t, h, "POST", "/", "{}", nil); rec.Code != 405 {
		t.Fatalf("POST /: %d", rec.Code)
	}
	if rec := do(t, h, "GET", "/api/nope", "", nil); rec.Code != 404 {
		t.Fatalf("unknown api: %d", rec.Code)
	}
	if rec := do(t, h, "POST", "/api/cheats", "x", func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }); rec.Code != 415 {
		t.Fatalf("text/plain: %d", rec.Code)
	}
	if rec := do(t, h, "POST", "/api/cheats", "{}", func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }); rec.Code != 403 {
		t.Fatalf("cross origin: %d", rec.Code)
	}
	if rec := do(t, h, "POST", "/api/cheats", `{"label":"HP","address":"0x10","type":"i32","process":"g"}`, nil); rec.Code != 200 {
		t.Fatalf("save cheat: %d %s", rec.Code, rec.Body)
	}

	// Full session flow against the fake scanmem.
	rec := do(t, h, "POST", "/api/sessions", `{"pid":`+itoa(os.Getpid())+`,"name":"HP"}`, nil)
	if rec.Code != 201 {
		t.Fatalf("create session: %d %s", rec.Code, rec.Body)
	}
	id := between(rec.Body.String(), `"id":"`, `"`)
	if rec := do(t, h, "POST", "/api/sessions/"+id+"/cmd", `{"command":"snapshot"}`, nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"matches":1000`) {
		t.Fatalf("cmd: %d %s", rec.Code, rec.Body)
	}
	if rec := do(t, h, "POST", "/api/sessions/"+id+"/cmd", `{"command":"shell id"}`, nil); rec.Code != 400 {
		t.Fatalf("shell: %d", rec.Code)
	}
	if rec := do(t, h, "GET", "/api/sessions", "", nil); !strings.Contains(rec.Body.String(), id) {
		t.Fatalf("list sessions: %s", rec.Body)
	}
	if rec := do(t, h, "DELETE", "/api/sessions/"+id, "", nil); rec.Code != 204 {
		t.Fatalf("delete: %d", rec.Code)
	}
	if rec := do(t, h, "DELETE", "/api/sessions/"+id, "", nil); rec.Code != 404 {
		t.Fatalf("delete again: %d", rec.Code)
	}
}

func TestGameOnlyEnforcement(t *testing.T) {
	h := newTestAppWithAllow(t, nil)

	rec := do(t, h, "POST", "/api/sessions", `{"pid":`+itoa(os.Getpid())+`,"name":"HP"}`, nil)
	if rec.Code != 403 {
		t.Fatalf("expected 403 for non-game session, got %d %s", rec.Code, rec.Body)
	}

	save := do(t, h, "POST", "/api/cheats", `{"label":"HP","address":"0x10","type":"i32","process":"g"}`, nil)
	if save.Code != 200 {
		t.Fatalf("save cheat: %d %s", save.Code, save.Body)
	}
	cid := between(save.Body.String(), `"id":"`, `"`)
	wrec := do(t, h, "POST", "/api/cheats/"+cid+"/write", `{"pid":`+itoa(os.Getpid())+`,"value":"99"}`, nil)
	if wrec.Code != 403 {
		t.Fatalf("expected 403 for non-game cheat write, got %d %s", wrec.Code, wrec.Body)
	}

	prec := do(t, h, "GET", "/api/processes?all=1", "", nil)
	if prec.Code != 200 {
		t.Fatalf("processes: %d %s", prec.Code, prec.Body)
	}
	var procs []ProcInfo
	if err := json.Unmarshal(prec.Body.Bytes(), &procs); err != nil {
		t.Fatalf("decode processes: %v", err)
	}
	for _, p := range procs {
		if !p.IsGame {
			t.Fatalf("non-game process returned: %+v", p)
		}
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func between(s, a, b string) string {
	i := strings.Index(s, a)
	if i < 0 {
		return ""
	}
	s = s[i+len(a):]
	if j := strings.Index(s, b); j >= 0 {
		return s[:j]
	}
	return s
}
