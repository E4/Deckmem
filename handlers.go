package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// App wires configuration, the session manager and the cheat store to HTTP.
type App struct {
	cfg        *Config
	mgr        *Manager
	cheats     *CheatStore
	pidAllowed func(int) bool
}

func (a *App) isAllowedPID(pid int) bool {
	if a.pidAllowed != nil {
		return a.pidAllowed(pid)
	}
	return isGamePID(pid)
}

const (
	maxBodyBytes = 64 << 10
	lockWait     = 15 * time.Second
)

func (a *App) routes() (http.Handler, error) {
	sub, err := fs.Sub(staticFiles, "static")
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	files := http.FileServerFS(sub)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		files.ServeHTTP(w, r)
	})

	mux.HandleFunc("GET /api/processes", a.handleProcesses)
	mux.HandleFunc("GET /api/sessions", a.handleListSessions)
	mux.HandleFunc("POST /api/sessions", a.handleCreateSession)
	mux.HandleFunc("DELETE /api/sessions/{id}", a.handleDeleteSession)
	mux.HandleFunc("POST /api/sessions/{id}/cmd", a.handleSessionCmd)
	mux.HandleFunc("GET /api/cheats", a.handleListCheats)
	mux.HandleFunc("POST /api/cheats", a.handleSaveCheat)
	mux.HandleFunc("DELETE /api/cheats/{id}", a.handleDeleteCheat)
	mux.HandleFunc("POST /api/cheats/{id}/write", a.handleWriteCheat)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "no such endpoint")
	})

	return securityHeaders(a.basicAuth(sameOrigin(mux))), nil
}

// ---------- middleware ----------

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (a *App) basicAuth(next http.Handler) http.Handler {
	wantUser := sha256.Sum256([]byte(a.cfg.User))
	wantPass := sha256.Sum256([]byte(a.cfg.Pass))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		gotUser, gotPass := sha256.Sum256([]byte(u)), sha256.Sum256([]byte(p))
		userOK := subtle.ConstantTimeCompare(gotUser[:], wantUser[:]) == 1
		passOK := subtle.ConstantTimeCompare(gotPass[:], wantPass[:]) == 1
		if !ok || !userOK || !passOK {
			if ok {
				log.Printf("auth failure from %s", r.RemoteAddr)
				time.Sleep(400 * time.Millisecond) // slow down guessing
			}
			w.Header().Set("WWW-Authenticate", `Basic realm="Deckmem", charset="UTF-8"`)
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// sameOrigin rejects cross-site state-changing requests (CSRF defence in
// depth on top of Basic Auth) and requires JSON bodies for POST.
func sameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if origin := r.Header.Get("Origin"); origin != "" {
				u, err := url.Parse(origin)
				if err != nil || !strings.EqualFold(u.Host, r.Host) {
					writeError(w, http.StatusForbidden, "cross-origin request rejected")
					return
				}
			}
			if r.Method == http.MethodPost {
				mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
				if mt != "application/json" {
					writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// ---------- helpers ----------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("request body is empty")
		}
		return fmt.Errorf("invalid JSON: %w", err)
	}
	return nil
}

func statusFor(err error) int {
	switch {
	case errors.Is(err, ErrSessionDead):
		return http.StatusGone
	case errors.Is(err, ErrTimeout):
		return http.StatusGatewayTimeout
	case errors.Is(err, ErrBusy), errors.Is(err, context.DeadlineExceeded):
		return http.StatusConflict
	case errors.Is(err, ErrTooMany), errors.Is(err, ErrShutdown):
		return http.StatusServiceUnavailable
	default:
		return http.StatusBadGateway
	}
}

// ---------- processes ----------

func (a *App) handleProcesses(w http.ResponseWriter, r *http.Request) {
	procs, err := listProcesses()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, procs)
}

// ---------- sessions ----------

func (a *App) handleListSessions(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, a.mgr.List())
}

type createSessionResp struct {
	SessionInfo
	Output string `json:"output"`
}

func (a *App) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PID  int    `json:"pid"`
		Name string `json:"name"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.PID <= 1 {
		writeError(w, http.StatusBadRequest, "a valid pid is required")
		return
	}
	if !pidExists(req.PID) {
		writeError(w, http.StatusNotFound, fmt.Sprintf("process %d not found", req.PID))
		return
	}
	if !a.isAllowedPID(req.PID) {
		writeError(w, http.StatusForbidden, fmt.Sprintf("process %d is not an allowed game process", req.PID))
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		req.Name = fmt.Sprintf("Scan %d", len(a.mgr.List())+1)
	}
	if len(req.Name) > 40 {
		req.Name = req.Name[:40]
	}

	ctx, cancel := context.WithTimeout(r.Context(), lockWait)
	defer cancel()
	s, res, err := a.mgr.Create(ctx, req.PID, req.Name)
	if err != nil {
		resp := map[string]any{"error": err.Error()}
		if res != nil {
			resp["output"] = res.Output
		}
		writeJSON(w, statusFor(err), resp)
		return
	}
	writeJSON(w, http.StatusCreated, createSessionResp{SessionInfo: s.Info(), Output: res.Output})
}

func (a *App) handleDeleteSession(w http.ResponseWriter, r *http.Request) {
	if !a.mgr.Remove(r.PathValue("id")) {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type cmdResp struct {
	*Result
	Alive bool   `json:"alive"`
	Error string `json:"error,omitempty"`
}

func (a *App) handleSessionCmd(w http.ResponseWriter, r *http.Request) {
	s := a.mgr.Get(r.PathValue("id"))
	if s == nil {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}
	var req struct {
		Command string `json:"command"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	cmd, err := sanitizeCommand(req.Command)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), lockWait)
	defer cancel()
	res, err := s.Exec(ctx, cmd, a.cfg.CmdTimeout)
	if res == nil {
		res = &Result{Command: cmd, Matches: s.Matches()}
	}
	resp := cmdResp{Result: res, Alive: s.Alive()}
	if err != nil {
		resp.Error = err.Error()
		writeJSON(w, statusFor(err), resp)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// ---------- cheats ----------

func (a *App) handleListCheats(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, a.cheats.List(r.URL.Query().Get("process")))
}

func (a *App) handleSaveCheat(w http.ResponseWriter, r *http.Request) {
	var c Cheat
	if err := decodeJSON(w, r, &c); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	saved, err := a.cheats.Upsert(c)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, saved)
}

func (a *App) handleDeleteCheat(w http.ResponseWriter, r *http.Request) {
	ok, err := a.cheats.Delete(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "cheat not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleWriteCheat writes a saved address via scanmem's `write` command,
// reusing a session attached to the PID or spawning a short-lived one.
func (a *App) handleWriteCheat(w http.ResponseWriter, r *http.Request) {
	c, ok := a.cheats.Get(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "cheat not found")
		return
	}
	var req struct {
		PID   int    `json:"pid"`
		Value string `json:"value"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.PID <= 1 || !pidExists(req.PID) {
		writeError(w, http.StatusBadRequest, "select a running target process first")
		return
	}
	if !a.isAllowedPID(req.PID) {
		writeError(w, http.StatusForbidden, fmt.Sprintf("process %d is not an allowed game process", req.PID))
		return
	}
	if strings.TrimSpace(req.Value) == "" {
		req.Value = c.LastValue
	}
	val, err := validateValue(req.Value)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	command := fmt.Sprintf("write %s %s %s", c.Type, c.Address, val)

	ctx, cancel := context.WithTimeout(r.Context(), lockWait)
	defer cancel()
	s := a.mgr.FindByPID(req.PID)
	if s == nil {
		es, err := a.mgr.StartEphemeral(ctx, req.PID)
		if err != nil {
			writeJSON(w, statusFor(err), map[string]string{"error": err.Error()})
			return
		}
		defer es.Close()
		s = es
	}
	res, err := s.Exec(ctx, command, a.cfg.CmdTimeout)
	if err != nil {
		resp := map[string]any{"error": err.Error()}
		if res != nil {
			resp["output"] = res.Output
		}
		writeJSON(w, statusFor(err), resp)
		return
	}
	if len(res.Errors) > 0 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": res.Errors[0], "output": res.Output})
		return
	}
	if err := a.cheats.SetLastValue(c.ID, val); err != nil {
		log.Printf("cheat %s: save last value: %v", c.ID, err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "command": command, "output": res.Output, "value": val})
}
