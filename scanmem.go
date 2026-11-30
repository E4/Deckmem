package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var (
	ErrSessionDead = errors.New("scanmem process has exited")
	ErrTimeout     = errors.New("timed out waiting for the scanmem prompt")
	ErrBusy        = errors.New("session is busy with another command")
	ErrTooMany     = errors.New("too many active sessions")
	ErrShutdown    = errors.New("server is shutting down")
)

const (
	startupTimeout = 30 * time.Second
	drainTimeout   = 5 * time.Second
	autoListMax    = 50
)

var (
	// The scanmem prompt is "> " or "<N>> " at the very end of the output,
	// with no trailing newline.
	promptRe  = regexp.MustCompile(`(?:^|\n)(\d*)> ?$`)
	ansiRe    = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07|\x1b[()][0-9A-Za-z]|\x1b[=>78]`)
	matchesRe = regexp.MustCompile(`(?i)we currently have (\d+) match`)
	// Examples of `list` rows across scanmem versions:
	//   [ 0]      55d6c0f4a010,  2 +       12a010,  heap, 100, [I32 I16 ]
	//   [ 1] 7ffd0a3c, 12, [I32 ]
	listRe = regexp.MustCompile(`^\[\s*(\d+)\]\s+(?:0x)?([0-9a-fA-F]+),\s*(?:(\d+)\s*\+\s*(?:0x)?([0-9a-fA-F]+),\s*([^,]*),\s*)?(.*?),\s*\[\s*([^\]]*?)\s*\]\s*$`)
)

// blockedCommands are scanmem commands that are refused because they would
// grant root-level side effects (shell, dump to arbitrary files), never return
// (watch), or break the session model (pid, exit).
var blockedCommands = map[string]string{
	"shell": "runs arbitrary shell commands as root",
	"dump":  "writes arbitrary files as root",
	"watch": "never returns a prompt",
	"pid":   "changes the target; open a new session instead",
	"exit":  "close the tab instead",
	"quit":  "close the tab instead",
	"q":     "close the tab instead",
}

// ListEntry is one parsed row of scanmem's `list` output.
type ListEntry struct {
	Index   int    `json:"index"`
	Address string `json:"address"`
	Value   string `json:"value"`
	Type    string `json:"type"`
	Region  string `json:"region,omitempty"`
	Offset  string `json:"offset,omitempty"`
}

// Result is the outcome of one scanmem command.
type Result struct {
	Command    string      `json:"command"`
	Matches    int         `json:"matches"`
	Output     string      `json:"output"`
	Errors     []string    `json:"errors,omitempty"`
	ParsedList []ListEntry `json:"parsedList"`
	DurationMs int64       `json:"durationMs"`
}

// SessionInfo is the JSON view of a session.
type SessionInfo struct {
	ID          string    `json:"id"`
	PID         int       `json:"pid"`
	Name        string    `json:"name"`
	Process     string    `json:"process"`
	Matches     int       `json:"matches"`
	DataType    string    `json:"dataType"`
	Alive       bool      `json:"alive"`
	TargetAlive bool      `json:"targetAlive"`
	Busy        bool      `json:"busy"`
	Created     time.Time `json:"created"`
	LastCommand string    `json:"lastCommand,omitempty"`
}

// ScanSession owns one persistent scanmem child process.
type ScanSession struct {
	ID      string
	PID     int
	Name    string
	Process string
	Created time.Time

	cmd   *exec.Cmd
	stdin io.WriteCloser
	out   chan []byte   // output chunks from the merged stdout/stderr pipe
	done  chan struct{} // closed when the child exits
	sem   chan struct{} // serializes commands (capacity 1)

	// Guarded by sem.
	buf     bytes.Buffer
	pending bool // a timed-out command may still be producing output

	busy      atomic.Bool
	closeOnce sync.Once

	stateMu  sync.RWMutex
	matches  int
	dataType string
	lastCmd  string
	exitErr  error
}

// pidLocks is the global registry guaranteeing that two sessions targeting
// the same PID never run scanmem commands (and therefore ptrace) at once.
var pidLocks = struct {
	sync.Mutex
	m map[int]chan struct{}
}{m: map[int]chan struct{}{}}

func acquirePID(ctx context.Context, pid int) (func(), error) {
	pidLocks.Lock()
	ch, ok := pidLocks.m[pid]
	if !ok {
		ch = make(chan struct{}, 1)
		pidLocks.m[pid] = ch
	}
	pidLocks.Unlock()
	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func newID() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(b)
}

func buildArgv(cfg *Config, pid int) []string {
	argv := []string{cfg.ScanmemPath, "-p", strconv.Itoa(pid)}
	if cfg.UseSudo {
		argv = append([]string{"sudo", "-n"}, argv...)
	}
	if cfg.UseStdbuf {
		if p, err := exec.LookPath("stdbuf"); err == nil {
			argv = append([]string{p, "-oL", "-eL"}, argv...)
		}
	}
	return argv
}

// startSession spawns scanmem attached to pid and waits for the first prompt.
// On failure the returned Result (if non-nil) carries scanmem's output.
func startSession(ctx context.Context, cfg *Config, pid int, name, process string) (*ScanSession, *Result, error) {
	argv := buildArgv(cfg, pid)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), "TERM=dumb", "LC_ALL=C")

	// stdout and stderr share one pipe so their relative order is preserved.
	pr, pw, err := os.Pipe()
	if err != nil {
		return nil, nil, fmt.Errorf("create pipe: %w", err)
	}
	cmd.Stdout, cmd.Stderr = pw, pw
	stdin, err := cmd.StdinPipe()
	if err != nil {
		pr.Close()
		pw.Close()
		return nil, nil, fmt.Errorf("stdin pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		pr.Close()
		pw.Close()
		return nil, nil, fmt.Errorf("start %s: %w", argv[0], err)
	}
	pw.Close() // the child holds its own copy; we get EOF when it exits

	s := &ScanSession{
		ID:       newID(),
		PID:      pid,
		Name:     name,
		Process:  process,
		Created:  time.Now(),
		cmd:      cmd,
		stdin:    stdin,
		out:      make(chan []byte, 64),
		done:     make(chan struct{}),
		sem:      make(chan struct{}, 1),
		matches:  0,
		dataType: "int",
	}
	go s.readLoop(pr)
	go func() {
		err := cmd.Wait()
		s.stateMu.Lock()
		s.exitErr = err
		s.stateMu.Unlock()
		close(s.done)
	}()

	release, err := acquirePID(ctx, pid)
	if err != nil {
		s.Close()
		return nil, nil, fmt.Errorf("waiting for PID %d lock: %w", pid, err)
	}
	out, n, err := s.readUntilPrompt(startupTimeout)
	release()
	res := s.makeResult("", out, n, 0)
	if err != nil {
		s.Close()
		if errors.Is(err, ErrSessionDead) {
			if ee := s.ExitErr(); ee != nil {
				err = fmt.Errorf("%w (%v)", err, ee)
			}
		}
		return nil, res, fmt.Errorf("scanmem failed to start: %w", err)
	}
	s.setMatches(res.Matches)
	return s, res, nil
}

func (s *ScanSession) readLoop(r *os.File) {
	defer close(s.out)
	defer r.Close()
	for {
		buf := make([]byte, 16<<10)
		n, err := r.Read(buf)
		if n > 0 {
			s.out <- buf[:n]
		}
		if err != nil {
			return
		}
	}
}

// cleanOutput removes ANSI escapes, carriage returns and other control
// characters (readline may emit some even with TERM=dumb).
func cleanOutput(s string) string {
	s = ansiRe.ReplaceAllString(s, "")
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

// readUntilPrompt accumulates output until the scanmem prompt appears at the
// end of the buffer. It returns the output before the prompt and the match
// count shown in the prompt (-1 if absent). Must be called with sem held (or
// during startup before the session is published).
func (s *ScanSession) readUntilPrompt(timeout time.Duration) (string, int, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		text := cleanOutput(s.buf.String())
		if loc := promptRe.FindStringSubmatchIndex(text); loc != nil {
			n := -1
			if loc[3] > loc[2] {
				n, _ = strconv.Atoi(text[loc[2]:loc[3]])
			}
			s.buf.Reset()
			return text[:loc[0]], n, nil
		}
		select {
		case chunk, ok := <-s.out:
			if !ok {
				s.buf.Reset()
				return text, -1, ErrSessionDead
			}
			s.buf.Write(chunk)
		case <-timer.C:
			s.buf.Reset()
			return text, -1, ErrTimeout
		}
	}
}

func isListCommand(c string) bool {
	f := strings.Fields(c)
	return len(f) > 0 && strings.EqualFold(f[0], "list")
}

func parseDataTypeOption(c string) (string, bool) {
	f := strings.Fields(c)
	if len(f) == 3 && strings.EqualFold(f[0], "option") && strings.EqualFold(f[1], "scan_data_type") {
		return strings.ToLower(f[2]), true
	}
	return "", false
}

func parseList(out string) []ListEntry {
	entries := []ListEntry{}
	for _, line := range strings.Split(out, "\n") {
		m := listRe.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		idx, _ := strconv.Atoi(m[1])
		entries = append(entries, ListEntry{
			Index:   idx,
			Address: strings.ToLower(m[2]),
			Region:  strings.TrimSpace(m[5]),
			Offset:  strings.ToLower(m[4]),
			Value:   strings.TrimSpace(m[6]),
			Type:    strings.Join(strings.Fields(m[7]), " "),
		})
	}
	return entries
}

func (s *ScanSession) makeResult(command, out string, n int, d time.Duration) *Result {
	// Strip an echoed command line, if the scanmem build echoes input.
	if command != "" {
		if first, rest, ok := strings.Cut(out, "\n"); ok && strings.TrimSpace(first) == command {
			out = rest
		} else if !ok && strings.TrimSpace(out) == command {
			out = ""
		}
	}
	out = strings.Trim(out, "\n")
	res := &Result{Command: command, Output: out, DurationMs: d.Milliseconds()}
	for _, line := range strings.Split(out, "\n") {
		l := strings.TrimSpace(line)
		if len(l) >= 6 && strings.EqualFold(l[:6], "error:") {
			res.Errors = append(res.Errors, strings.TrimSpace(l[6:]))
		}
	}
	switch {
	case n >= 0:
		res.Matches = n
	default:
		if m := matchesRe.FindAllStringSubmatch(out, -1); len(m) > 0 {
			res.Matches, _ = strconv.Atoi(m[len(m)-1][1])
		} else {
			res.Matches = s.Matches()
		}
	}
	if isListCommand(command) {
		res.ParsedList = parseList(out)
	}
	return res
}

// Exec sends one command and waits for the next prompt. ctx bounds only the
// wait for locks; once a command is written it runs until the prompt, the
// timeout, or the child's death, so client disconnects cannot desync output.
func (s *ScanSession) Exec(ctx context.Context, command string, timeout time.Duration) (*Result, error) {
	select {
	case s.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ErrBusy
	}
	defer func() { <-s.sem }()

	if !s.Alive() {
		return nil, ErrSessionDead
	}
	s.busy.Store(true)
	defer s.busy.Store(false)

	release, err := acquirePID(ctx, s.PID)
	if err != nil {
		return nil, fmt.Errorf("another session is using PID %d: %w", s.PID, ErrBusy)
	}
	defer release()

	if s.pending {
		if _, _, err := s.readUntilPrompt(drainTimeout); err != nil {
			if errors.Is(err, ErrSessionDead) {
				return nil, err
			}
			return nil, fmt.Errorf("previous command still running: %w", ErrBusy)
		}
		s.pending = false
	}

	start := time.Now()
	if _, err := io.WriteString(s.stdin, command+"\n"); err != nil {
		return nil, fmt.Errorf("%w: write stdin: %v", ErrSessionDead, err)
	}
	out, n, err := s.readUntilPrompt(timeout)
	res := s.makeResult(command, out, n, time.Since(start))
	if err != nil {
		if errors.Is(err, ErrTimeout) {
			s.pending = true
		}
		return res, err
	}

	s.stateMu.Lock()
	s.matches = res.Matches
	s.lastCmd = command
	if dt, ok := parseDataTypeOption(command); ok && len(res.Errors) == 0 {
		s.dataType = dt
	}
	s.stateMu.Unlock()
	return res, nil
}

func (s *ScanSession) Alive() bool {
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

func (s *ScanSession) Matches() int {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.matches
}

func (s *ScanSession) setMatches(n int) {
	s.stateMu.Lock()
	s.matches = n
	s.stateMu.Unlock()
}

func (s *ScanSession) ExitErr() error {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.exitErr
}

func (s *ScanSession) Info() SessionInfo {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return SessionInfo{
		ID:          s.ID,
		PID:         s.PID,
		Name:        s.Name,
		Process:     s.Process,
		Matches:     s.matches,
		DataType:    s.dataType,
		Alive:       s.Alive(),
		TargetAlive: pidExists(s.PID),
		Busy:        s.busy.Load(),
		Created:     s.Created,
		LastCommand: s.lastCmd,
	}
}

// Close terminates the scanmem child: polite "exit" + EOF first, then
// SIGTERM (which sudo relays to scanmem), then SIGKILL.
func (s *ScanSession) Close() {
	s.closeOnce.Do(func() {
		defer func() {
			// Keep draining so the reader goroutine can never block forever.
			go func() {
				for range s.out {
				}
			}()
		}()
		_, _ = io.WriteString(s.stdin, "exit\n")
		_ = s.stdin.Close()
		if s.waitDone(2 * time.Second) {
			return
		}
		_ = s.cmd.Process.Signal(syscall.SIGTERM)
		if s.waitDone(3 * time.Second) {
			return
		}
		_ = s.cmd.Process.Kill()
		if !s.waitDone(3 * time.Second) {
			log.Printf("session %s: scanmem (pid %d) did not exit", s.ID, s.cmd.Process.Pid)
		}
	})
}

func (s *ScanSession) waitDone(d time.Duration) bool {
	select {
	case <-s.done:
		return true
	case <-time.After(d):
		return false
	}
}

// sanitizeCommand validates a raw command before it is sent to scanmem.
func sanitizeCommand(c string) (string, error) {
	c = strings.TrimSpace(c)
	if c == "" {
		return "", errors.New("empty command")
	}
	if len(c) > 4096 {
		return "", errors.New("command too long")
	}
	if strings.ContainsAny(c, "\r\n\x00") {
		return "", errors.New("command must be a single line")
	}
	verb := strings.ToLower(strings.Fields(c)[0])
	if why, bad := blockedCommands[verb]; bad {
		return "", fmt.Errorf("command %q is not allowed: %s", verb, why)
	}
	if strings.HasPrefix(verb, "!") {
		return "", errors.New("shell escapes are not allowed")
	}
	return c, nil
}

// Manager tracks all live sessions.
type Manager struct {
	cfg      *Config
	mu       sync.RWMutex
	sessions map[string]*ScanSession
	closed   bool
}

func NewManager(cfg *Config) *Manager {
	return &Manager{cfg: cfg, sessions: map[string]*ScanSession{}}
}

func (m *Manager) Create(ctx context.Context, pid int, name string) (*ScanSession, *Result, error) {
	m.mu.RLock()
	n, closed := len(m.sessions), m.closed
	m.mu.RUnlock()
	if closed {
		return nil, nil, ErrShutdown
	}
	if n >= m.cfg.MaxSessions {
		return nil, nil, fmt.Errorf("%w (max %d)", ErrTooMany, m.cfg.MaxSessions)
	}
	s, res, err := startSession(ctx, m.cfg, pid, name, processName(pid))
	if err != nil {
		return nil, res, err
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		s.Close()
		return nil, nil, ErrShutdown
	}
	m.sessions[s.ID] = s
	m.mu.Unlock()
	log.Printf("session %s (%q) attached to PID %d [%s]", s.ID, name, pid, s.Process)
	return s, res, nil
}

// StartEphemeral starts an unregistered session (used for one-off writes).
func (m *Manager) StartEphemeral(ctx context.Context, pid int) (*ScanSession, error) {
	m.mu.RLock()
	closed := m.closed
	m.mu.RUnlock()
	if closed {
		return nil, ErrShutdown
	}
	s, res, err := startSession(ctx, m.cfg, pid, "ephemeral", processName(pid))
	if err != nil && res != nil && res.Output != "" {
		err = fmt.Errorf("%w: %s", err, lastLines(res.Output, 3))
	}
	return s, err
}

func (m *Manager) Get(id string) *ScanSession {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.sessions[id]
}

// FindByPID returns a live session attached to pid, preferring idle ones.
func (m *Manager) FindByPID(pid int) *ScanSession {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var found *ScanSession
	for _, s := range m.sessions {
		if s.PID != pid || !s.Alive() {
			continue
		}
		if !s.busy.Load() {
			return s
		}
		found = s
	}
	return found
}

func (m *Manager) List() []SessionInfo {
	m.mu.RLock()
	list := make([]*ScanSession, 0, len(m.sessions))
	for _, s := range m.sessions {
		list = append(list, s)
	}
	m.mu.RUnlock()
	sort.Slice(list, func(i, j int) bool { return list[i].Created.Before(list[j].Created) })
	out := make([]SessionInfo, len(list))
	for i, s := range list {
		out[i] = s.Info()
	}
	return out
}

func (m *Manager) Remove(id string) bool {
	m.mu.Lock()
	s, ok := m.sessions[id]
	delete(m.sessions, id)
	m.mu.Unlock()
	if ok {
		s.Close()
		log.Printf("session %s closed", id)
	}
	return ok
}

func (m *Manager) CloseAll() {
	m.mu.Lock()
	m.closed = true
	all := make([]*ScanSession, 0, len(m.sessions))
	for id, s := range m.sessions {
		all = append(all, s)
		delete(m.sessions, id)
	}
	m.mu.Unlock()
	var wg sync.WaitGroup
	for _, s := range all {
		wg.Add(1)
		go func(s *ScanSession) {
			defer wg.Done()
			s.Close()
		}(s)
	}
	wg.Wait()
	if len(all) > 0 {
		log.Printf("closed %d scanmem session(s)", len(all))
	}
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}
