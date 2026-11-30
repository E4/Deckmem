// Command deckmem is a single-binary, mobile-first HTTPS web UI around the
// Linux scanmem CLI, intended to run on a Steam Deck and be used from a phone.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"embed"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

//go:embed static
var staticFiles embed.FS

var version = "1.0.0"

// Config holds all runtime configuration. Every flag can also be set through
// an environment variable; flags take precedence.
type Config struct {
	Listen      string
	CertFile    string
	KeyFile     string
	ScanmemPath string
	UseSudo     bool
	UseStdbuf   bool
	CheatsFile  string
	PassFile    string
	CmdTimeout  time.Duration
	MaxSessions int

	User          string
	Pass          string
	PassGenerated bool
	PassFromFile  bool
}

func envOr(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

func envBool(key string, def bool) bool {
	v, ok := os.LookupEnv(key)
	if !ok {
		return def
	}
	b, err := strconv.ParseBool(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return b
}

func envInt(key string, def int) int {
	v, err := strconv.Atoi(envOr(key, ""))
	if err != nil {
		return def
	}
	return v
}

func envDuration(key string, def time.Duration) time.Duration {
	d, err := time.ParseDuration(envOr(key, ""))
	if err != nil {
		return def
	}
	return d
}

func loadConfig() (*Config, error) {
	cfg := &Config{}
	flag.StringVar(&cfg.Listen, "listen", envOr("DECKMEM_LISTEN", ":8443"), "listen address [env DECKMEM_LISTEN]")
	flag.StringVar(&cfg.CertFile, "cert", envOr("DECKMEM_CERT", "cert.pem"), "TLS certificate path (generated if missing) [env DECKMEM_CERT]")
	flag.StringVar(&cfg.KeyFile, "key", envOr("DECKMEM_KEY", "key.pem"), "TLS private key path (generated if missing) [env DECKMEM_KEY]")
	flag.StringVar(&cfg.ScanmemPath, "scanmem", envOr("DECKMEM_SCANMEM", "/usr/bin/scanmem"), "path to scanmem binary [env DECKMEM_SCANMEM]")
	flag.BoolVar(&cfg.UseSudo, "sudo", envBool("DECKMEM_SUDO", true), "run scanmem via 'sudo -n' (ignored when running as root) [env DECKMEM_SUDO]")
	flag.BoolVar(&cfg.UseStdbuf, "stdbuf", envBool("DECKMEM_STDBUF", true), "wrap scanmem with 'stdbuf -oL -eL' when available [env DECKMEM_STDBUF]")
	flag.StringVar(&cfg.CheatsFile, "cheats", envOr("DECKMEM_CHEATS", "cheats.json"), "saved addresses file [env DECKMEM_CHEATS]")
	flag.StringVar(&cfg.PassFile, "password-file", envOr("DECKMEM_PASS_FILE", "deckmem.pass"), "where a generated password is stored when DECKMEM_PASS is unset [env DECKMEM_PASS_FILE]")
	flag.DurationVar(&cfg.CmdTimeout, "timeout", envDuration("DECKMEM_TIMEOUT", 120*time.Second), "max time to wait for a single scanmem command [env DECKMEM_TIMEOUT]")
	flag.IntVar(&cfg.MaxSessions, "max-sessions", envInt("DECKMEM_MAX_SESSIONS", 8), "maximum concurrent scan sessions [env DECKMEM_MAX_SESSIONS]")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("deckmem", version)
		os.Exit(0)
	}
	if cfg.CmdTimeout < 5*time.Second {
		return nil, fmt.Errorf("-timeout must be at least 5s (got %s)", cfg.CmdTimeout)
	}
	if cfg.MaxSessions < 1 {
		return nil, fmt.Errorf("-max-sessions must be >= 1")
	}
	if os.Geteuid() == 0 {
		cfg.UseSudo = false
	}

	cfg.User = envOr("DECKMEM_USER", "deck")
	cfg.Pass = os.Getenv("DECKMEM_PASS")
	if cfg.Pass == "" {
		p, generated, err := loadOrCreatePassword(cfg.PassFile)
		if err != nil {
			return nil, err
		}
		cfg.Pass, cfg.PassGenerated, cfg.PassFromFile = p, generated, !generated
	}
	return cfg, nil
}

// loadOrCreatePassword returns the password stored in path, or generates a
// random one and persists it (0600) so it survives service restarts.
func loadOrCreatePassword(path string) (string, bool, error) {
	if b, err := os.ReadFile(path); err == nil {
		if p := strings.TrimSpace(string(b)); p != "" {
			return p, false, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", false, fmt.Errorf("read password file: %w", err)
	}
	const alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	var sb strings.Builder
	for i := 0; i < 20; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return "", false, fmt.Errorf("generate password: %w", err)
		}
		sb.WriteByte(alphabet[n.Int64()])
	}
	p := sb.String()
	if err := writeFileAtomic(path, []byte(p+"\n"), 0o600); err != nil {
		return "", false, fmt.Errorf("store generated password: %w", err)
	}
	return p, true, nil
}

// handshakeNoiseFilter drops the "TLS handshake error" lines that browsers
// cause every time they reject the self-signed certificate.
type handshakeNoiseFilter struct{}

func (handshakeNoiseFilter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("TLS handshake error")) {
		return len(p), nil
	}
	log.Print(string(p))
	return len(p), nil
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("deckmem: ")

	cfg, err := loadConfig()
	if err != nil {
		log.Fatal(err)
	}

	ci, err := ensureCert(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		log.Fatalf("tls: %v", err)
	}

	cheats, err := NewCheatStore(cfg.CheatsFile)
	if err != nil {
		log.Fatalf("cheats: %v", err)
	}

	mgr := NewManager(cfg)
	app := &App{cfg: cfg, mgr: mgr, cheats: cheats}
	handler, err := app.routes()
	if err != nil {
		log.Fatal(err)
	}

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      cfg.CmdTimeout + 30*time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
		ErrorLog:          log.New(handshakeNoiseFilter{}, "", 0),
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}

	printBanner(cfg, ci)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ServeTLS(ln, cfg.CertFile, cfg.KeyFile) }()

	select {
	case err := <-errCh:
		mgr.CloseAll()
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server: %v", err)
		}
		return
	case <-ctx.Done():
		log.Println("signal received, shutting down")
	}

	// Kill scanmem children first so in-flight requests return promptly.
	mgr.CloseAll()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("shutdown: %v", err)
	}
	log.Println("bye")
}

func printBanner(cfg *Config, ci *certInfo) {
	_, port, err := net.SplitHostPort(cfg.Listen)
	if err != nil || port == "" {
		port = "8443"
	}
	fmt.Printf("\nDeckmem %s listening on %s\n", version, cfg.Listen)
	for _, ip := range lanIPv4s() {
		fmt.Printf("  -> https://%s:%s/\n", ip, port)
	}
	if h, err := os.Hostname(); err == nil && h != "" {
		fmt.Printf("  -> https://%s.local:%s/\n", strings.ToLower(h), port)
	}
	fmt.Printf("TLS cert SHA-256: %s (expires %s)\n", ci.Fingerprint, ci.NotAfter.Format("2006-01-02"))
	fmt.Printf("Login user: %s\n", cfg.User)
	switch {
	case cfg.PassGenerated:
		fmt.Printf("Login password (generated, saved to %s): %s\n", cfg.PassFile, cfg.Pass)
	case cfg.PassFromFile:
		fmt.Printf("Login password: stored in %s\n", cfg.PassFile)
	default:
		fmt.Println("Login password: from DECKMEM_PASS")
	}
	mode := "direct"
	if cfg.UseSudo {
		mode = "sudo -n"
	}
	fmt.Printf("scanmem: %s (%s), command timeout %s\n\n", cfg.ScanmemPath, mode, cfg.CmdTimeout)
}
