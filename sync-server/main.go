// Command sync-server runs the boring sync service.
//
//	go run . --data .\data
//
// Then start the browser with:
//
//	chrome.exe --sync-url=http://localhost:8295/v1
//
// It listens on 127.0.0.1 by default. Serving other machines needs TLS,
// because every request carries the bearer token that guards a chain:
//
//	go run . --addr :8295 --tls-cert cert.pem --tls-key key.pem
//
// Each device must send that token as "Authorization: Bearer <token>".
// The server hashes it to decide which chain the request belongs to, so
// two devices sharing a chain must send exactly the same token, and a
// request without one is refused.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/JD-D3V/boring-web-browser/sync-server/server"
	"github.com/JD-D3V/boring-web-browser/sync-server/store"
)

const (
	defaultAddr              = "127.0.0.1:8295"
	defaultDataDir           = "data"
	defaultReadHeaderTimeout = 10 * time.Second
	defaultReadTimeout       = 30 * time.Second
	defaultWriteTimeout      = 30 * time.Second
	defaultIdleTimeout       = 120 * time.Second
	defaultShutdownTimeout   = 15 * time.Second
	defaultMaxHeaderBytes    = 64 << 10
)

type config struct {
	Addr              string
	DataDir           string
	TLSCert           string
	TLSKey            string
	Insecure          bool
	MaxBodyBytes      int64
	RateLimit         float64
	RateBurst         int
	RateMaxEntries    int
	RateIdleTTL       time.Duration
	TrustProxyHeaders bool
	TrustedProxies    []netip.Prefix
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	ShutdownTimeout   time.Duration
	Metrics           bool
	Healthcheck       bool
	HealthcheckURL    string
}

func (c config) useTLS() bool {
	return c.TLSCert != "" && c.TLSKey != ""
}

// loopback reports whether the listen address stays on this machine.
// Anything else is reachable by other people, and the bearer token that
// guards a sync chain must not cross a network in the clear.
func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	switch host {
	case "localhost":
		return true
	case "":
		// A bare ":8295" listens on every interface.
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func envString(getenv func(string) string, key, fallback string) string {
	if v := strings.TrimSpace(getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(getenv func(string) string, key string, fallback bool) (bool, error) {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return fallback, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("invalid %s=%q: %w", key, v, err)
	}
	return b, nil
}

func envInt(getenv func(string) string, key string, fallback int) (int, error) {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("invalid %s=%q: %w", key, v, err)
	}
	return n, nil
}

func envInt64(getenv func(string) string, key string, fallback int64) (int64, error) {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid %s=%q: %w", key, v, err)
	}
	return n, nil
}

func envFloat64(getenv func(string) string, key string, fallback float64) (float64, error) {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return fallback, nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid %s=%q: %w", key, v, err)
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, fmt.Errorf("invalid %s=%q: must be finite", key, v)
	}
	return f, nil
}

func envDuration(getenv func(string) string, key string, fallback time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("invalid %s=%q: %w", key, v, err)
	}
	return d, nil
}

func parseConfig(args []string, getenv func(string) string, out io.Writer) (config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if out == nil {
		out = io.Discard
	}

	insecureDefault, err := envBool(getenv, "SYNC_INSECURE", false)
	if err != nil {
		return config{}, err
	}
	maxBodyDefault, err := envInt64(getenv, "SYNC_MAX_BODY_BYTES", server.DefaultMaxBodyBytes)
	if err != nil {
		return config{}, err
	}
	rateLimitDefault, err := envFloat64(getenv, "SYNC_RATE_LIMIT", server.DefaultRateLimitPerSecond)
	if err != nil {
		return config{}, err
	}
	rateBurstDefault, err := envInt(getenv, "SYNC_RATE_BURST", server.DefaultRateLimitBurst)
	if err != nil {
		return config{}, err
	}
	rateMaxEntriesDefault, err := envInt(getenv, "SYNC_RATE_MAX_ENTRIES", server.DefaultRateLimitMaxEntries)
	if err != nil {
		return config{}, err
	}
	rateIdleTTLDefault, err := envDuration(getenv, "SYNC_RATE_IDLE_TTL", server.DefaultRateLimitIdleTTL)
	if err != nil {
		return config{}, err
	}
	trustProxyDefault, err := envBool(getenv, "SYNC_TRUST_PROXY_HEADERS", false)
	if err != nil {
		return config{}, err
	}
	readHeaderDefault, err := envDuration(getenv, "SYNC_READ_HEADER_TIMEOUT", defaultReadHeaderTimeout)
	if err != nil {
		return config{}, err
	}
	readDefault, err := envDuration(getenv, "SYNC_READ_TIMEOUT", defaultReadTimeout)
	if err != nil {
		return config{}, err
	}
	writeDefault, err := envDuration(getenv, "SYNC_WRITE_TIMEOUT", defaultWriteTimeout)
	if err != nil {
		return config{}, err
	}
	idleDefault, err := envDuration(getenv, "SYNC_IDLE_TIMEOUT", defaultIdleTimeout)
	if err != nil {
		return config{}, err
	}
	shutdownDefault, err := envDuration(getenv, "SYNC_SHUTDOWN_TIMEOUT", defaultShutdownTimeout)
	if err != nil {
		return config{}, err
	}
	metricsDefault, err := envBool(getenv, "SYNC_METRICS", true)
	if err != nil {
		return config{}, err
	}

	fs := flag.NewFlagSet("sync-server", flag.ContinueOnError)
	fs.SetOutput(out)

	cfg := config{}
	var trustedProxiesRaw string

	fs.StringVar(&cfg.Addr, "addr", envString(getenv, "SYNC_ADDR", defaultAddr),
		"address to listen on (env: SYNC_ADDR)")
	fs.StringVar(&cfg.DataDir, "data", envString(getenv, "SYNC_DATA_DIR", defaultDataDir),
		"folder to keep the encrypted items in (env: SYNC_DATA_DIR)")
	fs.StringVar(&cfg.TLSCert, "tls-cert", envString(getenv, "SYNC_TLS_CERT", ""),
		"TLS certificate file (env: SYNC_TLS_CERT)")
	fs.StringVar(&cfg.TLSKey, "tls-key", envString(getenv, "SYNC_TLS_KEY", ""),
		"TLS private key file (env: SYNC_TLS_KEY)")
	fs.BoolVar(&cfg.Insecure, "insecure", insecureDefault,
		"allow serving without TLS on a non-loopback address (env: SYNC_INSECURE)")
	fs.Int64Var(&cfg.MaxBodyBytes, "max-body-bytes", maxBodyDefault,
		"maximum sync request body size in bytes (env: SYNC_MAX_BODY_BYTES)")
	fs.Float64Var(&cfg.RateLimit, "rate-limit", rateLimitDefault,
		"per-IP rate limit in requests per second; 0 disables (env: SYNC_RATE_LIMIT)")
	fs.IntVar(&cfg.RateBurst, "rate-burst", rateBurstDefault,
		"per-IP token-bucket burst size (env: SYNC_RATE_BURST)")
	fs.IntVar(&cfg.RateMaxEntries, "rate-max-entries", rateMaxEntriesDefault,
		"maximum tracked client IPs in the rate limiter (env: SYNC_RATE_MAX_ENTRIES)")
	fs.DurationVar(&cfg.RateIdleTTL, "rate-idle-ttl", rateIdleTTLDefault,
		"evict idle rate-limiter entries after this duration (env: SYNC_RATE_IDLE_TTL)")
	fs.BoolVar(&cfg.TrustProxyHeaders, "trust-proxy-headers", trustProxyDefault,
		"trust X-Forwarded-For and X-Real-IP from reverse proxies (env: SYNC_TRUST_PROXY_HEADERS)")
	fs.StringVar(&trustedProxiesRaw, "trusted-proxies", envString(getenv, "SYNC_TRUSTED_PROXIES", ""),
		"comma-separated proxy IPs or CIDRs allowed to set forwarded headers (env: SYNC_TRUSTED_PROXIES)")
	fs.DurationVar(&cfg.ReadHeaderTimeout, "read-header-timeout", readHeaderDefault,
		"maximum time to read HTTP request headers (env: SYNC_READ_HEADER_TIMEOUT)")
	fs.DurationVar(&cfg.ReadTimeout, "read-timeout", readDefault,
		"maximum time to read the full HTTP request (env: SYNC_READ_TIMEOUT)")
	fs.DurationVar(&cfg.WriteTimeout, "write-timeout", writeDefault,
		"maximum time to write the HTTP response (env: SYNC_WRITE_TIMEOUT)")
	fs.DurationVar(&cfg.IdleTimeout, "idle-timeout", idleDefault,
		"maximum time to keep idle keep-alive connections open (env: SYNC_IDLE_TIMEOUT)")
	fs.DurationVar(&cfg.ShutdownTimeout, "shutdown-timeout", shutdownDefault,
		"maximum time to drain active requests on shutdown (env: SYNC_SHUTDOWN_TIMEOUT)")
	fs.BoolVar(&cfg.Metrics, "metrics", metricsDefault,
		"serve Prometheus text metrics on /metrics (env: SYNC_METRICS)")
	fs.BoolVar(&cfg.Healthcheck, "healthcheck", false,
		"probe /healthz on the configured server address and exit 0 or 1")
	fs.StringVar(&cfg.HealthcheckURL, "healthcheck-url", envString(getenv, "SYNC_HEALTHCHECK_URL", ""),
		"explicit URL for --healthcheck (env: SYNC_HEALTHCHECK_URL)")

	if err := fs.Parse(args); err != nil {
		return config{}, err
	}

	trusted, err := server.ParseTrustedProxies(trustedProxiesRaw)
	if err != nil {
		return config{}, err
	}
	cfg.TrustedProxies = trusted

	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		return config{}, errors.New("both --tls-cert and --tls-key must be set together")
	}
	if cfg.Healthcheck {
		return cfg, nil
	}

	if cfg.MaxBodyBytes <= 0 {
		return config{}, errors.New("--max-body-bytes must be positive")
	}
	if math.IsNaN(cfg.RateLimit) || math.IsInf(cfg.RateLimit, 0) || cfg.RateLimit < 0 {
		return config{}, errors.New("--rate-limit must be a finite number >= 0")
	}
	if cfg.RateLimit > 0 {
		if cfg.RateBurst <= 0 {
			return config{}, errors.New("--rate-burst must be positive when rate limiting is enabled")
		}
		if cfg.RateMaxEntries <= 0 {
			return config{}, errors.New("--rate-max-entries must be positive when rate limiting is enabled")
		}
		if cfg.RateIdleTTL <= 0 {
			return config{}, errors.New("--rate-idle-ttl must be positive when rate limiting is enabled")
		}
	}
	if cfg.ReadHeaderTimeout <= 0 || cfg.ReadTimeout <= 0 || cfg.WriteTimeout <= 0 || cfg.IdleTimeout <= 0 || cfg.ShutdownTimeout <= 0 {
		return config{}, errors.New("all HTTP and shutdown timeouts must be positive")
	}

	if !cfg.useTLS() && !loopback(cfg.Addr) && !cfg.Insecure {
		return config{}, fmt.Errorf(
			"refusing to serve %s without TLS: the bearer token would cross "+
				"the network in the clear. Pass --tls-cert and --tls-key, "+
				"listen on 127.0.0.1, or pass --insecure if you have TLS in front",
			cfg.Addr,
		)
	}

	return cfg, nil
}

func (c config) serverConfig() server.Config {
	return server.Config{
		MaxBodyBytes:        c.MaxBodyBytes,
		RateLimitPerSecond:  c.RateLimit,
		RateLimitBurst:      c.RateBurst,
		RateLimitMaxEntries: c.RateMaxEntries,
		RateLimitIdleTTL:    c.RateIdleTTL,
		DisableRateLimit:    c.RateLimit == 0,
		DisableMetrics:      !c.Metrics,
		TrustProxyHeaders:   c.TrustProxyHeaders,
		TrustedProxies:      c.TrustedProxies,
	}
}

func newHTTPServer(cfg config, handler http.Handler) *http.Server {
	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           handler,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		MaxHeaderBytes:    defaultMaxHeaderBytes,
	}
	if cfg.useTLS() {
		srv.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
	}
	return srv
}

func healthcheckURL(cfg config) (string, error) {
	if cfg.HealthcheckURL != "" {
		return cfg.HealthcheckURL, nil
	}
	host, port, err := net.SplitHostPort(cfg.Addr)
	if err != nil {
		return "", fmt.Errorf("invalid listen address %q: %w", cfg.Addr, err)
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	scheme := "http"
	if cfg.useTLS() {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s/healthz", scheme, net.JoinHostPort(host, port)), nil
}

func runHealthcheck(ctx context.Context, rawURL string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck returned status %d", resp.StatusCode)
	}
	return nil
}

// run serves HTTP/HTTPS on ln until ctx is canceled or the server exits.
// On cancellation it drains active requests within cfg.ShutdownTimeout and
// then closes the store cleanly.
func run(ctx context.Context, cfg config, st *store.Store, ln net.Listener, handler http.Handler) error {
	srv := newHTTPServer(cfg, handler)

	errCh := make(chan error, 1)
	go func() {
		var err error
		if cfg.useTLS() {
			err = srv.ServeTLS(ln, cfg.TLSCert, cfg.TLSKey)
		} else {
			err = srv.Serve(ln)
		}
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errCh <- err
	}()

	select {
	case err := <-errCh:
		closeErr := st.Close()
		return errors.Join(err, closeErr)
	case <-ctx.Done():
		log.Printf("shutting down boring sync server (timeout %s)", cfg.ShutdownTimeout)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancel()

		shutdownErr := srv.Shutdown(shutdownCtx)
		serveErr := <-errCh
		closeErr := st.Close()
		return errors.Join(shutdownErr, serveErr, closeErr)
	}
}

func main() {
	cfg, err := parseConfig(os.Args[1:], os.Getenv, os.Stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		log.Fatalf("configuration error: %v", err)
	}

	if cfg.Healthcheck {
		probeURL, err := healthcheckURL(cfg)
		if err != nil {
			log.Fatalf("healthcheck error: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		if err := runHealthcheck(ctx, probeURL); err != nil {
			log.Fatalf("healthcheck failed: %v", err)
		}
		return
	}

	st, err := store.New(cfg.DataDir)
	if err != nil {
		log.Fatalf("could not open the store: %v", err)
	}

	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		_ = st.Close()
		log.Fatalf("could not listen on %s: %v", cfg.Addr, err)
	}

	if cfg.useTLS() {
		log.Printf("boring sync server listening on %s over TLS, data in %s",
			ln.Addr(), cfg.DataDir)
	} else {
		log.Printf("boring sync server listening on %s, data in %s",
			ln.Addr(), cfg.DataDir)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	app := server.NewWithConfig(st, cfg.serverConfig())
	if err := run(ctx, cfg, st, ln, app.Handler()); err != nil {
		log.Fatalf("server exited with error: %v", err)
	}
}
