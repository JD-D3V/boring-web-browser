package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/JD-D3V/boring-web-browser/sync-server/server"
	"github.com/JD-D3V/boring-web-browser/sync-server/store"
)

func mapEnv(vals map[string]string) func(string) string {
	return func(k string) string { return vals[k] }
}

func TestParseConfigDefaultsEnvAndFlags(t *testing.T) {
	cfg, err := parseConfig(nil, mapEnv(nil), nil)
	if err != nil {
		t.Fatalf("default config: %v", err)
	}
	if cfg.Addr != defaultAddr || cfg.DataDir != defaultDataDir ||
		cfg.MaxBodyBytes != server.DefaultMaxBodyBytes ||
		cfg.RateLimit != server.DefaultRateLimitPerSecond ||
		cfg.RateBurst != server.DefaultRateLimitBurst ||
		cfg.RateMaxEntries != server.DefaultRateLimitMaxEntries ||
		cfg.RateIdleTTL != server.DefaultRateLimitIdleTTL ||
		!cfg.Metrics || cfg.TrustProxyHeaders {
		t.Fatalf("unexpected default config: %+v", cfg)
	}

	env := mapEnv(map[string]string{
		"SYNC_ADDR":                "0.0.0.0:9000",
		"SYNC_DATA_DIR":            "/var/lib/sync",
		"SYNC_INSECURE":            "true",
		"SYNC_MAX_BODY_BYTES":      "1048576",
		"SYNC_RATE_LIMIT":          "5.5",
		"SYNC_RATE_BURST":          "12",
		"SYNC_RATE_MAX_ENTRIES":    "500",
		"SYNC_RATE_IDLE_TTL":       "3m",
		"SYNC_TRUST_PROXY_HEADERS": "true",
		"SYNC_TRUSTED_PROXIES":     "127.0.0.1,10.0.0.0/8",
		"SYNC_READ_HEADER_TIMEOUT": "5s",
		"SYNC_READ_TIMEOUT":        "15s",
		"SYNC_WRITE_TIMEOUT":       "20s",
		"SYNC_IDLE_TIMEOUT":        "60s",
		"SYNC_SHUTDOWN_TIMEOUT":    "10s",
		"SYNC_METRICS":             "false",
	})
	cfg, err = parseConfig([]string{"--rate-burst=25", "--metrics=true"}, env, nil)
	if err != nil {
		t.Fatalf("env+flag config: %v", err)
	}
	if cfg.Addr != "0.0.0.0:9000" || cfg.DataDir != "/var/lib/sync" || !cfg.Insecure ||
		cfg.MaxBodyBytes != 1048576 || cfg.RateLimit != 5.5 || cfg.RateBurst != 25 ||
		cfg.RateMaxEntries != 500 || cfg.RateIdleTTL != 3*time.Minute ||
		!cfg.TrustProxyHeaders || len(cfg.TrustedProxies) != 2 ||
		cfg.ReadHeaderTimeout != 5*time.Second || cfg.ReadTimeout != 15*time.Second ||
		cfg.WriteTimeout != 20*time.Second || cfg.IdleTimeout != 60*time.Second ||
		cfg.ShutdownTimeout != 10*time.Second || !cfg.Metrics {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}
}

func TestParseConfigValidation(t *testing.T) {
	cases := []struct {
		name string
		args []string
		env  map[string]string
	}{
		{name: "non-loopback without TLS or insecure", args: []string{"--addr=:8295"}},
		{name: "only tls-cert set", args: []string{"--tls-cert=cert.pem"}},
		{name: "only tls-key set", args: []string{"--tls-key=key.pem"}},
		{name: "zero max-body-bytes", args: []string{"--max-body-bytes=0"}},
		{name: "negative rate-limit", args: []string{"--rate-limit=-1"}},
		{name: "NaN rate-limit flag", args: []string{"--rate-limit=NaN"}},
		{name: "+Inf rate-limit flag", args: []string{"--rate-limit=+Inf"}},
		{name: "-Inf rate-limit flag", args: []string{"--rate-limit=-Inf"}},
		{name: "NaN rate-limit env", env: map[string]string{"SYNC_RATE_LIMIT": "NaN"}},
		{name: "+Inf rate-limit env", env: map[string]string{"SYNC_RATE_LIMIT": "+Inf"}},
		{name: "-Inf rate-limit env", env: map[string]string{"SYNC_RATE_LIMIT": "-Inf"}},
		{name: "zero rate-burst", args: []string{"--rate-burst=0"}},
		{name: "zero rate-max-entries", args: []string{"--rate-max-entries=0"}},
		{name: "zero read-timeout", args: []string{"--read-timeout=0s"}},
		{name: "invalid trusted-proxies", args: []string{"--trusted-proxies=bad-cidr"}},
		{name: "invalid env int", env: map[string]string{"SYNC_MAX_BODY_BYTES": "abc"}},
		{name: "invalid env bool", env: map[string]string{"SYNC_INSECURE": "maybe"}},
		{name: "invalid env duration", env: map[string]string{"SYNC_IDLE_TIMEOUT": "forever"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseConfig(tc.args, mapEnv(tc.env), nil); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}

	// --rate-limit=0 cleanly disables rate limiting.
	cfg, err := parseConfig([]string{"--rate-limit=0"}, mapEnv(nil), nil)
	if err != nil {
		t.Fatalf("rate-limit=0 should be allowed: %v", err)
	}
	if !cfg.serverConfig().DisableRateLimit {
		t.Fatal("expected DisableRateLimit=true when --rate-limit=0")
	}
}

func TestNewHTTPServerTimeoutsAndTLS(t *testing.T) {
	cfg, err := parseConfig([]string{
		"--addr=:8295",
		"--tls-cert=cert.pem",
		"--tls-key=key.pem",
	}, mapEnv(nil), nil)
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}
	srv := newHTTPServer(cfg, http.NewServeMux())
	if srv.ReadHeaderTimeout != defaultReadHeaderTimeout ||
		srv.ReadTimeout != defaultReadTimeout ||
		srv.WriteTimeout != defaultWriteTimeout ||
		srv.IdleTimeout != defaultIdleTimeout ||
		srv.MaxHeaderBytes != defaultMaxHeaderBytes {
		t.Fatalf("unexpected http.Server timeouts/limits: %+v", srv)
	}
	if srv.TLSConfig == nil || srv.TLSConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("expected TLS 1.2 minimum, got %+v", srv.TLSConfig)
	}
}

func TestHealthcheckURLAndProbe(t *testing.T) {
	for _, tc := range []struct {
		cfg  config
		want string
	}{
		{config{Addr: ":8295"}, "http://127.0.0.1:8295/healthz"},
		{config{Addr: "0.0.0.0:8295"}, "http://127.0.0.1:8295/healthz"},
		{config{Addr: "[::]:8295"}, "http://[::1]:8295/healthz"},
		{config{Addr: "127.0.0.1:9000", TLSCert: "c", TLSKey: "k"}, "https://127.0.0.1:9000/healthz"},
		{config{Addr: ":8295", HealthcheckURL: "http://127.0.0.1:7777/healthz"}, "http://127.0.0.1:7777/healthz"},
	} {
		got, err := healthcheckURL(tc.cfg)
		if err != nil {
			t.Fatalf("healthcheckURL(%+v): %v", tc.cfg, err)
		}
		if got != tc.want {
			t.Fatalf("healthcheckURL(%+v): want %q, got %q", tc.cfg, tc.want, got)
		}
	}

	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer okSrv.Close()
	if err := runHealthcheck(context.Background(), okSrv.URL); err != nil {
		t.Fatalf("healthy server probe failed: %v", err)
	}

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()
	if err := runHealthcheck(context.Background(), failSrv.URL); err == nil {
		t.Fatal("503 server probe should fail")
	}
}

func TestGracefulShutdownDrainsInFlightAndClosesStore(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store: %v", err)
	}

	inHandler := make(chan struct{})
	release := make(chan struct{})
	base := server.New(st).Handler()
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			close(inHandler)
			<-release
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("drained"))
			return
		}
		base.ServeHTTP(w, r)
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	cfg, err := parseConfig([]string{"--addr=" + ln.Addr().String(), "--shutdown-timeout=5s"}, mapEnv(nil), nil)
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runDone := make(chan error, 1)
	go func() {
		runDone <- run(ctx, cfg, st, ln, wrapped)
	}()

	// Launch an in-flight request that blocks until released.
	type reqResult struct {
		status int
		body   string
		err    error
	}
	reqDone := make(chan reqResult, 1)
	go func() {
		client := &http.Client{Timeout: 5 * time.Second}
		resp, err := client.Get("http://" + ln.Addr().String() + "/slow")
		if err != nil {
			reqDone <- reqResult{err: err}
			return
		}
		defer func() { _ = resp.Body.Close() }()
		raw, readErr := io.ReadAll(resp.Body)
		reqDone <- reqResult{status: resp.StatusCode, body: string(raw), err: readErr}
	}()

	// Wait until the server is actively executing the request.
	select {
	case <-inHandler:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for in-flight request to reach handler")
	}

	// Trigger graceful shutdown (equivalent to SIGINT/SIGTERM).
	cancel()

	// Shutdown must wait while the in-flight request is still running.
	select {
	case err := <-runDone:
		t.Fatalf("server exited before in-flight request finished: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	// Let the in-flight request complete.
	close(release)

	select {
	case res := <-reqDone:
		if res.err != nil {
			t.Fatalf("in-flight request failed during shutdown: %v", res.err)
		}
		if res.status != http.StatusOK || res.body != "drained" {
			t.Fatalf("unexpected in-flight response: status=%d body=%q", res.status, res.body)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for in-flight request response")
	}

	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("graceful shutdown returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for server shutdown to return")
	}

	// Store must be closed cleanly after active requests finish draining.
	if err := st.HealthCheck(); !errors.Is(err, store.ErrClosed) {
		t.Fatalf("expected store to be closed after shutdown, got %v", err)
	}
}
