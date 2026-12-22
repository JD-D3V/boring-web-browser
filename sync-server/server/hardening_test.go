package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/JD-D3V/boring-web-browser/sync-server/protocol"
	"github.com/JD-D3V/boring-web-browser/sync-server/store"
)

func assertSecurityHeaders(t *testing.T, h http.Header) {
	t.Helper()
	want := map[string]string{
		"Cache-Control":          "no-store",
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Referrer-Policy":        "no-referrer",
	}
	for k, v := range want {
		if got := h.Get(k); got != v {
			t.Errorf("header %s: want %q, got %q", k, v, got)
		}
	}
}

func TestHealthzAndLegacyHealth(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secret-disk-folder")
	st, err := store.New(dir)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	h := New(st).Handler()

	// Healthy GET and HEAD on /healthz and /v1/health.
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/healthz", "{\"status\":\"ok\"}\n"},
		{http.MethodHead, "/healthz", ""},
		{http.MethodGet, "/v1/health", "ok"},
		{http.MethodHead, "/v1/health", ""},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s: want 200, got %d", tc.method, tc.path, rec.Code)
		}
		if got := rec.Body.String(); got != tc.body {
			t.Fatalf("%s %s: want body %q, got %q", tc.method, tc.path, tc.body, got)
		}
		assertSecurityHeaders(t, rec.Header())
	}

	// Wrong method rejected with 405.
	for _, path := range []string{"/healthz", "/v1/health"} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST %s: want 405, got %d", path, rec.Code)
		}
		assertSecurityHeaders(t, rec.Header())
	}

	// Removing the store directory fails /healthz with 503 and leaks no path.
	if err := os.RemoveAll(dir); err != nil {
		t.Fatalf("remove dir: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing dir /healthz: want 503, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "secret-disk-folder") {
		t.Fatalf("/healthz leaked filesystem path: %q", rec.Body.String())
	}
	assertSecurityHeaders(t, rec.Header())

	// Closing store also fails /healthz and /v1/health with 503.
	_ = st.Close()
	for _, path := range []string{"/healthz", "/v1/health"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("closed store %s: want 503, got %d", path, rec.Code)
		}
		assertSecurityHeaders(t, rec.Header())
	}
}

func TestSecurityHeadersOnAllResponses(t *testing.T) {
	st, err := store.New("")
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	h := NewWithConfig(st, Config{
		MaxBodyBytes:       128,
		RateLimitPerSecond: 1,
		RateLimitBurst:     2,
	}).Handler()

	// 404 unknown route.
	rec404 := httptest.NewRecorder()
	h.ServeHTTP(rec404, httptest.NewRequest(http.MethodGet, "/does-not-exist", nil))
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("want 404, got %d", rec404.Code)
	}
	assertSecurityHeaders(t, rec404.Header())

	// 405 GET on /v1/command/.
	rec405 := httptest.NewRecorder()
	req405 := httptest.NewRequest(http.MethodGet, "/v1/command/", nil)
	req405.RemoteAddr = "198.51.100.10:1234"
	h.ServeHTTP(rec405, req405)
	if rec405.Code != http.StatusMethodNotAllowed {
		t.Fatalf("want 405, got %d", rec405.Code)
	}
	assertSecurityHeaders(t, rec405.Header())

	// 401 missing token.
	rec401 := httptest.NewRecorder()
	req401 := httptest.NewRequest(http.MethodPost, "/v1/command/", bytes.NewReader([]byte{1, 2}))
	req401.RemoteAddr = "198.51.100.11:1234"
	h.ServeHTTP(rec401, req401)
	if rec401.Code != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d", rec401.Code)
	}
	assertSecurityHeaders(t, rec401.Header())

	// 413 oversized body.
	rec413 := httptest.NewRecorder()
	req413 := httptest.NewRequest(http.MethodPost, "/v1/command/", bytes.NewReader(bytes.Repeat([]byte("a"), 256)))
	req413.RemoteAddr = "198.51.100.12:1234"
	req413.Header.Set("Authorization", tokenHeader(testToken))
	h.ServeHTTP(rec413, req413)
	if rec413.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("want 413, got %d", rec413.Code)
	}
	assertSecurityHeaders(t, rec413.Header())

	// 429 rate limited (exhaust burst of 2 on 198.51.100.13).
	for i := range 3 {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/command/", bytes.NewReader(nil))
		req.RemoteAddr = "198.51.100.13:1234"
		h.ServeHTTP(rec, req)
		assertSecurityHeaders(t, rec.Header())
		if i == 2 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("3rd request: want 429, got %d", rec.Code)
		}
	}

	// 200 /metrics.
	recMetrics := httptest.NewRecorder()
	h.ServeHTTP(recMetrics, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if recMetrics.Code != http.StatusOK {
		t.Fatalf("want 200 on /metrics, got %d", recMetrics.Code)
	}
	assertSecurityHeaders(t, recMetrics.Header())
}

// unknownLengthReader hides the byte length so httptest.NewRequest sets
// ContentLength = -1 and exercises http.MaxBytesReader on streaming bodies.
type unknownLengthReader struct {
	r io.Reader
}

func (u unknownLengthReader) Read(p []byte) (int, error) {
	return u.r.Read(p)
}

func TestBodySizeLimitRejects413(t *testing.T) {
	st, err := store.New("")
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	h := NewWithConfig(st, Config{
		MaxBodyBytes:     256,
		DisableRateLimit: true,
	}).Handler()

	// 1. Declared Content-Length above limit -> 413.
	reqDeclared := httptest.NewRequest(http.MethodPost, "/v1/command/",
		bytes.NewReader(bytes.Repeat([]byte("x"), 257)))
	reqDeclared.Header.Set("Authorization", tokenHeader(testToken))
	recDeclared := httptest.NewRecorder()
	h.ServeHTTP(recDeclared, reqDeclared)
	if recDeclared.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("declared oversized body: want 413, got %d", recDeclared.Code)
	}

	// 2. Streaming body (ContentLength == -1) above limit -> MaxBytesReader 413.
	reqStream := httptest.NewRequest(http.MethodPost, "/v1/command/",
		unknownLengthReader{r: bytes.NewReader(bytes.Repeat([]byte("y"), 512))})
	reqStream.ContentLength = -1
	reqStream.Header.Set("Authorization", tokenHeader(testToken))
	recStream := httptest.NewRecorder()
	h.ServeHTTP(recStream, reqStream)
	if recStream.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("streaming oversized body: want 413, got %d", recStream.Code)
	}

	// 3. Valid body within limit -> 200.
	validBody, err := proto.Marshal(&pb.ClientToServerMessage{
		Share:           proto.String(""),
		MessageContents: pb.ClientToServerMessage_GET_UPDATES.Enum(),
		GetUpdates:      &pb.GetUpdatesMessage{},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if int64(len(validBody)) > 256 {
		t.Fatalf("test fixture unexpectedly larger than 256 bytes: %d", len(validBody))
	}
	reqOK := httptest.NewRequest(http.MethodPost, "/v1/command/", bytes.NewReader(validBody))
	reqOK.Header.Set("Authorization", tokenHeader(testToken))
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("valid body within limit: want 200, got %d", recOK.Code)
	}
}

func TestRateLimitMiddlewareEndToEnd(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	st, err := store.New("")
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	h := NewWithConfig(st, Config{
		RateLimitPerSecond: 1.0,
		RateLimitBurst:     2,
		Now:                func() time.Time { return now },
	}).Handler()

	payload, _ := proto.Marshal(&pb.ClientToServerMessage{
		Share:           proto.String(""),
		MessageContents: pb.ClientToServerMessage_GET_UPDATES.Enum(),
		GetUpdates:      &pb.GetUpdatesMessage{},
	})

	doCmd := func(remoteAddr, spoofedXFF string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/command/", bytes.NewReader(payload))
		req.RemoteAddr = remoteAddr
		req.Header.Set("Authorization", tokenHeader(testToken))
		if spoofedXFF != "" {
			req.Header.Set("X-Forwarded-For", spoofedXFF)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// IP A uses burst of 2, then 3rd fails even with spoofed X-Forwarded-For.
	if rec := doCmd("198.51.100.1:1001", "1.1.1.1"); rec.Code != http.StatusOK {
		t.Fatalf("1st request: want 200, got %d", rec.Code)
	}
	if rec := doCmd("198.51.100.1:1002", "2.2.2.2"); rec.Code != http.StatusOK {
		t.Fatalf("2nd request: want 200, got %d", rec.Code)
	}
	recLimited := doCmd("198.51.100.1:1003", "3.3.3.3")
	if recLimited.Code != http.StatusTooManyRequests {
		t.Fatalf("3rd request: want 429, got %d", recLimited.Code)
	}
	if recLimited.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429 response")
	}

	// IP B has its own independent bucket.
	if rec := doCmd("198.51.100.2:1001", ""); rec.Code != http.StatusOK {
		t.Fatalf("IP B request: want 200, got %d", rec.Code)
	}

	// /healthz and /metrics remain reachable from IP A while rate-limited on /v1/command/.
	for _, path := range []string{"/healthz", "/metrics"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "198.51.100.1:1004"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s from rate-limited IP: want 200, got %d", path, rec.Code)
		}
	}

	// Advancing virtual clock refills 1 token for IP A.
	now = now.Add(time.Second)
	if rec := doCmd("198.51.100.1:1005", ""); rec.Code != http.StatusOK {
		t.Fatalf("after refill: want 200, got %d", rec.Code)
	}
}

func TestNonFiniteRateLimitFallsBackToSafeDefault(t *testing.T) {
	for _, tc := range []struct {
		name string
		rate float64
	}{
		{"NaN", math.NaN()},
		{"+Inf", math.Inf(1)},
		{"-Inf", math.Inf(-1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			st, err := store.New("")
			if err != nil {
				t.Fatalf("store: %v", err)
			}
			srv := NewWithConfig(st, Config{
				RateLimitPerSecond: tc.rate,
				RateLimitBurst:     1,
				Now:                func() time.Time { return now },
			})
			if srv.limiter == nil || srv.limiter.rate != DefaultRateLimitPerSecond {
				t.Fatalf("want fallback rate %v, got %+v", DefaultRateLimitPerSecond, srv.limiter)
			}
			// Exhaust burst of 1 -> 2nd request must be denied (not bypassed by +Inf).
			if ok, _ := srv.limiter.Allow("198.51.100.55"); !ok {
				t.Fatal("1st request should succeed")
			}
			if ok, _ := srv.limiter.Allow("198.51.100.55"); ok {
				t.Fatal("2nd request at t=0 must be rate limited")
			}
			// Advance 1s -> default rate (10/s) refills cleanly (not poisoned by NaN).
			now = now.Add(time.Second)
			if ok, _ := srv.limiter.Allow("198.51.100.55"); !ok {
				t.Fatal("request after refill should succeed")
			}
		})
	}
}

func TestMetricsExpositionAndZeroPII(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	st, err := store.New("")
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	h := NewWithConfig(st, Config{
		MaxBodyBytes:       512,
		RateLimitPerSecond: 1.0,
		RateLimitBurst:     7,
		Now:                func() time.Time { return now },
	}).Handler()

	const (
		secretToken  = "super-secret-bearer-token-987654321"
		clientAddr   = "198.51.100.42"
		spoofedAddr  = "203.0.113.99"
		secretTitle  = "private-bank-bookmark-secret"
		secretPath   = "/secret-path-never-leak-token-xyz"
		expectedType = "text/plain; version=0.0.4; charset=utf-8"
	)
	digest := sha256.Sum256([]byte(secretToken))
	chainDigest := hex.EncodeToString(digest[:])

	send := func(msg *pb.ClientToServerMessage) *pb.ClientToServerResponse {
		t.Helper()
		raw, err := proto.Marshal(msg)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		req := httptest.NewRequest(http.MethodPost, "/v1/command/", bytes.NewReader(raw))
		req.RemoteAddr = clientAddr + ":55555"
		req.Header.Set("Authorization", tokenHeader(secretToken))
		req.Header.Set("X-Forwarded-For", spoofedAddr)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("command status: want 200, got %d (%s)", rec.Code, rec.Body.String())
		}
		out := &pb.ClientToServerResponse{}
		if err := proto.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		return out
	}

	// 1. Commit 2 items.
	cResp := send(&pb.ClientToServerMessage{
		Share:           proto.String(""),
		MessageContents: pb.ClientToServerMessage_COMMIT.Enum(),
		Commit: &pb.CommitMessage{
			Entries: []*pb.SyncEntity{bookmark(secretTitle), bookmark("second")},
		},
	})
	bday := cResp.GetStoreBirthday()

	// 2. GetUpdates receives 2 items.
	send(&pb.ClientToServerMessage{
		Share:           proto.String(""),
		MessageContents: pb.ClientToServerMessage_GET_UPDATES.Enum(),
		StoreBirthday:   proto.String(bday),
		GetUpdates: &pb.GetUpdatesMessage{
			FromProgressMarker: []*pb.DataTypeProgressMarker{
				{DataTypeId: proto.Int32(bookmarkType)},
			},
		},
	})

	// 3. Stale birthday rejected.
	send(&pb.ClientToServerMessage{
		Share:           proto.String(""),
		MessageContents: pb.ClientToServerMessage_GET_UPDATES.Enum(),
		StoreBirthday:   proto.String("stale-bday"),
		GetUpdates:      &pb.GetUpdatesMessage{},
	})

	// 4. Unknown/unsupported message type.
	send(&pb.ClientToServerMessage{
		Share:           proto.String(""),
		MessageContents: pb.ClientToServerMessage_DEPRECATED_3.Enum(),
		StoreBirthday:   proto.String(bday),
	})

	// 5. Clear server data.
	send(&pb.ClientToServerMessage{
		Share:           proto.String(""),
		MessageContents: pb.ClientToServerMessage_CLEAR_SERVER_DATA.Enum(),
		StoreBirthday:   proto.String(bday),
		ClearServerData: &pb.ClearServerDataMessage{},
	})

	// 6. Unauthorized request (401).
	req401 := httptest.NewRequest(http.MethodPost, "/v1/command/", bytes.NewReader([]byte{1}))
	req401.RemoteAddr = clientAddr + ":55556"
	rec401 := httptest.NewRecorder()
	h.ServeHTTP(rec401, req401)
	if rec401.Code != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d", rec401.Code)
	}

	// 7. Oversized body (413), consuming the 7th and final burst token.
	req413 := httptest.NewRequest(http.MethodPost, "/v1/command/",
		bytes.NewReader(bytes.Repeat([]byte("z"), 600)))
	req413.RemoteAddr = clientAddr + ":55557"
	req413.Header.Set("Authorization", tokenHeader(secretToken))
	rec413 := httptest.NewRecorder()
	h.ServeHTTP(rec413, req413)
	if rec413.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("want 413, got %d", rec413.Code)
	}

	// 8. 8th command request triggers rate limit (429).
	req429 := httptest.NewRequest(http.MethodPost, "/v1/command/", bytes.NewReader(nil))
	req429.RemoteAddr = clientAddr + ":55558"
	rec429 := httptest.NewRecorder()
	h.ServeHTTP(rec429, req429)
	if rec429.Code != http.StatusTooManyRequests {
		t.Fatalf("want 429, got %d", rec429.Code)
	}

	// 9. Healthz (200) and unknown path (404).
	recHealth := httptest.NewRecorder()
	h.ServeHTTP(recHealth, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	recOther := httptest.NewRecorder()
	h.ServeHTTP(recOther, httptest.NewRequest(http.MethodGet, secretPath, nil))

	// Scrape /metrics.
	recMetrics := httptest.NewRecorder()
	h.ServeHTTP(recMetrics, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if recMetrics.Code != http.StatusOK {
		t.Fatalf("/metrics status: want 200, got %d", recMetrics.Code)
	}
	if got := recMetrics.Header().Get("Content-Type"); got != expectedType {
		t.Fatalf("/metrics Content-Type: want %q, got %q", expectedType, got)
	}
	body := recMetrics.Body.String()

	requiredLines := []string{
		`boring_sync_http_requests_total{route="command",method="POST"} 8`,
		`boring_sync_http_requests_total{route="healthz",method="GET"} 1`,
		`boring_sync_http_requests_total{route="other",method="GET"} 1`,
		`boring_sync_http_responses_total{status_class="2xx"} 6`,
		`boring_sync_http_responses_total{status_class="4xx"} 4`,
		`boring_sync_rate_limited_total 1`,
		`boring_sync_body_too_large_total 1`,
		`boring_sync_auth_rejected_total 1`,
		`boring_sync_operations_total{op="commit",result="ok"} 1`,
		`boring_sync_operations_total{op="get_updates",result="ok"} 1`,
		`boring_sync_operations_total{op="clear_server_data",result="ok"} 1`,
		`boring_sync_operations_total{op="birthday_mismatch",result="rejected"} 1`,
		`boring_sync_operations_total{op="unknown",result="rejected"} 1`,
		`boring_sync_items_committed_total 2`,
		`boring_sync_items_sent_total 2`,
	}
	for _, wantLine := range requiredLines {
		if !strings.Contains(body, wantLine+"\n") {
			t.Errorf("missing expected metric line %q in:\n%s", wantLine, body)
		}
	}

	// Strictly ZERO PII, tokens, chain IDs, IPs, item names, or raw URL paths.
	forbiddenSubstrings := []string{
		secretToken,
		chainDigest,
		clientAddr,
		spoofedAddr,
		secretTitle,
		"secret-path",
	}
	for _, secret := range forbiddenSubstrings {
		if strings.Contains(body, secret) {
			t.Errorf("/metrics leaked sensitive string %q", secret)
		}
	}

	// POST /metrics is rejected with 405; HEAD /metrics returns 200 with empty body.
	recPost := httptest.NewRecorder()
	h.ServeHTTP(recPost, httptest.NewRequest(http.MethodPost, "/metrics", nil))
	if recPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /metrics: want 405, got %d", recPost.Code)
	}
	recHead := httptest.NewRecorder()
	h.ServeHTTP(recHead, httptest.NewRequest(http.MethodHead, "/metrics", nil))
	if recHead.Code != http.StatusOK || recHead.Body.Len() != 0 {
		t.Fatalf("HEAD /metrics: want 200 empty, got %d len=%d", recHead.Code, recHead.Body.Len())
	}

	// DisableMetrics hides /metrics with 404.
	hNoMetrics := NewWithConfig(st, Config{DisableMetrics: true}).Handler()
	recDisabled := httptest.NewRecorder()
	hNoMetrics.ServeHTTP(recDisabled, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if recDisabled.Code != http.StatusNotFound {
		t.Fatalf("DisableMetrics: want 404, got %d", recDisabled.Code)
	}
}
