// Package server answers the browser's sync requests.
//
// The browser posts a protobuf ClientToServerMessage and expects a
// ClientToServerResponse back. Two kinds matter: Commit, which sends
// changes up, and GetUpdates, which pulls changes down. Everything the
// browser sends inside an entry is already encrypted, so this code just
// moves opaque bytes around.
package server

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	pb "github.com/JD-D3V/boring-web-browser/sync-server/protocol"
	"github.com/JD-D3V/boring-web-browser/sync-server/store"
)

// How many items we send back at once. The browser asks again for the
// rest, so this only limits the size of one reply.
const maxBatch = 500

// Production hardening defaults used when Config fields are left at zero.
const (
	// DefaultMaxBodyBytes caps a single sync request body at 4 MiB.
	DefaultMaxBodyBytes int64 = 4 << 20
	// DefaultRateLimitPerSecond is the steady-state refill rate per client IP.
	DefaultRateLimitPerSecond = 10.0
	// DefaultRateLimitBurst is the initial burst allowance per client IP.
	DefaultRateLimitBurst = 30
	// DefaultRateLimitMaxEntries caps tracked client IP buckets in memory.
	DefaultRateLimitMaxEntries = 10000
	// DefaultRateLimitIdleTTL evicts idle IP buckets after 10 minutes.
	DefaultRateLimitIdleTTL = 10 * time.Minute
)

// Config controls security and operational limits on a Server.
// Zero values fall back to safe production defaults.
type Config struct {
	// MaxBodyBytes limits the size of a single sync request body.
	MaxBodyBytes int64
	// RateLimitPerSecond sets the per-IP token-bucket refill rate.
	RateLimitPerSecond float64
	// RateLimitBurst sets the per-IP token-bucket capacity.
	RateLimitBurst int
	// RateLimitMaxEntries caps the number of tracked IP buckets in memory.
	RateLimitMaxEntries int
	// RateLimitIdleTTL evicts IP buckets idle for at least this duration.
	RateLimitIdleTTL time.Duration
	// DisableRateLimit turns off per-IP rate limiting when true.
	DisableRateLimit bool
	// DisableMetrics omits the /metrics endpoint when true.
	DisableMetrics bool
	// TrustProxyHeaders honors X-Forwarded-For and X-Real-IP from trusted proxies.
	TrustProxyHeaders bool
	// TrustedProxies restricts which peers may supply forwarded headers.
	TrustedProxies []netip.Prefix
	// Now provides the clock for rate limiting; defaults to time.Now.
	Now func() time.Time
}

// Server handles sync requests for every chain.
type Server struct {
	store             *store.Store
	maxBodyBytes      int64
	limiter           *ipRateLimiter
	trustProxyHeaders bool
	trustedProxies    []netip.Prefix
	disableMetrics    bool
	metrics           *metrics
}

// New returns a server with production hardening defaults that keeps its
// chains in s.
func New(s *store.Store) *Server {
	return NewWithConfig(s, Config{})
}

// NewWithConfig returns a server configured with cfg.
func NewWithConfig(s *store.Store, cfg Config) *Server {
	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}

	var limiter *ipRateLimiter
	if !cfg.DisableRateLimit {
		rate := cfg.RateLimitPerSecond
		if math.IsNaN(rate) || math.IsInf(rate, 0) || rate <= 0 {
			rate = DefaultRateLimitPerSecond
		}
		burst := cfg.RateLimitBurst
		if burst <= 0 {
			burst = DefaultRateLimitBurst
		}
		maxEntries := cfg.RateLimitMaxEntries
		if maxEntries <= 0 {
			maxEntries = DefaultRateLimitMaxEntries
		}
		idleTTL := cfg.RateLimitIdleTTL
		if idleTTL <= 0 {
			idleTTL = DefaultRateLimitIdleTTL
		}
		limiter = newIPRateLimiter(rate, burst, maxEntries, idleTTL, cfg.Now)
	}

	var trusted []netip.Prefix
	if len(cfg.TrustedProxies) > 0 {
		trusted = append([]netip.Prefix(nil), cfg.TrustedProxies...)
	}

	return &Server{
		store:             s,
		maxBodyBytes:      maxBody,
		limiter:           limiter,
		trustProxyHeaders: cfg.TrustProxyHeaders,
		trustedProxies:    trusted,
		disableMetrics:    cfg.DisableMetrics,
		metrics:           &metrics{},
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (sr *statusRecorder) WriteHeader(code int) {
	if sr.wroteHeader {
		return
	}
	sr.status = code
	sr.wroteHeader = true
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(p []byte) (int, error) {
	if !sr.wroteHeader {
		sr.WriteHeader(http.StatusOK)
	}
	return sr.ResponseWriter.Write(p)
}

func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

// Handler returns the routes to serve, wrapped with security headers and
// operational metrics recording.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/command/", s.handleCommand)
	mux.HandleFunc("/v1/health", s.handleLegacyHealth)
	mux.HandleFunc("/healthz", s.handleHealthz)
	if !s.disableMetrics {
		mux.HandleFunc("/metrics", s.handleMetrics)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")

		s.metrics.inFlight.Add(1)
		defer s.metrics.inFlight.Add(-1)

		s.metrics.recordRequest(classifyRoute(r.URL.Path), classifyMethod(r.Method))

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		mux.ServeHTTP(rec, r)
		s.metrics.recordStatus(rec.status)
	})
}

func (s *Server) checkStoreHealth() error {
	if s.store == nil {
		return errors.New("store is not initialized")
	}
	return s.store.HealthCheck()
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := s.checkStoreHealth(); err != nil {
		log.Printf("health check failed: %v", err)
		w.WriteHeader(http.StatusServiceUnavailable)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte("{\"status\":\"unavailable\"}\n"))
		}
		return
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte("{\"status\":\"ok\"}\n"))
	}
}

func (s *Server) handleLegacyHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if err := s.checkStoreHealth(); err != nil {
		log.Printf("health check failed: %v", err)
		w.WriteHeader(http.StatusServiceUnavailable)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte("unavailable"))
		}
		return
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte("ok"))
	}
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	var buf bytes.Buffer
	if err := s.metrics.writePrometheus(&buf); err != nil {
		http.Error(w, "could not encode metrics", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

// The shortest bearer token we will accept. The token is the only
// thing standing between one person's chain and everyone else's, so a
// short one is refused rather than quietly trusted.
const minTokenLength = 16

// ErrNoToken is returned when a request carries no usable bearer token.
var ErrNoToken = errors.New("missing or too short bearer token")

// chainID works out which sync chain this request belongs to. The
// browser sends a bearer token that the devices in one chain share.
//
// The token is a secret, so it is never used as a name directly. We
// hash it and use the digest instead. That buys three things: a fixed
// length, file name safe id; no way for two different tokens to land on
// the same chain; and the raw token never reaches the disk.
//
// A request without a usable token gets no chain at all. There is
// deliberately no shared fallback chain: an unauthenticated request
// must not be able to read or write anybody's data.
func chainID(r *http.Request) (string, error) {
	auth := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(auth) <= len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		return "", ErrNoToken
	}
	token := strings.TrimSpace(auth[len(prefix):])
	if len(token) < minTokenLength {
		return "", ErrNoToken
	}
	// Hashing the whole token means every distinct token gets its own
	// chain. The old scheme stripped punctuation and truncated, so
	// "alice.1" and "alice1" collided into one chain.
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:]), nil
}

func newBirthday() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "boring"
	}
	return hex.EncodeToString(buf)
}

func (s *Server) handleCommand(w http.ResponseWriter, r *http.Request) {
	if s.limiter != nil {
		ip := clientIP(r, s.trustProxyHeaders, s.trustedProxies)
		if allowed, retryAfter := s.limiter.Allow(ip); !allowed {
			s.metrics.rateLimited.Add(1)
			secs := int(math.Ceil(retryAfter.Seconds()))
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
	}

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "post only", http.StatusMethodNotAllowed)
		return
	}

	if r.ContentLength > s.maxBodyBytes {
		s.metrics.bodyTooLarge.Add(1)
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}

	id, err := chainID(r)
	if err != nil {
		s.metrics.authRejected.Add(1)
		// No token, no data. Say so plainly and send nothing back.
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "a bearer token is required", http.StatusUnauthorized)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, s.maxBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			s.metrics.bodyTooLarge.Add(1)
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "could not read body", http.StatusBadRequest)
		return
	}

	msg := &pb.ClientToServerMessage{}
	if err := proto.Unmarshal(body, msg); err != nil {
		http.Error(w, "could not read message", http.StatusBadRequest)
		return
	}

	birthday := s.store.Birthday(id)
	if birthday == "" {
		birthday = newBirthday()
		if err := s.store.SetBirthday(id, birthday); err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
	}

	resp := &pb.ClientToServerResponse{
		StoreBirthday: proto.String(birthday),
		ErrorCode:     pb.SyncEnums_SUCCESS.Enum(),
	}

	// A client holding an old birthday must start over. This is how a
	// reset from one device reaches the others.
	if given := msg.GetStoreBirthday(); given != "" && given != birthday {
		s.metrics.opBirthdayReject.Add(1)
		resp.ErrorCode = pb.SyncEnums_NOT_MY_BIRTHDAY.Enum()
		writeResponse(w, resp)
		return
	}

	switch msg.GetMessageContents() {
	case pb.ClientToServerMessage_COMMIT:
		resp.Commit = s.commit(id, msg.GetCommit())
	case pb.ClientToServerMessage_GET_UPDATES:
		resp.GetUpdates = s.getUpdates(id, msg.GetGetUpdates())
	case pb.ClientToServerMessage_CLEAR_SERVER_DATA:
		if err := s.store.Clear(id); err != nil {
			s.metrics.opClearError.Add(1)
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		s.metrics.opClearOK.Add(1)
		resp.ClearServerData = &pb.ClearServerDataResponse{}
	default:
		s.metrics.opUnknownRejected.Add(1)
		resp.ErrorCode = pb.SyncEnums_UNKNOWN.Enum()
		resp.ErrorMessage = proto.String("unsupported message type")
	}

	writeResponse(w, resp)
}

func writeResponse(w http.ResponseWriter, resp *pb.ClientToServerResponse) {
	out, err := proto.Marshal(resp)
	if err != nil {
		http.Error(w, "could not write reply", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	if _, err := w.Write(out); err != nil {
		log.Printf("could not send reply: %v", err)
	}
}

func (s *Server) commit(id string, msg *pb.CommitMessage) *pb.CommitResponse {
	resp := &pb.CommitResponse{}
	if msg == nil {
		s.metrics.opCommitOK.Add(1)
		return resp
	}
	items := make([]*store.Item, 0, len(msg.GetEntries()))
	for _, entry := range msg.GetEntries() {
		specifics, err := proto.Marshal(entry.GetSpecifics())
		if err != nil {
			specifics = nil
		}
		items = append(items, &store.Item{
			ID:        entry.GetIdString(),
			ParentID:  entry.GetParentIdString(),
			Name:      entry.GetName(),
			DataType:  dataTypeOf(entry),
			Deleted:   entry.GetDeleted(),
			Folder:    entry.GetFolder(),
			Specifics: specifics,
			Ctime:     entry.GetCtime(),
			Mtime:     entry.GetMtime(),
		})
	}
	stored, err := s.store.Commit(id, items)
	if err != nil {
		s.metrics.opCommitError.Add(1)
		log.Printf("commit failed: %v", err)
		for range items {
			resp.Entryresponse = append(resp.Entryresponse,
				&pb.CommitResponse_EntryResponse{
					ResponseType: pb.CommitResponse_TRANSIENT_ERROR.Enum(),
				})
		}
		return resp
	}
	s.metrics.opCommitOK.Add(1)
	s.metrics.itemsCommitted.Add(int64(len(stored)))
	for _, item := range stored {
		resp.Entryresponse = append(resp.Entryresponse,
			&pb.CommitResponse_EntryResponse{
				ResponseType: pb.CommitResponse_SUCCESS.Enum(),
				IdString:     proto.String(item.ID),
				Version:      proto.Int64(item.Version),
			})
	}
	return resp
}

func (s *Server) getUpdates(id string,
	msg *pb.GetUpdatesMessage) *pb.GetUpdatesResponse {
	resp := &pb.GetUpdatesResponse{}
	if msg == nil {
		s.metrics.opGetUpdatesOK.Add(1)
		return resp
	}

	// Each data type carries its own position, held in the token the
	// server handed out last time. The lowest one decides where this
	// batch starts.
	types := map[int32]bool{}
	var since int64 = -1
	for _, marker := range msg.GetFromProgressMarker() {
		types[marker.GetDataTypeId()] = true
		version := versionFromToken(marker.GetToken())
		if since < 0 || version < since {
			since = version
		}
	}
	if since < 0 {
		since = 0
	}

	items, current := s.store.Updates(id, since, types, maxBatch)
	for _, item := range items {
		specifics := &pb.EntitySpecifics{}
		if len(item.Specifics) > 0 {
			if err := proto.Unmarshal(item.Specifics, specifics); err != nil {
				log.Printf("skipping unreadable sync item: %v", err)
				continue
			}
		}
		resp.Entries = append(resp.Entries, &pb.SyncEntity{
			IdString:       proto.String(item.ID),
			ParentIdString: proto.String(item.ParentID),
			Name:           proto.String(item.Name),
			Version:        proto.Int64(item.Version),
			Deleted:        proto.Bool(item.Deleted),
			Folder:         proto.Bool(item.Folder),
			Specifics:      specifics,
			Ctime:          proto.Int64(item.Ctime),
			Mtime:          proto.Int64(item.Mtime),
		})
	}

	// Tell the client how far it has now read, per type.
	reached := current
	if len(items) == maxBatch {
		reached = items[len(items)-1].Version
	}
	for _, marker := range msg.GetFromProgressMarker() {
		resp.NewProgressMarker = append(resp.NewProgressMarker,
			&pb.DataTypeProgressMarker{
				DataTypeId: proto.Int32(marker.GetDataTypeId()),
				Token:      tokenFromVersion(reached),
			})
	}
	remaining := current - reached
	if remaining < 0 {
		remaining = 0
	}
	resp.ChangesRemaining = proto.Int64(remaining)
	s.metrics.opGetUpdatesOK.Add(1)
	s.metrics.itemsSent.Add(int64(len(resp.Entries)))
	return resp
}

// dataTypeOf works out which kind of thing an entry is by looking at
// which specifics field is filled in. The field number in the specifics
// message is the data type id the protocol uses.
func dataTypeOf(entry *pb.SyncEntity) int32 {
	specifics := entry.GetSpecifics()
	if specifics == nil {
		return 0
	}
	var found int32
	specifics.ProtoReflect().Range(
		func(fd protoreflect.FieldDescriptor, _ protoreflect.Value) bool {
			found = int32(fd.Number())
			return false
		})
	return found
}
