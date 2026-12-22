package server

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
)

const (
	routeCommand = 0
	routeHealthz = 1
	routeHealth  = 2
	routeMetrics = 3
	routeOther   = 4
	routeCount   = 5

	methodGet   = 0
	methodPost  = 1
	methodHead  = 2
	methodOther = 3
	methodCount = 4
)

var (
	routeNames  = [routeCount]string{"command", "healthz", "health", "metrics", "other"}
	methodNames = [methodCount]string{"GET", "POST", "HEAD", "OTHER"}
)

// metrics tracks aggregate operational counters using fixed, static label
// values. No PII, bearer tokens, chain identifiers, client IPs, or raw URL
// paths are ever recorded or exposed.
type metrics struct {
	requests [routeCount][methodCount]atomic.Int64

	status2xx atomic.Int64
	status3xx atomic.Int64
	status4xx atomic.Int64
	status5xx atomic.Int64

	rateLimited  atomic.Int64
	bodyTooLarge atomic.Int64
	authRejected atomic.Int64

	opCommitOK        atomic.Int64
	opCommitError     atomic.Int64
	opGetUpdatesOK    atomic.Int64
	opClearOK         atomic.Int64
	opClearError      atomic.Int64
	opBirthdayReject  atomic.Int64
	opUnknownRejected atomic.Int64

	itemsCommitted atomic.Int64
	itemsSent      atomic.Int64

	inFlight atomic.Int64
}

func classifyRoute(path string) int {
	switch {
	case path == "/v1/command/" || strings.HasPrefix(path, "/v1/command/"):
		return routeCommand
	case path == "/healthz":
		return routeHealthz
	case path == "/v1/health":
		return routeHealth
	case path == "/metrics":
		return routeMetrics
	default:
		return routeOther
	}
}

func classifyMethod(method string) int {
	switch method {
	case http.MethodGet:
		return methodGet
	case http.MethodPost:
		return methodPost
	case http.MethodHead:
		return methodHead
	default:
		return methodOther
	}
}

func (m *metrics) recordRequest(routeIdx, methodIdx int) {
	m.requests[routeIdx][methodIdx].Add(1)
}

func (m *metrics) recordStatus(code int) {
	switch {
	case code >= 200 && code < 300:
		m.status2xx.Add(1)
	case code >= 300 && code < 400:
		m.status3xx.Add(1)
	case code >= 400 && code < 500:
		m.status4xx.Add(1)
	case code >= 500 && code < 600:
		m.status5xx.Add(1)
	}
}

// writePrometheus renders all counters in Prometheus text exposition format
// (version 0.0.4).
func (m *metrics) writePrometheus(w io.Writer) error {
	if _, err := io.WriteString(w,
		"# HELP boring_sync_http_requests_total Total HTTP requests handled by route and method.\n"+
			"# TYPE boring_sync_http_requests_total counter\n"); err != nil {
		return err
	}
	for rIdx, rName := range routeNames {
		for mIdx, mName := range methodNames {
			v := m.requests[rIdx][mIdx].Load()
			if v == 0 {
				continue
			}
			if _, err := fmt.Fprintf(w,
				"boring_sync_http_requests_total{route=%q,method=%q} %d\n",
				rName, mName, v); err != nil {
				return err
			}
		}
	}

	if _, err := fmt.Fprintf(w,
		"# HELP boring_sync_http_responses_total Total HTTP responses grouped by status class.\n"+
			"# TYPE boring_sync_http_responses_total counter\n"+
			"boring_sync_http_responses_total{status_class=\"2xx\"} %d\n"+
			"boring_sync_http_responses_total{status_class=\"3xx\"} %d\n"+
			"boring_sync_http_responses_total{status_class=\"4xx\"} %d\n"+
			"boring_sync_http_responses_total{status_class=\"5xx\"} %d\n"+
			"# HELP boring_sync_rate_limited_total Total requests rejected by the per-IP rate limiter.\n"+
			"# TYPE boring_sync_rate_limited_total counter\n"+
			"boring_sync_rate_limited_total %d\n"+
			"# HELP boring_sync_body_too_large_total Total requests rejected for exceeding the body size limit.\n"+
			"# TYPE boring_sync_body_too_large_total counter\n"+
			"boring_sync_body_too_large_total %d\n"+
			"# HELP boring_sync_auth_rejected_total Total sync requests rejected due to missing or short bearer tokens.\n"+
			"# TYPE boring_sync_auth_rejected_total counter\n"+
			"boring_sync_auth_rejected_total %d\n"+
			"# HELP boring_sync_operations_total Total Chromium sync protocol operations by type and outcome.\n"+
			"# TYPE boring_sync_operations_total counter\n"+
			"boring_sync_operations_total{op=\"commit\",result=\"ok\"} %d\n"+
			"boring_sync_operations_total{op=\"commit\",result=\"error\"} %d\n"+
			"boring_sync_operations_total{op=\"get_updates\",result=\"ok\"} %d\n"+
			"boring_sync_operations_total{op=\"clear_server_data\",result=\"ok\"} %d\n"+
			"boring_sync_operations_total{op=\"clear_server_data\",result=\"error\"} %d\n"+
			"boring_sync_operations_total{op=\"birthday_mismatch\",result=\"rejected\"} %d\n"+
			"boring_sync_operations_total{op=\"unknown\",result=\"rejected\"} %d\n"+
			"# HELP boring_sync_items_committed_total Total encrypted sync items committed.\n"+
			"# TYPE boring_sync_items_committed_total counter\n"+
			"boring_sync_items_committed_total %d\n"+
			"# HELP boring_sync_items_sent_total Total encrypted sync items returned by get_updates.\n"+
			"# TYPE boring_sync_items_sent_total counter\n"+
			"boring_sync_items_sent_total %d\n"+
			"# HELP boring_sync_in_flight_requests Number of HTTP requests currently in flight.\n"+
			"# TYPE boring_sync_in_flight_requests gauge\n"+
			"boring_sync_in_flight_requests %d\n",
		m.status2xx.Load(),
		m.status3xx.Load(),
		m.status4xx.Load(),
		m.status5xx.Load(),
		m.rateLimited.Load(),
		m.bodyTooLarge.Load(),
		m.authRejected.Load(),
		m.opCommitOK.Load(),
		m.opCommitError.Load(),
		m.opGetUpdatesOK.Load(),
		m.opClearOK.Load(),
		m.opClearError.Load(),
		m.opBirthdayReject.Load(),
		m.opUnknownRejected.Load(),
		m.itemsCommitted.Load(),
		m.itemsSent.Load(),
		m.inFlight.Load(),
	); err != nil {
		return err
	}
	return nil
}
