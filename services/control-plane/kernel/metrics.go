package kernel

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
)

const (
	// DefaultMaxMetricSeries caps distinct {method,route,status} Prometheus time series
	// tracked in memory to prevent unbounded label cardinality.
	DefaultMaxMetricSeries = 2048

	// UnmatchedRouteLabel is used whenever gin.Context.FullPath() is empty (e.g. 404 scans).
	UnmatchedRouteLabel = "unmatched"

	prometheusContentType = "text/plain; version=0.0.4; charset=utf-8"
)

type httpMetricKey struct {
	method string
	route  string
	status string
}

// HTTPMetrics tracks bounded-cardinality Prometheus counters for HTTP requests.
type HTTPMetrics struct {
	mu        sync.Mutex
	maxSeries int
	series    map[httpMetricKey]uint64
	dropped   uint64
}

// NewHTTPMetrics creates a new bounded HTTPMetrics collector.
// When maxSeries <= 0, DefaultMaxMetricSeries is used.
func NewHTTPMetrics(maxSeries int) *HTTPMetrics {
	if maxSeries <= 0 {
		maxSeries = DefaultMaxMetricSeries
	}
	return &HTTPMetrics{
		maxSeries: maxSeries,
		series:    make(map[httpMetricKey]uint64),
	}
}

func normalizeMetricMethod(method string) string {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet,
		http.MethodHead,
		http.MethodPost,
		http.MethodPut,
		http.MethodPatch,
		http.MethodDelete,
		http.MethodOptions,
		http.MethodConnect,
		http.MethodTrace:
		return strings.ToUpper(strings.TrimSpace(method))
	default:
		return "OTHER"
	}
}

// Middleware records intermind_cp_http_requests_total{method,route,status} using
// c.FullPath() with an "unmatched" fallback so 404 scanners cannot explode cardinality.
func (m *HTTPMetrics) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Next()
		route := c.FullPath()
		if route == "" {
			route = UnmatchedRouteLabel
		}
		key := httpMetricKey{
			method: normalizeMetricMethod(c.Request.Method),
			route:  route,
			status: strconv.Itoa(c.Writer.Status()),
		}
		m.mu.Lock()
		if _, exists := m.series[key]; exists {
			m.series[key]++
		} else if len(m.series) < m.maxSeries {
			m.series[key] = 1
		} else {
			m.dropped++
		}
		m.mu.Unlock()
	}
}

// Render formats tracked counters in Prometheus text exposition format 0.0.4.
func (m *HTTPMetrics) Render() string {
	m.mu.Lock()
	keys := make([]httpMetricKey, 0, len(m.series))
	snapshot := make(map[httpMetricKey]uint64, len(m.series))
	for k, v := range m.series {
		keys = append(keys, k)
		snapshot[k] = v
	}
	dropped := m.dropped
	m.mu.Unlock()

	sort.Slice(keys, func(i, j int) bool {
		if keys[i].method != keys[j].method {
			return keys[i].method < keys[j].method
		}
		if keys[i].route != keys[j].route {
			return keys[i].route < keys[j].route
		}
		return keys[i].status < keys[j].status
	})

	var b strings.Builder
	b.WriteString("# HELP intermind_cp_http_requests_total Total HTTP requests handled by the control plane.\n")
	b.WriteString("# TYPE intermind_cp_http_requests_total counter\n")
	for _, k := range keys {
		b.WriteString(`intermind_cp_http_requests_total{method="`)
		b.WriteString(escapePromLabel(k.method))
		b.WriteString(`",route="`)
		b.WriteString(escapePromLabel(k.route))
		b.WriteString(`",status="`)
		b.WriteString(escapePromLabel(k.status))
		b.WriteString(`"} `)
		b.WriteString(strconv.FormatUint(snapshot[k], 10))
		b.WriteByte('\n')
	}
	if dropped > 0 {
		b.WriteString("# HELP intermind_cp_http_metrics_dropped_total HTTP request metric series dropped due to cardinality cap.\n")
		b.WriteString("# TYPE intermind_cp_http_metrics_dropped_total counter\n")
		b.WriteString("intermind_cp_http_metrics_dropped_total ")
		b.WriteString(strconv.FormatUint(dropped, 10))
		b.WriteByte('\n')
	}
	return b.String()
}

// Handler serves Prometheus exposition metrics at GET /metrics.
func (m *HTTPMetrics) Handler() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Data(http.StatusOK, prometheusContentType, []byte(m.Render()))
	}
}

func escapePromLabel(v string) string {
	var b strings.Builder
	b.Grow(len(v))
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteByte(v[i])
		}
	}
	return b.String()
}
