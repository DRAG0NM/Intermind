package app_test

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/telemetry/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/telemetry/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

var (
	apacheLogRe    = regexp.MustCompile(`^\[([^\]]+)\]\s+\[([^\]]+)\]\s+(.+)$`)
	linuxLogRe     = regexp.MustCompile(`^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:\s\[]+)(?:\([^)]*\))?(?:\[\d+\])?:\s*(.+)$`)
	openStackLogRe = regexp.MustCompile(`^\S+\s+(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+)\s+\d+\s+(INFO|WARNING|WARN|ERROR|CRITICAL|DEBUG)\s+(\S+)\s+(?:\[[^\]]*\]\s*)?(.+)$`)
)

func loghubDatasetPath(t *testing.T, filename string) string {
	t.Helper()
	p := filepath.Join("..", "..", "..", "..", "..", "..", "deploy", "benchmarks", "datasets", "loghub", filename)
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("required Loghub dataset %q not accessible: %v", p, err)
	}
	return p
}

func truncateUTF8(s string, maxBytes int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return strings.TrimSpace(s[:cut])
}

func mapApacheSeverity(level string) domain.Severity {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "emerg", "alert", "crit":
		return domain.SeverityCritical
	case "error":
		return domain.SeverityError
	case "warn", "warning":
		return domain.SeverityWarning
	default:
		return domain.SeverityInfo
	}
}

func classifyLinuxSeverity(msg string) (domain.Severity, bool) {
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "critical") || strings.Contains(low, "fatal") || strings.Contains(low, "panic") || strings.Contains(low, "segfault"):
		return domain.SeverityCritical, true
	case strings.Contains(low, "error") || strings.Contains(low, "failure") || strings.Contains(low, "failed") || strings.Contains(low, "denied") || strings.Contains(low, "refused"):
		return domain.SeverityError, true
	case strings.Contains(low, "warn") || strings.Contains(low, "timeout") || strings.Contains(low, "unknown") || strings.Contains(low, "invalid"):
		return domain.SeverityWarning, true
	case strings.Contains(low, "notice") || strings.Contains(low, "alert") || strings.Contains(low, "session opened") || strings.Contains(low, "session closed"):
		return domain.SeverityInfo, true
	default:
		return domain.SeverityInfo, false
	}
}

func mapOpenStackSeverity(level string) domain.Severity {
	switch strings.ToUpper(strings.TrimSpace(level)) {
	case "CRITICAL":
		return domain.SeverityCritical
	case "ERROR":
		return domain.SeverityError
	case "WARNING", "WARN":
		return domain.SeverityWarning
	default:
		return domain.SeverityInfo
	}
}

func loadApacheAlerts(t *testing.T, limit int) []app.IngestAlertInput {
	t.Helper()
	f, err := os.Open(loghubDatasetPath(t, "Apache_2k.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	var priority, fallback []app.IngestAlertInput
	scanner := bufio.NewScanner(f)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		m := apacheLogRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ts, err := time.Parse("Mon Jan 02 15:04:05 2006", m[1])
		if err != nil {
			ts = time.Now().UTC()
		}
		level := strings.ToLower(m[2])
		body := m[3]
		component := "httpd"
		if fields := strings.Fields(body); len(fields) > 0 {
			component = strings.TrimRight(fields[0], "():")
		}
		sev := mapApacheSeverity(level)
		in := app.IngestAlertInput{
			AlertID:      fmt.Sprintf("loghub-apache-%04d", lineNo),
			Severity:     sev,
			Title:        truncateUTF8(fmt.Sprintf("[apache:%s] %s", component, body), domain.MaxAlertTitleBytes),
			Summary:      truncateUTF8(line, domain.MaxAlertSummaryBytes),
			TargetURN:    fmt.Sprintf("urn:service:loghub:apache/%s", component),
			SourceSystem: "loghub-apache-2k",
			StartsAt:     ts.UTC(),
			Labels: map[string]string{
				"dataset":   "loghub-2k",
				"corpus":    "apache",
				"level":     level,
				"component": component,
			},
			Annotations: map[string]string{
				"source_line": fmt.Sprintf("%d", lineNo),
			},
		}
		if level == "error" || level == "warn" || level == "crit" {
			priority = append(priority, in)
		} else if level == "notice" {
			fallback = append(fallback, in)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return pickUpTo(t, "apache", priority, fallback, limit)
}

func loadLinuxAlerts(t *testing.T, limit int) []app.IngestAlertInput {
	t.Helper()
	f, err := os.Open(loghubDatasetPath(t, "Linux_2k.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	var priority, fallback []app.IngestAlertInput
	scanner := bufio.NewScanner(f)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		m := linuxLogRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ts, err := time.Parse("Jan _2 15:04:05 2006", m[1]+" 2025")
		if err != nil {
			ts = time.Now().UTC()
		}
		host, component, body := m[2], m[3], m[4]
		sev, interesting := classifyLinuxSeverity(body)
		in := app.IngestAlertInput{
			AlertID:      fmt.Sprintf("loghub-linux-%04d", lineNo),
			Severity:     sev,
			Title:        truncateUTF8(fmt.Sprintf("[linux:%s] %s", component, body), domain.MaxAlertTitleBytes),
			Summary:      truncateUTF8(line, domain.MaxAlertSummaryBytes),
			TargetURN:    fmt.Sprintf("urn:host:loghub:linux/%s/%s", host, component),
			SourceSystem: "loghub-linux-2k",
			StartsAt:     ts.UTC(),
			Labels: map[string]string{
				"dataset":   "loghub-2k",
				"corpus":    "linux",
				"host":      host,
				"component": component,
			},
			Annotations: map[string]string{
				"source_line": fmt.Sprintf("%d", lineNo),
			},
		}
		if interesting && sev != domain.SeverityInfo {
			priority = append(priority, in)
		} else if interesting {
			fallback = append(fallback, in)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return pickUpTo(t, "linux", priority, fallback, limit)
}

func loadOpenStackAlerts(t *testing.T, limit int) []app.IngestAlertInput {
	t.Helper()
	f, err := os.Open(loghubDatasetPath(t, "OpenStack_2k.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	var priority, fallback []app.IngestAlertInput
	scanner := bufio.NewScanner(f)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		m := openStackLogRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ts, err := time.Parse("2006-01-02 15:04:05.000", m[1])
		if err != nil {
			ts = time.Now().UTC()
		}
		level, component, body := strings.ToUpper(m[2]), m[3], m[4]
		sev := mapOpenStackSeverity(level)
		in := app.IngestAlertInput{
			AlertID:      fmt.Sprintf("loghub-openstack-%04d", lineNo),
			Severity:     sev,
			Title:        truncateUTF8(fmt.Sprintf("[openstack:%s] %s", component, body), domain.MaxAlertTitleBytes),
			Summary:      truncateUTF8(line, domain.MaxAlertSummaryBytes),
			TargetURN:    fmt.Sprintf("urn:service:loghub:openstack/%s", component),
			SourceSystem: "loghub-openstack-2k",
			StartsAt:     ts.UTC(),
			Labels: map[string]string{
				"dataset":   "loghub-2k",
				"corpus":    "openstack",
				"level":     strings.ToLower(level),
				"component": component,
			},
			Annotations: map[string]string{
				"source_line": fmt.Sprintf("%d", lineNo),
			},
		}
		if level == "WARNING" || level == "WARN" || level == "ERROR" || level == "CRITICAL" {
			priority = append(priority, in)
		} else {
			fallback = append(fallback, in)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return pickUpTo(t, "openstack", priority, fallback, limit)
}

func pickUpTo(t *testing.T, corpus string, priority, fallback []app.IngestAlertInput, limit int) []app.IngestAlertInput {
	t.Helper()
	out := make([]app.IngestAlertInput, 0, limit)
	for _, item := range priority {
		if len(out) >= limit {
			return out
		}
		out = append(out, item)
	}
	for _, item := range fallback {
		if len(out) >= limit {
			return out
		}
		out = append(out, item)
	}
	if len(out) < limit {
		t.Fatalf("corpus %s yielded only %d alerts, want %d", corpus, len(out), limit)
	}
	return out
}

func TestLoghubRealCorpusTelemetryIngestionAndOutboxDrain(t *testing.T) {
	ctx := context.Background()
	wsAlpha := contracts.WorkspaceID("ws_loghub_alpha")
	wsBeta := contracts.WorkspaceID("ws_loghub_beta")
	wsGamma := contracts.WorkspaceID("ws_loghub_gamma")

	apache := loadApacheAlerts(t, 100)
	linux := loadLinuxAlerts(t, 100)
	openstack := loadOpenStackAlerts(t, 100)

	all := make([]app.IngestAlertInput, 0, 300)
	all = append(all, apache...)
	all = append(all, linux...)
	all = append(all, openstack...)

	alphaBatch := make([]app.IngestAlertInput, 0, 150)
	betaBatch := make([]app.IngestAlertInput, 0, 150)
	for i, in := range all {
		if i%2 == 0 {
			in.WorkspaceID = wsAlpha
			alphaBatch = append(alphaBatch, in)
		} else {
			in.WorkspaceID = wsBeta
			betaBatch = append(betaBatch, in)
		}
	}

	secret := []byte("loghub-2k-test-hmac-signing-secret-32b")
	wrongSecret := []byte("wrong-hmac-signing-secret-000000000000")
	pub := kernel.NewInMemoryEventPublisher()
	outbox := kernel.NewInMemoryOutboxStore()
	svc := app.NewService(nil, pub).WithOutboxStore(outbox)
	relay := kernel.NewOutboxRelay(outbox, pub, 100, 50*time.Millisecond, time.Second).WithSigningSecret(secret)

	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	for _, batch := range [][]app.IngestAlertInput{alphaBatch, betaBatch} {
		wg.Add(1)
		go func(items []app.IngestAlertInput) {
			defer wg.Done()
			for _, in := range items {
				if _, err := svc.IngestAlert(ctx, in); err != nil {
					errCh <- fmt.Errorf("ingest %s: %w", in.AlertID, err)
					return
				}
			}
		}(batch)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Outbox routing must suppress direct publishes prior to relay drain.
	if got := len(pub.Events()); got != 0 {
		t.Fatalf("expected 0 direct publishes before DrainTick, got %d", got)
	}

	stats, err := relay.DrainTick(ctx)
	if err != nil {
		t.Fatalf("DrainTick failed: %v", err)
	}
	if stats.Published != 300 || stats.Failed != 0 || stats.ClaimLost != 0 {
		t.Fatalf("unexpected DrainTick stats: %+v", stats)
	}

	events := pub.Events()
	if len(events) != 300 {
		t.Fatalf("expected 300 relayed CloudEvents, got %d", len(events))
	}
	alphaEvents, betaEvents := 0, 0
	for i, evt := range events {
		if evt.Type != app.EventTypeAlertObserved {
			t.Fatalf("event %d has unexpected type %q", i, evt.Type)
		}
		if !kernel.VerifyCloudEventSignature(evt, secret) {
			t.Fatalf("event %d (%s) failed HMAC-SHA256 signature verification", i, evt.ID)
		}
		if kernel.VerifyCloudEventSignature(evt, wrongSecret) {
			t.Fatalf("event %d (%s) unexpectedly verified with wrong secret", i, evt.ID)
		}
		switch evt.WorkspaceID {
		case wsAlpha:
			alphaEvents++
		case wsBeta:
			betaEvents++
		default:
			t.Fatalf("event %d leaked unexpected workspace_id %q", i, evt.WorkspaceID)
		}
	}
	if alphaEvents != 150 || betaEvents != 150 {
		t.Fatalf("expected 150 events per workspace, got alpha=%d beta=%d", alphaEvents, betaEvents)
	}

	// Strict workspace isolation on QueryAlerts.
	alphaAlerts, err := svc.QueryAlerts(ctx, app.AlertQuery{WorkspaceID: wsAlpha, Limit: 500})
	if err != nil {
		t.Fatalf("QueryAlerts alpha failed: %v", err)
	}
	betaAlerts, err := svc.QueryAlerts(ctx, app.AlertQuery{WorkspaceID: wsBeta, Limit: 500})
	if err != nil {
		t.Fatalf("QueryAlerts beta failed: %v", err)
	}
	gammaAlerts, err := svc.QueryAlerts(ctx, app.AlertQuery{WorkspaceID: wsGamma, Limit: 500})
	if err != nil {
		t.Fatalf("QueryAlerts gamma failed: %v", err)
	}
	if len(alphaAlerts) != 150 || len(betaAlerts) != 150 || len(gammaAlerts) != 0 {
		t.Fatalf("workspace isolation mismatch: alpha=%d beta=%d gamma=%d", len(alphaAlerts), len(betaAlerts), len(gammaAlerts))
	}
	for _, a := range alphaAlerts {
		if a.WorkspaceID != wsAlpha {
			t.Fatalf("alpha query returned alert from workspace %q", a.WorkspaceID)
		}
	}
	for _, a := range betaAlerts {
		if a.WorkspaceID != wsBeta {
			t.Fatalf("beta query returned alert from workspace %q", a.WorkspaceID)
		}
	}
}

func TestLoghubRealCorpusBoundedBufferEviction(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_loghub_bounded")

	const (
		maxBuf = 64
		total  = 250
	)
	apache := loadApacheAlerts(t, 90)
	linux := loadLinuxAlerts(t, 90)
	openstack := loadOpenStackAlerts(t, 70)

	inputs := make([]app.IngestAlertInput, 0, total)
	inputs = append(inputs, apache...)
	inputs = append(inputs, linux...)
	inputs = append(inputs, openstack...)

	pub := kernel.NewBoundedInMemoryEventPublisher(maxBuf)
	svc := app.NewService(nil, pub).WithMaxBufferedAlerts(maxBuf)

	for _, in := range inputs {
		in.WorkspaceID = ws
		if _, err := svc.IngestAlert(ctx, in); err != nil {
			t.Fatalf("IngestAlert %s failed: %v", in.AlertID, err)
		}
	}

	items, err := svc.QueryAlerts(ctx, app.AlertQuery{WorkspaceID: ws, Limit: 500})
	if err != nil {
		t.Fatalf("QueryAlerts failed: %v", err)
	}
	if len(items) > maxBuf {
		t.Fatalf("expected buffered alert count <= %d, got %d", maxBuf, len(items))
	}
	if len(items) != maxBuf {
		t.Fatalf("expected buffer filled to capacity %d, got %d", maxBuf, len(items))
	}
	wantLastID := inputs[total-1].AlertID
	wantFirstRetainedID := inputs[total-maxBuf].AlertID
	if items[0].AlertID != wantFirstRetainedID || items[len(items)-1].AlertID != wantLastID {
		t.Fatalf("unexpected FIFO eviction window: first=%q (want %q) last=%q (want %q)",
			items[0].AlertID, wantFirstRetainedID, items[len(items)-1].AlertID, wantLastID)
	}
}
