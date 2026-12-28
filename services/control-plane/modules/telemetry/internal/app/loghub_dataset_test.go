package app_test

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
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
	openSSHLogRe   = regexp.MustCompile(`^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:\s\[]+)(?:\([^)]*\))?(?:\[\d+\])?:\s*(.+)$`)
	zookeeperLogRe = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d+)\s+-\s+(INFO|WARN|WARNING|ERROR|FATAL|DEBUG)\s+\[([^\]]+)\]\s+-\s*(.*)$`)
	bglLogRe       = regexp.MustCompile(`^(\S+)\s+\d+\s+\d{4}\.\d{2}\.\d{2}\s+(\S+)\s+(\d{4}-\d{2}-\d{2}-\d{2}\.\d{2}\.\d{2}\.\d+)\s+\S+\s+(\S+)\s+(\S+)\s+(\S+)\s+(.+)$`)
	hdfsLogRe      = regexp.MustCompile(`^(\d{6}\s+\d{6})\s+\d+\s+(INFO|WARN|WARNING|ERROR|FATAL|DEBUG)\s+([^:\s]+):\s*(.+)$`)
	sparkLogRe     = regexp.MustCompile(`^(\d{2}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+(INFO|WARN|WARNING|ERROR|FATAL|DEBUG)\s+([^:\s]+):\s*(.+)$`)
	hadoopLogRe    = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d+)\s+(INFO|WARN|WARNING|ERROR|FATAL|DEBUG)\s+\[([^\]]+)\]\s+([^:\s]+):\s*(.*)$`)
	proxifierLogRe   = regexp.MustCompile(`^\[(\d{2}\.\d{2}\s+\d{2}:\d{2}:\d{2})\]\s+(.+?)\s+-\s+(.+)$`)
	thunderbirdLogRe = regexp.MustCompile(`^(\S+)\s+(\d+)\s+(\d{4}\.\d{2}\.\d{2})\s+(\S+)\s+[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\S+\s+([^:\s\[]+)(?:\([^)]*\))?(?:\[\d+\])?:\s*(.+)$`)
	hpcLogRe         = regexp.MustCompile(`^(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s+(\S+)\s+(.+)$`)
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

func classifyOpenSSHSeverity(msg string) (domain.Severity, bool) {
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "break-in") || strings.Contains(low, "fatal:") || strings.Contains(low, "too many authentication failures"):
		return domain.SeverityCritical, true
	case strings.Contains(low, "failed password") || strings.Contains(low, "authentication failure") || strings.Contains(low, "error:") || strings.Contains(low, "auth fail") || strings.Contains(low, "failed none"):
		return domain.SeverityError, true
	case strings.Contains(low, "invalid user") || strings.Contains(low, "user unknown") || strings.Contains(low, "ignoring max retries") || strings.Contains(low, "did not receive identification"):
		return domain.SeverityWarning, true
	case strings.Contains(low, "accepted password") || strings.Contains(low, "session opened") || strings.Contains(low, "session closed") || strings.Contains(low, "connection closed"):
		return domain.SeverityInfo, true
	default:
		return domain.SeverityInfo, false
	}
}

func mapZookeeperSeverity(level, msg string) domain.Severity {
	low := strings.ToLower(msg)
	switch strings.ToUpper(strings.TrimSpace(level)) {
	case "FATAL":
		return domain.SeverityCritical
	case "ERROR":
		return domain.SeverityError
	case "WARN", "WARNING":
		if strings.Contains(low, "exception") || strings.Contains(low, "connection broken") || strings.Contains(low, "expiring session") {
			return domain.SeverityError
		}
		return domain.SeverityWarning
	default:
		return domain.SeverityInfo
	}
}

func mapBGLSeverity(label, level string) domain.Severity {
	switch strings.ToUpper(strings.TrimSpace(level)) {
	case "FATAL", "FAILURE", "SEVERE":
		return domain.SeverityCritical
	case "ERROR":
		return domain.SeverityError
	case "WARN", "WARNING":
		return domain.SeverityWarning
	default:
		if strings.TrimSpace(label) != "-" && strings.TrimSpace(label) != "" {
			return domain.SeverityError
		}
		return domain.SeverityInfo
	}
}

func mapHDFSSeverity(level, msg string) domain.Severity {
	low := strings.ToLower(msg)
	switch strings.ToUpper(strings.TrimSpace(level)) {
	case "FATAL":
		return domain.SeverityCritical
	case "ERROR":
		return domain.SeverityError
	case "WARN", "WARNING":
		if strings.Contains(low, "exception") || strings.Contains(low, "fail") {
			return domain.SeverityError
		}
		return domain.SeverityWarning
	default:
		if strings.Contains(low, "exception") {
			return domain.SeverityWarning
		}
		return domain.SeverityInfo
	}
}

func mapSparkSeverity(level, msg string) (domain.Severity, bool) {
	low := strings.ToLower(msg)
	switch strings.ToUpper(strings.TrimSpace(level)) {
	case "FATAL":
		return domain.SeverityCritical, true
	case "ERROR":
		return domain.SeverityError, true
	case "WARN", "WARNING":
		return domain.SeverityWarning, true
	default:
		switch {
		case strings.Contains(low, "exception") || strings.Contains(low, "error") || strings.Contains(low, "fail") || strings.Contains(low, "lost") || strings.Contains(low, "killed"):
			return domain.SeverityError, true
		case strings.Contains(low, "not found") || strings.Contains(low, "disabled") || strings.Contains(low, "timeout") || strings.Contains(low, "missing"):
			return domain.SeverityWarning, true
		default:
			return domain.SeverityInfo, false
		}
	}
}

func mapHadoopSeverity(level, msg string) domain.Severity {
	low := strings.ToLower(msg)
	switch strings.ToUpper(strings.TrimSpace(level)) {
	case "FATAL":
		return domain.SeverityCritical
	case "ERROR":
		return domain.SeverityError
	case "WARN", "WARNING":
		if strings.Contains(low, "exception") || strings.Contains(low, "fail") {
			return domain.SeverityError
		}
		return domain.SeverityWarning
	default:
		return domain.SeverityInfo
	}
}

func classifyProxifierSeverity(msg string) (domain.Severity, bool) {
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "error") || strings.Contains(low, "could not connect") || strings.Contains(low, "timeout"):
		return domain.SeverityError, true
	case strings.Contains(low, "0 bytes received") || strings.Contains(low, "0 bytes sent"):
		return domain.SeverityWarning, true
	default:
		return domain.SeverityInfo, false
	}
}

func classifyThunderbirdSeverity(label, msg string) (domain.Severity, bool) {
	if lbl := strings.TrimSpace(label); lbl != "" && lbl != "-" {
		return domain.SeverityCritical, true
	}
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "critical") || strings.Contains(low, "fatal") || strings.Contains(low, "panic") || strings.Contains(low, "segfault"):
		return domain.SeverityCritical, true
	case strings.Contains(low, "error") || strings.Contains(low, "failed") || strings.Contains(low, "failure") || strings.Contains(low, "denied") || strings.Contains(low, "refused") || strings.Contains(low, "got not answer") || strings.Contains(low, "unavailable"):
		return domain.SeverityError, true
	case strings.Contains(low, "warn") || strings.Contains(low, "timeout") || strings.Contains(low, "unknown") || strings.Contains(low, "invalid"):
		return domain.SeverityWarning, true
	default:
		return domain.SeverityInfo, false
	}
}

func mapHPCSeverity(component, state, msg string) (domain.Severity, bool) {
	lowState := strings.ToLower(strings.TrimSpace(state))
	lowMsg := strings.ToLower(msg)
	switch {
	case strings.Contains(lowState, "unavailable") || strings.Contains(lowState, "no_server") || strings.Contains(lowState, "not_served") || strings.Contains(lowState, "fdmn.full") || strings.Contains(lowState, "down") || strings.Contains(lowState, "temphigh"):
		return domain.SeverityCritical, true
	case strings.Contains(lowMsg, "critical") || strings.Contains(lowMsg, "fatal") || strings.Contains(lowMsg, "panic"):
		return domain.SeverityCritical, true
	case strings.Contains(lowState, "error"):
		if strings.Contains(lowMsg, "link ok") {
			return domain.SeverityWarning, true
		}
		return domain.SeverityError, true
	case strings.Contains(lowMsg, "error") || strings.Contains(lowMsg, "fail"):
		return domain.SeverityError, true
	case strings.Contains(lowState, "warn") || strings.Contains(lowState, "temperature") || strings.Contains(lowState, "fan") || strings.Contains(lowState, "psu"):
		return domain.SeverityWarning, true
	default:
		_ = component
		return domain.SeverityInfo, false
	}
}

func loadOpenSSHAlerts(t *testing.T, limit int) []app.IngestAlertInput {
	t.Helper()
	f, err := os.Open(loghubDatasetPath(t, "OpenSSH_2k.log"))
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
		m := openSSHLogRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ts, err := time.Parse("Jan _2 15:04:05 2006", m[1]+" 2025")
		if err != nil {
			ts = time.Now().UTC()
		}
		host, component, body := m[2], m[3], m[4]
		sev, interesting := classifyOpenSSHSeverity(body)
		in := app.IngestAlertInput{
			AlertID:      fmt.Sprintf("loghub-openssh-%04d", lineNo),
			Severity:     sev,
			Title:        truncateUTF8(fmt.Sprintf("[openssh:%s] %s", component, body), domain.MaxAlertTitleBytes),
			Summary:      truncateUTF8(line, domain.MaxAlertSummaryBytes),
			TargetURN:    fmt.Sprintf("urn:host:loghub:openssh/%s/%s", host, component),
			SourceSystem: "loghub-openssh-2k",
			StartsAt:     ts.UTC(),
			Labels: map[string]string{
				"dataset":   "loghub-2k",
				"corpus":    "openssh",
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
	return pickUpTo(t, "openssh", priority, fallback, limit)
}

func loadZookeeperAlerts(t *testing.T, limit int) []app.IngestAlertInput {
	t.Helper()
	f, err := os.Open(loghubDatasetPath(t, "Zookeeper_2k.log"))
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
		m := zookeeperLogRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ts, err := time.Parse("2006-01-02 15:04:05,000", m[1])
		if err != nil {
			ts = time.Now().UTC()
		}
		level, rawSource, body := strings.ToUpper(m[2]), m[3], strings.TrimSpace(m[4])
		component := rawSource
		if idx := strings.LastIndex(rawSource, ":"); idx >= 0 && idx+1 < len(rawSource) {
			component = rawSource[idx+1:]
		}
		if idx := strings.Index(component, "@"); idx > 0 {
			component = component[:idx]
		}
		if component == "" {
			component = "quorum"
		}
		if body == "" {
			body = fmt.Sprintf("zookeeper %s event", component)
		}
		sev := mapZookeeperSeverity(level, body)
		in := app.IngestAlertInput{
			AlertID:      fmt.Sprintf("loghub-zookeeper-%04d", lineNo),
			Severity:     sev,
			Title:        truncateUTF8(fmt.Sprintf("[zookeeper:%s] %s", component, body), domain.MaxAlertTitleBytes),
			Summary:      truncateUTF8(line, domain.MaxAlertSummaryBytes),
			TargetURN:    fmt.Sprintf("urn:service:loghub:zookeeper/%s", component),
			SourceSystem: "loghub-zookeeper-2k",
			StartsAt:     ts.UTC(),
			Labels: map[string]string{
				"dataset":   "loghub-2k",
				"corpus":    "zookeeper",
				"level":     strings.ToLower(level),
				"component": component,
			},
			Annotations: map[string]string{
				"source_line": fmt.Sprintf("%d", lineNo),
			},
		}
		if level == "WARN" || level == "WARNING" || level == "ERROR" || level == "FATAL" {
			priority = append(priority, in)
		} else {
			fallback = append(fallback, in)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return pickUpTo(t, "zookeeper", priority, fallback, limit)
}

func loadBGLAlerts(t *testing.T, limit int) []app.IngestAlertInput {
	t.Helper()
	f, err := os.Open(loghubDatasetPath(t, "BGL_2k.log"))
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
		m := bglLogRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		label, node, rawTS, subsystem, component, level, body := m[1], m[2], m[3], m[4], m[5], strings.ToUpper(m[6]), m[7]
		ts, err := time.Parse("2006-01-02-15.04.05.000000", rawTS)
		if err != nil {
			ts = time.Now().UTC()
		}
		sev := mapBGLSeverity(label, level)
		in := app.IngestAlertInput{
			AlertID:      fmt.Sprintf("loghub-bgl-%04d", lineNo),
			Severity:     sev,
			Title:        truncateUTF8(fmt.Sprintf("[bgl:%s/%s] %s", subsystem, component, body), domain.MaxAlertTitleBytes),
			Summary:      truncateUTF8(line, domain.MaxAlertSummaryBytes),
			TargetURN:    fmt.Sprintf("urn:host:loghub:bgl/%s/%s", node, component),
			SourceSystem: "loghub-bgl-2k",
			StartsAt:     ts.UTC(),
			Labels: map[string]string{
				"dataset":   "loghub-2k",
				"corpus":    "bgl",
				"level":     strings.ToLower(level),
				"subsystem": subsystem,
				"component": component,
				"node":      node,
			},
			Annotations: map[string]string{
				"source_line": fmt.Sprintf("%d", lineNo),
				"bgl_label":   label,
			},
		}
		if label != "-" || level == "FATAL" || level == "ERROR" || level == "SEVERE" || level == "FAILURE" || level == "WARN" || level == "WARNING" {
			priority = append(priority, in)
		} else {
			fallback = append(fallback, in)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return pickUpTo(t, "bgl", priority, fallback, limit)
}

func loadHDFSAlerts(t *testing.T, limit int) []app.IngestAlertInput {
	t.Helper()
	f, err := os.Open(loghubDatasetPath(t, "HDFS_2k.log"))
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
		m := hdfsLogRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ts, err := time.Parse("060102 150405", m[1])
		if err != nil {
			ts = time.Now().UTC()
		}
		level, component, body := strings.ToUpper(m[2]), m[3], m[4]
		sev := mapHDFSSeverity(level, body)
		in := app.IngestAlertInput{
			AlertID:      fmt.Sprintf("loghub-hdfs-%04d", lineNo),
			Severity:     sev,
			Title:        truncateUTF8(fmt.Sprintf("[hdfs:%s] %s", component, body), domain.MaxAlertTitleBytes),
			Summary:      truncateUTF8(line, domain.MaxAlertSummaryBytes),
			TargetURN:    fmt.Sprintf("urn:service:loghub:hdfs/%s", component),
			SourceSystem: "loghub-hdfs-2k",
			StartsAt:     ts.UTC(),
			Labels: map[string]string{
				"dataset":   "loghub-2k",
				"corpus":    "hdfs",
				"level":     strings.ToLower(level),
				"component": component,
			},
			Annotations: map[string]string{
				"source_line": fmt.Sprintf("%d", lineNo),
			},
		}
		if level == "WARN" || level == "WARNING" || level == "ERROR" || level == "FATAL" || strings.Contains(strings.ToLower(body), "exception") {
			priority = append(priority, in)
		} else {
			fallback = append(fallback, in)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return pickUpTo(t, "hdfs", priority, fallback, limit)
}

func loadSparkAlerts(t *testing.T, limit int) []app.IngestAlertInput {
	t.Helper()
	f, err := os.Open(loghubDatasetPath(t, "Spark_2k.log"))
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
		m := sparkLogRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ts, err := time.Parse("06/01/02 15:04:05", m[1])
		if err != nil {
			ts = time.Now().UTC()
		}
		level, component, body := strings.ToUpper(m[2]), m[3], m[4]
		sev, interesting := mapSparkSeverity(level, body)
		in := app.IngestAlertInput{
			AlertID:      fmt.Sprintf("loghub-spark-%04d", lineNo),
			Severity:     sev,
			Title:        truncateUTF8(fmt.Sprintf("[spark:%s] %s", component, body), domain.MaxAlertTitleBytes),
			Summary:      truncateUTF8(line, domain.MaxAlertSummaryBytes),
			TargetURN:    fmt.Sprintf("urn:service:loghub:spark/%s", component),
			SourceSystem: "loghub-spark-2k",
			StartsAt:     ts.UTC(),
			Labels: map[string]string{
				"dataset":   "loghub-2k",
				"corpus":    "spark",
				"level":     strings.ToLower(level),
				"component": component,
			},
			Annotations: map[string]string{
				"source_line": fmt.Sprintf("%d", lineNo),
			},
		}
		if interesting {
			priority = append(priority, in)
		} else {
			fallback = append(fallback, in)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return pickUpTo(t, "spark", priority, fallback, limit)
}

func loadHadoopAlerts(t *testing.T, limit int) []app.IngestAlertInput {
	t.Helper()
	f, err := os.Open(loghubDatasetPath(t, "Hadoop_2k.log"))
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
		m := hadoopLogRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ts, err := time.Parse("2006-01-02 15:04:05,000", m[1])
		if err != nil {
			ts = time.Now().UTC()
		}
		level, thread, component, body := strings.ToUpper(m[2]), m[3], m[4], strings.TrimSpace(m[5])
		if body == "" {
			body = fmt.Sprintf("hadoop %s event", component)
		}
		sev := mapHadoopSeverity(level, body)
		in := app.IngestAlertInput{
			AlertID:      fmt.Sprintf("loghub-hadoop-%04d", lineNo),
			Severity:     sev,
			Title:        truncateUTF8(fmt.Sprintf("[hadoop:%s] %s", component, body), domain.MaxAlertTitleBytes),
			Summary:      truncateUTF8(line, domain.MaxAlertSummaryBytes),
			TargetURN:    fmt.Sprintf("urn:service:loghub:hadoop/%s", component),
			SourceSystem: "loghub-hadoop-2k",
			StartsAt:     ts.UTC(),
			Labels: map[string]string{
				"dataset":   "loghub-2k",
				"corpus":    "hadoop",
				"level":     strings.ToLower(level),
				"component": component,
				"thread":    thread,
			},
			Annotations: map[string]string{
				"source_line": fmt.Sprintf("%d", lineNo),
			},
		}
		if level == "FATAL" || level == "ERROR" || level == "WARN" || level == "WARNING" {
			priority = append(priority, in)
		} else {
			fallback = append(fallback, in)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return pickUpTo(t, "hadoop", priority, fallback, limit)
}

func loadProxifierAlerts(t *testing.T, limit int) []app.IngestAlertInput {
	t.Helper()
	f, err := os.Open(loghubDatasetPath(t, "Proxifier_2k.log"))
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
		m := proxifierLogRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ts, err := time.Parse("01.02 15:04:05 2006", m[1]+" 2025")
		if err != nil {
			ts = time.Now().UTC()
		}
		rawProc, body := strings.TrimSpace(m[2]), strings.TrimSpace(m[3])
		component := rawProc
		if fields := strings.Fields(rawProc); len(fields) > 0 {
			component = fields[0]
		}
		sev, interesting := classifyProxifierSeverity(body)
		in := app.IngestAlertInput{
			AlertID:      fmt.Sprintf("loghub-proxifier-%04d", lineNo),
			Severity:     sev,
			Title:        truncateUTF8(fmt.Sprintf("[proxifier:%s] %s", component, body), domain.MaxAlertTitleBytes),
			Summary:      truncateUTF8(line, domain.MaxAlertSummaryBytes),
			TargetURN:    fmt.Sprintf("urn:service:loghub:proxifier/%s", component),
			SourceSystem: "loghub-proxifier-2k",
			StartsAt:     ts.UTC(),
			Labels: map[string]string{
				"dataset":   "loghub-2k",
				"corpus":    "proxifier",
				"component": component,
			},
			Annotations: map[string]string{
				"source_line": fmt.Sprintf("%d", lineNo),
			},
		}
		if interesting {
			priority = append(priority, in)
		} else {
			fallback = append(fallback, in)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return pickUpTo(t, "proxifier", priority, fallback, limit)
}

func loadThunderbirdAlerts(t *testing.T, limit int) []app.IngestAlertInput {
	t.Helper()
	f, err := os.Open(loghubDatasetPath(t, "Thunderbird_2k.log"))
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
		m := thunderbirdLogRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		label, rawEpoch, node, rawComp, body := m[1], m[2], m[4], m[5], m[6]
		ts := time.Now().UTC()
		if epoch, err := strconv.ParseInt(rawEpoch, 10, 64); err == nil && epoch > 0 {
			ts = time.Unix(epoch, 0).UTC()
		}
		component := filepath.Base(rawComp)
		if component == "" || component == "." || component == "/" {
			component = "syslog"
		}
		sev, interesting := classifyThunderbirdSeverity(label, body)
		in := app.IngestAlertInput{
			AlertID:      fmt.Sprintf("loghub-thunderbird-%04d", lineNo),
			Severity:     sev,
			Title:        truncateUTF8(fmt.Sprintf("[thunderbird:%s] %s", component, body), domain.MaxAlertTitleBytes),
			Summary:      truncateUTF8(line, domain.MaxAlertSummaryBytes),
			TargetURN:    fmt.Sprintf("urn:host:loghub:thunderbird/%s/%s", node, component),
			SourceSystem: "loghub-thunderbird-2k",
			StartsAt:     ts,
			Labels: map[string]string{
				"dataset":   "loghub-2k",
				"corpus":    "thunderbird",
				"node":      node,
				"component": component,
			},
			Annotations: map[string]string{
				"source_line":       fmt.Sprintf("%d", lineNo),
				"thunderbird_label": label,
			},
		}
		if interesting {
			priority = append(priority, in)
		} else {
			fallback = append(fallback, in)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return pickUpTo(t, "thunderbird", priority, fallback, limit)
}

func loadHPCAlerts(t *testing.T, limit int) []app.IngestAlertInput {
	t.Helper()
	f, err := os.Open(loghubDatasetPath(t, "HPC_2k.log"))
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
		m := hpcLogRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		logID, node, component, state, rawEpoch, body := m[1], m[2], m[3], m[4], m[5], m[7]
		ts := time.Now().UTC()
		if epoch, err := strconv.ParseInt(rawEpoch, 10, 64); err == nil && epoch > 0 {
			ts = time.Unix(epoch, 0).UTC()
		}
		sev, interesting := mapHPCSeverity(component, state, body)
		in := app.IngestAlertInput{
			AlertID:      fmt.Sprintf("loghub-hpc-%04d", lineNo),
			Severity:     sev,
			Title:        truncateUTF8(fmt.Sprintf("[hpc:%s/%s] %s", component, state, body), domain.MaxAlertTitleBytes),
			Summary:      truncateUTF8(line, domain.MaxAlertSummaryBytes),
			TargetURN:    fmt.Sprintf("urn:host:loghub:hpc/%s/%s", node, component),
			SourceSystem: "loghub-hpc-2k",
			StartsAt:     ts,
			Labels: map[string]string{
				"dataset":   "loghub-2k",
				"corpus":    "hpc",
				"node":      node,
				"component": component,
				"state":     state,
			},
			Annotations: map[string]string{
				"source_line": fmt.Sprintf("%d", lineNo),
				"hpc_log_id":  logID,
			},
		}
		if interesting {
			priority = append(priority, in)
		} else {
			fallback = append(fallback, in)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return pickUpTo(t, "hpc", priority, fallback, limit)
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
	workspaces := []contracts.WorkspaceID{
		"ws_loghub_alpha",
		"ws_loghub_beta",
		"ws_loghub_gamma",
		"ws_loghub_delta",
	}
	wsEmpty := contracts.WorkspaceID("ws_loghub_empty")

	const perCorpus = 100
	corpora := []struct {
		name   string
		alerts []app.IngestAlertInput
	}{
		{"apache", loadApacheAlerts(t, perCorpus)},
		{"linux", loadLinuxAlerts(t, perCorpus)},
		{"openstack", loadOpenStackAlerts(t, perCorpus)},
		{"openssh", loadOpenSSHAlerts(t, perCorpus)},
		{"zookeeper", loadZookeeperAlerts(t, perCorpus)},
		{"bgl", loadBGLAlerts(t, perCorpus)},
		{"hdfs", loadHDFSAlerts(t, perCorpus)},
		{"spark", loadSparkAlerts(t, perCorpus)},
		{"hadoop", loadHadoopAlerts(t, perCorpus)},
		{"proxifier", loadProxifierAlerts(t, perCorpus)},
		{"thunderbird", loadThunderbirdAlerts(t, perCorpus)},
		{"hpc", loadHPCAlerts(t, perCorpus)},
	}

	const totalAlerts = 1200
	all := make([]app.IngestAlertInput, 0, totalAlerts)
	for _, c := range corpora {
		all = append(all, c.alerts...)
	}
	if len(all) != totalAlerts {
		t.Fatalf("expected %d total alerts across 12 corpora, got %d", totalAlerts, len(all))
	}

	perWS := totalAlerts / len(workspaces) // 300 per workspace
	batches := make([][]app.IngestAlertInput, len(workspaces))
	for i, in := range all {
		idx := i % len(workspaces)
		in.WorkspaceID = workspaces[idx]
		batches[idx] = append(batches[idx], in)
	}

	secret := []byte("loghub-2k-test-hmac-signing-secret-32b")
	wrongSecret := []byte("wrong-hmac-signing-secret-000000000000")
	pub := kernel.NewInMemoryEventPublisher()
	outbox := kernel.NewInMemoryOutboxStore()
	svc := app.NewService(nil, pub).WithOutboxStore(outbox)
	relay := kernel.NewOutboxRelay(outbox, pub, 100, 50*time.Millisecond, time.Second).WithSigningSecret(secret)

	var wg sync.WaitGroup
	errCh := make(chan error, len(batches))
	for _, batch := range batches {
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
	if stats.Published != totalAlerts || stats.Failed != 0 || stats.ClaimLost != 0 {
		t.Fatalf("unexpected DrainTick stats: %+v", stats)
	}

	events := pub.Events()
	if len(events) != totalAlerts {
		t.Fatalf("expected %d relayed CloudEvents, got %d", totalAlerts, len(events))
	}
	wsCounts := make(map[contracts.WorkspaceID]int, len(workspaces))
	seenEventIDs := make(map[string]struct{}, totalAlerts)
	for i, evt := range events {
		if evt.Type != app.EventTypeAlertObserved {
			t.Fatalf("event %d has unexpected type %q", i, evt.Type)
		}
		if _, dup := seenEventIDs[evt.ID]; dup {
			t.Fatalf("duplicate relayed event ID %q", evt.ID)
		}
		seenEventIDs[evt.ID] = struct{}{}
		if !kernel.VerifyCloudEventSignature(evt, secret) {
			t.Fatalf("event %d (%s) failed HMAC-SHA256 signature verification", i, evt.ID)
		}
		if kernel.VerifyCloudEventSignature(evt, wrongSecret) {
			t.Fatalf("event %d (%s) unexpectedly verified with wrong secret", i, evt.ID)
		}
		wsCounts[evt.WorkspaceID]++
	}
	for _, ws := range workspaces {
		if wsCounts[ws] != perWS {
			t.Fatalf("workspace %s event count mismatch: got %d, want %d", ws, wsCounts[ws], perWS)
		}
	}
	if len(wsCounts) != len(workspaces) {
		t.Fatalf("unexpected workspace count in relayed events: got %d, want %d", len(wsCounts), len(workspaces))
	}

	// Strict workspace isolation on QueryAlerts and full 12-corpus coverage.
	corpusCounts := make(map[string]int, len(corpora))
	for _, ws := range workspaces {
		alerts, err := svc.QueryAlerts(ctx, app.AlertQuery{WorkspaceID: ws, Limit: 500})
		if err != nil {
			t.Fatalf("QueryAlerts %s failed: %v", ws, err)
		}
		if len(alerts) != perWS {
			t.Fatalf("workspace %s isolation mismatch: got %d alerts, want %d", ws, len(alerts), perWS)
		}
		for _, a := range alerts {
			if a.WorkspaceID != ws {
				t.Fatalf("query for %s returned alert from workspace %q", ws, a.WorkspaceID)
			}
			corpusCounts[a.Labels["corpus"]]++
		}
	}
	emptyAlerts, err := svc.QueryAlerts(ctx, app.AlertQuery{WorkspaceID: wsEmpty, Limit: 500})
	if err != nil {
		t.Fatalf("QueryAlerts %s failed: %v", wsEmpty, err)
	}
	if len(emptyAlerts) != 0 {
		t.Fatalf("empty sentinel workspace %s leaked %d alerts", wsEmpty, len(emptyAlerts))
	}
	for _, c := range corpora {
		if corpusCounts[c.name] != perCorpus {
			t.Fatalf("corpus %s alert count mismatch: got %d, want %d", c.name, corpusCounts[c.name], perCorpus)
		}
	}
}

func TestLoghubRealCorpusBoundedBufferEviction(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_loghub_bounded")

	const (
		maxBuf    = 64
		perCorpus = 50
		total     = 600
	)
	inputs := make([]app.IngestAlertInput, 0, total)
	inputs = append(inputs, loadApacheAlerts(t, perCorpus)...)
	inputs = append(inputs, loadLinuxAlerts(t, perCorpus)...)
	inputs = append(inputs, loadOpenStackAlerts(t, perCorpus)...)
	inputs = append(inputs, loadOpenSSHAlerts(t, perCorpus)...)
	inputs = append(inputs, loadZookeeperAlerts(t, perCorpus)...)
	inputs = append(inputs, loadBGLAlerts(t, perCorpus)...)
	inputs = append(inputs, loadHDFSAlerts(t, perCorpus)...)
	inputs = append(inputs, loadSparkAlerts(t, perCorpus)...)
	inputs = append(inputs, loadHadoopAlerts(t, perCorpus)...)
	inputs = append(inputs, loadProxifierAlerts(t, perCorpus)...)
	inputs = append(inputs, loadThunderbirdAlerts(t, perCorpus)...)
	inputs = append(inputs, loadHPCAlerts(t, perCorpus)...)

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
