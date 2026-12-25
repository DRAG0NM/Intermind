// Package domain holds pure entities and read-only diagnostic guards for database instances.
package domain

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

// Sentinel errors for database diagnostics.
var (
	ErrInstanceNotFound       = errors.New("database instance not found")
	ErrMutatingQueryForbidden = errors.New("mutating SQL or Redis command forbidden in read-only diagnostic mode")
	ErrArbitrarySQLForbidden  = errors.New("arbitrary user-supplied SQL is forbidden; use a predefined read-only diagnostic template")
	ErrInvalidEngine          = errors.New("unsupported database engine")
)

// DiagnosticTemplate identifies a fixed, server-defined read-only PostgreSQL diagnostic query.
type DiagnosticTemplate string

const (
	DiagnosticTemplateActiveConnections DiagnosticTemplate = "active_connections"
	DiagnosticTemplatePGSettingsSummary DiagnosticTemplate = "pg_settings_summary"
	DiagnosticTemplateReplicationLag    DiagnosticTemplate = "replication_lag"
)

var diagnosticTemplateSQL = map[DiagnosticTemplate]string{
	DiagnosticTemplateActiveConnections: "SELECT pid, COALESCE(state, ''), COALESCE((EXTRACT(EPOCH FROM (now() - query_start)) * 1000)::bigint, 0), COALESCE(query, '') FROM pg_stat_activity WHERE state = 'active' ORDER BY query_start ASC LIMIT 50",
	DiagnosticTemplatePGSettingsSummary: "SELECT 0::bigint, name, 0::bigint, COALESCE(setting, '') FROM pg_settings WHERE name IN ('max_connections', 'shared_buffers', 'work_mem', 'statement_timeout', 'server_version') ORDER BY name ASC LIMIT 50",
	DiagnosticTemplateReplicationLag:    "SELECT pid, COALESCE(state, 'unknown'), COALESCE((EXTRACT(EPOCH FROM replay_lag) * 1000)::bigint, 0), COALESCE(application_name, '') FROM pg_stat_replication ORDER BY pid ASC LIMIT 50",
}

// ParseDiagnosticTemplate validates that raw is either empty (defaulting to active_connections)
// or one of the server-defined diagnostic template names. Any raw SQL or unknown value is rejected.
func ParseDiagnosticTemplate(raw string) (DiagnosticTemplate, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DiagnosticTemplateActiveConnections, nil
	}
	candidate := DiagnosticTemplate(strings.ToLower(trimmed))
	if _, ok := diagnosticTemplateSQL[candidate]; !ok {
		return "", fmt.Errorf("%w: %q is not an allowed diagnostic template (allowed: active_connections, pg_settings_summary, replication_lag)", ErrArbitrarySQLForbidden, trimmed)
	}
	return candidate, nil
}

// DiagnosticTemplateSQL returns the fixed read-only SQL statement for a validated DiagnosticTemplate.
func DiagnosticTemplateSQL(tmpl DiagnosticTemplate) (string, bool) {
	q, ok := diagnosticTemplateSQL[tmpl]
	return q, ok
}

// Engine identifies a supported database/cache engine.
type Engine string

const (
	EnginePostgres Engine = "postgres"
	EngineMySQL    Engine = "mysql"
	EngineRedis    Engine = "redis"
)

func (e Engine) Valid() bool {
	switch e {
	case EnginePostgres, EngineMySQL, EngineRedis:
		return true
	default:
		return false
	}
}

// InstanceStatus represents the availability state of a database instance.
type InstanceStatus string

const (
	StatusOnline   InstanceStatus = "online"
	StatusDegraded InstanceStatus = "degraded"
	StatusOffline  InstanceStatus = "offline"
)

func (s InstanceStatus) Valid() bool {
	switch s {
	case StatusOnline, StatusDegraded, StatusOffline:
		return true
	default:
		return false
	}
}

var allowedCredSchemes = map[string]struct{}{
	"secret": {},
	"vault":  {},
	"kms":    {},
	"env":    {},
}

var envVarNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

var embeddedUserPassPattern = regexp.MustCompile(`[^\s/:]+:[^\s/@]+@`)

var forbiddenPlaintextHints = []string{
	"password=", "passwd=", "pwd=", "secret=", "api_key=", "token=",
	"-----BEGIN ", "postgres://", "postgresql://", "mysql://", "redis://",
}

// ValidateCredentialRef guarantees only strict secret URI handles
// (secret://, vault://, kms://, env://) are accepted and never raw passwords or DSNs.
func ValidateCredentialRef(ref string) error {
	if ref == "" {
		return errors.New("credential_ref is required")
	}
	for _, r := range ref {
		if unicode.IsSpace(r) {
			return errors.New("credential_ref must not contain whitespace")
		}
	}
	lower := strings.ToLower(ref)
	for _, hint := range forbiddenPlaintextHints {
		if strings.Contains(lower, strings.ToLower(hint)) {
			return fmt.Errorf("credential_ref must not contain plaintext secret material (%q)", hint)
		}
	}
	if embeddedUserPassPattern.MatchString(ref) {
		return errors.New("credential_ref must not contain embedded user:pass@ credentials")
	}
	u, err := url.Parse(ref)
	if err != nil {
		return fmt.Errorf("credential_ref %q is not a valid secret handle URI: %w", ref, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if _, ok := allowedCredSchemes[scheme]; !ok {
		return fmt.Errorf("credential_ref %q must use a strict secret handle prefix (secret://, vault://, kms://, or env://)", ref)
	}
	if !strings.HasPrefix(lower, scheme+"://") {
		return fmt.Errorf("credential_ref %q must use '://' authority syntax", ref)
	}
	if u.User != nil {
		return errors.New("credential_ref must not contain embedded userinfo credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("credential_ref must not contain query parameters or fragments")
	}
	if scheme == "env" {
		if !envVarNamePattern.MatchString(u.Host) || u.Path != "" {
			return fmt.Errorf("credential_ref %q must reference a valid env variable name (e.g. env://DB_CRED_HANDLE)", ref)
		}
		return nil
	}
	if u.Host == "" || strings.Trim(u.Path, "/") == "" {
		return fmt.Errorf("credential_ref %q must include both host/mount and non-empty secret path", ref)
	}
	return nil
}

// DBInstance is the aggregate root for a registered database diagnostic target.
type DBInstance struct {
	ID              string
	WorkspaceID     contracts.WorkspaceID
	URN             string
	Name            string
	Engine          Engine
	Host            string
	Port            int
	DatabaseName    string
	CredentialRef   string
	PoolMaxConns    int
	PoolActiveConns int
	PoolIdleConns   int
	Status          InstanceStatus
	Metadata        map[string]string
	Version         int64
	UpdatedAt       time.Time
}

// PoolStats describes connection pool utilization returned by db.inspect_pool.
type PoolStats struct {
	InstanceURN      string  `json:"instance_urn"`
	Engine           Engine  `json:"engine"`
	MaxConns         int     `json:"max_conns"`
	ActiveConns      int     `json:"active_conns"`
	IdleConns        int     `json:"idle_conns"`
	UtilizationRatio float64 `json:"utilization_ratio"`
	Health           string  `json:"health"`
	Simulated        bool    `json:"simulated"`
}

// ActiveQuery describes an active diagnostic query entry.
type ActiveQuery struct {
	PID        int64  `json:"pid"`
	State      string `json:"state"`
	DurationMS int64  `json:"duration_ms"`
	Query      string `json:"query"`
}

// RedisInfo captures read-only Redis diagnostic metrics.
type RedisInfo struct {
	InstanceURN      string `json:"instance_urn"`
	Command          string `json:"command"`
	ConnectedClients int    `json:"connected_clients"`
	UsedMemoryHuman  string `json:"used_memory_human"`
	Role             string `json:"role"`
	UptimeSeconds    int64  `json:"uptime_seconds"`
	Simulated        bool   `json:"simulated"`
}

// NewDBInstance constructs a validated DBInstance aggregate.
func NewDBInstance(
	id string,
	ws contracts.WorkspaceID,
	urn string,
	name string,
	engine Engine,
	host string,
	port int,
	dbName string,
	credentialRef string,
	poolMax int,
	poolActive int,
	poolIdle int,
	status InstanceStatus,
	metadata map[string]string,
	version int64,
	updatedAt time.Time,
) (DBInstance, error) {
	if strings.TrimSpace(id) == "" {
		return DBInstance{}, errors.New("database instance id is required")
	}
	if err := ws.Validate(); err != nil {
		return DBInstance{}, fmt.Errorf("invalid workspace_id: %w", err)
	}
	if !strings.HasPrefix(urn, "urn:") {
		return DBInstance{}, fmt.Errorf("database urn %q must start with 'urn:'", urn)
	}
	if strings.TrimSpace(name) == "" {
		return DBInstance{}, errors.New("database name is required")
	}
	if !engine.Valid() {
		return DBInstance{}, fmt.Errorf("%w: %q", ErrInvalidEngine, engine)
	}
	if strings.TrimSpace(host) == "" {
		return DBInstance{}, errors.New("database host is required")
	}
	if port <= 0 || port > 65535 {
		return DBInstance{}, fmt.Errorf("database port %d must be between 1 and 65535", port)
	}
	if err := ValidateCredentialRef(credentialRef); err != nil {
		return DBInstance{}, err
	}
	if poolMax < 0 || poolActive < 0 || poolIdle < 0 {
		return DBInstance{}, errors.New("pool connection counts must be non-negative")
	}
	if status == "" {
		status = StatusOnline
	}
	if !status.Valid() {
		return DBInstance{}, fmt.Errorf("invalid database status %q", status)
	}
	if version <= 0 {
		version = 1
	}
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	var copiedMeta map[string]string
	if len(metadata) > 0 {
		copiedMeta = make(map[string]string, len(metadata))
		for k, v := range metadata {
			copiedMeta[k] = v
		}
	}
	return DBInstance{
		ID:              id,
		WorkspaceID:     ws,
		URN:             urn,
		Name:            name,
		Engine:          engine,
		Host:            host,
		Port:            port,
		DatabaseName:    dbName,
		CredentialRef:   credentialRef,
		PoolMaxConns:    poolMax,
		PoolActiveConns: poolActive,
		PoolIdleConns:   poolIdle,
		Status:          status,
		Metadata:        copiedMeta,
		Version:         version,
		UpdatedAt:       updatedAt.UTC(),
	}, nil
}

// ComputePoolStats derives pool saturation and health classification.
func (d DBInstance) ComputePoolStats() PoolStats {
	if d.PoolMaxConns <= 0 {
		return PoolStats{
			InstanceURN:      d.URN,
			Engine:           d.Engine,
			MaxConns:         d.PoolMaxConns,
			ActiveConns:      d.PoolActiveConns,
			IdleConns:        d.PoolIdleConns,
			UtilizationRatio: 0.0,
			Health:           "invalid",
		}
	}
	ratio := float64(d.PoolActiveConns) / float64(d.PoolMaxConns)
	health := "healthy"
	if ratio >= 0.9 {
		health = "critical"
	} else if ratio >= 0.75 {
		health = "warning"
	}
	return PoolStats{
		InstanceURN:      d.URN,
		Engine:           d.Engine,
		MaxConns:         d.PoolMaxConns,
		ActiveConns:      d.PoolActiveConns,
		IdleConns:        d.PoolIdleConns,
		UtilizationRatio: ratio,
		Health:           health,
	}
}

var allowedLeadingSQLVerbs = map[string]struct{}{
	"SELECT":   {},
	"WITH":     {},
	"SHOW":     {},
	"EXPLAIN":  {},
	"DESCRIBE": {},
	"DESC":     {},
}

var forbiddenSQLVerbs = map[string]struct{}{
	"INSERT":     {},
	"UPDATE":     {},
	"DELETE":     {},
	"DROP":       {},
	"ALTER":      {},
	"TRUNCATE":   {},
	"CREATE":     {},
	"REPLACE":    {},
	"MERGE":      {},
	"GRANT":      {},
	"REVOKE":     {},
	"VACUUM":     {},
	"LOCK":       {},
	"UNLOCK":     {},
	"COPY":       {},
	"CALL":       {},
	"EXEC":       {},
	"EXECUTE":    {},
	"SET":        {},
	"RESET":      {},
	"COMMIT":     {},
	"ROLLBACK":   {},
	"SAVEPOINT":  {},
	"PREPARE":    {},
	"DEALLOCATE": {},
	"ATTACH":     {},
	"DETACH":     {},
	"PRAGMA":     {},
	"LOAD":       {},
	"OUTFILE":    {},
	"DUMPFILE":   {},
	"INTO":       {},
}

var forbiddenSQLFunctions = map[string]struct{}{
	"SET_CONFIG":              {},
	"CURRENT_SETTING":         {},
	"DBLINK":                  {},
	"DBLINK_EXEC":             {},
	"DBLINK_CONNECT":          {},
	"DBLINK_CONNECT_U":        {},
	"DBLINK_SEND_QUERY":       {},
	"PG_READ_FILE":            {},
	"PG_READ_BINARY_FILE":     {},
	"PG_STAT_FILE":            {},
	"PG_LS_DIR":               {},
	"PG_TERMINATE_BACKEND":    {},
	"PG_CANCEL_BACKEND":       {},
	"PG_SLEEP":                {},
	"PG_RELOAD_CONF":          {},
	"PG_ROTATE_LOGFILE":       {},
	"PG_SWITCH_WAL":           {},
	"PG_CREATE_RESTORE_POINT": {},
	"PG_ADVISORY_LOCK":        {},
	"PG_TRY_ADVISORY_LOCK":    {},
	"LO_IMPORT":               {},
	"LO_EXPORT":               {},
	"LO_GET":                  {},
	"LO_PUT":                  {},
	"NEXTVAL":                 {},
	"SETVAL":                  {},
	"LOAD_FILE":               {},
	"BENCHMARK":               {},
}

// ValidateReadOnlySQL strictly rejects mutating SQL verbs, side-effect or GUC functions
// (such as set_config, dblink, pg_read_file, pg_sleep), MySQL executable comments,
// multi-statements, and non-diagnostic statements.
func ValidateReadOnlySQL(query string) error {
	if strings.Contains(query, "/*!") {
		return fmt.Errorf("%w: MySQL executable comment '/*!' is forbidden", ErrMutatingQueryForbidden)
	}
	cleaned := stripSQLCommentsAndStrings(query)
	trimmed := strings.TrimSpace(cleaned)
	if trimmed == "" {
		return fmt.Errorf("%w: query is empty", ErrMutatingQueryForbidden)
	}
	// Allow a single trailing semicolon, reject stacked statements.
	withoutTrailingSemi := strings.TrimRight(strings.TrimRight(trimmed, " \t\r\n"), ";")
	if strings.Contains(withoutTrailingSemi, ";") {
		return fmt.Errorf("%w: multiple SQL statements are not allowed", ErrMutatingQueryForbidden)
	}

	tokens := tokenizeSQL(withoutTrailingSemi)
	if len(tokens) == 0 {
		return fmt.Errorf("%w: query has no executable tokens", ErrMutatingQueryForbidden)
	}
	first := strings.ToUpper(tokens[0])
	if _, ok := allowedLeadingSQLVerbs[first]; !ok {
		return fmt.Errorf("%w: leading verb %q is not allowed", ErrMutatingQueryForbidden, first)
	}
	for _, tok := range tokens {
		upper := strings.ToUpper(tok)
		if _, bad := forbiddenSQLVerbs[upper]; bad {
			return fmt.Errorf("%w: forbidden SQL verb %q detected", ErrMutatingQueryForbidden, upper)
		}
		if _, bad := forbiddenSQLFunctions[upper]; bad {
			return fmt.Errorf("%w: forbidden side-effect SQL function %q detected", ErrMutatingQueryForbidden, upper)
		}
	}
	return nil
}

var allowedRedisCommands = map[string]struct{}{
	"INFO":         {},
	"PING":         {},
	"DBSIZE":       {},
	"CLIENT LIST":  {},
	"SLOWLOG GET":  {},
	"MEMORY STATS": {},
	"CONFIG GET":   {},
}

// ValidateRedisReadOnlyCommand restricts Redis inspection to read-only diagnostic commands.
func ValidateRedisReadOnlyCommand(cmd string) error {
	fields := strings.Fields(strings.ToUpper(strings.TrimSpace(cmd)))
	if len(fields) == 0 {
		return nil // default INFO
	}
	if len(fields) >= 2 {
		pair := fields[0] + " " + fields[1]
		if _, ok := allowedRedisCommands[pair]; ok {
			return nil
		}
	}
	if _, ok := allowedRedisCommands[fields[0]]; ok {
		return nil
	}
	return fmt.Errorf("%w: redis command %q is not in read-only allowlist", ErrMutatingQueryForbidden, strings.Join(fields, " "))
}

func stripSQLCommentsAndStrings(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	n := len(src)
	for i := 0; i < n; {
		ch := src[i]
		if ch == '-' && i+1 < n && src[i+1] == '-' {
			for i < n && src[i] != '\n' {
				i++
			}
			b.WriteByte(' ')
			continue
		}
		if ch == '#' {
			for i < n && src[i] != '\n' {
				i++
			}
			b.WriteByte(' ')
			continue
		}
		if ch == '/' && i+1 < n && src[i+1] == '*' {
			i += 2
			for i+1 < n && !(src[i] == '*' && src[i+1] == '/') {
				i++
			}
			i += 2
			b.WriteByte(' ')
			continue
		}
		if ch == '\'' {
			i++
			for i < n {
				if src[i] == '\'' {
					if i+1 < n && src[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(ch)
		i++
	}
	return b.String()
}

func tokenizeSQL(s string) []string {
	var tokens []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return tokens
}
