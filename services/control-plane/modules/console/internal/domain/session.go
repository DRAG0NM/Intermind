// Package domain holds pure entities, AST-inspired pre-execution guards, and
// keyed HMAC-SHA256 immutable transcript hashing for read-only diagnostic console sessions.
package domain

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

var (
	ErrSessionNotFound = errors.New("console session not found")
	ErrSessionClosed   = errors.New("console session is not active")
	ErrCommandBlocked  = errors.New("command blocked by read-only diagnostic guard")
)

type SessionKind string

const (
	KindSSHReadOnly  SessionKind = "ssh_readonly"
	KindSQLWorkbench SessionKind = "sql_workbench"
)

func (k SessionKind) Valid() bool {
	return k == KindSSHReadOnly || k == KindSQLWorkbench
}

type SessionStatus string

const (
	StatusActive     SessionStatus = "active"
	StatusClosed     SessionStatus = "closed"
	StatusTerminated SessionStatus = "terminated"
)

func (s SessionStatus) Valid() bool {
	switch s {
	case StatusActive, StatusClosed, StatusTerminated:
		return true
	default:
		return false
	}
}

type TranscriptEntry struct {
	Seq       int64     `json:"seq"`
	Timestamp time.Time `json:"timestamp"`
	Direction string    `json:"direction"` // "input" | "output" | "blocked"
	Content   string    `json:"content"`
	PrevHash  string    `json:"prev_hash"`
	EntryHash string    `json:"entry_hash"`
}

type GuardDecision struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
	Kind    string `json:"kind"`
}

type ConsoleSession struct {
	ID              string
	WorkspaceID     contracts.WorkspaceID
	TargetURN       string
	ActorID         string
	Kind            SessionKind
	Status          SessionStatus
	ReadOnly        bool
	Entries         []TranscriptEntry
	TranscriptHash  string
	BlockedAttempts int
	CreatedAt       time.Time
	ClosedAt        *time.Time
}

func GenesisHash(id string, ws contracts.WorkspaceID, targetURN string, kind SessionKind) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s", id, ws, targetURN, kind)))
	return hex.EncodeToString(sum[:])
}

func ComputeEntryHash(prevHash string, seq int64, ts time.Time, direction, content string) string {
	payload := fmt.Sprintf("%s|%d|%s|%s|%s", prevHash, seq, ts.UTC().Format(time.RFC3339Nano), direction, content)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

// KeyedGenesisHash computes the keyed HMAC-SHA256 genesis anchor for a console session (M2-07).
func KeyedGenesisHash(key []byte, id string, ws contracts.WorkspaceID, targetURN string, kind SessionKind) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(fmt.Sprintf("intermind-console-v2|%s|%s|%s|%s", id, ws, targetURN, kind)))
	return hex.EncodeToString(mac.Sum(nil))
}

// ComputeKeyedEntryHash computes a keyed HMAC-SHA256 chain link for a transcript entry (M2-07).
func ComputeKeyedEntryHash(key []byte, prevHash string, seq int64, ts time.Time, direction, content string) string {
	payload := fmt.Sprintf("%s|%d|%s|%s|%s", prevHash, seq, ts.UTC().Format(time.RFC3339Nano), direction, content)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

func NewConsoleSession(
	id string,
	ws contracts.WorkspaceID,
	targetURN string,
	actorID string,
	kind SessionKind,
	status SessionStatus,
	readOnly bool,
	entries []TranscriptEntry,
	transcriptHash string,
	blockedAttempts int,
	createdAt time.Time,
	closedAt *time.Time,
) (ConsoleSession, error) {
	if strings.TrimSpace(id) == "" {
		return ConsoleSession{}, errors.New("console session id is required")
	}
	if err := ws.Validate(); err != nil {
		return ConsoleSession{}, fmt.Errorf("invalid workspace_id: %w", err)
	}
	if !strings.HasPrefix(targetURN, "urn:") {
		return ConsoleSession{}, fmt.Errorf("target_urn %q must start with 'urn:'", targetURN)
	}
	if strings.TrimSpace(actorID) == "" {
		return ConsoleSession{}, errors.New("actor_id is required")
	}
	if !kind.Valid() {
		return ConsoleSession{}, fmt.Errorf("invalid console session kind %q", kind)
	}
	if !readOnly {
		return ConsoleSession{}, errors.New("console sessions must enforce read_only=true")
	}
	if status == "" {
		status = StatusActive
	}
	if !status.Valid() {
		return ConsoleSession{}, fmt.Errorf("invalid console session status %q", status)
	}
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	if strings.TrimSpace(transcriptHash) == "" {
		transcriptHash = GenesisHash(id, ws, targetURN, kind)
	}
	copied := make([]TranscriptEntry, len(entries))
	copy(copied, entries)
	var closedCopy *time.Time
	if closedAt != nil {
		t := closedAt.UTC()
		closedCopy = &t
	}
	return ConsoleSession{
		ID:              id,
		WorkspaceID:     ws,
		TargetURN:       targetURN,
		ActorID:         actorID,
		Kind:            kind,
		Status:          status,
		ReadOnly:        true,
		Entries:         copied,
		TranscriptHash:  transcriptHash,
		BlockedAttempts: blockedAttempts,
		CreatedAt:       createdAt.UTC(),
		ClosedAt:        closedCopy,
	}, nil
}

// AppendEntry appends an entry chained to the previous SHA-256 transcript hash.
func (s *ConsoleSession) AppendEntry(direction, content string, now time.Time) TranscriptEntry {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	seq := int64(len(s.Entries) + 1)
	prev := s.TranscriptHash
	if prev == "" {
		prev = GenesisHash(s.ID, s.WorkspaceID, s.TargetURN, s.Kind)
	}
	entryHash := ComputeEntryHash(prev, seq, now, direction, content)
	entry := TranscriptEntry{
		Seq:       seq,
		Timestamp: now.UTC(),
		Direction: direction,
		Content:   content,
		PrevHash:  prev,
		EntryHash: entryHash,
	}
	s.Entries = append(s.Entries, entry)
	s.TranscriptHash = entryHash
	return entry
}

// AppendKeyedEntry appends an entry chained via keyed HMAC-SHA256 so an attacker
// without the server secret cannot truncate or recompute the transcript chain.
func (s *ConsoleSession) AppendKeyedEntry(key []byte, direction, content string, now time.Time) TranscriptEntry {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	seq := int64(len(s.Entries) + 1)
	prev := s.TranscriptHash
	if prev == "" {
		prev = KeyedGenesisHash(key, s.ID, s.WorkspaceID, s.TargetURN, s.Kind)
	}
	entryHash := ComputeKeyedEntryHash(key, prev, seq, now, direction, content)
	entry := TranscriptEntry{
		Seq:       seq,
		Timestamp: now.UTC(),
		Direction: direction,
		Content:   content,
		PrevHash:  prev,
		EntryHash: entryHash,
	}
	s.Entries = append(s.Entries, entry)
	s.TranscriptHash = entryHash
	return entry
}

// VerifyKeyedTranscriptChain recomputes and validates the entire keyed HMAC-SHA256
// chain from genesis to head in constant time, rejecting truncated, tampered, or
// unkeyed/forged entries.
func (s ConsoleSession) VerifyKeyedTranscriptChain(key []byte) (bool, string) {
	if len(key) == 0 {
		return false, "console transcript HMAC key is required"
	}
	expectedPrev := KeyedGenesisHash(key, s.ID, s.WorkspaceID, s.TargetURN, s.Kind)
	for i, entry := range s.Entries {
		expectedSeq := int64(i + 1)
		if entry.Seq != expectedSeq {
			return false, fmt.Sprintf("non-contiguous sequence number at index %d: got %d, want %d", i, entry.Seq, expectedSeq)
		}
		if !hmac.Equal([]byte(entry.PrevHash), []byte(expectedPrev)) {
			return false, fmt.Sprintf("broken prev_hash link at seq %d", entry.Seq)
		}
		computed := ComputeKeyedEntryHash(key, entry.PrevHash, entry.Seq, entry.Timestamp, entry.Direction, entry.Content)
		if !hmac.Equal([]byte(entry.EntryHash), []byte(computed)) {
			return false, fmt.Sprintf("entry_hash mismatch at seq %d", entry.Seq)
		}
		expectedPrev = entry.EntryHash
	}
	if !hmac.Equal([]byte(s.TranscriptHash), []byte(expectedPrev)) {
		return false, "session transcript_hash does not match keyed HMAC chain head"
	}
	return true, "ok"
}

// VerifyTranscriptChain recomputes the full SHA-256 hash chain from genesis to head.
func (s ConsoleSession) VerifyTranscriptChain() (bool, string) {
	expectedPrev := GenesisHash(s.ID, s.WorkspaceID, s.TargetURN, s.Kind)
	for _, entry := range s.Entries {
		if entry.PrevHash != expectedPrev {
			return false, fmt.Sprintf("broken prev_hash link at seq %d", entry.Seq)
		}
		computed := ComputeEntryHash(entry.PrevHash, entry.Seq, entry.Timestamp, entry.Direction, entry.Content)
		if entry.EntryHash != computed {
			return false, fmt.Sprintf("entry_hash mismatch at seq %d", entry.Seq)
		}
		expectedPrev = entry.EntryHash
	}
	if s.TranscriptHash != expectedPrev {
		return false, "session transcript_hash does not match chain head"
	}
	return true, "ok"
}

// EvaluateCommand dispatches to the shell or SQL guard according to session kind.
func EvaluateCommand(kind SessionKind, input string) GuardDecision {
	if kind == KindSQLWorkbench {
		return GuardSQLStatement(input)
	}
	return GuardShellCommand(input)
}

var blockedShellBinaries = map[string]struct{}{
	"rm": {}, "mv": {}, "cp": {}, "chmod": {}, "chown": {}, "chgrp": {},
	"dd": {}, "mkfs": {}, "fdisk": {}, "parted": {}, "mount": {}, "umount": {},
	"kill": {}, "killall": {}, "pkill": {}, "reboot": {}, "shutdown": {},
	"halt": {}, "poweroff": {}, "init": {}, "apt": {}, "apt-get": {},
	"yum": {}, "dnf": {}, "apk": {}, "pip": {}, "pip3": {}, "npm": {},
	"wget": {}, "curl": {}, "awk": {}, "sed": {}, "env": {},
	"sudo": {}, "su": {}, "useradd": {}, "userdel": {},
	"usermod": {}, "passwd": {}, "iptables": {}, "nft": {}, "ufw": {},
	"vi": {}, "vim": {}, "nano": {}, "ed": {}, "eval": {}, "exec": {},
	"tee": {}, "truncate": {}, "shred": {}, "chattr": {}, "ln": {},
	"mkdir": {}, "rmdir": {}, "touch": {}, "sh": {}, "bash": {}, "zsh": {},
}

var allowedShellBinaries = map[string]struct{}{
	"ls": {}, "cat": {}, "head": {}, "tail": {}, "grep": {}, "egrep": {}, "fgrep": {},
	"ps": {}, "top": {}, "htop": {}, "df": {}, "du": {},
	"free": {}, "uptime": {}, "uname": {}, "hostname": {}, "whoami": {}, "id": {},
	"printenv": {}, "date": {}, "ss": {}, "netstat": {}, "ip": {},
	"dig": {}, "nslookup": {}, "ping": {}, "traceroute": {}, "journalctl": {},
	"dmesg": {}, "lsof": {}, "stat": {}, "wc": {}, "sort": {}, "uniq": {}, "cut": {},
	"jq": {}, "find": {}, "echo": {}, "pwd": {}, "which": {}, "file": {},
	"systemctl": {}, "service": {}, "nginx": {}, "docker": {}, "kubectl": {},
	"redis-cli": {}, "pg_isready": {},
}

var forbiddenShellSubstrings = []string{
	"&", "|", ";", "$(", "`", "env ", "awk", "sed", "curl", "wget", "redis-cli eval",
}

// GuardShellCommand parses shell segments and enforces read-only diagnostic safety.
func GuardShellCommand(cmd string) GuardDecision {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return GuardDecision{Allowed: false, Reason: "empty command is not allowed", Kind: string(KindSSHReadOnly)}
	}
	if strings.ContainsAny(trimmed, "\r\n") {
		return GuardDecision{Allowed: false, Reason: "multiline shell commands are forbidden", Kind: string(KindSSHReadOnly)}
	}
	lower := strings.ToLower(trimmed)
	for _, pat := range forbiddenShellSubstrings {
		if strings.Contains(lower, pat) {
			return GuardDecision{Allowed: false, Reason: fmt.Sprintf("forbidden shell construct %q detected", pat), Kind: string(KindSSHReadOnly)}
		}
	}
	if hasUnquotedRedirect(trimmed) {
		return GuardDecision{Allowed: false, Reason: "output redirection is forbidden in read-only mode", Kind: string(KindSSHReadOnly)}
	}
	tokens := splitArgs(trimmed)
	if len(tokens) == 0 {
		return GuardDecision{Allowed: false, Reason: "empty command is not allowed", Kind: string(KindSSHReadOnly)}
	}
	bin := filepath.Base(tokens[0])
	if _, bad := blockedShellBinaries[bin]; bad {
		return GuardDecision{Allowed: false, Reason: fmt.Sprintf("binary %q is blocked by read-only guard", bin), Kind: string(KindSSHReadOnly)}
	}
	if _, ok := allowedShellBinaries[bin]; !ok {
		return GuardDecision{Allowed: false, Reason: fmt.Sprintf("binary %q is not in read-only allowlist", bin), Kind: string(KindSSHReadOnly)}
	}
	if err := validateShellSubcommand(bin, tokens[1:]); err != nil {
		return GuardDecision{Allowed: false, Reason: err.Error(), Kind: string(KindSSHReadOnly)}
	}
	return GuardDecision{Allowed: true, Reason: "allowed read-only diagnostic command", Kind: string(KindSSHReadOnly)}
}

func validateShellSubcommand(bin string, args []string) error {
	switch bin {
	case "sed":
		for _, a := range args {
			if a == "-i" || strings.HasPrefix(a, "-i") || strings.HasPrefix(a, "--in-place") {
				return errors.New("sed in-place modification is forbidden")
			}
		}
	case "find":
		for _, a := range args {
			if a == "-delete" || a == "-exec" || a == "-execdir" || a == "-ok" {
				return fmt.Errorf("find flag %q is forbidden", a)
			}
		}
	case "systemctl":
		if len(args) == 0 || (args[0] != "status" && args[0] != "list-units" && args[0] != "is-active") {
			return errors.New("systemctl only allows status/list-units/is-active in read-only mode")
		}
	case "service":
		if len(args) < 2 || args[1] != "status" {
			return errors.New("service only allows '<name> status' in read-only mode")
		}
	case "nginx":
		if len(args) == 0 || (args[0] != "-t" && args[0] != "-T" && args[0] != "-v" && args[0] != "-V") {
			return errors.New("nginx only allows -t/-T/-v/-V in read-only mode")
		}
	case "kubectl":
		if len(args) == 0 || (args[0] != "get" && args[0] != "describe" && args[0] != "logs" && args[0] != "top") {
			return errors.New("kubectl only allows get/describe/logs/top in read-only mode")
		}
	case "docker":
		if len(args) == 0 || (args[0] != "ps" && args[0] != "logs" && args[0] != "inspect" && args[0] != "stats") {
			return errors.New("docker only allows ps/logs/inspect/stats in read-only mode")
		}
	case "redis-cli":
		if len(args) == 0 {
			return errors.New("redis-cli requires an explicit read-only subcommand")
		}
		upper := strings.ToUpper(args[len(args)-1])
		if upper != "INFO" && upper != "PING" && upper != "DBSIZE" {
			return errors.New("redis-cli only allows INFO/PING/DBSIZE in read-only mode")
		}
	case "curl":
		for i, a := range args {
			if a == "-d" || a == "--data" || a == "--data-raw" || a == "--upload-file" || a == "-T" || a == "-F" {
				return errors.New("curl request bodies/uploads are forbidden in read-only mode")
			}
			if a == "-X" && i+1 < len(args) {
				method := strings.ToUpper(args[i+1])
				if method != "GET" && method != "HEAD" {
					return fmt.Errorf("curl HTTP method %s is forbidden in read-only mode", method)
				}
			}
		}
	}
	return nil
}

func hasUnquotedRedirect(s string) bool {
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if !inSingle && !inDouble && ch == '>' {
			return true
		}
	}
	return false
}

func splitShellSegments(s string) []string {
	var out []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	flush := func() {
		if seg := strings.TrimSpace(cur.String()); seg != "" {
			out = append(out, seg)
		}
		cur.Reset()
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(ch)
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(ch)
			continue
		}
		if !inSingle && !inDouble {
			if ch == ';' || ch == '\n' || ch == '|' {
				flush()
				if ch == '|' && i+1 < len(s) && s[i+1] == '|' {
					i++
				}
				continue
			}
			if ch == '&' && i+1 < len(s) && s[i+1] == '&' {
				flush()
				i++
				continue
			}
		}
		cur.WriteByte(ch)
	}
	flush()
	return out
}

func splitArgs(s string) []string {
	var args []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	flush := func() {
		if cur.Len() > 0 {
			args = append(args, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		if r == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if r == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if !inSingle && !inDouble && unicode.IsSpace(r) {
			flush()
			continue
		}
		cur.WriteRune(r)
	}
	flush()
	return args
}

var allowedSQLVerbs = map[string]struct{}{
	"SELECT": {}, "WITH": {}, "SHOW": {}, "EXPLAIN": {}, "DESCRIBE": {}, "DESC": {},
}

var blockedSQLVerbs = map[string]struct{}{
	"INSERT": {}, "UPDATE": {}, "DELETE": {}, "DROP": {}, "ALTER": {}, "TRUNCATE": {},
	"CREATE": {}, "REPLACE": {}, "MERGE": {}, "GRANT": {}, "REVOKE": {}, "VACUUM": {},
	"LOCK": {}, "UNLOCK": {}, "COPY": {}, "CALL": {}, "EXEC": {}, "EXECUTE": {},
	"SET": {}, "RESET": {}, "COMMIT": {}, "ROLLBACK": {}, "SAVEPOINT": {},
	"PREPARE": {}, "DEALLOCATE": {}, "ATTACH": {}, "DETACH": {}, "PRAGMA": {},
	"LOAD": {}, "OUTFILE": {}, "DUMPFILE": {}, "INTO": {},
}

var forbiddenSQLFunctions = map[string]struct{}{
	"PG_READ_FILE":         {},
	"PG_READ_BINARY_FILE":  {},
	"PG_LS_DIR":            {},
	"PG_TERMINATE_BACKEND": {},
	"PG_CANCEL_BACKEND":    {},
	"PG_SLEEP":             {},
	"NEXTVAL":              {},
	"SETVAL":               {},
	"LOAD_FILE":            {},
	"BENCHMARK":            {},
}

// GuardSQLStatement enforces AST-level read-only SQL workbench constraints.
func GuardSQLStatement(sql string) GuardDecision {
	if strings.Contains(sql, "/*!") {
		return GuardDecision{Allowed: false, Reason: "MySQL executable comment '/*!' is forbidden", Kind: string(KindSQLWorkbench)}
	}
	cleaned := stripSQLCommentsAndStrings(sql)
	trimmed := strings.TrimSpace(cleaned)
	if trimmed == "" {
		return GuardDecision{Allowed: false, Reason: "empty SQL statement is not allowed", Kind: string(KindSQLWorkbench)}
	}
	withoutTrailingSemi := strings.TrimRight(strings.TrimRight(trimmed, " \t\r\n"), ";")
	if strings.Contains(withoutTrailingSemi, ";") {
		return GuardDecision{Allowed: false, Reason: "multiple SQL statements are forbidden", Kind: string(KindSQLWorkbench)}
	}
	tokens := tokenizeSQL(withoutTrailingSemi)
	if len(tokens) == 0 {
		return GuardDecision{Allowed: false, Reason: "SQL statement contains no tokens", Kind: string(KindSQLWorkbench)}
	}
	first := strings.ToUpper(tokens[0])
	if _, ok := allowedSQLVerbs[first]; !ok {
		return GuardDecision{Allowed: false, Reason: fmt.Sprintf("SQL leading verb %q is not allowed", first), Kind: string(KindSQLWorkbench)}
	}
	for _, tok := range tokens {
		upper := strings.ToUpper(tok)
		if _, bad := blockedSQLVerbs[upper]; bad {
			return GuardDecision{Allowed: false, Reason: fmt.Sprintf("mutating SQL verb %q is blocked", upper), Kind: string(KindSQLWorkbench)}
		}
		if _, bad := forbiddenSQLFunctions[upper]; bad {
			return GuardDecision{Allowed: false, Reason: fmt.Sprintf("side-effect SQL function %q is blocked", upper), Kind: string(KindSQLWorkbench)}
		}
	}
	return GuardDecision{Allowed: true, Reason: "allowed read-only SQL query", Kind: string(KindSQLWorkbench)}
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
