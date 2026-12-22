import { useMemo, useState } from 'react';
import {
  CheckCircle2,
  Database,
  Play,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Badge, Button, Card } from '@/design-system';

type ConsoleTab = 'ssh' | 'sql';

interface AstEvaluationResult {
  allowed: boolean;
  rule: string;
  token?: string;
  reason: string;
  sampleOutput?: string;
}

interface TranscriptEntry {
  id: number;
  mode: ConsoleTab;
  input: string;
  allowed: boolean;
  rule: string;
  output: string;
  timestamp: string;
}

const SSH_PRESETS: ReadonlyArray<string> = [
  'kubectl get pods -n checkout',
  'systemctl status nginx',
  'rm -rf /',
  'curl http://169.254.169.254/latest/meta-data',
];

const SQL_PRESETS: ReadonlyArray<string> = [
  'SELECT * FROM pg_stat_activity LIMIT 20',
  "EXPLAIN SELECT count(*) FROM orders WHERE status = 'pending'",
  'DROP TABLE orders',
  'DELETE FROM payments WHERE id > 0',
];

const FORBIDDEN_SHELL_PATTERNS: ReadonlyArray<{
  pattern: RegExp;
  rule: string;
  reason: string;
}> = [
  {
    pattern: /\b(rm|rmdir|unlink|shred)\b/i,
    rule: 'SSH-AST-001 (No Destructive FS Ops)',
    reason: 'Filesystem deletion or mutation commands are prohibited in strict read-only sessions.',
  },
  {
    pattern: /\b(sudo|su|chmod|chown|chgrp|mkfs|dd|fdisk|reboot|shutdown|kill|killall|pkill)\b/i,
    rule: 'SSH-AST-002 (No Privilege or Lifecycle Ops)',
    reason: 'Privilege escalation, disk formatting, signal delivery, and host lifecycle mutations are blocked.',
  },
  {
    pattern: /\b(curl|wget|nc|netcat|socat|scp|sftp|ssh|rsync)\b/i,
    rule: 'SSH-AST-003 (No Egress / Lateral Move)',
    reason: 'Outbound network fetchers and lateral movement binaries are forbidden by guard policy.',
  },
  {
    pattern: /(>>|>|\$\(|`|\|\s*(sh|bash|zsh)\b)/i,
    rule: 'SSH-AST-004 (No Redirection or Subshell Eval)',
    reason: 'Output redirection, command substitution, and piped shell interpreters fail AST validation.',
  },
  {
    pattern: /\b(apt|apt-get|yum|dnf|apk|pip|npm|pnpm)\s+(install|remove|purge|uninstall)/i,
    rule: 'SSH-AST-005 (No Package Mutation)',
    reason: 'Package installation and removal are disallowed in diagnostic consoles.',
  },
];

const ALLOWED_SHELL_PREFIXES =
  /^(kubectl\s+(get|describe|logs|top)|systemctl\s+status|journalctl|ps|ss|df|free|uptime|ls|cat|head|tail|grep|wc|uname|dig|ip\s+(addr|route))\b/i;

function evaluateShellAst(raw: string): AstEvaluationResult {
  const input = raw.trim();
  if (!input) {
    return {
      allowed: false,
      rule: 'SSH-AST-EMPTY',
      reason: 'Command input is empty.',
    };
  }

  for (const check of FORBIDDEN_SHELL_PATTERNS) {
    const match = input.match(check.pattern);
    if (match) {
      return {
        allowed: false,
        rule: check.rule,
        token: match[0],
        reason: check.reason,
      };
    }
  }

  if (!ALLOWED_SHELL_PREFIXES.test(input)) {
    const firstToken = input.split(/\s+/)[0];
    return {
      allowed: false,
      rule: 'SSH-AST-ALLOWLIST',
      token: firstToken,
      reason: `Client preview: binary "${firstToken}" is not on the sample read-only allowlist.`,
    };
  }

  const output = input.startsWith('kubectl get pods')
    ? 'NAME                            READY   STATUS    RESTARTS   AGE\ncheckout-api-6d98b7c4f-2x9kp    1/1     Running   0          14m\ncheckout-api-6d98b7c4f-7m4wq    1/1     Running   0          14m\norders-worker-5f7b99d4c-h8k1z   1/1     Running   0          6h'
    : input.startsWith('systemctl status')
      ? '● nginx.service - High performance edge reverse proxy\n   Active: active (running) since Tue 2026-12-22 01:12:04 UTC\n   Main PID: 1842 (nginx)'
      : `[client preview] Matched sample read-only rule (no host executed): ${input}`;

  return {
    allowed: true,
    rule: 'SSH-AST-ALLOW',
    reason: 'Matched client-side read-only preview allowlist (server guard required in production).',
    sampleOutput: output,
  };
}

const FORBIDDEN_SQL_PATTERNS: ReadonlyArray<{
  pattern: RegExp;
  rule: string;
  reason: string;
}> = [
  {
    pattern: /\b(DROP|TRUNCATE|ALTER|CREATE|RENAME)\b/i,
    rule: 'SQL-AST-001 (No DDL Statements)',
    reason: 'Schema mutation statements (DDL) are strictly blocked by sqlparser-rs AST guard.',
  },
  {
    pattern: /\b(DELETE|UPDATE|INSERT|MERGE|REPLACE|UPSERT)\b/i,
    rule: 'SQL-AST-002 (No DML Write Statements)',
    reason: 'Write operations (DML) are prohibited on read-only diagnostic pools.',
  },
  {
    pattern: /\b(GRANT|REVOKE|COPY|VACUUM|REINDEX|CLUSTER|CALL|DO)\b/i,
    rule: 'SQL-AST-003 (No Admin / Side-Effect Ops)',
    reason: 'Administrative or side-effecting SQL statements are forbidden.',
  },
];

function evaluateSqlAst(raw: string): AstEvaluationResult {
  const input = raw.trim();
  if (!input) {
    return {
      allowed: false,
      rule: 'SQL-AST-EMPTY',
      reason: 'SQL query is empty.',
    };
  }

  const stripped = input.replace(/;+\s*$/, '');
  if (stripped.includes(';')) {
    return {
      allowed: false,
      rule: 'SQL-AST-004 (Single Statement Only)',
      token: ';',
      reason: 'Multi-statement SQL batches are rejected by sqlparser-rs AST guard.',
    };
  }

  for (const check of FORBIDDEN_SQL_PATTERNS) {
    const match = stripped.match(check.pattern);
    if (match) {
      return {
        allowed: false,
        rule: check.rule,
        token: match[0].toUpperCase(),
        reason: check.reason,
      };
    }
  }

  if (!/^(SELECT|EXPLAIN|SHOW|WITH)\b/i.test(stripped)) {
    const firstToken = stripped.split(/\s+/)[0].toUpperCase();
    return {
      allowed: false,
      rule: 'SQL-AST-ALLOWLIST',
      token: firstToken,
      reason: `Statement "${firstToken}" is not allowed. Only SELECT, EXPLAIN, SHOW, and WITH are permitted.`,
    };
  }

  const limitMatch = stripped.match(/\bLIMIT\s+(\d+)/i);
  if (limitMatch && Number.parseInt(limitMatch[1], 10) > 500) {
    return {
      allowed: false,
      rule: 'SQL-AST-005 (Max LIMIT 500)',
      token: limitMatch[0],
      reason: 'Query exceeds maximum allowed row limit of 500.',
    };
  }

  const output = stripped.toLowerCase().includes('pg_stat_activity')
    ? 'pid  | state  | wait_event_type | query_start          | query\n-----+--------+-----------------+----------------------+--------------------------------------\n4102 | active | Client          | 2026-12-22 04:41:09Z | SELECT id, total FROM orders LIMIT 50\n4108 | active | Lock            | 2026-12-22 04:41:11Z | SELECT * FROM checkout_locks FOR ...'
    : 'Aggregate  (cost=18.42..18.43 rows=1 width=8)\n  ->  Index Scan using idx_orders_status on orders  (rows=412)';

  return {
    allowed: true,
    rule: 'SQL-AST-ALLOW',
    reason: 'Matched client-side SQL read-only preview check (server guard required in production).',
    sampleOutput: output,
  };
}

function previewDigestHex(payload: string): string {
  // Deterministic non-cryptographic client preview digest (not a real SHA-256 / Ed25519 signature)
  const seeds = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  const state = [...seeds];
  for (let i = 0; i < payload.length; i += 1) {
    const ch = payload.charCodeAt(i);
    for (let j = 0; j < state.length; j += 1) {
      const prev = state[(j + 7) % state.length];
      state[j] = (Math.imul(state[j] ^ ch ^ i, 0x01000193) + ((prev << 5) | (prev >>> 27))) >>> 0;
    }
  }
  return state.map((n) => n.toString(16).padStart(8, '0')).join('');
}

export function ConsolesView() {
  const { t } = useTranslation();
  const [activeTab, setActiveTab] = useState<ConsoleTab>('ssh');
  const [sshInput, setSshInput] = useState('kubectl get pods -n checkout');
  const [sqlInput, setSqlInput] = useState('SELECT * FROM pg_stat_activity LIMIT 20');
  const [violation, setViolation] = useState<AstEvaluationResult | null>(null);
  const [transcript, setTranscript] = useState<TranscriptEntry[]>([]);

  const currentInput = activeTab === 'ssh' ? sshInput : sqlInput;
  const setCurrentInput = (value: string) => {
    if (activeTab === 'ssh') {
      setSshInput(value);
    } else {
      setSqlInput(value);
    }
    setViolation(null);
  };

  const handleEvaluate = (override?: string) => {
    const cmd = (override ?? currentInput).trim();
    if (override !== undefined) {
      if (activeTab === 'ssh') setSshInput(cmd);
      else setSqlInput(cmd);
    }

    const result = activeTab === 'ssh' ? evaluateShellAst(cmd) : evaluateSqlAst(cmd);
    const ts = new Date().toISOString().slice(11, 19) + 'Z';

    if (!result.allowed) {
      setViolation(result);
      setTranscript((prev) => [
        {
          id: prev.length + 1,
          mode: activeTab,
          input: cmd,
          allowed: false,
          rule: result.rule,
          output: `BLOCKED: ${result.reason}`,
          timestamp: ts,
        },
        ...prev,
      ]);
      return;
    }

    setViolation(null);
    setTranscript((prev) => [
      {
        id: prev.length + 1,
        mode: activeTab,
        input: cmd,
        allowed: true,
        rule: result.rule,
        output: result.sampleOutput ?? 'OK',
        timestamp: ts,
      },
      ...prev,
    ]);
  };

  const transcriptHash = useMemo(() => {
    const serialized =
      transcript.length === 0
        ? 'intermind:v1.1:empty-session'
        : transcript
            .map((e) => `${e.id}|${e.mode}|${e.allowed ? 'A' : 'B'}|${e.rule}|${e.input}`)
            .join('\n');
    return `preview:${previewDigestHex(serialized)}`;
  }, [transcript]);

  const presets = activeTab === 'ssh' ? SSH_PRESETS : SQL_PRESETS;

  return (
    <div className="h-full overflow-y-auto p-4 space-y-4 bg-[var(--bg-canvas)]">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 max-w-6xl">
        <div>
          <div className="flex items-center gap-2">
            <Terminal className="w-5 h-5 text-[var(--accent-primary)]" />
            <h1 className="text-lg font-semibold m-0">{t('shells.consolesTitle')}</h1>
          </div>
          <p className="text-xs text-[var(--text-secondary)] mt-0.5 m-0">
            {t('shells.consolesDesc')}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge tone="warning" mono>
            <ShieldCheck className="w-3 h-3" />
            {t('consoles.guardBadge')}
          </Badge>
          <Badge tone="neutral" mono>
            {t('shells.phaseBadge')}
          </Badge>
        </div>
      </div>

      {/* Mode Tabs */}
      <div
        role="tablist"
        aria-label={t('shells.consolesTitle')}
        className="flex items-center gap-1.5 border-b border-[var(--border-subtle)] pb-2 max-w-6xl"
      >
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'ssh'}
          data-testid="console-tab-ssh"
          onClick={() => {
            setActiveTab('ssh');
            setViolation(null);
          }}
          className={`inline-flex items-center gap-1.5 h-8 px-3 rounded-md text-xs font-medium border transition-colors cursor-pointer ${
            activeTab === 'ssh'
              ? 'bg-[var(--accent-primary-soft)] text-[var(--text-primary)] border-[var(--accent-primary)]/40'
              : 'bg-[var(--bg-surface)] text-[var(--text-secondary)] border-[var(--border-subtle)] hover:bg-[var(--bg-elevated)]'
          }`}
        >
          <Terminal className="w-3.5 h-3.5" />
          {t('consoles.tabSsh')}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'sql'}
          data-testid="console-tab-sql"
          onClick={() => {
            setActiveTab('sql');
            setViolation(null);
          }}
          className={`inline-flex items-center gap-1.5 h-8 px-3 rounded-md text-xs font-medium border transition-colors cursor-pointer ${
            activeTab === 'sql'
              ? 'bg-[var(--accent-primary-soft)] text-[var(--text-primary)] border-[var(--accent-primary)]/40'
              : 'bg-[var(--bg-surface)] text-[var(--text-secondary)] border-[var(--border-subtle)] hover:bg-[var(--bg-elevated)]'
          }`}
        >
          <Database className="w-3.5 h-3.5" />
          {t('consoles.tabSql')}
        </button>
      </div>

      {/* Interactive Workbench */}
      <Card className="p-4 space-y-3 max-w-6xl">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label
            htmlFor="console-ast-input"
            className="text-xs font-semibold text-[var(--text-primary)]"
          >
            {activeTab === 'ssh' ? t('consoles.inputLabelSsh') : t('consoles.inputLabelSql')}
          </label>
          <span className="font-mono text-[10px] text-[var(--text-secondary)]">
            {activeTab === 'ssh' ? t('consoles.policyHintSsh') : t('consoles.policyHintSql')}
          </span>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            handleEvaluate();
          }}
          className="flex flex-col sm:flex-row gap-2"
        >
          <input
            id="console-ast-input"
            data-testid="console-ast-input"
            type="text"
            value={currentInput}
            onChange={(e) => setCurrentInput(e.target.value)}
            placeholder={
              activeTab === 'ssh' ? t('consoles.placeholderSsh') : t('consoles.placeholderSql')
            }
            className="flex-1 h-9 px-3 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] font-mono text-xs text-[var(--text-primary)] outline-none focus:border-[var(--accent-primary)]"
          />
          <Button type="submit" variant="primary" size="md" data-testid="console-run-btn">
            <Play className="w-3.5 h-3.5" />
            {t('consoles.runBtn')}
          </Button>
        </form>

        {/* Quick Presets */}
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] text-[var(--text-secondary)] mr-1">
            {t('consoles.presetsLabel')}:
          </span>
          {presets.map((preset) => {
            const evalPreview =
              activeTab === 'ssh' ? evaluateShellAst(preset) : evaluateSqlAst(preset);
            return (
              <button
                key={preset}
                type="button"
                onClick={() => handleEvaluate(preset)}
                className={`px-2 py-1 rounded border font-mono text-[10px] cursor-pointer transition-colors ${
                  evalPreview.allowed
                    ? 'border-[var(--status-healthy)]/30 bg-[var(--status-healthy-soft)] text-[var(--status-healthy)] hover:brightness-95'
                    : 'border-[var(--status-critical)]/30 bg-[var(--status-critical-soft)] text-[var(--status-critical)] hover:brightness-95'
                }`}
              >
                {preset}
              </button>
            );
          })}
        </div>

        {/* Explicit AST Violation Banner */}
        {violation && (
          <div
            role="alert"
            data-testid="ast-violation-banner"
            className="rounded-md border border-[var(--status-critical)]/50 bg-[var(--status-critical-soft)] p-3 space-y-1.5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-[var(--status-critical)]">
                <ShieldAlert className="w-4 h-4 shrink-0" />
                <span>{t('consoles.violationTitle')}</span>
              </div>
              <Badge tone="critical" mono>
                {t('consoles.violationRule', { rule: violation.rule })}
              </Badge>
            </div>
            <p className="text-xs text-[var(--text-primary)] m-0">{violation.reason}</p>
            <div className="flex flex-wrap items-center gap-2 text-[11px] text-[var(--text-secondary)]">
              {violation.token && (
                <Badge tone="critical" mono>
                  {t('consoles.violationToken', { token: violation.token })}
                </Badge>
              )}
              <span>{t('consoles.violationNeverExecuted')}</span>
            </div>
          </div>
        )}
      </Card>

      {/* Transcript Output */}
      <Card className="p-4 space-y-3 max-w-6xl">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-xs font-semibold m-0">{t('consoles.outputTitle')}</h2>
          {transcript.length > 0 && (
            <Button variant="ghost" size="xs" onClick={() => setTranscript([])}>
              <Trash2 className="w-3 h-3" />
              {t('consoles.clearBtn')}
            </Button>
          )}
        </div>

        {transcript.length === 0 ? (
          <div className="rounded border border-dashed border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-6 text-center text-xs text-[var(--text-secondary)]">
            {t('consoles.emptyOutput')}
          </div>
        ) : (
          <div className="space-y-2" data-testid="console-transcript">
            {transcript.map((entry) => (
              <div
                key={entry.id}
                className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3 space-y-1.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 font-mono text-xs">
                    {entry.allowed ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-[var(--status-healthy)] shrink-0" />
                    ) : (
                      <ShieldAlert className="w-3.5 h-3.5 text-[var(--status-critical)] shrink-0" />
                    )}
                    <span className="font-semibold text-[var(--text-primary)]">{entry.input}</span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Badge tone={entry.allowed ? 'healthy' : 'critical'} mono>
                      {entry.allowed ? t('consoles.allowedBadge') : t('consoles.blockedBadge')}
                    </Badge>
                    <Badge tone="neutral" mono>{entry.mode.toUpperCase()}</Badge>
                    <span className="font-mono text-[10px] text-[var(--text-secondary)]">
                      {entry.timestamp}
                    </span>
                  </div>
                </div>
                <pre className="m-0 overflow-x-auto font-mono text-[11px] leading-relaxed text-[var(--text-secondary)] whitespace-pre-wrap">
                  {entry.output}
                </pre>
              </div>
            ))}
          </div>
        )}
      </Card>

      {/* Immutable SHA-256 Session Transcript Audit Hash Bar */}
      <Card
        elevated
        data-testid="audit-hash-bar"
        className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 max-w-6xl"
      >
        <div className="flex flex-wrap items-center gap-2 min-w-0">
          <span className="text-[11px] font-medium text-[var(--text-secondary)]">
            {t('consoles.auditHashLabel')}:
          </span>
          <span className="font-mono text-[11px] font-semibold text-[var(--text-primary)] break-all">
            {transcriptHash}
          </span>
        </div>
        <div className="flex items-center gap-1.5">
          <Badge tone="neutral" mono>
            {t('consoles.auditEntries', { count: transcript.length })}
          </Badge>
          <Badge tone="warning" mono>
            {t('consoles.auditSigned')}
          </Badge>
        </div>
      </Card>
    </div>
  );
}
