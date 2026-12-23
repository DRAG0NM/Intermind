import { useEffect, useRef, useState } from 'react';
import { KeyRound, ShieldCheck, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Badge, Button } from '@/design-system';
import {
  clearAuthSession,
  getAuthSession,
  setAuthSession,
  subscribeAuthSession,
  type ActorRole,
  type AuthSession,
} from '@/shared';

export function AuthSessionControl() {
  const { t } = useTranslation();
  const [session, setSession] = useState<AuthSession>(() => getAuthSession());
  const [open, setOpen] = useState(false);
  const [tokenDraft, setTokenDraft] = useState(session.token ?? '');
  const [workspaceDraft, setWorkspaceDraft] = useState(session.workspaceId);
  const [roleDraft, setRoleDraft] = useState<ActorRole>(session.actorRole);
  const containerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    return subscribeAuthSession((next) => {
      setSession(next);
      setTokenDraft(next.token ?? '');
      setWorkspaceDraft(next.workspaceId);
      setRoleDraft(next.actorRole);
    });
  }, []);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    const onPointerDown = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    document.addEventListener('mousedown', onPointerDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      document.removeEventListener('mousedown', onPointerDown);
    };
  }, [open]);

  const authenticated = Boolean(session.token && session.token.trim().length > 0);

  const handleSave = () => {
    setAuthSession({
      token: tokenDraft.trim() || null,
      workspaceId: workspaceDraft.trim() || session.workspaceId,
      actorRole: roleDraft,
    });
    setOpen(false);
  };

  const handleClear = () => {
    clearAuthSession();
    setOpen(false);
  };

  return (
    <div ref={containerRef} className="relative shrink-0">
      <button
        type="button"
        data-testid="auth-session-trigger"
        aria-expanded={open}
        aria-haspopup="dialog"
        onClick={() => setOpen((prev) => !prev)}
        className={`h-7 px-2 rounded-md border flex items-center gap-1.5 text-[11px] font-medium cursor-pointer transition-colors ${
          authenticated
            ? 'border-[var(--status-healthy)]/40 bg-[var(--status-healthy-soft)] text-[var(--status-healthy)]'
            : 'border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]'
        }`}
      >
        {authenticated ? (
          <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
        ) : (
          <KeyRound className="w-3.5 h-3.5 shrink-0" />
        )}
        <span className="hidden lg:inline whitespace-nowrap">
          {authenticated
            ? t('app.authActive', { role: session.actorRole })
            : t('app.authReadOnly')}
        </span>
      </button>

      {open && (
        <div
          role="dialog"
          aria-label={t('app.authPanelTitle')}
          data-testid="auth-session-panel"
          className="fixed right-3 top-[52px] z-50 w-[320px] rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] shadow-xl p-3 space-y-2.5 text-xs"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="font-semibold text-[var(--text-primary)]">
              {t('app.authPanelTitle')}
            </span>
            <button
              type="button"
              onClick={() => setOpen(false)}
              className="p-0.5 rounded text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] cursor-pointer"
              aria-label="Close"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="flex items-center justify-between gap-2">
            <Badge
              tone={authenticated ? 'healthy' : 'warning'}
              mono
              data-testid="auth-session-status"
            >
              {authenticated ? t('app.authStatusActive') : t('app.authStatusReadOnly')}
            </Badge>
          </div>

          <label className="block space-y-1">
            <span className="text-[11px] text-[var(--text-secondary)]">
              {t('app.authTokenLabel')}
            </span>
            <input
              type="password"
              data-testid="auth-token-input"
              value={tokenDraft}
              onChange={(e) => setTokenDraft(e.target.value)}
              placeholder={t('app.authTokenPlaceholder')}
              autoComplete="off"
              className="w-full h-7 px-2 rounded border border-[var(--border-subtle)] bg-[var(--bg-canvas)] font-mono text-[11px] text-[var(--text-primary)] outline-none focus:border-[var(--accent-primary)]"
            />
          </label>

          <label className="block space-y-1">
            <span className="text-[11px] text-[var(--text-secondary)]">
              {t('app.authWorkspaceLabel')}
            </span>
            <input
              type="text"
              data-testid="auth-workspace-input"
              value={workspaceDraft}
              onChange={(e) => setWorkspaceDraft(e.target.value)}
              className="w-full h-7 px-2 rounded border border-[var(--border-subtle)] bg-[var(--bg-canvas)] font-mono text-[11px] text-[var(--text-primary)] outline-none focus:border-[var(--accent-primary)]"
            />
          </label>

          <label className="block space-y-1">
            <span className="text-[11px] text-[var(--text-secondary)]">
              {t('app.authRoleLabel')}
            </span>
            <select
              data-testid="auth-role-select"
              value={roleDraft}
              onChange={(e) => setRoleDraft(e.target.value as ActorRole)}
              className="w-full h-7 px-2 rounded border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-[11px] text-[var(--text-primary)] outline-none focus:border-[var(--accent-primary)]"
            >
              <option value="viewer">viewer</option>
              <option value="operator">operator</option>
              <option value="admin">admin</option>
            </select>
          </label>

          <div className="flex items-center justify-end gap-1.5 pt-1 border-t border-[var(--border-subtle)]">
            <Button
              variant="ghost"
              size="xs"
              data-testid="auth-clear-btn"
              onClick={handleClear}
            >
              {t('app.authClearBtn')}
            </Button>
            <Button
              variant="primary"
              size="xs"
              data-testid="auth-save-btn"
              onClick={handleSave}
            >
              {t('app.authSaveBtn')}
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
