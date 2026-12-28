export type ActorRole = 'viewer' | 'operator' | 'admin';

export interface AuthSession {
  token: string | null;
  workspaceId: string;
  actorRole: ActorRole;
}

export interface AuthSessionInput {
  token?: string | null;
  workspaceId?: string;
  actorRole?: ActorRole;
}

export interface SetAuthSessionOptions {
  /**
   * Persist session to sessionStorage across page reloads.
   * Defaults to false (strictly in-memory only) to prevent plaintext Bearer token exposure in Web Storage (M3-09).
   */
  persistInSession?: boolean;
}

export type AuthSessionListener = (session: AuthSession) => void;

const STORAGE_KEY = 'intermind.auth.session.v1';
export const DEFAULT_WORKSPACE_ID = '01944000-0000-7000-8000-000000000001';
export const MAX_AUTH_TOKEN_LENGTH = 16384;
// Strictly require printable ASCII visible characters (RFC 7230 VCHAR: 0x21-0x7E)
// so C0/DEL, whitespace, C1 controls, zero-width/format chars, bidi overrides, and
// non-ASCII header injection vectors are all rejected deterministically.
const VALID_BEARER_TOKEN_RE = /^[\x21-\x7e]+$/;

export function sanitizeBearerToken(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_AUTH_TOKEN_LENGTH) return null;
  if (!VALID_BEARER_TOKEN_RE.test(trimmed)) return null;
  return trimmed;
}

const DEFAULT_SESSION: AuthSession = {
  token: null,
  workspaceId: DEFAULT_WORKSPACE_ID,
  actorRole: 'viewer',
};

function isValidRole(value: unknown): value is ActorRole {
  return value === 'viewer' || value === 'operator' || value === 'admin';
}

function readPersistedSession(): AuthSession {
  if (typeof globalThis === 'undefined' || !('sessionStorage' in globalThis)) {
    return { ...DEFAULT_SESSION };
  }
  try {
    const raw = globalThis.sessionStorage.getItem(STORAGE_KEY);
    if (!raw) return { ...DEFAULT_SESSION };
    const parsed = JSON.parse(raw) as Partial<AuthSession>;
    const token = sanitizeBearerToken(parsed.token);
    const workspaceId =
      typeof parsed.workspaceId === 'string' && parsed.workspaceId.trim().length > 0
        ? parsed.workspaceId.trim()
        : DEFAULT_WORKSPACE_ID;
    const actorRole: ActorRole = isValidRole(parsed.actorRole) ? parsed.actorRole : 'viewer';
    return { token, workspaceId, actorRole };
  } catch {
    return { ...DEFAULT_SESSION };
  }
}

function clearPersistedSession(): void {
  if (typeof globalThis === 'undefined' || !('sessionStorage' in globalThis)) {
    return;
  }
  try {
    globalThis.sessionStorage.removeItem(STORAGE_KEY);
  } catch {
    // Ignore storage quota or sandboxed browser errors.
  }
}

function persistSession(session: AuthSession): void {
  if (typeof globalThis === 'undefined' || !('sessionStorage' in globalThis)) {
    return;
  }
  try {
    if (!session.token && session.workspaceId === DEFAULT_WORKSPACE_ID && session.actorRole === 'viewer') {
      globalThis.sessionStorage.removeItem(STORAGE_KEY);
      return;
    }
    globalThis.sessionStorage.setItem(STORAGE_KEY, JSON.stringify(session));
  } catch {
    // Ignore storage quota or sandboxed browser errors.
  }
}

let currentSession: AuthSession = readPersistedSession();
const listeners = new Set<AuthSessionListener>();

function notifyListeners(): void {
  const snapshot = { ...currentSession };
  for (const listener of listeners) {
    try {
      listener(snapshot);
    } catch {
      // Isolate listener errors so auth updates never break callers.
    }
  }
}

export function getAuthSession(): AuthSession {
  return { ...currentSession };
}

export function isAuthenticated(): boolean {
  return Boolean(sanitizeBearerToken(currentSession.token));
}

export function getAuthHeaders(): Record<string, string> {
  const token = sanitizeBearerToken(currentSession.token);
  if (!token) return {};
  return { Authorization: `Bearer ${token}` };
}

export function setAuthSession(
  input: AuthSessionInput,
  options?: SetAuthSessionOptions,
): AuthSession {
  const nextToken =
    input.token === undefined ? currentSession.token : sanitizeBearerToken(input.token);
  const nextWorkspaceId =
    typeof input.workspaceId === 'string' && input.workspaceId.trim().length > 0
      ? input.workspaceId.trim()
      : currentSession.workspaceId;
  const nextRole: ActorRole =
    input.actorRole !== undefined && isValidRole(input.actorRole)
      ? input.actorRole
      : currentSession.actorRole;

  currentSession = {
    token: nextToken,
    workspaceId: nextWorkspaceId,
    actorRole: nextRole,
  };
  if (options?.persistInSession === true) {
    persistSession(currentSession);
  } else {
    clearPersistedSession();
  }
  notifyListeners();
  return { ...currentSession };
}

export function clearAuthSession(): AuthSession {
  currentSession = { ...DEFAULT_SESSION };
  clearPersistedSession();
  notifyListeners();
  return { ...currentSession };
}

export function subscribeAuthSession(listener: AuthSessionListener): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}
