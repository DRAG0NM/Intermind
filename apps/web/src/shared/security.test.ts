import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  clearAuthSession,
  getAuthHeaders,
  getAuthSession,
  isAuthenticated,
  MAX_AUTH_TOKEN_LENGTH,
  sanitizeBearerToken,
  setAuthSession,
} from './auth';
import {
  fetchIncidents,
  getControlPlaneBaseUrl,
  getHarnessBaseUrl,
  MAX_API_JSON_BYTES,
  postSleepConsolidation,
  sanitizeBaseUrl,
} from './api';

describe('shared security hardening (v1.15.0)', () => {
  afterEach(() => {
    clearAuthSession();
    window.sessionStorage.clear();
  });

  it('allows http, https, and same-origin relative base URLs and rejects unsafe schemes or control chars', () => {
    expect(getHarnessBaseUrl('http://harness.internal:8000/')).toBe('http://harness.internal:8000');
    expect(getHarnessBaseUrl('https://harness.example.com/v1/')).toBe('https://harness.example.com/v1');
    expect(getHarnessBaseUrl('/api/harness/')).toBe('/api/harness');
    expect(getHarnessBaseUrl('/')).toBe('');

    expect(getControlPlaneBaseUrl('https://cp.example.com/')).toBe('https://cp.example.com');
    expect(getControlPlaneBaseUrl('/api/cp/')).toBe('/api/cp');

    const unsafeUrls = [
      'javascript:alert(1)',
      'JAVASCRIPT:alert(1)',
      'data:text/html,<script>alert(1)</script>',
      'vbscript:msgbox(1)',
      'file:///etc/passwd',
      '//evil.example.com',
      '/\\evil.example.com',
      'http://ok.example/\r\nX-Injected: 1',
      'http://ok.example/\x00bad',
      'https://user:pass@api.example.com',
      'https://token@api.example.com',
      'http://user:@api.example.com:8000',
      'http://:pass@api.example.com:8000',
    ];

    for (const unsafe of unsafeUrls) {
      expect(sanitizeBaseUrl(unsafe, 'http://localhost:8000')).toBe('http://localhost:8000');
      expect(getHarnessBaseUrl(unsafe)).toBe('http://localhost:8000');
      expect(getControlPlaneBaseUrl(unsafe)).toBe('http://localhost:8080');
    }
  });

  it('rejects empty, whitespace, CRLF, control-char, and oversized bearer tokens', () => {
    expect(sanitizeBearerToken('valid-token_123.abc')).toBe('valid-token_123.abc');
    expect(sanitizeBearerToken('a'.repeat(MAX_AUTH_TOKEN_LENGTH))).toHaveLength(
      MAX_AUTH_TOKEN_LENGTH,
    );

    const invalidTokens = [
      '',
      '   \t  ',
      'tok\r\nX-Evil: 1',
      'tok\nfoo',
      'tok\rfoo',
      'tok\x00foo',
      'tok\x1ffoo',
      'tok\x7ffoo',
      'tok\u0080foo',
      'tok\u0085foo',
      'tok\u009ffoo',
      'tok\u200bfoo',
      'tok\u202efoo',
      'tok\u2066foo',
      'tok\ufefffoo',
      'tok\u00e9foo',
      'tok中foo',
      'two words',
      'a'.repeat(MAX_AUTH_TOKEN_LENGTH + 1),
    ];

    for (const bad of invalidTokens) {
      expect(sanitizeBearerToken(bad)).toBeNull();
      setAuthSession({ token: 'good-initial', actorRole: 'operator' });
      expect(isAuthenticated()).toBe(true);

      setAuthSession({ token: bad, actorRole: 'operator' });
      expect(isAuthenticated()).toBe(false);
      expect(getAuthSession().token).toBeNull();
      expect(getAuthHeaders()).toEqual({});
    }
  });

  it('rejects tampered persisted bearer tokens loaded from sessionStorage', async () => {
    window.sessionStorage.setItem(
      'intermind.auth.session.v1',
      JSON.stringify({ token: 'bad\r\ntoken', actorRole: 'admin' }),
    );
    vi.resetModules();
    const freshAuth = await import('./auth');
    expect(freshAuth.getAuthSession().token).toBeNull();
    expect(freshAuth.isAuthenticated()).toBe(false);
    expect(freshAuth.getAuthHeaders()).toEqual({});
    freshAuth.clearAuthSession();
  });

  it('rejects oversized Content-Length responses without reading the body', async () => {
    const textSpy = vi.fn(async () => '{"incidents":[]}');
    const jsonSpy = vi.fn(async () => ({ incidents: [] }));
    const fetchSpy = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      headers: new Headers({ 'content-length': String(MAX_API_JSON_BYTES + 1) }),
      text: textSpy,
      json: jsonSpy,
    });

    const res = await fetchIncidents([], {
      fetchFn: fetchSpy as unknown as typeof fetch,
    });
    expect(res.source).toBe('demo');
    expect(res.error).toContain(`${MAX_API_JSON_BYTES}`);
    expect(textSpy).not.toHaveBeenCalled();
    expect(jsonSpy).not.toHaveBeenCalled();
  });

  it('rejects oversized text payloads even without Content-Length header', async () => {
    const huge = JSON.stringify({ data: 'x'.repeat(MAX_API_JSON_BYTES + 64) });
    const fetchSpy = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      headers: new Headers(),
      text: async () => huge,
    });

    const res = await fetchIncidents([], {
      fetchFn: fetchSpy as unknown as typeof fetch,
    });
    expect(res.source).toBe('demo');
    expect(res.error).toContain(`${MAX_API_JSON_BYTES}`);
  });

  it('rejects invalid per-request authToken override on writes without falling back to session token', async () => {
    setAuthSession({ token: 'valid-session-tok', actorRole: 'operator' });
    const fetchSpy = vi.fn();

    const res = await postSleepConsolidation({
      authToken: 'bad\r\ninjected',
      fetchFn: fetchSpy as unknown as typeof fetch,
    });
    expect(res.ok).toBe(false);
    expect(res.error).toContain('Invalid bearer token');
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('still supports legacy mock responses exposing only ok and json()', async () => {
    const fetchSpy = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ incidents: [] }),
    });

    const res = await fetchIncidents([], {
      fetchFn: fetchSpy as unknown as typeof fetch,
    });
    expect(res.source).toBe('live');
    expect(res.data).toEqual([]);
  });
});
