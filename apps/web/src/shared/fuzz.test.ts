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
import { fetchIncidents, MAX_API_JSON_BYTES, sanitizeBaseUrl } from './api';

/** Deterministic xorshift32 PRNG for reproducible adversarial fuzzing. */
function makeRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return (state >>> 0) / 0x100000000;
  };
}

function pick<T>(rng: () => number, items: readonly T[]): T {
  return items[Math.floor(rng() * items.length)]!;
}

const SAFE_TOKEN_CHARS = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-~+/=';
const FORBIDDEN_TOKEN_CHARS = [
  '\r',
  '\n',
  '\r\n',
  '\x00',
  '\x01',
  '\x07',
  '\x08',
  '\x0b',
  '\x0c',
  '\x1b',
  '\x1f',
  '\x7f',
  ' ',
  '\t',
  '\u0080', // C1 Padding Character
  '\u0085', // C1 Next Line (NEL)
  '\u009f', // C1 Application Program Command
  '\u00a0', // NBSP (\s)
  '\u200b', // Zero-Width Space
  '\u200c', // Zero-Width Non-Joiner
  '\u200d', // Zero-Width Joiner
  '\u2028', // Line Separator (\s)
  '\u2029', // Paragraph Separator (\s)
  '\u202e', // Right-to-Left Override (Bidi)
  '\u2060', // Word Joiner
  '\u2066', // Left-to-Right Isolate (Bidi)
  '\u2069', // Pop Directional Isolate (Bidi)
  '\ufeff', // BOM (\s)
  '\u00e9', // Non-ASCII Latin-1
  '中', // Non-ASCII CJK
  '🔑', // Non-ASCII emoji
];
const FALLBACK_URL = 'http://localhost:8000';

describe('shared adversarial fuzz suite', () => {
  afterEach(() => {
    clearAuthSession();
    window.sessionStorage.clear();
  });

  it('fuzzes 500 deterministic seeded bearer tokens against CRLF, NUL, control chars, and whitespace', () => {
    const rng = makeRng(0x1320cafe);
    for (let i = 0; i < 500; i += 1) {
      const len = 4 + Math.floor(rng() * 48);
      let base = '';
      for (let j = 0; j < len; j += 1) {
        base += SAFE_TOKEN_CHARS[Math.floor(rng() * SAFE_TOKEN_CHARS.length)]!;
      }

      if (i % 2 === 0) {
        // Inject forbidden character inside token (never at leading/trailing trim boundary)
        const insertAt = 1 + Math.floor(rng() * (base.length - 1));
        const poison = pick(rng, FORBIDDEN_TOKEN_CHARS);
        const poisoned = `${base.slice(0, insertAt)}${poison}${base.slice(insertAt)}`;
        expect(sanitizeBearerToken(poisoned)).toBeNull();
      } else {
        // Clean token (optionally wrapped in outer whitespace) round-trips trimmed
        const wrapped = i % 4 === 1 ? `  ${base}\t` : base;
        expect(sanitizeBearerToken(wrapped)).toBe(base);
      }
    }
  });

  it('rejects oversized bearer tokens and non-string values while accepting MAX_AUTH_TOKEN_LENGTH', () => {
    const exactMax = 't'.repeat(MAX_AUTH_TOKEN_LENGTH);
    expect(sanitizeBearerToken(exactMax)).toBe(exactMax);
    expect(sanitizeBearerToken('t'.repeat(MAX_AUTH_TOKEN_LENGTH + 1))).toBeNull();
    expect(sanitizeBearerToken('t'.repeat(MAX_AUTH_TOKEN_LENGTH * 2))).toBeNull();

    const nonStrings: unknown[] = [null, undefined, 12345, {}, [], true, Symbol('tok')];
    for (const val of nonStrings) {
      expect(sanitizeBearerToken(val)).toBeNull();
    }

    // Reject C1 controls, zero-width/format chars, bidi overrides, and non-ASCII tokens (RFC 7230 VCHAR only).
    const unicodeRejected = [
      'tok\u0080bad',
      'tok\u0085bad',
      'tok\u009fbad',
      'tok\u200bbad',
      'tok\u2028bad',
      'tok\u2029bad',
      'tok\u202ebad',
      'tok\u2066bad',
      'tok\ufeffbad',
      'tok\u00e9bad',
      'tok中bad',
      'tok🔑bad',
    ];
    for (const bad of unicodeRejected) {
      expect(sanitizeBearerToken(bad)).toBeNull();
    }
  });

  it('maintains clean auth roundtrip and clears prior token on invalid update or clearAuthSession', () => {
    const rng = makeRng(0xdeadbeef);
    for (let i = 0; i < 40; i += 1) {
      const valid = `tok_${i}_${Math.floor(rng() * 1e9)}`;
      const s = setAuthSession({ token: valid, workspaceId: `ws-${i}`, actorRole: 'operator' });
      expect(s.token).toBe(valid);
      expect(isAuthenticated()).toBe(true);
      expect(getAuthHeaders()).toEqual({ Authorization: `Bearer ${valid}` });

      // Overwriting with an adversarial token must fail closed and drop the previous token.
      const bad = `bad${pick(rng, FORBIDDEN_TOKEN_CHARS)}tok`;
      setAuthSession({ token: bad });
      expect(getAuthSession().token).toBeNull();
      expect(isAuthenticated()).toBe(false);
      expect(getAuthHeaders()).toEqual({});
    }

    setAuthSession({ token: 'final-valid-token', actorRole: 'admin' });
    const cleared = clearAuthSession();
    expect(cleared.token).toBeNull();
    expect(cleared.actorRole).toBe('viewer');
    expect(isAuthenticated()).toBe(false);
    expect(getAuthHeaders()).toEqual({});
  });

  it('fuzzes URL scheme allowlist rejecting javascript:, data:, file:, vbscript:, control chars, and protocol-relative bypasses', () => {
    const schemes = [
      'javascript:',
      'JaVaScRiPt:',
      'data:',
      'DATA:',
      'file:',
      'FILE:',
      'vbscript:',
      'ftp:',
      'ws:',
      'wss:',
      'blob:',
    ];
    const suffixes = ['alert(1)', 'text/html,<h1>x</h1>', '///etc/passwd', '//evil.example/api'];
    for (const scheme of schemes) {
      for (const suffix of suffixes) {
        expect(sanitizeBaseUrl(`${scheme}${suffix}`, FALLBACK_URL)).toBe(FALLBACK_URL);
        expect(sanitizeBaseUrl(`  ${scheme}${suffix}\r\n`, FALLBACK_URL)).toBe(FALLBACK_URL);
      }
    }

    const relativeBypass = ['//evil.example', '///evil.example', '/\\evil.example', '/api\\evil'];
    for (const bad of relativeBypass) {
      expect(sanitizeBaseUrl(bad, FALLBACK_URL)).toBe(FALLBACK_URL);
    }

    expect(sanitizeBaseUrl('http://api.internal:8000///', FALLBACK_URL)).toBe(
      'http://api.internal:8000',
    );
    expect(sanitizeBaseUrl('https://api.example.com/v1/', FALLBACK_URL)).toBe(
      'https://api.example.com/v1',
    );
    expect(sanitizeBaseUrl('/api/v1/', FALLBACK_URL)).toBe('/api/v1');

    // Fail closed when embedded URL credentials are present (parity with Go & Python validators).
    const credentialedUrls = [
      'https://user:pass@example.com/api/',
      'https://token@api.example.com',
      'http://user:@api.example.com:8000',
      'http://:pass@api.example.com:8000',
    ];
    for (const credUrl of credentialedUrls) {
      expect(sanitizeBaseUrl(credUrl, FALLBACK_URL)).toBe(FALLBACK_URL);
    }
  });

  it('rejects oversized Content-Length and multi-byte UTF-8 JSON bodies exceeding MAX_API_JSON_BYTES', async () => {
    const textSpy = vi.fn(async () => '{"incidents":[]}');
    const fetchOversizedHeader = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      headers: new Headers({ 'content-length': String(MAX_API_JSON_BYTES + 1) }),
      text: textSpy,
    });

    const headerRes = await fetchIncidents([], {
      fetchFn: fetchOversizedHeader as unknown as typeof fetch,
    });
    expect(headerRes.source).toBe('demo');
    expect(headerRes.error).toContain(`${MAX_API_JSON_BYTES}`);
    expect(textSpy).not.toHaveBeenCalled();

    // Multi-byte UTF-8 payload: each 4-byte emoji counts as 2 UTF-16 code units,
    // so byteLength exceeds MAX_API_JSON_BYTES while rawText.length is ~half.
    const emojiCount = Math.floor(MAX_API_JSON_BYTES / 4) + 128;
    const utf8Oversized = JSON.stringify({ pad: '😀'.repeat(emojiCount) });
    expect(utf8Oversized.length).toBeLessThan(MAX_API_JSON_BYTES);
    expect(new TextEncoder().encode(utf8Oversized).byteLength).toBeGreaterThan(MAX_API_JSON_BYTES);

    const fetchOversizedUtf8 = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      headers: new Headers(),
      text: async () => utf8Oversized,
    });

    const utf8Res = await fetchIncidents([], {
      fetchFn: fetchOversizedUtf8 as unknown as typeof fetch,
    });
    expect(utf8Res.source).toBe('demo');
    expect(utf8Res.error).toContain(`${MAX_API_JSON_BYTES}`);
  });
});
