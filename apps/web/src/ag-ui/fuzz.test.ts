import { describe, expect, it } from 'vitest';
import { applyJsonPatch, MAX_PATCH_DEPTH, MAX_PATCH_OPS } from './jsonPatch';
import type { JsonPatchOp } from './types';

/** Deterministic xorshift32 PRNG for reproducible fuzz testing. */
function makeRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return (state >>> 0) / 0x100000000;
  };
}

function buildDeepObject(depth: number): Record<string, unknown> {
  let current: Record<string, unknown> = { leaf: true };
  for (let i = 0; i < depth; i += 1) {
    current = { nested: current };
  }
  return current;
}

describe('ag-ui jsonPatch adversarial fuzz suite', () => {
  it('blocks prototype pollution across __proto__, constructor, and prototype path segments', () => {
    const poisonedPaths = [
      '/__proto__/polluted',
      '/constructor/prototype/polluted',
      '/prototype/polluted',
      '/nested/__proto__/x',
      '/nested/constructor/x',
      '/nested/prototype/x',
      '/items/0/__proto__/x',
    ];
    const doc = { nested: { ok: true }, items: [{ id: 1 }] };

    for (const path of poisonedPaths) {
      expect(() => applyJsonPatch(doc, [{ op: 'add', path, value: 'pwned' }])).toThrow(
        /Forbidden JSON Pointer segment/,
      );
      expect(() => applyJsonPatch(doc, [{ op: 'replace', path, value: 'pwned' }])).toThrow(
        /Forbidden JSON Pointer segment/,
      );
      expect(() => applyJsonPatch(doc, [{ op: 'remove', path }])).toThrow(
        /Forbidden JSON Pointer segment/,
      );
      expect(() => applyJsonPatch(doc, [{ op: 'test', path, value: 'pwned' }])).toThrow(
        /Forbidden JSON Pointer segment/,
      );
      expect(() => applyJsonPatch(doc, [{ op: 'copy', from: '/nested/ok', path }])).toThrow(
        /Forbidden JSON Pointer segment/,
      );
      expect(() => applyJsonPatch(doc, [{ op: 'move', from: '/nested/ok', path }])).toThrow(
        /Forbidden JSON Pointer segment/,
      );
    }

    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(({} as Record<string, unknown>).x).toBeUndefined();
  });

  it('blocks prototype pollution keys nested inside patch values (including own __proto__)', () => {
    const protoPayload = Object.defineProperty({}, '__proto__', {
      value: { polluted: true },
      enumerable: true,
      configurable: true,
    });
    const doc = { a: 1 };

    const poisonedValues: unknown[] = [
      protoPayload,
      { deep: [protoPayload] },
      { constructor: { prototype: { polluted: true } } },
      { prototype: { polluted: true } },
    ];

    for (const value of poisonedValues) {
      expect(() => applyJsonPatch(doc, [{ op: 'add', path: '/b', value }])).toThrow(
        /Forbidden object key/,
      );
      expect(() => applyJsonPatch(doc, [{ op: 'replace', path: '/a', value }])).toThrow(
        /Forbidden object key/,
      );
    }

    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it('decodes RFC 6901 ~0 and ~1 escapes strictly and rejects malformed escape sequences', () => {
    const initial: Record<string, unknown> = {};
    const escaped = applyJsonPatch(initial, [
      { op: 'add', path: '/a~1b', value: 'slash' },
      { op: 'add', path: '/m~0n', value: 'tilde' },
      { op: 'add', path: '/~01', value: 'tilde-one' },
      { op: 'test', path: '/a~1b', value: 'slash' },
      { op: 'test', path: '/m~0n', value: 'tilde' },
      { op: 'test', path: '/~01', value: 'tilde-one' },
    ]);

    expect(escaped).toEqual({ 'a/b': 'slash', 'm~n': 'tilde', '~1': 'tilde-one' });
    expect(initial).toEqual({});

    const badPointers = ['/bad~', '/bad~2', '/bad~a', '/bad~/', 'no-leading-slash'];
    for (const path of badPointers) {
      expect(() => applyJsonPatch(escaped, [{ op: 'add', path, value: 1 }])).toThrow();
    }
  });

  it('rejects deeply nested paths and values exceeding MAX_PATCH_DEPTH (32 levels)', () => {
    const tooDeepPath = `/${Array.from({ length: MAX_PATCH_DEPTH + 1 }, (_, i) => `k${i}`).join('/')}`;
    const doc = { root: {} };

    expect(() => applyJsonPatch(doc, [{ op: 'add', path: tooDeepPath, value: 1 }])).toThrow(
      /maximum depth/,
    );
    expect(() => applyJsonPatch(doc, [{ op: 'test', path: tooDeepPath, value: 1 }])).toThrow(
      /maximum depth/,
    );

    const tooDeepValue = buildDeepObject(MAX_PATCH_DEPTH + 1);
    expect(() => applyJsonPatch(doc, [{ op: 'add', path: '/root/x', value: tooDeepValue }])).toThrow(
      /maximum nesting depth/,
    );
    expect(() =>
      applyJsonPatch(doc, [{ op: 'replace', path: '/root', value: tooDeepValue }]),
    ).toThrow(/maximum nesting depth/);
  });

  it('survives 500 deterministic seeded random patch ops immutably and rejects > MAX_PATCH_OPS', () => {
    const rng = makeRng(0x5eed1320);
    const baseline = {
      counter: 0,
      items: ['a', 'b', 'c'],
      flags: { alpha: true, beta: false },
    };
    const baselineSnapshot = structuredClone(baseline);
    let state: Record<string, unknown> = baseline;

    const ops: JsonPatchOp[] = [];
    for (let i = 0; i < 500; i += 1) {
      const choice = Math.floor(rng() * 5);
      if (choice === 0) {
        ops.push({ op: 'replace', path: '/counter', value: i });
      } else if (choice === 1) {
        ops.push({ op: 'add', path: `/dyn_${i % 10}`, value: `v${i}` });
      } else if (choice === 2) {
        ops.push({ op: 'add', path: '/items/-', value: `item-${i}` });
      } else if (choice === 3) {
        ops.push({ op: 'copy', from: '/counter', path: '/lastCounter' });
      } else {
        ops.push({ op: 'replace', path: '/flags/alpha', value: i % 2 === 0 });
      }
    }

    // Apply in single batch capped at MAX_PATCH_OPS.
    state = applyJsonPatch(state, ops.slice(0, MAX_PATCH_OPS));
    expect(state.counter).toBeTypeOf('number');
    expect(baseline).toEqual(baselineSnapshot);

    // Full 500-op batch succeeds; 501-op batch must fail closed.
    const tooMany = [...ops, { op: 'replace' as const, path: '/counter', value: 999 }];
    expect(tooMany).toHaveLength(MAX_PATCH_OPS + 1);
    expect(() => applyJsonPatch(baseline, tooMany)).toThrow(/maximum of 500 operations/);

    // Invalid ops mixed with valid ones never mutate original baseline.
    expect(() =>
      applyJsonPatch(baseline, [
        { op: 'replace', path: '/counter', value: 42 },
        { op: 'move', from: '/flags', path: '/flags/child' },
      ]),
    ).toThrow(/own descendant/);
    expect(baseline).toEqual(baselineSnapshot);
  });
});
