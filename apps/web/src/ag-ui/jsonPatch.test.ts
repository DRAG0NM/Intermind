import { describe, expect, it } from 'vitest';
import { applyJsonPatch, MAX_PATCH_DEPTH } from './jsonPatch';

function buildNestedObject(depth: number, leaf: unknown = 'leaf'): unknown {
  let current: unknown = leaf;
  for (let i = 0; i < depth; i += 1) {
    current = { next: current };
  }
  return current;
}

function buildDeepPointer(segments: number): string {
  return `/${Array.from({ length: segments }, (_, i) => `k${i}`).join('/')}`;
}

describe('applyJsonPatch depth and prototype-pollution hardening', () => {
  it('rejects JSON Pointers with 33 segments cleanly', () => {
    expect(MAX_PATCH_DEPTH).toBe(32);
    const pointer33 = buildDeepPointer(33);
    expect(() =>
      applyJsonPatch({}, [{ op: 'add', path: pointer33, value: 1 }]),
    ).toThrow(/exceeds maximum depth of 32/);

    expect(() =>
      applyJsonPatch({}, [{ op: 'test', path: pointer33, value: 1 }]),
    ).toThrow(/exceeds maximum depth of 32/);
  });

  it('rejects 35-level nested values in add and replace without RangeError', () => {
    const deepValue = buildNestedObject(35);

    let addErr: unknown;
    try {
      applyJsonPatch({ target: null }, [{ op: 'add', path: '/target', value: deepValue }]);
    } catch (err) {
      addErr = err;
    }
    expect(addErr).toBeInstanceOf(Error);
    expect(addErr).not.toBeInstanceOf(RangeError);
    expect((addErr as Error).message).toMatch(/exceeds maximum nesting depth of 32/);

    let replaceErr: unknown;
    try {
      applyJsonPatch({ target: null }, [{ op: 'replace', path: '/target', value: deepValue }]);
    } catch (err) {
      replaceErr = err;
    }
    expect(replaceErr).toBeInstanceOf(Error);
    expect(replaceErr).not.toBeInstanceOf(RangeError);
    expect((replaceErr as Error).message).toMatch(/exceeds maximum nesting depth of 32/);
  });

  it('rejects 35-level nested values in test op without RangeError', () => {
    const doc = { nested: buildNestedObject(35, 'a') };
    const candidate = buildNestedObject(35, 'b');

    let testErr: unknown;
    try {
      applyJsonPatch(doc, [{ op: 'test', path: '/nested', value: candidate }]);
    } catch (err) {
      testErr = err;
    }
    expect(testErr).toBeInstanceOf(Error);
    expect(testErr).not.toBeInstanceOf(RangeError);
    expect((testErr as Error).message).toMatch(/exceeds maximum nesting depth of 32/);
  });

  it('continues blocking __proto__, constructor, and prototype segments and keys', () => {
    const doc = { safe: { value: 1 } };

    expect(() =>
      applyJsonPatch(doc, [{ op: 'add', path: '/__proto__/x', value: 1 }]),
    ).toThrow(/Forbidden JSON Pointer segment "__proto__"/);

    expect(() =>
      applyJsonPatch(doc, [{ op: 'replace', path: '/constructor/prototype/x', value: 1 }]),
    ).toThrow(/Forbidden JSON Pointer segment "constructor"/);

    expect(() =>
      applyJsonPatch(doc, [{ op: 'add', path: '/prototype/x', value: 1 }]),
    ).toThrow(/Forbidden JSON Pointer segment "prototype"/);

    expect(() =>
      applyJsonPatch(doc, [
        { op: 'replace', path: '/safe', value: JSON.parse('{"__proto__":{"polluted":true}}') },
      ]),
    ).toThrow(/Forbidden object key "__proto__"/);

    expect(() =>
      applyJsonPatch(doc, [
        { op: 'add', path: '/safe/nested', value: { constructor: { evil: true } } },
      ]),
    ).toThrow(/Forbidden object key "constructor"/);

    expect(() =>
      applyJsonPatch(doc, [
        { op: 'add', path: '/safe/nested', value: { prototype: { evil: true } } },
      ]),
    ).toThrow(/Forbidden object key "prototype"/);
  });

  it('allows valid nested patches up to depth 10', () => {
    const depth10Value = buildNestedObject(10, 'ok');
    const doc = { root: buildNestedObject(9, { leaf: 'initial' }) };
    const pointer10 = '/root/next/next/next/next/next/next/next/next/next/leaf';

    const replaced = applyJsonPatch(doc, [
      { op: 'replace', path: pointer10, value: 'updated' },
      { op: 'test', path: pointer10, value: 'updated' },
    ]);

    const added = applyJsonPatch(replaced, [
      { op: 'add', path: '/deep', value: depth10Value },
      { op: 'test', path: '/deep', value: buildNestedObject(10, 'ok') },
    ]);

    expect((added as Record<string, unknown>).deep).toEqual(depth10Value);
  });
});
