import type { JsonPatchOp } from './types';

export const MAX_PATCH_OPS = 500;
export const MAX_PATCH_DEPTH = 32;

const ALLOWED_OPS = new Set<JsonPatchOp['op']>(['add', 'remove', 'replace', 'move', 'copy', 'test']);
const FORBIDDEN_SEGMENTS = new Set(['__proto__', 'constructor', 'prototype']);
const ARRAY_INDEX_RE = /^(0|[1-9]\d*)$/;

function decodePointerToken(token: string, fullPath: string): string {
  for (let i = 0; i < token.length; i += 1) {
    if (token[i] === '~') {
      const next = token[i + 1];
      if (next !== '0' && next !== '1') {
        throw new Error(`Invalid RFC 6901 escape sequence in JSON Pointer "${fullPath}"`);
      }
      i += 1;
    }
  }
  return token.replace(/~1/g, '/').replace(/~0/g, '~');
}

function assertSafeSegment(segment: string, fullPath: string): void {
  if (FORBIDDEN_SEGMENTS.has(segment)) {
    throw new Error(`Forbidden JSON Pointer segment "${segment}" in path "${fullPath}"`);
  }
}

function splitPointer(path: string): string[] {
  if (typeof path !== 'string' || (path !== '' && !path.startsWith('/'))) {
    throw new Error(`Invalid JSON Pointer "${String(path)}": must be empty or start with "/"`);
  }
  if (path === '') return [];
  const rawTokens = path.slice(1).split('/');
  if (rawTokens.length > MAX_PATCH_DEPTH) {
    throw new Error(
      `JSON Pointer "${path}" exceeds maximum depth of ${MAX_PATCH_DEPTH} segments (got ${rawTokens.length})`,
    );
  }
  return rawTokens.map((token) => {
    const decoded = decodePointerToken(token, path);
    assertSafeSegment(decoded, path);
    return decoded;
  });
}

function hasOwn(obj: object, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function parseArrayIndex(token: string, length: number, allowDash: boolean, fullPath: string): number {
  if (allowDash && token === '-') {
    return length;
  }
  if (!ARRAY_INDEX_RE.test(token)) {
    throw new Error(`Invalid array index "${token}" in JSON Pointer "${fullPath}"`);
  }
  const idx = Number(token);
  const maxAllowed = allowDash ? length : length - 1;
  if (!Number.isSafeInteger(idx) || idx < 0 || idx > maxAllowed) {
    throw new Error(`Array index ${idx} out of bounds (length ${length}) at "${fullPath}"`);
  }
  return idx;
}

function assertNoForbiddenKeys(value: unknown, contextPath: string, depth = 0): void {
  if (depth > MAX_PATCH_DEPTH) {
    throw new Error(
      `JSON Patch value exceeds maximum nesting depth of ${MAX_PATCH_DEPTH} at "${contextPath}"`,
    );
  }
  if (!value || typeof value !== 'object') return;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertNoForbiddenKeys(value[i], `${contextPath}/${i}`, depth + 1);
    }
    return;
  }
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_SEGMENTS.has(key)) {
      throw new Error(`Forbidden object key "${key}" in patch value at "${contextPath}"`);
    }
    assertNoForbiddenKeys(
      (value as Record<string, unknown>)[key],
      `${contextPath}/${key}`,
      depth + 1,
    );
  }
}

function cloneValue<T>(value: T): T {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (typeof structuredClone === 'function') {
    return structuredClone(value);
  }
  return JSON.parse(JSON.stringify(value)) as T;
}

function shallowCloneContainer(container: unknown): unknown {
  if (Array.isArray(container)) {
    return container.slice();
  }
  if (container && typeof container === 'object') {
    return { ...(container as Record<string, unknown>) };
  }
  return container;
}

function getByPointer(root: unknown, pointer: string): { exists: boolean; value: unknown } {
  const parts = splitPointer(pointer);
  let current: unknown = root;
  for (const part of parts) {
    if (Array.isArray(current)) {
      if (!ARRAY_INDEX_RE.test(part)) {
        return { exists: false, value: undefined };
      }
      const idx = Number(part);
      if (idx < 0 || idx >= current.length) {
        return { exists: false, value: undefined };
      }
      current = current[idx];
    } else if (current && typeof current === 'object') {
      if (!hasOwn(current, part)) {
        return { exists: false, value: undefined };
      }
      current = (current as Record<string, unknown>)[part];
    } else {
      return { exists: false, value: undefined };
    }
  }
  return { exists: true, value: current };
}

function deepEqual(a: unknown, b: unknown, depth = 0): boolean {
  if (depth > MAX_PATCH_DEPTH) {
    throw new Error(`JSON Patch test value exceeds maximum nesting depth of ${MAX_PATCH_DEPTH}`);
  }
  if (Object.is(a, b)) return true;
  if (typeof a !== typeof b || a === null || b === null) return false;
  if (typeof a !== 'object' || typeof b !== 'object') return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false;
    return a.every((item, idx) => deepEqual(item, b[idx], depth + 1));
  }
  const aObj = a as Record<string, unknown>;
  const bObj = b as Record<string, unknown>;
  const aKeys = Object.keys(aObj);
  const bKeys = Object.keys(bObj);
  if (aKeys.length !== bKeys.length) return false;
  return aKeys.every((key) => hasOwn(bObj, key) && deepEqual(aObj[key], bObj[key], depth + 1));
}

/**
 * Traverses along `parentParts` performing shallow copy-on-write on each container
 * so untouched branches retain referential identity.
 */
function cloneAlongPath<T>(root: T, parentParts: string[], fullPath: string): {
  nextRoot: T;
  parent: unknown;
} {
  if (root === null || typeof root !== 'object') {
    throw new Error(`Cannot traverse non-object root for JSON Pointer "${fullPath}"`);
  }
  const nextRoot = shallowCloneContainer(root) as T;
  let current: unknown = nextRoot;

  for (const part of parentParts) {
    if (Array.isArray(current)) {
      const idx = parseArrayIndex(part, current.length, false, fullPath);
      const child = current[idx];
      if (child === null || typeof child !== 'object') {
        throw new Error(`Cannot traverse JSON Pointer "${fullPath}" at token "${part}"`);
      }
      const clonedChild = shallowCloneContainer(child);
      current[idx] = clonedChild;
      current = clonedChild;
    } else if (current && typeof current === 'object') {
      const record = current as Record<string, unknown>;
      if (!hasOwn(record, part)) {
        throw new Error(`Parent path token "${part}" does not exist for JSON Pointer "${fullPath}"`);
      }
      const child = record[part];
      if (child === null || typeof child !== 'object') {
        throw new Error(`Cannot traverse JSON Pointer "${fullPath}" at token "${part}"`);
      }
      const clonedChild = shallowCloneContainer(child);
      record[part] = clonedChild;
      current = clonedChild;
    } else {
      throw new Error(`Cannot traverse JSON Pointer "${fullPath}" at token "${part}"`);
    }
  }

  return { nextRoot, parent: current };
}

function applySingleOp<T>(doc: T, op: JsonPatchOp): T {
  if (!op || typeof op !== 'object') {
    throw new Error('Invalid JSON Patch operation: expected object');
  }
  if (!ALLOWED_OPS.has(op.op)) {
    throw new Error(`Unsupported JSON Patch operation "${String((op as { op?: unknown }).op)}"`);
  }

  const parts = splitPointer(op.path);

  if (op.op === 'test') {
    const target = getByPointer(doc, op.path);
    if (!target.exists || !deepEqual(target.value, op.value)) {
      throw new Error(`JSON Patch test failed at "${op.path}"`);
    }
    return doc;
  }

  if (op.op === 'copy') {
    if (typeof op.from !== 'string') {
      throw new Error(`JSON Patch "copy" requires string "from" pointer`);
    }
    const source = getByPointer(doc, op.from);
    if (!source.exists) {
      throw new Error(`JSON Patch "copy" source "${op.from}" does not exist`);
    }
    const copied = cloneValue(source.value);
    return applySingleOp(doc, { op: 'add', path: op.path, value: copied });
  }

  if (op.op === 'move') {
    if (typeof op.from !== 'string') {
      throw new Error(`JSON Patch "move" requires string "from" pointer`);
    }
    if (op.from === op.path) {
      // Still validate pointer safety and existence.
      const source = getByPointer(doc, op.from);
      if (!source.exists) {
        throw new Error(`JSON Patch "move" source "${op.from}" does not exist`);
      }
      return doc;
    }
    if (op.path.startsWith(`${op.from}/`)) {
      throw new Error(`Cannot move JSON Pointer "${op.from}" into its own descendant "${op.path}"`);
    }
    const source = getByPointer(doc, op.from);
    if (!source.exists) {
      throw new Error(`JSON Patch "move" source "${op.from}" does not exist`);
    }
    const moved = cloneValue(source.value);
    const afterRemove = applySingleOp(doc, { op: 'remove', path: op.from });
    return applySingleOp(afterRemove, { op: 'add', path: op.path, value: moved });
  }

  if (parts.length === 0) {
    if (op.op === 'add' || op.op === 'replace') {
      assertNoForbiddenKeys(op.value, op.path);
      return cloneValue(op.value) as T;
    }
    throw new Error('Cannot remove root document in JSON Patch');
  }

  const last = parts.pop()!;
  const { nextRoot, parent } = cloneAlongPath(doc, parts, op.path);

  if (op.op === 'add') {
    if (!hasOwn(op, 'value')) {
      throw new Error(`JSON Patch "add" requires a "value" at "${op.path}"`);
    }
    assertNoForbiddenKeys(op.value, op.path);
    const value = cloneValue(op.value);
    if (Array.isArray(parent)) {
      if (last === '-') {
        parent.push(value);
      } else {
        const idx = parseArrayIndex(last, parent.length, true, op.path);
        parent.splice(idx, 0, value);
      }
    } else if (parent && typeof parent === 'object') {
      (parent as Record<string, unknown>)[last] = value;
    } else {
      throw new Error(`Cannot add to non-container at "${op.path}"`);
    }
    return nextRoot;
  }

  if (op.op === 'replace') {
    if (!hasOwn(op, 'value')) {
      throw new Error(`JSON Patch "replace" requires a "value" at "${op.path}"`);
    }
    assertNoForbiddenKeys(op.value, op.path);
    const value = cloneValue(op.value);
    if (Array.isArray(parent)) {
      const idx = parseArrayIndex(last, parent.length, false, op.path);
      parent[idx] = value;
    } else if (parent && typeof parent === 'object') {
      const record = parent as Record<string, unknown>;
      if (!hasOwn(record, last)) {
        throw new Error(`JSON Patch "replace" target "${op.path}" does not exist`);
      }
      record[last] = value;
    } else {
      throw new Error(`Cannot replace on non-container at "${op.path}"`);
    }
    return nextRoot;
  }

  // op.op === 'remove'
  if (Array.isArray(parent)) {
    const idx = parseArrayIndex(last, parent.length, false, op.path);
    parent.splice(idx, 1);
  } else if (parent && typeof parent === 'object') {
    const record = parent as Record<string, unknown>;
    if (!hasOwn(record, last)) {
      throw new Error(`JSON Patch "remove" target "${op.path}" does not exist`);
    }
    delete record[last];
  } else {
    throw new Error(`Cannot remove from non-container at "${op.path}"`);
  }
  return nextRoot;
}

/**
 * Applies an array of RFC 6902 JSON Patch operations immutably using shallow
 * path-level copy-on-write and strict prototype-pollution / bounds checks.
 */
export function applyJsonPatch<T>(state: T, ops: readonly JsonPatchOp[]): T {
  if (!Array.isArray(ops)) {
    throw new Error('Invalid JSON Patch payload: expected array of operations');
  }
  if (ops.length === 0) return state;
  if (ops.length > MAX_PATCH_OPS) {
    throw new Error(`JSON Patch exceeds maximum of ${MAX_PATCH_OPS} operations (got ${ops.length})`);
  }
  let next = state;
  for (const op of ops) {
    next = applySingleOp(next, op);
  }
  return next;
}
