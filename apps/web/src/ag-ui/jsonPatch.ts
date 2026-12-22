import type { JsonPatchOp } from './types';

function decodePointerToken(token: string): string {
  return token.replace(/~1/g, '/').replace(/~0/g, '~');
}

function splitPointer(path: string): string[] {
  if (!path.startsWith('/')) {
    throw new Error(`Invalid JSON Pointer "${path}": must start with "/"`);
  }
  if (path === '/') return [''];
  return path.slice(1).split('/').map(decodePointerToken);
}

function cloneDeep<T>(value: T): T {
  if (typeof structuredClone === 'function') {
    return structuredClone(value);
  }
  return JSON.parse(JSON.stringify(value)) as T;
}

function getByPointer(root: unknown, pointer: string): unknown {
  const parts = splitPointer(pointer);
  let current: unknown = root;
  for (const part of parts) {
    if (Array.isArray(current)) {
      const idx = Number(part);
      current = current[idx];
    } else if (current && typeof current === 'object') {
      current = (current as Record<string, unknown>)[part];
    } else {
      return undefined;
    }
  }
  return current;
}

function applySingleOp<T>(doc: T, op: JsonPatchOp): T {
  const parts = splitPointer(op.path);
  const last = parts.pop();
  if (last === undefined) {
    return doc;
  }

  let parent: unknown = doc;
  for (const part of parts) {
    if (Array.isArray(parent)) {
      const idx = Number(part);
      parent = parent[idx];
    } else if (parent && typeof parent === 'object') {
      parent = (parent as Record<string, unknown>)[part];
    } else {
      throw new Error(`Cannot traverse JSON Pointer "${op.path}" at token "${part}"`);
    }
  }

  if (op.op === 'test') {
    const actual = Array.isArray(parent)
      ? parent[Number(last)]
      : (parent as Record<string, unknown>)[last];
    if (JSON.stringify(actual) !== JSON.stringify(op.value)) {
      throw new Error(`JSON Patch test failed at "${op.path}"`);
    }
    return doc;
  }

  if (op.op === 'add' || op.op === 'replace') {
    const value = cloneDeep(op.value);
    if (Array.isArray(parent)) {
      if (op.op === 'add' && last === '-') {
        parent.push(value);
      } else {
        const idx = Number(last);
        if (op.op === 'add') {
          parent.splice(idx, 0, value);
        } else {
          parent[idx] = value;
        }
      }
    } else if (parent && typeof parent === 'object') {
      (parent as Record<string, unknown>)[last] = value;
    }
    return doc;
  }

  if (op.op === 'remove') {
    if (Array.isArray(parent)) {
      parent.splice(Number(last), 1);
    } else if (parent && typeof parent === 'object') {
      delete (parent as Record<string, unknown>)[last];
    }
    return doc;
  }

  if (op.op === 'copy' && op.from) {
    const copied = cloneDeep(getByPointer(doc, op.from));
    return applySingleOp(doc, { op: 'add', path: op.path, value: copied });
  }

  if (op.op === 'move' && op.from) {
    const moved = cloneDeep(getByPointer(doc, op.from));
    const afterRemove = applySingleOp(doc, { op: 'remove', path: op.from });
    return applySingleOp(afterRemove, { op: 'add', path: op.path, value: moved });
  }

  return doc;
}

/**
 * Applies an array of RFC 6902 JSON Patch operations immutably to a state object.
 */
export function applyJsonPatch<T>(state: T, ops: readonly JsonPatchOp[]): T {
  if (ops.length === 0) return state;
  let draft = cloneDeep(state);
  for (const op of ops) {
    draft = applySingleOp(draft, op);
  }
  return draft;
}
