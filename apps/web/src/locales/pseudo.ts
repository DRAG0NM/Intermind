const ACCENT_MAP: Record<string, string> = {
  a: 'á', A: 'Á', b: 'ƀ', c: 'ç', C: 'Ç', d: 'ď', e: 'é', E: 'É',
  f: 'ƒ', g: 'ğ', i: 'î', I: 'Î', k: 'ķ', l: 'ł', n: 'ñ', N: 'Ñ',
  o: 'ö', O: 'Ö', r: 'ŕ', s: 'š', S: 'Š', t: 'ţ', u: 'ü', U: 'Ü',
  y: 'ý', z: 'ž',
};

/**
 * Pseudo-localizes a string with accented characters and ~35% length expansion
 * while preserving `{{placeholder}}` interpolation tokens verbatim.
 */
export function pseudoLocalizeString(input: string): string {
  const parts = input.split(/(\{\{[^}]+\}\})/g);
  const transformed = parts
    .map((part) => {
      if (part.startsWith('{{') && part.endsWith('}}')) {
        return part;
      }
      return part
        .split('')
        .map((ch) => ACCENT_MAP[ch] ?? ch)
        .join('');
    })
    .join('');

  const visibleLen = Math.max(2, Math.ceil(input.replace(/\{\{[^}]+\}\}/g, '').length * 0.35));
  const pad = '·'.repeat(Math.max(1, Math.floor(visibleLen / 2))) + '~';
  return `[${transformed} ${pad}]`;
}

export function buildPseudoBundle<T extends Record<string, unknown>>(source: T): T {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(source)) {
    if (typeof value === 'string') {
      out[key] = pseudoLocalizeString(value);
    } else if (value && typeof value === 'object' && !Array.isArray(value)) {
      out[key] = buildPseudoBundle(value as Record<string, unknown>);
    } else {
      out[key] = value;
    }
  }
  return out as T;
}
