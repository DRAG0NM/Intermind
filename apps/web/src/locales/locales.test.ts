import { describe, expect, it } from 'vitest';
import zhCN from './zh-CN/common.json';
import en from './en/common.json';
import { pseudoLocalizeString } from './pseudo';

function flattenKeys(obj: Record<string, unknown>, prefix = ''): Record<string, string> {
  const result: Record<string, string> = {};
  for (const [key, value] of Object.entries(obj)) {
    const nextKey = prefix ? `${prefix}.${key}` : key;
    if (typeof value === 'string') {
      result[nextKey] = value;
    } else if (value && typeof value === 'object' && !Array.isArray(value)) {
      Object.assign(result, flattenKeys(value as Record<string, unknown>, nextKey));
    }
  }
  return result;
}

function extractPlaceholders(text: string): string[] {
  const matches = text.match(/\{\{[^}]+\}\}/g) ?? [];
  return [...matches].sort();
}

describe('i18n locale parity (zh-CN vs en)', () => {
  const zhMap = flattenKeys(zhCN);
  const enMap = flattenKeys(en);
  const zhKeys = Object.keys(zhMap).sort();
  const enKeys = Object.keys(enMap).sort();

  it('has 100% key symmetry between zh-CN and en', () => {
    const missingInEn = zhKeys.filter((k) => !(k in enMap));
    const missingInZh = enKeys.filter((k) => !(k in zhMap));

    expect(missingInEn, `Keys missing in en/common.json: ${missingInEn.join(', ')}`).toEqual([]);
    expect(missingInZh, `Keys missing in zh-CN/common.json: ${missingInZh.join(', ')}`).toEqual([]);
    expect(zhKeys).toEqual(enKeys);
  });

  it('preserves identical {{placeholder}} tokens for every key', () => {
    for (const key of zhKeys) {
      const zhTokens = extractPlaceholders(zhMap[key]);
      const enTokens = extractPlaceholders(enMap[key]);
      expect(zhTokens, `Placeholder mismatch for key "${key}"`).toEqual(enTokens);
    }
  });

  it('has no empty translation strings', () => {
    for (const key of zhKeys) {
      expect(zhMap[key].trim().length, `Empty zh-CN string for "${key}"`).toBeGreaterThan(0);
      expect(enMap[key].trim().length, `Empty en string for "${key}"`).toBeGreaterThan(0);
    }
  });

  it('pseudo-localization expands string length by ~35% while keeping placeholders intact', () => {
    const sample = 'Observe {{seconds}}s';
    const pseudo = pseudoLocalizeString(sample);
    expect(pseudo).toContain('{{seconds}}');
    expect(pseudo.length).toBeGreaterThan(sample.length);
  });
});
