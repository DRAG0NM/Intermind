import { describe, expect, it } from 'vitest';
import en from '../locales/en/common.json';
import zhCN from '../locales/zh-CN/common.json';
import zhTW from '../locales/zh-TW/common.json';
import ja from '../locales/ja/common.json';
import fr from '../locales/fr/common.json';
import ru from '../locales/ru/common.json';

const LOCALE_BUNDLES: Record<string, Record<string, unknown>> = {
  en,
  'zh-CN': zhCN,
  'zh-TW': zhTW,
  ja,
  fr,
  ru,
};

function flattenLocaleStrings(
  obj: Record<string, unknown>,
  prefix = '',
): { entries: Record<string, string>; invalidLeaves: string[] } {
  const entries: Record<string, string> = {};
  const invalidLeaves: string[] = [];

  for (const [key, value] of Object.entries(obj)) {
    const fullKey = prefix ? `${prefix}.${key}` : key;
    if (typeof value === 'string') {
      entries[fullKey] = value;
    } else if (value && typeof value === 'object' && !Array.isArray(value)) {
      const nested = flattenLocaleStrings(value as Record<string, unknown>, fullKey);
      Object.assign(entries, nested.entries);
      invalidLeaves.push(...nested.invalidLeaves);
    } else {
      invalidLeaves.push(`${fullKey} (${Array.isArray(value) ? 'array' : typeof value})`);
    }
  }

  return { entries, invalidLeaves };
}

describe('i18n 6-locale completeness and integrity', () => {
  const localeCodes = Object.keys(LOCALE_BUNDLES);
  const flattenedByLocale = Object.fromEntries(
    localeCodes.map((code) => [code, flattenLocaleStrings(LOCALE_BUNDLES[code])]),
  );
  const canonicalKeys = Object.keys(flattenedByLocale.en.entries).sort();

  it('loads all 6 expected locale bundles cleanly with string-only leaves', () => {
    expect(localeCodes.sort()).toEqual(['en', 'fr', 'ja', 'ru', 'zh-CN', 'zh-TW']);
    expect(canonicalKeys.length).toBeGreaterThan(0);

    for (const code of localeCodes) {
      expect(
        flattenedByLocale[code].invalidLeaves,
        `Non-string leaves in ${code}/common.json`,
      ).toEqual([]);
    }
  });

  it('has zero empty or whitespace-only leaf strings across all 6 locales', () => {
    for (const code of localeCodes) {
      const emptyKeys = Object.entries(flattenedByLocale[code].entries)
        .filter(([, value]) => value.trim().length === 0)
        .map(([key]) => key);

      expect(emptyKeys, `Empty/whitespace leaf strings in ${code}/common.json`).toEqual([]);
    }
  });

  it('contains zero legacy pre-rebrand identifiers in keys or values across all 6 locales', () => {
    const legacyBrand = ['ops', 'hub'].join('');
    const legacyRe = new RegExp(legacyBrand, 'i');
    for (const code of localeCodes) {
      const offending: string[] = [];
      for (const [key, value] of Object.entries(flattenedByLocale[code].entries)) {
        if (legacyRe.test(key) || legacyRe.test(value)) {
          offending.push(`${key}=${value}`);
        }
      }
      expect(offending, `Legacy pre-rebrand identifier found in ${code}/common.json`).toEqual([]);
    }
  });

  it('maintains 100% key parity with the canonical en locale', () => {
    const enKeySet = new Set(canonicalKeys);
    for (const code of localeCodes) {
      if (code === 'en') continue;
      const keys = Object.keys(flattenedByLocale[code].entries).sort();
      const keySet = new Set(keys);
      const missingFromLocale = canonicalKeys.filter((key) => !keySet.has(key));
      const extraInLocale = keys.filter((key) => !enKeySet.has(key));

      expect(
        missingFromLocale,
        `Keys present in en but missing in ${code}: ${missingFromLocale.join(', ')}`,
      ).toEqual([]);
      expect(
        extraInLocale,
        `Extra keys present in ${code} but missing in en: ${extraInLocale.join(', ')}`,
      ).toEqual([]);
    }
  });
});
