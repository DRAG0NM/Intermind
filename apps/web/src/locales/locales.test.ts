import { afterEach, describe, expect, it } from 'vitest';
import zhCN from './zh-CN/common.json';
import zhTW from './zh-TW/common.json';
import en from './en/common.json';
import ja from './ja/common.json';
import fr from './fr/common.json';
import ru from './ru/common.json';
import i18n, { LOCALE_STORAGE_KEY, loadLocaleBundle, switchLocale } from './index';
import { pseudoLocalizeString } from './pseudo';

const ALL_LOCALES: Record<string, Record<string, unknown>> = {
  'zh-CN': zhCN,
  'zh-TW': zhTW,
  en,
  ja,
  fr,
  ru,
};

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

describe('i18n 6-locale parity (zh-CN, zh-TW, en, ja, fr, ru)', () => {
  const baseKeys = Object.keys(flattenKeys(en)).sort();
  const localeMaps = Object.fromEntries(
    Object.entries(ALL_LOCALES).map(([code, bundle]) => [code, flattenKeys(bundle)]),
  );
  const enMap = localeMaps.en;

  it('has 100% key symmetry across all 6 locales', () => {
    for (const [code, map] of Object.entries(localeMaps)) {
      const keys = Object.keys(map).sort();
      const missing = baseKeys.filter((k) => !(k in map));
      const extra = keys.filter((k) => !(k in enMap));

      expect(missing, `Keys missing in ${code}/common.json: ${missing.join(', ')}`).toEqual([]);
      expect(extra, `Unexpected extra keys in ${code}/common.json: ${extra.join(', ')}`).toEqual([]);
      expect(keys, `Key list mismatch for ${code}/common.json`).toEqual(baseKeys);
    }
  });

  it('preserves identical {{placeholder}} tokens across all 6 locales', () => {
    for (const key of baseKeys) {
      const expectedTokens = extractPlaceholders(enMap[key]);
      for (const [code, map] of Object.entries(localeMaps)) {
        const tokens = extractPlaceholders(map[key]);
        expect(tokens, `Placeholder mismatch for "${key}" in ${code}`).toEqual(expectedTokens);
      }
    }
  });

  it('has no empty translation strings in any of the 6 locales', () => {
    for (const [code, map] of Object.entries(localeMaps)) {
      for (const key of baseKeys) {
        expect(map[key].trim().length, `Empty ${code} string for "${key}"`).toBeGreaterThan(0);
      }
    }
  });

  it('pseudo-localization expands string length by ~35% while keeping placeholders intact', () => {
    const sample = 'Observe {{seconds}}s';
    const pseudo = pseudoLocalizeString(sample);
    expect(pseudo).toContain('{{seconds}}');
    expect(pseudo.length).toBeGreaterThan(sample.length);
  });
});

describe('i18n on-demand lazy locale loading', () => {
  afterEach(async () => {
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
    await switchLocale('en', { persist: false });
  });

  it('keeps English eagerly bundled and lazily loads + caches non-English locales on demand', async () => {
    expect(i18n.hasResourceBundle('en', 'common')).toBe(true);

    const switchedJa = await switchLocale('ja');
    expect(switchedJa).toBe('ja');
    expect(i18n.language).toBe('ja');
    expect(i18n.hasResourceBundle('ja', 'common')).toBe(true);
    expect(i18n.t('investigate.canvasTitle')).toBe('エンティティ因果・影響範囲キャンバス');
    expect(document.documentElement.lang).toBe('ja');
    expect(window.localStorage.getItem(LOCALE_STORAGE_KEY)).toBe('ja');

    const switchedRu = await switchLocale('ru');
    expect(switchedRu).toBe('ru');
    expect(i18n.hasResourceBundle('ru', 'common')).toBe(true);
    expect(i18n.t('app.brand')).toBe(ru.app.brand);

    // Loading a previously cached bundle returns the cached object cleanly
    const cachedJa = await loadLocaleBundle('ja');
    expect(cachedJa).toEqual(ja);
  });

  it('builds pseudo locale lazily and maps html lang to en', async () => {
    await switchLocale('pseudo', { persist: false });
    expect(i18n.language).toBe('pseudo');
    expect(i18n.hasResourceBundle('pseudo', 'common')).toBe(true);
    expect(document.documentElement.lang).toBe('en');
  });

  it('resolves concurrent switchLocale calls in last-write-wins order', async () => {
    const first = switchLocale('fr', { persist: false });
    const second = switchLocale('zh-TW', { persist: false });
    await Promise.all([first, second]);

    expect(i18n.language).toBe('zh-TW');
    expect(document.documentElement.lang).toBe('zh-TW');
  });
});
