import i18n, { type BackendModule, type ReadCallback } from 'i18next';
import { initReactI18next } from 'react-i18next';
import type { SupportedLocale } from '@/shared';
import en from './en/common.json';
import { buildPseudoBundle } from './pseudo';

export type LazyLocale = 'zh-CN' | 'zh-TW' | 'ja' | 'fr' | 'ru';

export const LOCALE_STORAGE_KEY = 'intermind.locale';

export const SUPPORTED_LOCALES: readonly SupportedLocale[] = [
  'en',
  'zh-CN',
  'zh-TW',
  'ja',
  'fr',
  'ru',
  'pseudo',
] as const;

type LocaleBundle = Record<string, unknown>;
type LocaleJsonModule = { default: LocaleBundle };

const LOCALE_LOADERS: Record<LazyLocale, () => Promise<LocaleJsonModule>> = {
  'zh-CN': () => import('./zh-CN/common.json'),
  'zh-TW': () => import('./zh-TW/common.json'),
  ja: () => import('./ja/common.json'),
  fr: () => import('./fr/common.json'),
  ru: () => import('./ru/common.json'),
};

export const I18N_RESOURCES = {
  en: { common: en },
} as const;

const pendingLocaleLoads = new Map<string, Promise<LocaleBundle>>();
let activeSwitchSeq = 0;

export function isSupportedLocale(value: unknown): value is SupportedLocale {
  return (
    typeof value === 'string' &&
    (SUPPORTED_LOCALES as readonly string[]).includes(value)
  );
}

function isLazyLocale(lng: string): lng is LazyLocale {
  return Object.prototype.hasOwnProperty.call(LOCALE_LOADERS, lng);
}

export function getSavedLocale(): SupportedLocale | null {
  try {
    if (typeof window === 'undefined' || !window.localStorage) {
      return null;
    }
    const saved = window.localStorage.getItem(LOCALE_STORAGE_KEY);
    return isSupportedLocale(saved) ? saved : null;
  } catch {
    return null;
  }
}

function persistLocale(lng: SupportedLocale): void {
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      window.localStorage.setItem(LOCALE_STORAGE_KEY, lng);
    }
  } catch {
    // Ignore storage errors (private mode / restricted sandbox).
  }
}

function applyDocumentLang(lng: SupportedLocale): void {
  if (typeof document !== 'undefined' && document.documentElement) {
    document.documentElement.lang = lng === 'pseudo' ? 'en' : lng;
  }
}

/**
 * Lazily loads a locale bundle on demand and caches it in i18next's resource store.
 * English (`en`) is eagerly bundled as the baseline fallback.
 */
export async function loadLocaleBundle(lng: string): Promise<LocaleBundle> {
  if (lng === 'en') {
    return en as LocaleBundle;
  }

  if (i18n.hasResourceBundle(lng, 'common')) {
    return i18n.getResourceBundle(lng, 'common') as LocaleBundle;
  }

  if (lng === 'pseudo') {
    const pseudo = buildPseudoBundle(en) as LocaleBundle;
    i18n.addResourceBundle('pseudo', 'common', pseudo, true, true);
    return pseudo;
  }

  if (!isLazyLocale(lng)) {
    return en as LocaleBundle;
  }

  const existing = pendingLocaleLoads.get(lng);
  if (existing) {
    return existing;
  }

  const loadPromise = LOCALE_LOADERS[lng]()
    .then((mod) => {
      const bundle = mod.default;
      i18n.addResourceBundle(lng, 'common', bundle, true, true);
      return bundle;
    })
    .finally(() => {
      pendingLocaleLoads.delete(lng);
    });

  pendingLocaleLoads.set(lng, loadPromise);
  return loadPromise;
}

const lazyLocaleBackend: BackendModule = {
  type: 'backend',
  init() {
    // No external backend options required.
  },
  read(language: string, namespace: string, callback: ReadCallback) {
    if (namespace !== 'common') {
      callback(null, {});
      return;
    }
    void loadLocaleBundle(language)
      .then((bundle) => callback(null, bundle))
      .catch((err) => callback(err instanceof Error ? err : new Error(String(err)), null));
  },
};

/**
 * Async-safe locale switcher: lazily fetches and caches the target locale chunk,
 * ignores stale out-of-order switches, updates `<html lang>`, and optionally persists
 * the selection to `localStorage`.
 */
export async function switchLocale(
  lng: SupportedLocale,
  options: { persist?: boolean } = {},
): Promise<SupportedLocale> {
  const target: SupportedLocale = isSupportedLocale(lng) ? lng : 'en';
  const seq = ++activeSwitchSeq;

  await loadLocaleBundle(target);
  if (seq !== activeSwitchSeq) {
    return (i18n.language as SupportedLocale) || 'en';
  }

  await i18n.changeLanguage(target);
  if (seq !== activeSwitchSeq) {
    return (i18n.language as SupportedLocale) || 'en';
  }

  applyDocumentLang(target);
  if (options.persist !== false) {
    persistLocale(target);
  }
  return target;
}

if (!i18n.isInitialized) {
  void i18n
    .use(lazyLocaleBackend)
    .use(initReactI18next)
    .init({
      resources: I18N_RESOURCES,
      lng: 'en',
      fallbackLng: 'en',
      partialBundledLanguages: true,
      defaultNS: 'common',
      ns: ['common'],
      interpolation: {
        escapeValue: false,
      },
    });

  const savedLocale = getSavedLocale();
  if (savedLocale && savedLocale !== 'en') {
    void switchLocale(savedLocale, { persist: false });
  }
}

export default i18n;
export { pseudoLocalizeString, buildPseudoBundle } from './pseudo';
