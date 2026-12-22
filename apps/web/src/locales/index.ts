import i18n from 'i18next';
import { initReactI18next } from 'react-i18next';
import zhCN from './zh-CN/common.json';
import en from './en/common.json';
import { buildPseudoBundle } from './pseudo';

const pseudo = buildPseudoBundle(en);

export const I18N_RESOURCES = {
  'zh-CN': { common: zhCN },
  en: { common: en },
  pseudo: { common: pseudo },
} as const;

if (!i18n.isInitialized) {
  void i18n.use(initReactI18next).init({
    resources: I18N_RESOURCES,
    lng: 'zh-CN',
    fallbackLng: 'en',
    defaultNS: 'common',
    ns: ['common'],
    interpolation: {
      escapeValue: false,
    },
  });
}

export default i18n;
export { pseudoLocalizeString, buildPseudoBundle } from './pseudo';
