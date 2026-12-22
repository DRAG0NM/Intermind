export type NavRouteId =
  | 'inbox'
  | 'investigate'
  | 'workflows'
  | 'memory'
  | 'evals'
  | 'assets'
  | 'capabilities'
  | 'consoles'
  | 'audit';

export type ThemeMode = 'light' | 'dark';

export type SupportedLocale = 'zh-CN' | 'zh-TW' | 'en' | 'ja' | 'fr' | 'ru' | 'pseudo';

export interface IncidentSummary {
  id: string;
  severity: 'P0' | 'P1' | 'P2';
  title: string;
  service: string;
  alertCount: number;
  age: string;
  status: 'investigating' | 'awaiting_hitl' | 'mitigated';
}
