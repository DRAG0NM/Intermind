import { useState, type ReactNode } from 'react';
import {
  ChevronRight,
  Globe,
  Moon,
  PanelLeftClose,
  Play,
  Search,
  Sun,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Badge, Button, IntermindLogo } from '@/design-system';
import type { ApiSource, NavRouteId, SupportedLocale } from '@/shared';
import { AI_NAV_ITEMS, ALL_NAV_ITEMS, INFRA_NAV_ITEMS } from './navConfig';
import { AuthSessionControl } from './AuthSessionControl';
import { useTheme } from './ThemeProvider';

const LOCALE_OPTIONS: ReadonlyArray<{ value: SupportedLocale; label: string }> = [
  { value: 'zh-CN', label: '简体中文' },
  { value: 'zh-TW', label: '繁體中文' },
  { value: 'en', label: 'English' },
  { value: 'ja', label: '日本語' },
  { value: 'fr', label: 'Français' },
  { value: 'ru', label: 'Русский' },
  { value: 'pseudo', label: 'Pseudo (+35%)' },
];

export type ConnectionBadgeStatus = 'live' | 'demo' | 'demo_fallback';

export interface AppShellProps {
  activeRoute: NavRouteId;
  onNavigate: (route: NavRouteId) => void;
  selectedIncidentId: string;
  isReplaying: boolean;
  onReplay: () => void;
  onOpenSearch: () => void;
  dataMode?: ApiSource;
  connectionStatus?: ConnectionBadgeStatus;
  children: ReactNode;
}

export function AppShell({
  activeRoute,
  onNavigate,
  selectedIncidentId,
  isReplaying,
  onReplay,
  onOpenSearch,
  dataMode = 'demo',
  connectionStatus,
  children,
}: AppShellProps) {
  const { t, i18n } = useTranslation();
  const { theme, toggleTheme } = useTheme();
  const [railExpanded, setRailExpanded] = useState(false);

  const effectiveStatus: ConnectionBadgeStatus =
    connectionStatus ?? (dataMode === 'live' ? 'live' : 'demo');

  const currentNav = ALL_NAV_ITEMS.find((i) => i.id === activeRoute);

  const handleLanguageChange = (nextLocale: SupportedLocale) => {
    void i18n.changeLanguage(nextLocale);
    document.documentElement.lang = nextLocale === 'pseudo' ? 'en' : nextLocale;
  };

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-[var(--bg-canvas)] text-[var(--text-primary)]">
      {/* U1 Collapsible Dual-Group Icon Rail (56px default / 220px expanded) */}
      <nav
        aria-label="Primary navigation"
        className={`flex flex-col shrink-0 border-r border-[var(--border-subtle)] bg-[var(--bg-surface)] transition-all duration-150 ${
          railExpanded ? 'w-[220px]' : 'w-[56px]'
        }`}
      >
        {/* Logo slot (aligned to 48px topbar) */}
        <div className="h-[48px] flex items-center justify-between px-3 border-b border-[var(--border-subtle)] shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <IntermindLogo size={28} />
            {railExpanded && (
              <div className="min-w-0 leading-none">
                <div className="text-xs font-bold tracking-tight truncate">{t('app.brand')}</div>
                <div className="font-mono text-[10px] text-[var(--text-secondary)]">
                  {t('app.version')}
                </div>
              </div>
            )}
          </div>
          {railExpanded && (
            <button
              type="button"
              onClick={() => setRailExpanded(false)}
              className="p-1 rounded text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] cursor-pointer"
              aria-label={t('app.collapseRail')}
            >
              <PanelLeftClose className="w-3.5 h-3.5" />
            </button>
          )}
        </div>

        {/* Navigation Groups */}
        <div className="flex-1 flex flex-col py-2.5 overflow-y-auto overflow-x-hidden">
          {railExpanded && (
            <div className="px-3 pb-1 text-[10px] font-semibold uppercase tracking-wider text-[var(--text-secondary)] truncate">
              {t('app.groupAi')}
            </div>
          )}
          <div className="flex flex-col gap-0.5 px-2">
            {AI_NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = activeRoute === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onNavigate(item.id)}
                  title={t(item.labelKey)}
                  aria-current={active ? 'page' : undefined}
                  className={`flex items-center gap-2.5 h-9 rounded-md px-2.5 text-xs transition-colors cursor-pointer ${
                    railExpanded ? 'justify-start' : 'justify-center'
                  } ${
                    active
                      ? 'bg-[var(--accent-primary-soft)] text-[var(--text-primary)] font-semibold border border-[var(--accent-primary)]/30'
                      : 'text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] border border-transparent'
                  }`}
                >
                  <Icon className="w-4 h-4 shrink-0" />
                  {railExpanded && <span className="truncate">{t(item.labelKey)}</span>}
                </button>
              );
            })}
          </div>

          <div className="my-2.5 mx-3 border-t border-[var(--border-subtle)]" />

          {railExpanded && (
            <div className="px-3 pb-1 text-[10px] font-semibold uppercase tracking-wider text-[var(--text-secondary)] truncate">
              {t('app.groupInfra')}
            </div>
          )}
          <div className="flex flex-col gap-0.5 px-2">
            {INFRA_NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = activeRoute === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onNavigate(item.id)}
                  title={t(item.labelKey)}
                  aria-current={active ? 'page' : undefined}
                  className={`flex items-center gap-2.5 h-9 rounded-md px-2.5 text-xs transition-colors cursor-pointer ${
                    railExpanded ? 'justify-start' : 'justify-center'
                  } ${
                    active
                      ? 'bg-[var(--accent-primary-soft)] text-[var(--text-primary)] font-semibold border border-[var(--accent-primary)]/30'
                      : 'text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] border border-transparent'
                  }`}
                >
                  <Icon className="w-4 h-4 shrink-0" />
                  {railExpanded && <span className="truncate">{t(item.labelKey)}</span>}
                </button>
              );
            })}
          </div>
        </div>

        {/* Expand toggle when collapsed */}
        {!railExpanded && (
          <div className="p-2 border-t border-[var(--border-subtle)] flex justify-center">
            <button
              type="button"
              onClick={() => setRailExpanded(true)}
              title={t('app.expandRail')}
              aria-label={t('app.expandRail')}
              className="w-9 h-8 rounded-md flex items-center justify-center text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] cursor-pointer"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        )}
      </nav>

      {/* Main Column: 48px Minimal Context Topbar + Feature Canvas */}
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        <header className="h-[48px] shrink-0 flex items-center justify-between gap-2 px-3 border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] overflow-x-auto">
          {/* Left breadcrumbs & env badges */}
          <div className="flex items-center gap-2 min-w-0 shrink-0">
            <span className="text-xs font-semibold text-[var(--text-primary)] whitespace-nowrap">
              {currentNav ? t(currentNav.labelKey) : t('app.brand')}
            </span>
            {activeRoute === 'investigate' && (
              <>
                <span className="text-[var(--text-secondary)] text-xs">/</span>
                <span className="font-mono text-xs text-[var(--text-secondary)]">
                  {selectedIncidentId}
                </span>
              </>
            )}
            <Badge tone="neutral" mono data-testid="topbar-version-pill">
              {t('app.version')}
            </Badge>
            <Badge tone="healthy" mono className="hidden sm:inline-flex">
              ● {t('app.envProdReadonly')}
            </Badge>
            <Badge
              tone={effectiveStatus === 'live' ? 'healthy' : 'warning'}
              className="hidden md:inline-flex"
              data-testid="topbar-mode-badge"
              data-status={effectiveStatus}
            >
              {effectiveStatus === 'live'
                ? t('app.liveBadge')
                : effectiveStatus === 'demo_fallback'
                  ? t('app.demoFallbackBadge')
                  : t('app.demoBadge')}
            </Badge>
          </div>

          {/* Right controls */}
          <div className="flex items-center gap-1.5 shrink-0">
            <AuthSessionControl />
            <Button
              variant="secondary"
              size="sm"
              onClick={onReplay}
              disabled={isReplaying}
            >
              <Play className="w-3 h-3" />
              <span className="hidden sm:inline">
                {isReplaying ? t('app.replaying') : t('app.replayBtn')}
              </span>
            </Button>

            <button
              type="button"
              onClick={onOpenSearch}
              className="h-7 px-2 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/70 flex items-center gap-1.5 text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer shrink-0"
              aria-label={t('app.searchPlaceholder')}
            >
              <Search className="w-3.5 h-3.5" />
              <span className="font-mono text-[10px]">{t('app.searchShortcut')}</span>
            </button>

            <button
              type="button"
              onClick={toggleTheme}
              aria-label={t('app.toggleTheme')}
              title={t('app.toggleTheme')}
              className="h-7 px-2 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:bg-[var(--bg-elevated)] flex items-center gap-1 text-xs text-[var(--text-primary)] cursor-pointer shrink-0"
            >
              {theme === 'light' ? (
                <Moon className="w-3.5 h-3.5" />
              ) : (
                <Sun className="w-3.5 h-3.5" />
              )}
              <span className="hidden md:inline text-[11px]">
                {theme === 'light' ? t('app.themeLight') : t('app.themeDark')}
              </span>
            </button>

            <div className="flex items-center gap-1 h-7 px-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] shrink-0">
              <Globe className="w-3.5 h-3.5 text-[var(--text-secondary)]" />
              <select
                aria-label="Language switcher"
                value={i18n.language as SupportedLocale}
                onChange={(e) => handleLanguageChange(e.target.value as SupportedLocale)}
                className="bg-transparent text-[11px] text-[var(--text-primary)] outline-none cursor-pointer"
              >
                {LOCALE_OPTIONS.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </select>
            </div>
          </div>
        </header>

        <main className="flex-1 min-h-0 overflow-hidden">{children}</main>
      </div>
    </div>
  );
}
