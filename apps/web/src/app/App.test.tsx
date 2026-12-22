import { beforeEach, describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import i18n from '@/locales';
import { App } from './App';

describe('Intermind v1.1 App Shell', () => {
  beforeEach(async () => {
    await i18n.changeLanguage('en');
    document.documentElement.setAttribute('data-theme', 'light');
  });

  it('renders Investigate shell in Light theme by default and toggles to Dark theme', async () => {
    const user = userEvent.setup();
    render(<App />);

    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    expect(screen.getByTestId('topbar-version-pill')).toHaveTextContent('v1.0');
    expect(screen.getByTestId('topbar-mode-badge')).toHaveTextContent('Demo Mode · Offline VCR');
    expect(screen.getAllByText('INC-2041').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('Entity Causal & Blast-Radius Canvas')).toBeInTheDocument();

    const themeBtn = screen.getByRole('button', { name: 'Toggle color theme' });
    await user.click(themeBtn);
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');

    await user.click(themeBtn);
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
  });

  it('lazy-loads Memory & SOP view and shows Bi-Temporal slider + MemTX queue', async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole('button', { name: 'Memory & SOP' }));
    expect(await screen.findByText('Memory & SOP Governance')).toBeInTheDocument();
    expect(screen.getAllByText('pool=250').length).toBeGreaterThan(0);
    expect(screen.getAllByText('pool=100').length).toBeGreaterThan(0);
    expect(screen.getByText('SUPERSEDED')).toBeInTheDocument();
    expect(screen.getByText('ACTIVE TRUTH')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'MemTX Quarantine Queue' }));
    expect(screen.getByText('BLOCKED')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Temporal Rollback/i })).toBeInTheDocument();
  });

  it('lazy-loads Evals view and displays HarnessCard fingerprint', async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole('button', { name: 'Evals' }));
    expect(await screen.findByText('Current HarnessCard Fingerprint')).toBeInTheDocument();
    expect(screen.getByText('RCA-01')).toBeInTheDocument();
  });

  it('surfaces explicit Simulated Demo status for TNR actions when in demo mode', async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole('button', { name: 'Simulate Dry-Run' }));
    const feedback = await screen.findByTestId('tnr-decision-feedback');
    expect(feedback).toHaveTextContent('TNR invariants verified');
    expect(feedback).toHaveTextContent('Rollback-Ready');
    expect(feedback).toHaveTextContent('Simulated Demo');

    await user.click(screen.getByRole('button', { name: 'Approve & Execute' }));
    expect(
      await screen.findByText(/Simulated Demo · No live backend approval/i),
    ).toBeInTheDocument();
  });

  it('supports switching to pseudo-localization (+35% expansion) mode', async () => {
    const user = userEvent.setup();
    render(<App />);

    const langSelect = screen.getByLabelText('Language switcher');
    await user.selectOptions(langSelect, 'pseudo');
    expect(i18n.language).toBe('pseudo');
    expect(screen.getByText(/Pŕöď/)).toBeInTheDocument();
  });

  it('supports switching to Japanese (ja) and French (fr) locales', async () => {
    const user = userEvent.setup();
    render(<App />);

    const langSelect = screen.getByLabelText('Language switcher');
    await user.selectOptions(langSelect, 'ja');
    expect(i18n.language).toBe('ja');
    expect(screen.getByText('エンティティ因果・影響範囲キャンバス')).toBeInTheDocument();
    expect(screen.getByText('承認して実行')).toBeInTheDocument();

    await user.selectOptions(langSelect, 'fr');
    expect(i18n.language).toBe('fr');
    expect(screen.getByText("Graphe causal et rayon d'impact")).toBeInTheDocument();
    expect(screen.getByText('Approuver & exécuter')).toBeInTheDocument();
  });
});
