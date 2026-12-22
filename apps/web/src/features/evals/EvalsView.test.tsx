import { beforeEach, describe, expect, it } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import i18n from '@/locales';
import { EvalsView } from './EvalsView';

describe('EvalsView Side-by-Side VCR Diff', () => {
  beforeEach(async () => {
    await i18n.changeLanguage('en');
  });

  it('opens the VCR Side-by-Side Diff panel comparing Baseline vs Intermind v1', async () => {
    const user = userEvent.setup();
    render(<EvalsView />);

    expect(screen.queryByTestId('vcr-diff-panel')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'VCR Side-by-Side Diff' }));
    const panel = screen.getByTestId('vcr-diff-panel');
    expect(panel).toBeInTheDocument();
    expect(panel).toHaveTextContent('Baseline (JSON Tool-Call)');
    expect(panel).toHaveTextContent('Intermind v1 (Monty Code Mode + Bi-Temporal)');
    expect(panel).toHaveTextContent('-64%');
    expect(panel).toHaveTextContent('100%');
    expect(panel).toHaveTextContent('3/3');

    await user.click(within(panel).getByRole('button', { name: 'Close Diff' }));
    expect(screen.queryByTestId('vcr-diff-panel')).not.toBeInTheDocument();
  });

  it('switches the compared case when clicking a regression table row', async () => {
    const user = userEvent.setup();
    render(<EvalsView />);

    await user.click(screen.getByText('SEC-04'));
    const panel = screen.getByTestId('vcr-diff-panel');
    expect(panel).toHaveTextContent('SEC-04');
    expect(panel).toHaveTextContent('-65%');
    expect(panel).toHaveTextContent('owasp_asi06_gate');
  });
});
