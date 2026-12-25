import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import i18n from '@/locales';
import { EvalsView } from './EvalsView';

describe('EvalsView Side-by-Side VCR Diff', () => {
  beforeEach(async () => {
    await i18n.changeLanguage('en');
  });

  afterEach(() => {
    vi.restoreAllMocks();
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

  it('renders transparent offline VCR provenance by default', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('offline'));
    render(<EvalsView />);

    const banner = await screen.findByTestId('harness-provenance-banner');
    expect(banner).toBeInTheDocument();
    expect(await screen.findByText('Deterministic VCR')).toBeInTheDocument();
    expect(screen.getByTestId('provenance-tokens')).toHaveTextContent('0 tokens (offline VCR)');
    expect(screen.getByTestId('provenance-blind-cases')).toHaveTextContent('0 blind cases');
    expect(screen.getByTestId('provenance-tnr-mode-badge')).toHaveTextContent(
      'TNR: simulated_local',
    );
    // Allow fallback fetch promises to settle cleanly within act
    await screen.findByTestId('chaos-source-badge');
    await vi.waitFor(() => {
      expect(globalThis.fetch).toHaveBeenCalledTimes(4);
    });
  });

  it('renders live LLM blind eval evaluation_provenance fields from HarnessCard API', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/evals/harness-card')) {
        return new Response(
          JSON.stringify({
            harnessCard: {
              model_id: 'gemini-2.5-pro-live',
              prompt_ver: 'prompt@v1.11.0',
              guard_policy_ver: 'guard-policy@1.1',
              memory_policy_ver: 'memtx-asi06@v1.5',
              pave_causal_score: 0.93,
              citation_accuracy: 0.98,
              security_redteam_passed: true,
              avg_token_savings_pct: 61.5,
              p95_latency_ms: 2150,
              platform_version: '1.11.0',
              evaluation_provenance: {
                deterministic_vcr_only: false,
                llm_tokens_used: 14250,
                independent_blind_cases: 18,
                tnr_execution_mode: 'live_control_plane',
              },
            },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('{}', { status: 404 });
    });

    render(<EvalsView />);

    expect(await screen.findByText('Live LLM Blind Eval')).toBeInTheDocument();
    expect(screen.getByTestId('provenance-tokens')).toHaveTextContent('14,250 tokens');
    expect(screen.getByTestId('provenance-blind-cases')).toHaveTextContent('18 blind cases');
    expect(screen.getByTestId('provenance-tnr-mode-badge')).toHaveTextContent(
      'TNR: live_control_plane',
    );
    expect(screen.getByTestId('harness-platform-version')).toHaveTextContent('v1.11.0');
  });
});
