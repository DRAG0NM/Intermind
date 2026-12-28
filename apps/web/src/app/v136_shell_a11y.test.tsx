import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { LOCALE_STORAGE_KEY, switchLocale } from '@/locales';
import { clearAuthSession, getAuthHeaders, isAuthenticated } from '@/shared';
import { App } from './App';

function makeUnhandledRejectionTracker() {
  const rejections: unknown[] = [];
  const listener = (reason: unknown) => {
    rejections.push(reason);
  };
  process.on('unhandledRejection', listener);
  return {
    rejections,
    dispose: () => process.off('unhandledRejection', listener),
  };
}

describe('Intermind v1.36.0 App shell landmarks, theme toggle & navigation round-trip', () => {
  let consoleErrorSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(async () => {
    clearAuthSession();
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
    await switchLocale('en', { persist: false });
    document.documentElement.setAttribute('data-theme', 'light');
    vi.stubGlobal(
      'fetch',
      vi.fn().mockRejectedValue(new TypeError('offline in unit test')) as unknown as typeof fetch,
    );
    consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
  });

  afterEach(() => {
    cleanup();
    clearAuthSession();
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
    document.documentElement.setAttribute('data-theme', 'light');
    vi.unstubAllGlobals();
    consoleErrorSpy.mockRestore();
  });

  it('exposes banner, navigation, and main landmarks with accessible names on interactive buttons', () => {
    render(<App />);

    expect(screen.getByRole('banner')).toBeInTheDocument();
    const nav = screen.getByRole('navigation', { name: 'Primary navigation' });
    expect(nav).toBeInTheDocument();
    expect(screen.getByRole('main')).toBeInTheDocument();

    const buttons = screen.getAllByRole('button');
    expect(buttons.length).toBeGreaterThan(0);
    for (const btn of buttons) {
      const hasName =
        Boolean(btn.getAttribute('aria-label')) ||
        Boolean(btn.getAttribute('title')) ||
        Boolean(btn.textContent?.trim());
      expect(hasName).toBe(true);
    }

    expect(screen.getByRole('button', { name: 'Toggle color theme' })).toBeInTheDocument();
    expect(consoleErrorSpy).not.toHaveBeenCalled();
  });

  it('preserves active view state and aria-current across repeated Light <-> Carbon Dark theme toggles', async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole('button', { name: 'Memory & SOP' }));
    expect(await screen.findByText('Memory & SOP Governance')).toBeInTheDocument();

    const themeBtn = screen.getByRole('button', { name: 'Toggle color theme' });
    for (let i = 0; i < 6; i += 1) {
      const expected = i % 2 === 0 ? 'dark' : 'light';
      await user.click(themeBtn);
      expect(document.documentElement.getAttribute('data-theme')).toBe(expected);
      expect(screen.getByRole('button', { name: 'Memory & SOP' })).toHaveAttribute(
        'aria-current',
        'page',
      );
      expect(screen.getByText('Memory & SOP Governance')).toBeInTheDocument();
    }

    expect(consoleErrorSpy).not.toHaveBeenCalled();
  });

  it('completes full navigation round-trip preserving auth session state and unmounts cleanly during async work', async () => {
    const tracker = makeUnhandledRejectionTracker();
    const user = userEvent.setup();

    try {
      const { unmount } = render(<App />);

      // Set Bearer session token in header Auth control
      await user.click(screen.getByTestId('auth-session-trigger'));
      await user.type(screen.getByTestId('auth-token-input'), 'v136-roundtrip-token');
      await user.selectOptions(screen.getByTestId('auth-role-select'), 'operator');
      await user.click(screen.getByTestId('auth-save-btn'));
      expect(isAuthenticated()).toBe(true);

      // Investigate -> Hypothesis Board
      expect(screen.getByText('Entity Causal & Blast-Radius Canvas')).toBeInTheDocument();
      await user.click(screen.getByRole('button', { name: 'Hypothesis Board' }));
      expect(screen.getAllByText(/Supported Root Cause|Falsified/i).length).toBeGreaterThanOrEqual(1);

      // -> Memory & SOP
      await user.click(screen.getByRole('button', { name: 'Memory & SOP' }));
      expect(await screen.findByText('Memory & SOP Governance')).toBeInTheDocument();

      // -> Evals
      await user.click(screen.getByRole('button', { name: 'Evals' }));
      expect(await screen.findByText('Current HarnessCard Fingerprint')).toBeInTheDocument();

      // -> Assets & Gateways
      await user.click(screen.getByRole('button', { name: 'Assets & Gateways' }));
      expect(await screen.findByText('Discovered eBPF TCP Edges')).toBeInTheDocument();

      // -> Consoles
      await user.click(screen.getByRole('button', { name: 'Consoles' }));
      expect(await screen.findByTestId('console-ast-input')).toBeInTheDocument();

      // -> Back to Investigate
      await user.click(screen.getByRole('button', { name: 'Investigate' }));
      expect(await screen.findByText('Entity Causal & Blast-Radius Canvas')).toBeInTheDocument();

      // Auth session remained intact across all route transitions
      expect(isAuthenticated()).toBe(true);
      expect(getAuthHeaders()).toEqual({ Authorization: 'Bearer v136-roundtrip-token' });

      // Unmount during active async fetches
      unmount();
      await Promise.resolve();
      expect(tracker.rejections).toHaveLength(0);
      expect(consoleErrorSpy).not.toHaveBeenCalled();
    } finally {
      tracker.dispose();
    }
  });
});
