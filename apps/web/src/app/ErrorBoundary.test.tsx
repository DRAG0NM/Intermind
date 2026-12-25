import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ErrorBoundary, MAX_ERROR_MESSAGE_LENGTH, sanitizeErrorMessage } from './ErrorBoundary';

describe('ErrorBoundary', () => {
  let consoleErrorSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
  });

  afterEach(() => {
    consoleErrorSpy.mockRestore();
  });

  it('renders children normally when no error is thrown', () => {
    render(
      <ErrorBoundary>
        <div data-testid="healthy-child">All systems nominal</div>
      </ErrorBoundary>,
    );

    expect(screen.getByTestId('healthy-child')).toHaveTextContent('All systems nominal');
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('renders an accessible fallback alert and withholds details by default', () => {
    function ThrowingChild(): never {
      throw new Error('Internal failure https://user:secret@internal.example/api?token=xyz');
    }

    render(
      <ErrorBoundary scope="app" testId="app-boundary">
        <ThrowingChild />
      </ErrorBoundary>,
    );

    const alert = screen.getByRole('alert');
    expect(alert).toHaveAttribute('aria-live', 'assertive');
    expect(alert).toHaveAttribute('data-testid', 'app-boundary');
    expect(alert).toHaveAttribute('data-scope', 'app');
    expect(alert).toHaveTextContent('Application failed to render');
    expect(alert).not.toHaveTextContent('internal.example');
    expect(alert).not.toHaveTextContent('secret');
    expect(screen.queryByTestId('error-boundary-message')).not.toBeInTheDocument();
  });

  it('collapses newlines, strips stack frames, redacts URLs, and truncates long messages', () => {
    const longPrefix = 'Boom '.repeat(80);
    const raw = `${longPrefix}\n    at secretFn (/srv/internal/handler.ts:12:4)`;
    const sanitized = sanitizeErrorMessage(new Error(raw));

    expect(sanitized.length).toBe(MAX_ERROR_MESSAGE_LENGTH);
    expect(sanitized.endsWith('...')).toBe(true);
    expect(sanitized).not.toContain('\n');
    expect(sanitized).not.toContain('secretFn');

    const withUrl = sanitizeErrorMessage(
      'Request failed\nfor https://alice:pass@db.internal:8443/v1?sig=abc\n    at fetchData (app.ts:9:2)',
    );
    expect(withUrl).toBe('Request failed for [redacted-url]');
  });

  it('displays sanitized, bounded error message when showErrorDetails is enabled', () => {
    const longMsg = `${'X'.repeat(300)}\n    at renderUnsafe (secret.tsx:10:5)`;
    function ThrowingChild(): never {
      throw new Error(longMsg);
    }

    render(
      <ErrorBoundary scope="workspace" showErrorDetails>
        <ThrowingChild />
      </ErrorBoundary>,
    );

    const alert = screen.getByRole('alert');
    expect(alert).toHaveAttribute('aria-live', 'assertive');
    const msgEl = screen.getByTestId('error-boundary-message');
    const text = msgEl.textContent ?? '';
    expect(text.length).toBe(MAX_ERROR_MESSAGE_LENGTH);
    expect(text.endsWith('...')).toBe(true);
    expect(text).not.toContain('renderUnsafe');
    expect(text).not.toContain('\n');
  });

  it('recovers cleanly via handleReset button and invokes onReset', async () => {
    const user = userEvent.setup();
    const onReset = vi.fn();
    let shouldThrow = true;

    function FlakyChild() {
      if (shouldThrow) {
        throw new Error('Transient render error');
      }
      return <div data-testid="recovered">Recovered!</div>;
    }

    render(
      <ErrorBoundary scope="workspace" onReset={onReset}>
        <FlakyChild />
      </ErrorBoundary>,
    );

    expect(screen.getByRole('alert')).toBeInTheDocument();

    shouldThrow = false;
    await user.click(screen.getByRole('button', { name: 'Reset View' }));

    expect(onReset).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(screen.getByTestId('recovered')).toHaveTextContent('Recovered!');
  });

  it('recovers automatically when resetKey changes', () => {
    let shouldThrow = true;
    function RouteChild({ route }: { route: string }) {
      if (shouldThrow) {
        throw new Error(`Crash on ${route}`);
      }
      return <div data-testid="route-ok">Route: {route}</div>;
    }

    const { rerender } = render(
      <ErrorBoundary scope="workspace" resetKey="/broken">
        <RouteChild route="/broken" />
      </ErrorBoundary>,
    );

    expect(screen.getByRole('alert')).toBeInTheDocument();

    shouldThrow = false;
    rerender(
      <ErrorBoundary scope="workspace" resetKey="/healthy">
        <RouteChild route="/healthy" />
      </ErrorBoundary>,
    );

    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(screen.getByTestId('route-ok')).toHaveTextContent('Route: /healthy');
  });
});
