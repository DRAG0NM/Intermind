import { Component, type ErrorInfo, type ReactNode } from 'react';

export const MAX_ERROR_MESSAGE_LENGTH = 240;

export interface ErrorBoundaryProps {
  children: ReactNode;
  scope?: 'app' | 'workspace';
  resetKey?: string | number;
  onReset?: () => void;
  testId?: string;
  /**
   * When true, renders a sanitized, single-line, length-bounded summary of the
   * caught error message. Defaults to false so production UIs withhold error text.
   */
  showErrorDetails?: boolean;
}

interface ErrorBoundaryState {
  hasError: boolean;
  sanitizedMessage: string;
}

export function sanitizeErrorMessage(
  error: unknown,
  maxLength: number = MAX_ERROR_MESSAGE_LENGTH,
): string {
  const raw = error instanceof Error ? error.message : typeof error === 'string' ? error : '';
  if (!raw) return '';

  const normalized = raw
    // Strip trailing stack frames if included inside the error message itself.
    .replace(/\r?\n\s*at\s+[\s\S]*$/i, '')
    // Collapse newlines and repeated whitespace so multi-line payloads stay single-line.
    .replace(/\s+/g, ' ')
    // Redact URLs that could expose credentials, query tokens, or internal hosts.
    .replace(/https?:\/\/\S+/gi, '[redacted-url]')
    .replace(/file:\/\/\S+/gi, '[redacted-path]')
    .trim();

  if (!normalized) return '';
  const limit = Math.max(1, Math.floor(maxLength));
  if (normalized.length <= limit) {
    return normalized;
  }
  if (limit <= 3) {
    return normalized.slice(0, limit);
  }
  return `${normalized.slice(0, limit - 3)}...`;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { hasError: false, sanitizedMessage: '' };

  static getDerivedStateFromError(error: unknown): ErrorBoundaryState {
    return {
      hasError: true,
      sanitizedMessage: sanitizeErrorMessage(error),
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    if (import.meta.env.DEV) {
      console.error(
        `[Intermind ErrorBoundary:${this.props.scope ?? 'app'}]`,
        error,
        info.componentStack,
      );
    } else {
      console.error(
        `[Intermind ErrorBoundary:${this.props.scope ?? 'app'}] Render failure captured.`,
      );
    }
  }

  componentDidUpdate(prevProps: ErrorBoundaryProps): void {
    if (this.state.hasError && prevProps.resetKey !== this.props.resetKey) {
      this.setState({ hasError: false, sanitizedMessage: '' });
    }
  }

  private readonly handleReset = (): void => {
    this.setState({ hasError: false, sanitizedMessage: '' });
    this.props.onReset?.();
  };

  private readonly handleReload = (): void => {
    if (typeof window !== 'undefined') {
      window.location.reload();
    }
  };

  render(): ReactNode {
    if (!this.state.hasError) {
      return this.props.children;
    }

    const scope = this.props.scope ?? 'app';
    const isAppScope = scope === 'app';
    const displayMessage =
      this.props.showErrorDetails && this.state.sanitizedMessage
        ? this.state.sanitizedMessage
        : null;

    return (
      <div
        role="alert"
        aria-live="assertive"
        data-testid={this.props.testId ?? 'error-boundary-fallback'}
        data-scope={scope}
        className={`flex items-center justify-center p-6 bg-[var(--bg-canvas)] text-[var(--text-primary)] ${
          isAppScope ? 'min-h-screen w-screen' : 'h-full w-full'
        }`}
      >
        <div className="w-full max-w-md rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-6 shadow-sm flex flex-col gap-4">
          <div className="flex items-start gap-3">
            <div
              aria-hidden="true"
              className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[var(--status-critical)]/30 bg-[var(--status-critical-soft)] text-[var(--status-critical)] font-mono text-sm font-bold"
            >
              !
            </div>
            <div className="min-w-0 flex-1">
              <h2 className="m-0 text-base font-semibold tracking-tight text-[var(--text-primary)]">
                {isAppScope ? 'Application failed to render' : 'Workspace view failed to render'}
              </h2>
              {displayMessage ? (
                <p
                  data-testid="error-boundary-message"
                  className="mt-1.5 mb-0 text-xs leading-relaxed text-[var(--text-secondary)] break-words"
                >
                  {displayMessage}
                </p>
              ) : (
                <p className="mt-1.5 mb-0 text-xs leading-relaxed text-[var(--text-secondary)]">
                  An unexpected rendering error interrupted this interface. Diagnostic details are
                  withheld from the user interface for safety.
                </p>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-end gap-2 pt-2 border-t border-[var(--border-subtle)]">
            <button
              type="button"
              onClick={this.handleReset}
              className="h-8 px-3 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-primary)] text-xs font-medium hover:opacity-90 cursor-pointer"
            >
              Reset View
            </button>
            <button
              type="button"
              onClick={this.handleReload}
              className="h-8 px-3 rounded-md bg-[var(--accent-primary)] text-[var(--accent-primary-fg)] text-xs font-semibold hover:opacity-90 cursor-pointer"
            >
              Reload
            </button>
          </div>
        </div>
      </div>
    );
  }
}

export default ErrorBoundary;
