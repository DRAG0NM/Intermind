import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import i18n from '@/locales';
import { MemoryView } from './MemoryView';

describe('MemoryView live bi-temporal slider', () => {
  beforeEach(async () => {
    await i18n.changeLanguage('en');
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('triggers abortable /api/v1/memory/timeline fetches and cancels stale requests on fast scrub', async () => {
    const timelineCalls: Array<{
      url: string;
      signal: AbortSignal | null | undefined;
      resolve: (res: Response) => void;
    }> = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(
      (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.includes('/api/v1/memory/entities/')) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                workspaceId: 'ws_1',
                entityUrn: 'urn:k8s:prod:checkout/deployment/checkout-api',
                asOf: null,
                asOfSystemTime: null,
                facts: [
                  {
                    fact_key: 'db.max_pool_size',
                    value: 200,
                    valid_from: '2026-12-20T00:00:00Z',
                    valid_to: '2026-12-21T01:59:59Z',
                    provenance_hash: 'sha256:rev40',
                  },
                  {
                    fact_key: 'db.max_pool_size',
                    value: 250,
                    valid_from: '2026-12-21T02:00:00Z',
                    valid_to: '2026-12-22T04:38:59Z',
                    provenance_hash: 'sha256:rev41',
                  },
                  {
                    fact_key: 'db.max_pool_size',
                    value: 100,
                    valid_from: '2026-12-22T04:39:00Z',
                    valid_to: null,
                    provenance_hash: 'sha256:rev42',
                  },
                ],
                activeFacts: [],
              }),
              { status: 200, headers: { 'content-type': 'application/json' } },
            ),
          );
        }

        if (url.includes('/api/v1/memory/timeline?')) {
          return new Promise<Response>((resolve) => {
            timelineCalls.push({ url, signal: init?.signal, resolve });
          });
        }

        return Promise.resolve(new Response('{}', { status: 404 }));
      },
    );

    render(<MemoryView dataMode="live" />);

    const slider = await screen.findByTestId('memory-as-of-slider');
    expect(await screen.findByTestId('memory-timeline-source')).toHaveTextContent('Live API');

    // First scrub to index 0 (2026-12-20T00:00:00Z)
    fireEvent.change(slider, { target: { value: '0' } });
    // Second rapid scrub to index 2 (2026-12-22T04:39:00Z) before first finishes
    fireEvent.change(slider, { target: { value: '2' } });

    expect(timelineCalls).toHaveLength(2);
    expect(timelineCalls[0].url).toContain('entity=');
    expect(timelineCalls[0].url).toContain('as_of=2026-12-20T00%3A00%3A00Z');
    expect(timelineCalls[1].url).toContain('as_of=2026-12-22T04%3A39%3A00Z');

    // Stale first request MUST be aborted!
    expect(timelineCalls[0].signal?.aborted).toBe(true);
    expect(timelineCalls[1].signal?.aborted).toBe(false);

    // Resolve stale first request with pool=999 (must be ignored)
    timelineCalls[0].resolve(
      new Response(
        JSON.stringify({
          workspaceId: 'ws_1',
          entityUrn: 'urn:k8s:prod:checkout/deployment/checkout-api',
          asOf: '2026-12-20T00:00:00Z',
          asOfSystemTime: null,
          facts: [],
          activeFacts: [
            {
              fact_key: 'db.max_pool_size',
              value: 999,
              valid_from: '2026-12-20T00:00:00Z',
              valid_to: '2026-12-21T01:59:59Z',
              provenance_hash: 'sha256:stale',
            },
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
    );

    // Resolve latest request with pool=128
    timelineCalls[1].resolve(
      new Response(
        JSON.stringify({
          workspaceId: 'ws_1',
          entityUrn: 'urn:k8s:prod:checkout/deployment/checkout-api',
          asOf: '2026-12-22T04:39:00Z',
          asOfSystemTime: null,
          facts: [
            {
              fact_key: 'db.max_pool_size',
              value: 128,
              valid_from: '2026-12-22T04:39:00Z',
              valid_to: null,
              provenance_hash: 'sha256:fresh128',
            },
          ],
          activeFacts: [
            {
              fact_key: 'db.max_pool_size',
              value: 128,
              valid_from: '2026-12-22T04:39:00Z',
              valid_to: null,
              provenance_hash: 'sha256:fresh128',
            },
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
    );

    await waitFor(() => {
      expect(screen.getAllByText('pool=128').length).toBeGreaterThanOrEqual(1);
    });
    expect(screen.queryByText('pool=999')).not.toBeInTheDocument();
  });

  it('falls back smoothly to demo timeline facts when offline', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('offline'));

    render(<MemoryView dataMode="live" />);

    expect(await screen.findByTestId('memory-timeline-source')).toHaveTextContent('Demo Snapshot');
    expect(screen.getAllByText('pool=250').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('pool=100').length).toBeGreaterThanOrEqual(1);
  });
});
