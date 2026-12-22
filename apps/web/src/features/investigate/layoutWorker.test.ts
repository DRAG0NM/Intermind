import { describe, expect, it } from 'vitest';
import { computeLayeredDagLayout, computeLayoutAsync } from './layoutWorker';

describe('investigate/layoutWorker', () => {
  it('computes deterministic left-to-right layered DAG positions', () => {
    const nodes = [
      { id: 'gateway' },
      { id: 'checkout' },
      { id: 'orders-db' },
      { id: 'redis' },
    ];
    const edges = [
      { source: 'gateway', target: 'checkout' },
      { source: 'checkout', target: 'orders-db' },
      { source: 'checkout', target: 'redis' },
    ];

    const positions = computeLayeredDagLayout(nodes, edges, {
      layerGapX: 200,
      nodeGapY: 100,
      originX: 40,
      originY: 20,
    });

    expect(positions['gateway'].x).toBe(40);
    expect(positions['checkout'].x).toBe(240);
    expect(positions['orders-db'].x).toBe(440);
    expect(positions['redis'].x).toBe(440);
    expect(positions['orders-db'].y).toBeLessThan(positions['redis'].y);
  });

  it('gracefully handles cycles without infinite loops', () => {
    const nodes = [{ id: 'a' }, { id: 'b' }, { id: 'c' }];
    const edges = [
      { source: 'a', target: 'b' },
      { source: 'b', target: 'c' },
      { source: 'c', target: 'a' },
    ];

    const positions = computeLayeredDagLayout(nodes, edges);
    expect(Object.keys(positions).sort()).toEqual(['a', 'b', 'c']);
    for (const pos of Object.values(positions)) {
      expect(Number.isFinite(pos.x)).toBe(true);
      expect(Number.isFinite(pos.y)).toBe(true);
    }
  });

  it('falls back synchronously in jsdom when Web Worker is unavailable', async () => {
    const nodes = Array.from({ length: 120 }, (_, i) => ({ id: `node-${i}` }));
    const edges = Array.from({ length: 119 }, (_, i) => ({
      source: `node-${i}`,
      target: `node-${i + 1}`,
    }));

    const result = await computeLayoutAsync(nodes, edges);
    expect(result.usedWorker).toBe(false);
    expect(Object.keys(result.positions)).toHaveLength(120);
    expect(result.positions['node-0'].x).toBeLessThan(result.positions['node-1'].x);
  });
});
