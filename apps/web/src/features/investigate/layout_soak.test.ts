import { describe, expect, it } from 'vitest';
import {
  computeLayeredDagLayout,
  computeLayoutAsync,
  type LayoutEdgeInput,
  type LayoutNodeInput,
  type LayoutPositions,
} from './layoutWorker';

function assertAllPositionsFinite(positions: LayoutPositions, expectedIds: string[]): void {
  const keys = Object.keys(positions).sort();
  expect(keys).toEqual([...expectedIds].sort());

  for (const id of expectedIds) {
    const pos = positions[id];
    expect(pos, `Missing position for node ${id}`).toBeDefined();
    expect(typeof pos.x).toBe('number');
    expect(typeof pos.y).toBe('number');
    expect(Number.isFinite(pos.x), `Non-finite x for ${id}: ${pos.x}`).toBe(true);
    expect(Number.isFinite(pos.y), `Non-finite y for ${id}: ${pos.y}`).toBe(true);
    expect(Number.isNaN(pos.x), `NaN x for ${id}`).toBe(false);
    expect(Number.isNaN(pos.y), `NaN y for ${id}`).toBe(false);
  }
}

function buildMultiClusterTopology(): { nodes: LayoutNodeInput[]; edges: LayoutEdgeInput[] } {
  const clusterCount = 5;
  const nodesPerCluster = 10;
  const nodes: LayoutNodeInput[] = [];
  const edges: LayoutEdgeInput[] = [];

  for (let c = 0; c < clusterCount; c++) {
    for (let i = 0; i < nodesPerCluster; i++) {
      nodes.push({ id: `cluster-${c}-node-${i}` });
    }
    // 20 intra-cluster DAG edges per cluster (100 total)
    for (let i = 0; i < nodesPerCluster - 1; i++) {
      edges.push({
        source: `cluster-${c}-node-${i}`,
        target: `cluster-${c}-node-${i + 1}`,
      });
    }
    for (let i = 0; i < nodesPerCluster - 2; i++) {
      edges.push({
        source: `cluster-${c}-node-${i}`,
        target: `cluster-${c}-node-${i + 2}`,
      });
    }
    edges.push({ source: `cluster-${c}-node-0`, target: `cluster-${c}-node-4` });
    edges.push({ source: `cluster-${c}-node-1`, target: `cluster-${c}-node-6` });
    edges.push({ source: `cluster-${c}-node-3`, target: `cluster-${c}-node-9` });
  }

  // 20 cross-cluster bridge edges (120 total)
  for (let c = 0; c < clusterCount; c++) {
    const next = (c + 1) % clusterCount;
    for (let k = 0; k < 4; k++) {
      edges.push({
        source: `cluster-${c}-node-${k * 2}`,
        target: `cluster-${next}-node-${k * 2 + 1}`,
      });
    }
  }

  return { nodes, edges };
}

describe('investigate/layoutWorker soak & resilience', () => {
  it('computes finite, deterministic layout for a 50-node / 120-edge multi-cluster topology', () => {
    const { nodes, edges } = buildMultiClusterTopology();
    expect(nodes).toHaveLength(50);
    expect(edges).toHaveLength(120);

    const ids = nodes.map((n) => n.id);
    const options = { layerGapX: 220, nodeGapY: 88, originX: 32, originY: 24 };

    const first = computeLayeredDagLayout(nodes, edges, options);
    assertAllPositionsFinite(first, ids);

    // Ensure layout spreads across multiple columns rather than collapsing to one point
    const uniqueX = new Set(Object.values(first).map((p) => p.x));
    expect(uniqueX.size).toBeGreaterThan(1);

    // Verify strict determinism across repeated soak iterations
    for (let run = 0; run < 5; run++) {
      const next = computeLayeredDagLayout(nodes, edges, options);
      expect(next).toEqual(first);
    }
  });

  it('matches synchronous layout in computeLayoutAsync fallback for 50-node / 120-edge topology', async () => {
    const { nodes, edges } = buildMultiClusterTopology();
    const expected = computeLayeredDagLayout(nodes, edges);

    const result = await computeLayoutAsync(nodes, edges);
    expect(result.usedWorker).toBe(false);
    assertAllPositionsFinite(
      result.positions,
      nodes.map((n) => n.id),
    );
    expect(result.positions).toEqual(expected);
  });

  it('handles pure cyclic and multi-cycle graphs without exceptions or NaN positions', () => {
    const ringNodes: LayoutNodeInput[] = Array.from({ length: 12 }, (_, i) => ({
      id: `ring-${i}`,
    }));
    const ringEdges: LayoutEdgeInput[] = ringNodes.map((n, i) => ({
      source: n.id,
      target: ringNodes[(i + 1) % ringNodes.length].id,
    }));

    // Add a second disjoint 4-node cycle with back-chords
    const extraNodes: LayoutNodeInput[] = Array.from({ length: 4 }, (_, i) => ({
      id: `cycle2-${i}`,
    }));
    const extraEdges: LayoutEdgeInput[] = [
      { source: 'cycle2-0', target: 'cycle2-1' },
      { source: 'cycle2-1', target: 'cycle2-2' },
      { source: 'cycle2-2', target: 'cycle2-3' },
      { source: 'cycle2-3', target: 'cycle2-0' },
      { source: 'cycle2-2', target: 'cycle2-0' },
    ];

    const nodes = [...ringNodes, ...extraNodes];
    const edges = [...ringEdges, ...extraEdges];
    const options = { layerGapX: 200, nodeGapY: 90, originX: 20, originY: 16 };

    const first = computeLayeredDagLayout(nodes, edges, options);
    assertAllPositionsFinite(
      first,
      nodes.map((n) => n.id),
    );

    const maxX = options.originX + (nodes.length - 1) * options.layerGapX;
    for (const pos of Object.values(first)) {
      expect(pos.x).toBeGreaterThanOrEqual(options.originX);
      expect(pos.x).toBeLessThanOrEqual(maxX);
    }

    expect(computeLayeredDagLayout(nodes, edges, options)).toEqual(first);
  });

  it('ignores self-loop edges safely without skewing DAG layers', () => {
    const nodes: LayoutNodeInput[] = [
      { id: 'svc-a' },
      { id: 'svc-b' },
      { id: 'svc-c' },
      { id: 'svc-d' },
    ];
    const baseEdges: LayoutEdgeInput[] = [
      { source: 'svc-a', target: 'svc-b' },
      { source: 'svc-b', target: 'svc-c' },
      { source: 'svc-c', target: 'svc-d' },
    ];
    const selfLoopEdges: LayoutEdgeInput[] = nodes.map((n) => ({
      source: n.id,
      target: n.id,
    }));

    const baseline = computeLayeredDagLayout(nodes, baseEdges);
    const withLoops = computeLayeredDagLayout(nodes, [...baseEdges, ...selfLoopEdges]);

    assertAllPositionsFinite(
      withLoops,
      nodes.map((n) => n.id),
    );
    expect(withLoops).toEqual(baseline);
  });

  it('lays out disconnected components cleanly with unique node coordinates', () => {
    const nodes: LayoutNodeInput[] = [
      { id: 'solo-1' },
      { id: 'solo-2' },
      { id: 'pair-a' },
      { id: 'pair-b' },
      { id: 'chain-1' },
      { id: 'chain-2' },
      { id: 'chain-3' },
      { id: 'loop-1' },
      { id: 'loop-2' },
      { id: 'loop-3' },
    ];
    const edges: LayoutEdgeInput[] = [
      { source: 'pair-a', target: 'pair-b' },
      { source: 'chain-1', target: 'chain-2' },
      { source: 'chain-2', target: 'chain-3' },
      { source: 'loop-1', target: 'loop-2' },
      { source: 'loop-2', target: 'loop-3' },
      { source: 'loop-3', target: 'loop-1' },
    ];

    const positions = computeLayeredDagLayout(nodes, edges);
    assertAllPositionsFinite(
      positions,
      nodes.map((n) => n.id),
    );

    // Every node should occupy a distinct (x, y) coordinate slot
    const coords = new Set(Object.values(positions).map((p) => `${p.x}:${p.y}`));
    expect(coords.size).toBe(nodes.length);
  });

  it('handles empty graphs and dangling edges without throwing', async () => {
    expect(computeLayeredDagLayout([], [])).toEqual({});
    expect(
      computeLayeredDagLayout([], [{ source: 'ghost-a', target: 'ghost-b' }]),
    ).toEqual({});

    const asyncEmpty = await computeLayoutAsync([], []);
    expect(asyncEmpty).toEqual({ positions: {}, usedWorker: false });
  });

  it('tolerates duplicate edges and unknown edge sources or targets', () => {
    const nodes: LayoutNodeInput[] = [
      { id: 'api' },
      { id: 'worker' },
      { id: 'db' },
      { id: 'cache' },
    ];
    const cleanEdges: LayoutEdgeInput[] = [
      { source: 'api', target: 'worker' },
      { source: 'worker', target: 'db' },
      { source: 'worker', target: 'cache' },
    ];
    const noisyEdges: LayoutEdgeInput[] = [
      ...cleanEdges,
      ...cleanEdges,
      { source: 'api', target: 'worker' },
      { source: 'unknown-src', target: 'api' },
      { source: 'api', target: 'unknown-dst' },
      { source: 'missing-1', target: 'missing-2' },
      { source: 'worker', target: '' },
    ];

    const cleanLayout = computeLayeredDagLayout(nodes, cleanEdges);
    const noisyLayout = computeLayeredDagLayout(nodes, noisyEdges);

    assertAllPositionsFinite(
      noisyLayout,
      nodes.map((n) => n.id),
    );
    expect(noisyLayout).toEqual(cleanLayout);
  });
});
