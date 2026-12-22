export interface LayoutNodeInput {
  id: string;
}

export interface LayoutEdgeInput {
  source: string;
  target: string;
}

export interface LayoutOptions {
  layerGapX?: number;
  nodeGapY?: number;
  originX?: number;
  originY?: number;
}

export type LayoutPositions = Record<string, { x: number; y: number }>;

export interface LayoutWorkerResult {
  positions: LayoutPositions;
  usedWorker: boolean;
}

/**
 * Pure O(V + E) layered DAG layout algorithm (safe in both Web Worker and main thread).
 * Uses a Set for O(1) BFS queue membership tracking and clamps layer depth on cycles.
 */
export function computeLayeredDagLayout(
  nodes: LayoutNodeInput[],
  edges: LayoutEdgeInput[],
  options: LayoutOptions = {},
): LayoutPositions {
  const layerGapX = options.layerGapX ?? 230;
  const nodeGapY = options.nodeGapY ?? 96;
  const originX = options.originX ?? 40;
  const originY = options.originY ?? 36;

  if (nodes.length === 0) return {};

  const nodeIds = new Set(nodes.map((n) => n.id));
  const adjacency = new Map<string, string[]>();
  const inDegree = new Map<string, number>();

  for (const n of nodes) {
    adjacency.set(n.id, []);
    inDegree.set(n.id, 0);
  }

  for (const edge of edges) {
    if (!nodeIds.has(edge.source) || !nodeIds.has(edge.target)) continue;
    if (edge.source === edge.target) continue;
    adjacency.get(edge.source)!.push(edge.target);
    inDegree.set(edge.target, (inDegree.get(edge.target) ?? 0) + 1);
  }

  const layerById = new Map<string, number>();
  const queue: string[] = [];
  const queued = new Set<string>();

  for (const n of nodes) {
    if ((inDegree.get(n.id) ?? 0) === 0) {
      queue.push(n.id);
      queued.add(n.id);
      layerById.set(n.id, 0);
    }
  }

  // Fallback for pure cycles: seed first node at layer 0.
  if (queue.length === 0) {
    queue.push(nodes[0].id);
    queued.add(nodes[0].id);
    layerById.set(nodes[0].id, 0);
  }

  const maxDepth = Math.max(1, nodes.length - 1);
  let head = 0;
  while (head < queue.length) {
    const current = queue[head++];
    const currentLayer = layerById.get(current) ?? 0;
    const neighbors = adjacency.get(current) ?? [];

    for (const next of neighbors) {
      const candidateLayer = Math.min(maxDepth, currentLayer + 1);
      const prevLayer = layerById.get(next);
      if (prevLayer === undefined || candidateLayer > prevLayer) {
        layerById.set(next, candidateLayer);
      }
      const nextDeg = (inDegree.get(next) ?? 1) - 1;
      inDegree.set(next, nextDeg);
      if (nextDeg <= 0 && !queued.has(next)) {
        queue.push(next);
        queued.add(next);
      }
    }
  }

  // Assign any remaining unvisited nodes (e.g., isolated cycles).
  for (const n of nodes) {
    if (!layerById.has(n.id)) {
      layerById.set(n.id, 0);
    }
  }

  const buckets = new Map<number, string[]>();
  let maxBucketSize = 1;
  for (const n of nodes) {
    const layer = layerById.get(n.id) ?? 0;
    const list = buckets.get(layer) ?? [];
    list.push(n.id);
    buckets.set(layer, list);
    if (list.length > maxBucketSize) {
      maxBucketSize = list.length;
    }
  }

  const totalHeight = (maxBucketSize - 1) * nodeGapY;
  const positions: LayoutPositions = {};

  const sortedLayers = [...buckets.keys()].sort((a, b) => a - b);
  for (const layer of sortedLayers) {
    const ids = buckets.get(layer)!;
    const colHeight = (ids.length - 1) * nodeGapY;
    const offsetY = originY + (totalHeight - colHeight) / 2;

    ids.forEach((id, rowIdx) => {
      positions[id] = {
        x: Math.round(originX + layer * layerGapX),
        y: Math.round(offsetY + rowIdx * nodeGapY),
      };
    });
  }

  return positions;
}

interface WorkerRequest {
  id: number;
  nodes: LayoutNodeInput[];
  edges: LayoutEdgeInput[];
  options?: LayoutOptions;
}

interface WorkerResponse {
  id: number;
  positions: LayoutPositions;
}

let reqSeq = 0;
let activeWorker: Worker | null = null;

export function terminateActiveLayoutWorker(): void {
  if (activeWorker) {
    activeWorker.terminate();
    activeWorker = null;
  }
}

/**
 * Computes layered DAG node positions off the main thread via Web Worker when available,
 * terminating any prior superseded worker on cleanup and gracefully falling back in jsdom.
 */
export async function computeLayoutAsync(
  nodes: LayoutNodeInput[],
  edges: LayoutEdgeInput[],
  options: LayoutOptions = {},
): Promise<LayoutWorkerResult> {
  if (nodes.length === 0) {
    return { positions: {}, usedWorker: false };
  }

  if (typeof Worker === 'undefined') {
    return {
      positions: computeLayeredDagLayout(nodes, edges, options),
      usedWorker: false,
    };
  }

  terminateActiveLayoutWorker();

  return new Promise<LayoutWorkerResult>((resolve) => {
    let worker: Worker | null = null;
    try {
      worker = new Worker(new URL('./layoutDag.worker.ts', import.meta.url), {
        type: 'module',
      });
      activeWorker = worker;
    } catch {
      resolve({
        positions: computeLayeredDagLayout(nodes, edges, options),
        usedWorker: false,
      });
      return;
    }

    const requestId = ++reqSeq;
    const cleanup = () => {
      if (worker) {
        worker.terminate();
        if (activeWorker === worker) {
          activeWorker = null;
        }
        worker = null;
      }
    };

    const timer = setTimeout(() => {
      cleanup();
      resolve({
        positions: computeLayeredDagLayout(nodes, edges, options),
        usedWorker: false,
      });
    }, 1000);

    worker.onmessage = (event: MessageEvent<WorkerResponse>) => {
      if (event.data?.id !== requestId) return;
      clearTimeout(timer);
      const positions = event.data.positions;
      cleanup();
      resolve({ positions, usedWorker: true });
    };

    worker.onerror = () => {
      clearTimeout(timer);
      cleanup();
      resolve({
        positions: computeLayeredDagLayout(nodes, edges, options),
        usedWorker: false,
      });
    };

    const msg: WorkerRequest = { id: requestId, nodes, edges, options };
    worker.postMessage(msg);
  });
}
