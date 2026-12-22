import {
  computeLayeredDagLayout,
  type LayoutEdgeInput,
  type LayoutNodeInput,
  type LayoutOptions,
} from './layoutWorker';

interface WorkerMessage {
  id: number;
  nodes: LayoutNodeInput[];
  edges: LayoutEdgeInput[];
  options?: LayoutOptions;
}

self.onmessage = (event: MessageEvent<WorkerMessage>) => {
  const { id, nodes, edges, options } = event.data;
  const positions = computeLayeredDagLayout(nodes, edges, options);
  self.postMessage({ id, positions });
};
