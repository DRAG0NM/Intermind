import type { BaseEvent } from '@ag-ui/core';
import { EventType } from '@ag-ui/core';

export { EventType };
export type { BaseEvent };

export type HypothesisStatus = 'proposed' | 'testing' | 'supported' | 'falsified';

export interface Hypothesis {
  id: string;
  title: string;
  status: HypothesisStatus;
  confidence: number;
  evidenceIds?: string[];
  sopRefs?: string[];
}

export interface CausalEdge {
  fromUrn: string;
  toUrn: string;
  relation: string;
  evidenceId: string;
  verified?: boolean;
  tainted?: boolean;
}

export interface Verdict {
  summary: string;
  rootCauseUrn: string;
  confidence: number;
  degradedMode: boolean;
  paveScore?: number | null;
}

export interface InvestigationState {
  hypotheses: Hypothesis[];
  causalChain: CausalEdge[];
  verdict?: Verdict | null;
}

export interface JsonPatchOp {
  op: 'add' | 'remove' | 'replace' | 'move' | 'copy' | 'test';
  path: string;
  value?: unknown;
  from?: string;
}

export interface TnrInterruptPayload {
  txn_id: string;
  action: string;
  target: string;
  idempotency_key?: string;
  snapshot_id?: string;
  observation_window_sec?: number;
}

export interface ToolTraceStep {
  id: string;
  name: string;
  status: 'running' | 'completed' | 'error';
  durationMs?: number;
  detail?: string;
}

export interface AgUiEnvelope {
  seq: number;
  event:
    | { type: EventType.RUN_STARTED; threadId: string; runId: string }
    | { type: EventType.RUN_FINISHED; threadId: string; runId: string }
    | { type: EventType.STATE_SNAPSHOT; snapshot: InvestigationState }
    | { type: EventType.STATE_DELTA; delta: JsonPatchOp[] }
    | { type: EventType.TOOL_CALL_START; toolCallId: string; toolCallName: string }
    | { type: EventType.TOOL_CALL_ARGS; toolCallId: string; delta: string }
    | { type: EventType.TOOL_CALL_END; toolCallId: string }
    | { type: EventType.CUSTOM; name: 'intermind.tnr_interrupt'; value: TnrInterruptPayload }
    | (BaseEvent & Record<string, unknown>);
}
