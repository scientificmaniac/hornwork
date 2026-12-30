export interface RecordChange {
  ok: boolean;
  changed: boolean;
  ts: string;
}

export interface RecordRef {
  ref_type: string;
  ref_id: string;
}

export interface Review {
  review_id: string;
  actor: string;
  ts: string;
  summary: string;
  outcome: string;
  next_due: string | null;
  evidence_refs: RecordRef[];
}

export type SaveReview = (body: Record<string, unknown>) => Promise<RecordChange>;
