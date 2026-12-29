import type { CaseRecord } from './detection';
import type { RecordRef, Review } from './records';

export interface Incident extends CaseRecord {
  latest_activity: string | null;
  hosts: string[];
  alert_count: number;
  event_count: number;
  candidate_count: number;
  legacy_window_limited: number;
  uncertainty: {
    level: 'partial' | 'insufficient' | 'strong';
    reasons: string[];
    confirmed_links: number;
    tentative_links: number;
  };
}

export interface AlertEvidence {
  alert_id: string;
  ts: string;
  rule_id: string;
  rule_name: string | null;
  rule_version: string | null;
  engine: string;
  level: number;
  host_id: string | null;
  host_conflict?: boolean;
  event_id: string | null;
  event: {
    event_id: string;
    ts: string;
    event_type: string;
    source_layer: string;
    host_id: string;
  } | null;
  evidence_state: 'available' | 'missing' | 'no_event_id' | 'invalid_payload';
  basis: 'dedup_key' | 'legacy_rule_title_window' | 'manual';
  status: 'tentative' | 'confirmed';
  link_confidence: 'medium' | 'low' | 'high';
  possible_recurrence?: boolean;
  actor?: string;
  role?: string;
  link_id?: string;
  reason?: string;
  confirmed_at?: string;
  alert_available?: boolean;
  event_type?: string;
  event_ts?: string;
  candidate_basis?: 'dedup_key' | 'legacy_rule_title_window';
}

export interface HistoryItem {
  ts: string | null;
  ref_id: string | null;
  kind: string;
  summary: string;
  mode: string | null;
  result: string | null;
  seq: number;
  actor: string | null;
  payload: {
    status?: string;
    previous?: string;
    alert_id?: string;
    outcome?: string;
    changes?: { status?: string[]; verdict?: (string | null)[] };
    refs?: RecordRef[];
  };
}

export interface Rejected {
  link_id: string;
  alert_id: string;
  actor: string;
  ts: string;
  reason: string;
  candidate_basis: 'dedup_key' | 'legacy_rule_title_window';
}

export type IncidentAction = 'confirm' | 'reject' | 'revoke' | 'notes' | 'status' | 'reviews';
export interface IncidentDraft {
  action: Exclude<IncidentAction, 'reviews'>;
  alertId?: string;
  linkId?: string;
}

export interface IncidentDetail {
  incident: Incident;
  timeline: HistoryItem[];
  action_count: number;
  timeline_total: number;
  timeline_offset: number;
  candidates: AlertEvidence[];
  evidence: AlertEvidence[];
  evidence_offset: number;
  rejected: Rejected[];
  rejected_offset: number;
  rejected_total: number;
  reviews: Review[];
  review_offset: number;
  review_total: number;
  limit: number;
  offset: number;
}
