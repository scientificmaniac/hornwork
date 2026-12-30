import type { RecordPage } from '@/composables/useRecordList';

export type Risk = 'critical' | 'high' | 'medium' | 'low' | 'unknown';
export interface Asset {
  asset_id: string;
  hostname: string | null;
  ip: string;
  criticality: number;
  role: string | null;
  enabled: number;
  is_self: number;
  os_family?: string;
  os_version?: string;
  group_name?: string;
}

export interface Change {
  state: 'comparable' | 'baseline' | 'unknown' | 'partial';
  previous_id?: string;
  previous_highest?: Risk;
  highest?: Risk;
  new?: number;
  fixed?: number;
  persisting?: number;
  regressed?: number;
  unverified?: number;
  coverage_change?: number;
}

interface Source {
  state: string;
}
export interface AssetSources {
  identity: Source & { conflicts: string[] };
  scan: Source & {
    snapshot_id: string | null;
    ts: string | null;
    task_status: string | null;
    domains: Record<string, string> | null;
    task_completion_rate?: number;
  };
  findings: Source & { historical: number };
  configuration: Source & { open: number };
  fim: Source & {
    changes?: number;
    baseline_count?: number;
    last_event?: string;
    limited?: boolean;
  };
  hardening: Source & { limited?: boolean };
  incidents: Source & { items?: { case_id: string; status: string }[] };
  reviews: Source & { next_due?: string; outcome?: string };
}

export interface Posture {
  asset: Asset;
  last_posture_snapshot?: { ts: string; state: string } | null;
  overall: Risk;
  highest_known: Risk;
  open_count: number;
  by_severity: Partial<Record<Risk, number>>;
  coverage: number;
  task_completion_rate: number;
  confidence: string;
  pending_count: number;
  sources: AssetSources;
  delta: Change;
  last_success: string | null;
  uncertainty: { reasons: string[]; source_errors: string[] };
}

export interface PostureList extends RecordPage<Posture> {
  inventory_state: string;
  fresh_days: number;
}

export interface Todo {
  id: string;
  source: string;
  title: string;
  kind?: string;
  status: string;
  severity: Risk;
  cvss?: number;
  confidence?: string;
  advice?: string;
  advice_source?: string;
  check_id?: string;
  ts?: string;
  freshness?: string;
  miss_count?: number;
}

export interface PostureDetail extends Posture {
  ts: string;
  todos: Todo[];
  limit: number;
  offset: number;
  fresh_days: number;
}
export interface Snapshot {
  snapshot_id: string;
  ts: string;
  state: string;
  coverage: number;
  task_completion_rate: number;
  freshness: string;
  highest: Risk;
  open_count: number;
  delta: Change;
}
export interface PostureHistory extends RecordPage<Snapshot> {
  source: string;
  state: string;
}
