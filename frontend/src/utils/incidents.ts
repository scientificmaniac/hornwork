import type { AlertEvidence, Incident } from '@/types/incidents';
import { VERDICT_OPTIONS } from './options';

export const completeness = {
  insufficient: '证据不足',
  partial: '证据不全',
  strong: '证据充分',
};

export const evidenceLabel: Record<AlertEvidence['evidence_state'], string> = {
  available: '告警精确引用原始事件',
  missing: '原始事件不可用，可能已清理',
  no_event_id: '告警缺少原始事件 ID',
  invalid_payload: '告警载荷无效或过大',
};

export const basisLabel: Record<AlertEvidence['basis'], string> = {
  dedup_key: '相同去重键 · 中置信',
  legacy_rule_title_window: '同规则标题，距创建时间不超过 5 分钟 · 低置信',
  manual: '人工确认',
};

export function verdictLabel(value?: string | null) {
  return VERDICT_OPTIONS.find((option) => option.value === value)?.label ?? (value || '未判定');
}

export function incidentCounts(items: Incident[]) {
  const count = (status: string) => items.filter((item) => item.status === status).length;
  return {
    open: count('open'),
    investigating: count('investigating'),
    contained: count('contained'),
    pending: items.reduce((n, item) => n + item.candidate_count, 0),
    insufficient: items.filter((item) => item.uncertainty.level === 'insufficient').length,
  };
}
