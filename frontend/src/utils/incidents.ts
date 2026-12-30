import type { AlertEvidence, HistoryItem, Incident } from '@/types/incidents';
import { statusLabel } from './badge';
import { CASE_STATUS_OPTIONS, VERDICT_OPTIONS } from './options';
import { outcomeLabels } from './records';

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

export function evidenceWarning(reasons: string[]) {
  const messages: Record<string, string> = {
    weak_link: '告警引用的事件 ID 无法证明它与工单的关系，待确认项仍需人工核实。',
    legacy_unlinked: '尚无明确关联。历史工单的处理过程可能不完整。',
    raw_event_unavailable: '部分告警没有可核实的原始事件。',
    alert_unavailable: '部分原始告警无法读取，仅保留确认时的摘要。',
    host_unresolved: '部分证据中的主机缺失或存在冲突。',
    legacy_window_limited: '标题推断仅核对时间窗内最近 200 条告警，候选可能不全。',
  };
  return reasons.map((reason) => messages[reason] || '证据不足。').join(' ');
}

export function transitions(status?: string | null) {
  const allowed: Record<string, string[]> = {
    closed: ['closed', 'open'],
    contained: ['contained', 'investigating', 'closed'],
    open: ['open', 'investigating', 'contained', 'closed'],
    investigating: ['investigating', 'contained', 'closed', 'open'],
  };
  return CASE_STATUS_OPTIONS.filter((option) => allowed[status || 'open']?.includes(option.value));
}

export function historyLabel(row: HistoryItem) {
  const change = row.payload;
  switch (row.kind) {
    case 'alert':
      return '告警 ' + row.ref_id;
    case 'event':
      return '原始事件 ' + row.ref_id;
    case 'note':
      return '备注';
    case 'decision':
      return '人工决策';
    case 'review':
      return '复查 · ' + (outcomeLabels[change.outcome || ''] || '结论未知');
    case 'status_change': {
      const states = change.changes?.status?.map((value) => statusLabel(value)).join(' → ');
      const verdict = change.changes?.verdict?.map(verdictLabel).join(' → ');
      return [states, verdict].filter(Boolean).join(' · ') || '状态更新';
    }
    case 'link_change': {
      const labels: Record<string, string> = {
        confirmed: '确认关联',
        rejected: '拒绝关联',
        revoked: change.previous === 'rejected' ? '撤销拒绝' : '撤销关联',
      };
      return (labels[change.status || ''] || '关联变化') + ' · 告警 ' + change.alert_id;
    }
    default:
      return '';
  }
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
