import type { Change, Posture, Risk } from '@/types/posture';

export const riskLabels: Record<Risk, string> = {
  critical: '严重',
  high: '高',
  medium: '中',
  low: '低',
  unknown: '未知',
};

export const coverageLabels: Record<string, string> = {
  covered: '已覆盖',
  partial: '部分覆盖',
  failed: '失败',
  stale: '已过期',
  not_covered: '未覆盖',
  disabled: '已停用',
  unknown: '未知',
  source_error: '来源异常',
};
const labels: Record<string, string> = {
  ...coverageLabels,
  identity_unresolved: '身份未解析',
  resolved: '身份明确',
  unbound: '未绑定',
  available: '有记录',
  recorded: '有记录',
  missing: '缺失',
  skipped: '未执行',
  done: '已完成',
  error: '异常',
  fresh: '时效内',
};
const reasons: Record<string, string> = {
  identity_unresolved: '身份冲突或标识缺失，未自动归属',
  cve_unavailable: '组件知识库缺少记录，D3 覆盖受限',
  historical_findings: '包含过期、时间不明或本次未复现的问题',
  findings_unavailable: '无法读取开放问题',
  severity_unknown: '部分问题未分级',
  task_without_snapshot: '最近任务没有对应快照',
};

export function sourceLabel(value: string): string {
  return labels[value] ?? '未知';
}

export function confidenceLabel(value: string): string {
  return ({ high: '高', medium: '中', low: '低' } as Record<string, string>)[value] ?? '未知';
}

export function warnings(row: {
  uncertainty: Posture['uncertainty'];
  sources: Pick<Posture['sources'], 'hardening'>;
}): string[] {
  const messages = row.uncertainty.reasons.map((reason) =>
    reason.startsWith('scan_')
      ? '扫描' + sourceLabel(reason.slice(5))
      : (reasons[reason] ?? '证据不足'),
  );
  if (row.uncertainty.source_errors.length) messages.push('部分来源异常');
  if (row.sources.hardening.state === 'unbound') messages.push('加固记录未绑定');
  if (row.sources.hardening.state === 'source_error') messages.push('加固记录损坏或无法读取');
  return messages;
}

export function deltaText(d: Change): string {
  if (d.state === 'unknown') return '暂无历史';
  if (d.state === 'baseline') return '首次基线';
  const fixed = d.state === 'partial' ? '修复待核实' : '已修复 ' + d.fixed;
  return ['新增 ' + d.new, fixed, '仍存在 ' + d.persisting, '回归 ' + d.regressed].join(' · ');
}

export function severityBreakdown(counts: Posture['by_severity']): string {
  return (Object.keys(riskLabels) as Risk[])
    .filter((k) => counts[k])
    .map((k) => riskLabels[k] + ' ' + counts[k])
    .join(' · ');
}

const TIMESTAMP_RE =
  /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$/;

/** 按 UTC 纳秒值比较 ISO 时间（支持省略小数、多位小数与显式时区），无效返回 null。 */
export function timestampNs(value: string | null | undefined): bigint | null {
  const match = TIMESTAMP_RE.exec((value ?? '').trim());
  if (!match) return null;
  const [year, month, day, hour, minute, second] = match.slice(1, 7).map(Number);
  const fraction = (match[7] ?? '').slice(0, 9).padEnd(9, '0');
  const zone = match[8];
  let offsetMinutes = 0;
  if (zone && zone !== 'Z') {
    const digits = zone.slice(1).replace(':', '');
    const hours = Number(digits.slice(0, 2));
    const minutes = Number(digits.slice(2));
    if (hours > 23 || minutes > 59) return null;
    offsetMinutes = (zone[0] === '+' ? 1 : -1) * (hours * 60 + minutes);
  }
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  date.setUTCHours(hour, minute, second, 0);
  if (
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() !== month - 1 ||
    date.getUTCDate() !== day ||
    date.getUTCHours() !== hour ||
    date.getUTCMinutes() !== minute ||
    date.getUTCSeconds() !== second
  ) {
    return null;
  }
  const utcMs = date.getTime() - offsetMinutes * 60_000;
  return BigInt(utcMs) * 1_000_000n + BigInt(fraction);
}

export function postureCounts(items: Pick<Posture, 'open_count' | 'overall' | 'last_success'>[]) {
  let latest: string | null = null;
  let latestNs: bigint | null = null;
  for (const item of items) {
    const raw = item.last_success || '';
    const ns = timestampNs(raw);
    if (ns === null) continue;
    if (latestNs === null || ns > latestNs || (ns === latestNs && raw > String(latest))) {
      latest = raw;
      latestNs = ns;
    }
  }
  return {
    open: items.filter((r) => r.open_count > 0).length,
    unknown: items.filter((r) => r.overall === 'unknown').length,
    latest,
  };
}
