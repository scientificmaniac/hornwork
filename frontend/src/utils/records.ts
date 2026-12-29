import type { Role } from '@/types/auth';
import type { RecordRef } from '@/types/records';

export const outcomeLabels: Record<string, string> = {
  inconclusive: '证据不足',
  confirmed: '确认属实',
  false_positive: '误报',
  benign: '无害',
  resolved: '已解决',
  needs_action: '需跟进',
};

export function writePermission(role: Role, loa: number) {
  const eligible = role === 'admin' || role === 'operator';
  return { writable: eligible && loa >= 3, needsStrongAuth: eligible && loa < 3 };
}

export function refLabel(ref: RecordRef) {
  const names: Record<string, string> = {
    alert: '告警',
    event: '事件',
    scan_finding: '发现',
    posture_snapshot: '态势快照',
    scan_snapshot: '扫描快照',
    incident: '工单',
    harden_run: '加固记录',
  };
  return (names[ref.ref_type] ?? ref.ref_type) + ' ' + ref.ref_id;
}

export function referenceItems(items: RecordRef[]) {
  return [...new Map(items.map((item) => [refLabel(item), item])).values()].slice(0, 20);
}
