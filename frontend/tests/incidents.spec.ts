import { describe, expect, it } from 'vitest';

import { listParams } from '@/composables/useRecordList';
import { NAV } from '@/router/nav';
import type { Incident, HistoryItem } from '@/types/incidents';
import {
  basisLabel,
  evidenceLabel,
  incidentCounts,
  verdictLabel,
  transitions,
  evidenceWarning,
  historyLabel,
} from '@/utils/incidents';
import { writePermission, referenceItems } from '@/utils/records';

describe('安全事件', () => {
  it('保留原工单与事件入口', () => {
    expect(NAV.some((item) => item.path === '/incidents')).toBe(true);
    expect(
      NAV.flatMap((item) => item.children ?? []).some((item) => item.path === '/detection/cases'),
    ).toBe(true);
  });

  it('区分精确引用、弱关联和缺失的证据', () => {
    expect(evidenceLabel.available).toContain('告警精确引用');
    expect(evidenceLabel.missing).toContain('不可用');
    expect(evidenceLabel.no_event_id).toContain('缺少');
    expect(basisLabel.dedup_key).not.toContain('确认');
    expect(basisLabel.legacy_rule_title_window).toContain('低置信');
    expect(verdictLabel(null)).toBe('未判定');
  });

  it('候选计数和证据不足工单数分别统计', () => {
    const items = [
      { status: 'open', candidate_count: 3, uncertainty: { level: 'partial' } },
      { status: 'investigating', candidate_count: 0, uncertainty: { level: 'insufficient' } },
    ] as Incident[];
    expect(incidentCounts(items)).toEqual({
      open: 1,
      investigating: 1,
      contained: 0,
      pending: 3,
      insufficient: 1,
    });
  });

  it('仅传递已知查询参数，页码错误时回到第一页', () => {
    expect(listParams(['q'], { q: ' 标题 ', other: 'abc', offset: '40' })).toEqual({
      q: '标题',
      limit: 20,
      offset: 40,
    });
    expect(listParams([], { offset: '-1' }).offset).toBe(0);
    expect(listParams([], { offset: 'NaN' }).offset).toBe(0);
  });

  it('维护入口同时取决于角色和强认证', () => {
    expect(writePermission('viewer', 3)).toEqual({ writable: false, needsStrongAuth: false });
    expect(writePermission('operator', 2)).toEqual({ writable: false, needsStrongAuth: true });
    expect(writePermission('operator', 3).writable).toBe(true);
    expect(writePermission('admin', 3).writable).toBe(true);
  });

  it('关闭只允许原地变更结论或重开，已遏制不能直接回到打开', () => {
    expect(transitions('closed').map((x) => x.value)).toEqual(['open', 'closed']);
    expect(transitions('contained').map((x) => x.value)).not.toContain('open');
    expect(transitions('open')).toHaveLength(4);
    expect(transitions('unsupported')).toEqual([]);
  });

  it('区分撤销、拒绝和原始证据不可用', () => {
    expect(
      historyLabel({
        kind: 'link_change',
        payload: { status: 'revoked', previous: 'rejected', alert_id: 'A1' },
      } as HistoryItem),
    ).toBe('撤销拒绝 · 告警 A1');
    expect(
      historyLabel({ kind: 'review', payload: { outcome: 'inconclusive' } } as HistoryItem),
    ).toContain('证据不足');
    expect(evidenceWarning(['raw_event_unavailable', 'host_unresolved'])).toContain('原始事件');
    expect(evidenceWarning(['host_unresolved'])).toContain('冲突');
  });

  it('同一精确事件只列作一次复查引用', () => {
    const event = { ref_type: 'event', ref_id: 'E1' };
    const alert = { ref_type: 'alert', ref_id: 'A1' };
    expect(referenceItems([event, alert, event])).toEqual([event, alert]);
  });
});
