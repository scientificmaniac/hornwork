import { describe, expect, it } from 'vitest';

import { listParams } from '@/composables/useRecordList';
import { NAV } from '@/router/nav';
import type { Incident } from '@/types/incidents';
import { basisLabel, evidenceLabel, incidentCounts, verdictLabel } from '@/utils/incidents';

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
});
