import { describe, expect, it } from 'vitest';

import { NAV } from '@/router/nav';
import {
  deltaText,
  postureCounts,
  severityBreakdown,
  sourceLabel,
  warnings,
} from '@/utils/posture';

describe('资产态势', () => {
  it('保留所有既有扫描入口', () => {
    expect(NAV.some((item) => item.path === '/posture')).toBe(true);
    expect(NAV.find((item) => item.path === '/scan')?.children?.length).toBe(6);
  });

  it('明确区分未覆盖、身份冲突、已过期和未绑定', () => {
    expect(
      ['not_covered', 'identity_unresolved', 'stale', 'unbound', 'unrecognized'].map(sourceLabel),
    ).toEqual(['未覆盖', '身份未解析', '已过期', '未绑定', '未知']);
    expect(
      deltaText({ state: 'partial', new: 0, fixed: 4, regressed: 1, persisting: 0 }),
    ).not.toContain('已修复');
    expect(deltaText({ state: 'baseline' })).toBe('首次基线');
    expect(deltaText({ state: 'unknown' })).toBe('暂无历史');
  });

  it('同时显示缺口和已知问题', () => {
    const row = {
      overall: 'unknown' as const,
      open_count: 2,
      last_success: null,
      sources: { hardening: { state: 'unbound' } },
      uncertainty: { reasons: ['scan_stale', 'identity_unresolved'], source_errors: [] },
    };
    expect(postureCounts([row])).toEqual({ open: 1, unknown: 1, latest: null });
    expect(warnings(row).join(' ')).toContain('未绑定');
    expect(warnings(row).join(' ')).toContain('已过期');
    expect(severityBreakdown({ low: 1, high: 1, critical: 0 })).toBe('高 1 · 低 1');
  });
});
