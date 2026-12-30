import { describe, expect, it } from 'vitest';

import { NAV } from '@/router/nav';
import {
  deltaText,
  postureCounts,
  severityBreakdown,
  sourceLabel,
  timestampNs,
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

  it('按实际时间比较不同精度和时区的时间戳', () => {
    const plain = '2026-10-01T12:04:00Z';
    const frac = '2026-10-01T12:04:00.750Z';
    const zoned = '2026-10-01T20:04:00.800+08:00';
    expect(timestampNs(frac)! > timestampNs(plain)!).toBe(true);
    expect(timestampNs(zoned)! > timestampNs(frac)!).toBe(true);
    expect(timestampNs('unknown')).toBeNull();
    expect(timestampNs('2026-02-30T12:00:00Z')).toBeNull();
    const row = (last_success: string | null) => ({
      overall: 'unknown' as const,
      open_count: 0,
      last_success,
    });
    expect(postureCounts([row(plain), row(frac), row(null), row('unknown')]).latest).toBe(frac);
    expect(postureCounts([row(frac), row(plain)]).latest).toBe(frac);
  });
});
