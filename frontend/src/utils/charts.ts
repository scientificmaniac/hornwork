/**
 * ECharts 配置构造：把「后端数据 → option」的重复劳动集中一处。
 *
 * 只做通用图形（折线 / 环形 / 柱状），特殊图形由页面自行组装 option。
 * 颜色取自设计变量，避免图表与页面主题脱节。
 */

import type { EChartsOption } from 'echarts';

/** 语义色（与 tokens.css 浅色主题取值一致；图表用固定色，跟随主题变化代价过高）。 */
export const CHART_COLORS = {
  primary: '#1e40af',
  success: '#047857',
  warning: '#b45309',
  danger: '#b91c1c',
  info: '#3b82f6',
  neutral: '#94a3b8',
} as const;

/** 坐标轴与网格线：统一到标准的描边与石板灰，避免各图各色。 */
const AXIS_LINE = '#e5e7eb';
const GRID_LINE = '#f1f5f9';
const AXIS_LABEL = '#64748b';
const AXIS_NAME = '#94a3b8';

/** 多系列折线图（时间轴按分类轴处理，避免时区问题）。 */
export function lineOption(params: {
  categories: string[];
  series: { name: string; data: number[]; color?: string }[];
  yName?: string;
}): EChartsOption {
  return {
    color: params.series.map((item) => item.color ?? CHART_COLORS.primary),
    tooltip: { trigger: 'axis' },
    legend: { top: 0, type: 'scroll' },
    grid: { left: 12, right: 16, top: 34, bottom: 6, containLabel: true },
    xAxis: {
      type: 'category',
      data: params.categories,
      axisLine: { lineStyle: { color: AXIS_LINE } },
      axisLabel: { color: AXIS_LABEL, fontSize: 12 },
    },
    yAxis: {
      type: 'value',
      name: params.yName,
      nameTextStyle: { color: AXIS_NAME, fontSize: 12 },
      splitLine: { lineStyle: { color: GRID_LINE } },
      axisLabel: { color: AXIS_LABEL, fontSize: 12 },
    },
    series: params.series.map((item) => ({
      name: item.name,
      type: 'line',
      smooth: true,
      showSymbol: params.categories.length <= 12,
      data: item.data,
    })),
  };
}

/** 环形图：`entries` 为 `[名称, 数值]`，值为 0 的项自动过滤。 */
export function doughnutOption(
  entries: [string, number][],
  colors: string[] = [
    CHART_COLORS.danger,
    CHART_COLORS.warning,
    CHART_COLORS.info,
    CHART_COLORS.success,
    CHART_COLORS.neutral,
  ],
): EChartsOption {
  const data = entries.filter(([, value]) => value > 0).map(([name, value]) => ({ name, value }));
  return {
    color: colors,
    tooltip: { trigger: 'item', formatter: '{b}: {c}（{d}%）' },
    legend: { bottom: 0, type: 'scroll' },
    series: [
      {
        type: 'pie',
        radius: ['46%', '68%'],
        center: ['50%', '44%'],
        avoidLabelOverlap: true,
        itemStyle: { borderColor: '#fff', borderWidth: 1 },
        label: { show: false },
        data,
      },
    ],
  };
}

/** 竖向柱状图（CVE 年份分布等）。 */
export function barOption(
  categories: string[],
  values: number[],
  color: string = CHART_COLORS.primary,
): EChartsOption {
  return {
    color: [color],
    tooltip: { trigger: 'axis' },
    grid: { left: 12, right: 16, top: 20, bottom: 6, containLabel: true },
    xAxis: {
      type: 'category',
      data: categories,
      axisLabel: { color: AXIS_LABEL, fontSize: 12 },
      axisLine: { lineStyle: { color: AXIS_LINE } },
    },
    yAxis: {
      type: 'value',
      splitLine: { lineStyle: { color: GRID_LINE } },
      axisLabel: { color: AXIS_LABEL, fontSize: 12 },
    },
    series: [{ type: 'bar', data: values, barMaxWidth: 28 }],
  };
}

/** 横向柱状图（事件类型 TopN：类目名较长，横排更易读）。 */
export function hBarOption(entries: [string, number][], color: string = CHART_COLORS.info): EChartsOption {
  const sorted = [...entries].sort((a, b) => a[1] - b[1]);
  return {
    color: [color],
    tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
    grid: { left: 12, right: 24, top: 10, bottom: 6, containLabel: true },
    xAxis: {
      type: 'value',
      splitLine: { lineStyle: { color: GRID_LINE } },
      axisLabel: { color: AXIS_LABEL, fontSize: 12 },
    },
    yAxis: {
      type: 'category',
      data: sorted.map(([name]) => name),
      axisLabel: { color: AXIS_LABEL, fontSize: 12 },
      axisLine: { lineStyle: { color: AXIS_LINE } },
    },
    series: [{ type: 'bar', data: sorted.map(([, value]) => value), barMaxWidth: 18 }],
  };
}

/** 对象计数 → `[名称, 数值]` 数组（按数值降序）。 */
export function countEntries(map: Record<string, number>): [string, number][] {
  return Object.entries(map).sort((a, b) => b[1] - a[1]);
}
