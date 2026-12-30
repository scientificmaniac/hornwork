<script setup lang="ts">
import { computed } from 'vue';
import { useRouter } from 'vue-router';

import { postureApi } from '@/api/modules/posture';
import RecordPager from '@/components/base/RecordPager.vue';
import StatCard from '@/components/base/StatCard.vue';
import { useRecordList } from '@/composables/useRecordList';
import type { Posture } from '@/types/posture';
import { formatPercent, formatTime } from '@/utils/format';
import {
  confidenceLabel,
  coverageLabels,
  deltaText,
  postureCounts,
  riskLabels,
  severityBreakdown,
  sourceLabel,
} from '@/utils/posture';

const router = useRouter();
const { data, filter, error, loading, search, reset, reload } = useRecordList(
  ['q', 'status', 'coverage', 'enabled', 'criticality', 'pending'],
  postureApi.list,
);
const counts = computed(() => postureCounts(data.value?.items ?? []));

function detail(row: Posture) {
  return { name: 'posture-detail', query: { asset_id: row.asset.asset_id } };
}
</script>

<template>
  <el-card shadow="never">
    <template #header>
      <div class="row">
        <strong>资产记录</strong>
        <span class="muted">根据台账和已有记录汇总，缺少覆盖时无法判断安全状态。</span>
      </div>
    </template>
    <form class="toolbar" @submit.prevent="search()">
      <el-input
        v-model="filter.q"
        placeholder="搜索编号、主机名或 IP"
        clearable
        aria-label="搜索资产"
      />
      <el-select v-model="filter.status" placeholder="总体状态" clearable aria-label="总体状态">
        <el-option
          v-for="(label, value) in riskLabels"
          :key="value"
          :value="value"
          :label="label"
        />
      </el-select>
      <el-select v-model="filter.coverage" placeholder="扫描覆盖" clearable aria-label="扫描覆盖">
        <el-option
          v-for="(label, value) in coverageLabels"
          :key="value"
          :value="value"
          :label="label"
        />
      </el-select>
      <el-select v-model="filter.enabled" placeholder="启用状态" clearable aria-label="启用状态">
        <el-option value="1" label="已启用" />
        <el-option value="0" label="已停用" />
      </el-select>
      <el-select v-model="filter.criticality" placeholder="关键性" clearable aria-label="关键性">
        <el-option v-for="n in 5" :key="n" :value="String(n)" :label="'关键性 ' + n" />
      </el-select>
      <el-select v-model="filter.pending" placeholder="待处理" clearable aria-label="待处理">
        <el-option value="yes" label="有待办" />
        <el-option value="no" label="暂无待办" />
      </el-select>
      <el-button native-type="submit" type="primary" :loading="loading">查询</el-button>
      <el-button @click="reset">重置</el-button>
    </form>
    <el-alert v-if="error" :title="error" type="error" :closable="false">
      <el-button size="small" @click="reload">重试</el-button>
    </el-alert>
    <template v-else-if="data">
      <el-alert
        v-if="data.inventory_state !== 'available'"
        type="warning"
        :closable="false"
        :title="'资产台账' + sourceLabel(data.inventory_state)"
      />
      <div class="metrics">
        <StatCard label="匹配资产" :value="data.total" />
        <StatCard label="本页有开放问题" :value="counts.open" tone="warning" />
        <StatCard label="本页状态未知" :value="counts.unknown" />
        <StatCard
          label="当前汇总时间"
          :value="formatTime(data.ts).slice(11)"
          :hint="'本页最近成功记录 ' + formatTime(counts.latest)"
        />
      </div>
      <el-table
        v-loading="loading"
        :data="data.items"
        row-class-name="asset-row"
        empty-text="暂无匹配资产，无法判断覆盖情况。"
        @row-click="(row: Posture) => router.push(detail(row))"
      >
        <el-table-column label="资产 / 关键性" min-width="185">
          <template #default="{ row }">
            <router-link :to="detail(row)" @click.stop>
              {{
                row.asset.hostname || row.asset.asset_id
              }}
            </router-link>
            <div class="mono">{{ row.asset.ip }} · {{ row.asset.asset_id }}</div>
            <div class="muted">
              {{ row.asset.role || '角色未知' }} · {{ row.asset.criticality ?? '-' }}
              {{ !row.asset.enabled ? ' · 已停用' : '' }}
            </div>
          </template>
        </el-table-column>
        <el-table-column label="总体 / 开放问题" width="166">
          <template #default="{ row }: { row: Posture }">
            <el-tag :type="['critical', 'high'].includes(row.overall) ? 'danger' : 'warning'">
              {{
                riskLabels[row.overall]
              }}
            </el-tag>
            {{ row.open_count }} 条
            <div>{{ severityBreakdown(row.by_severity) }}</div>
            <div v-if="row.sources.identity.state !== 'resolved'">身份未解析</div>
          </template>
        </el-table-column>
        <el-table-column label="可信覆盖 / 任务完成率" width="180">
          <template #default="{ row }">
            <div>
              {{ formatPercent(row.coverage, 0) }} · {{ sourceLabel(row.sources.scan.state) }}
            </div>
            <div>任务完成率 {{ formatPercent(row.task_completion_rate ?? 0, 0) }}</div>
            <div>置信度{{ confidenceLabel(row.confidence) }}</div>
            <div class="muted">加固{{ sourceLabel(row.sources.hardening.state) }}</div>
          </template>
        </el-table-column>
        <el-table-column label="扫描变化 / 态势快照" min-width="188">
          <template #default="{ row }">
            <div v-if="row.delta.state === 'partial'">部分可比</div>
            {{ deltaText(row.delta) }}
            <div class="muted">
              {{ row.last_posture_snapshot ? '态势快照 '+formatTime(row.last_posture_snapshot.ts) : '尚无态势快照' }}
            </div>
          </template>
        </el-table-column>
        <el-table-column label="待办 / 复查" width="122">
          <template #default="{ row }">
            <div>{{ row.pending_count }} 项</div>
            <span class="muted">复查{{ sourceLabel(row.sources.reviews.state) }}</span>
            <div v-if="row.sources.reviews.next_due">下次 {{ formatTime(row.sources.reviews.next_due) }}</div>
          </template>
        </el-table-column>
      </el-table>
      <RecordPager
        :total="data.total"
        :limit="data.limit"
        :offset="data.offset"
        :busy="loading"
        @change="search"
      />
    </template>
    <el-skeleton v-else :rows="5" animated />
  </el-card>
</template>

<style scoped>
.metrics {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 192px), 1fr));
  gap: var(--spacing-12);
  margin-bottom: var(--spacing-16);
}
:deep(.asset-row) {
  cursor: pointer;
}
</style>
