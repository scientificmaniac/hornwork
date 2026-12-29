<script setup lang="ts">
import { computed } from 'vue';
import { useRouter } from 'vue-router';

import { incidentsApi } from '@/api/modules/incidents';
import RecordPager from '@/components/base/RecordPager.vue';
import StatCard from '@/components/base/StatCard.vue';
import ToneBadge from '@/components/base/ToneBadge.vue';
import { useRecordList } from '@/composables/useRecordList';
import type { Incident } from '@/types/incidents';
import { statusLabel } from '@/utils/badge';
import { formatTime } from '@/utils/format';
import { completeness, incidentCounts, verdictLabel } from '@/utils/incidents';
import { CASE_SEVERITY_OPTIONS, CASE_STATUS_OPTIONS } from '@/utils/options';

const router = useRouter();
const { data, filter, error, loading, search, reset, reload } = useRecordList(
  ['q', 'status', 'severity', 'pending', 'since', 'until'],
  incidentsApi.list,
);
const counts = computed(() => incidentCounts(data.value?.items ?? []));

function detail(row: Incident) {
  return { name: 'incident-detail', query: { case_id: row.case_id } };
}
</script>

<template>
  <div class="stack">
    <el-card shadow="never">
      <template #header>
        <div class="row">
          <span>事件记录</span>
          <span class="muted">与原工单共用编号和状态</span>
          <router-link class="legacy" to="/detection/cases">原工单页 →</router-link>
        </div>
      </template>
      <form class="toolbar" @submit.prevent="search()">
        <el-input
          v-model="filter.q"
          clearable
          placeholder="搜索工单号或标题"
          aria-label="工单号或标题"
        />
        <el-select v-model="filter.status" clearable placeholder="全部状态" aria-label="事件状态">
          <el-option v-for="o in CASE_STATUS_OPTIONS" :key="o.value" v-bind="o" />
        </el-select>
        <el-select v-model="filter.severity" clearable placeholder="全部严重级" aria-label="严重级">
          <el-option v-for="o in CASE_SEVERITY_OPTIONS" :key="o.value" v-bind="o" />
        </el-select>
        <el-select
          v-model="filter.pending"
          clearable
          placeholder="待确认关联"
          aria-label="待确认关联"
        >
          <el-option label="有候选" value="yes" />
          <el-option label="未发现候选" value="no" />
        </el-select>
        <span class="break" aria-hidden="true" />
        <el-date-picker
          v-model="filter.since"
          type="datetime"
          placeholder="创建起始时间"
          value-format="YYYY-MM-DDTHH:mm:ssZ"
        />
        <el-date-picker
          v-model="filter.until"
          type="datetime"
          placeholder="创建结束时间"
          value-format="YYYY-MM-DDTHH:mm:ssZ"
        />
        <el-button native-type="submit" type="primary" :loading="loading">查询</el-button>
        <el-button @click="reset">重置</el-button>
      </form>
      <el-alert v-if="error" :title="error" type="error" :closable="false">
        <el-button size="small" @click="reload">重试</el-button>
      </el-alert>
      <template v-else-if="data">
        <div v-if="data.items.length" class="metrics">
          <StatCard label="本页待处理" :value="counts.open" tone="warning" />
          <StatCard label="调查中" :value="counts.investigating" tone="info" />
          <StatCard label="已遏制" :value="counts.contained" />
          <StatCard label="待确认关联" :value="counts.pending" tone="warning" />
          <StatCard label="证据不足" :value="counts.insufficient" />
        </div>
        <el-table
          v-loading="loading"
          :data="data.items"
          row-key="case_id"
          row-class-name="incident-row"
          empty-text="暂无符合条件的工单。记录为空无法说明检测覆盖情况。"
          @row-click="(row: Incident) => router.push(detail(row))"
        >
          <el-table-column label="安全事件" min-width="200">
            <template #default="{ row }">
              <router-link :to="detail(row)" @click.stop>
                {{
                  row.title || '未命名工单'
                }}
              </router-link>
              <div class="mono muted">{{ row.case_id }}</div>
            </template>
          </el-table-column>
          <el-table-column label="级别 / 状态" width="116">
            <template #default="{ row }">
              <ToneBadge :value="row.severity" kind="severity" />
              {{ statusLabel(row.status) }}
              <div class="muted">{{ verdictLabel(row.verdict) }}</div>
            </template>
          </el-table-column>
          <el-table-column label="已确认主机" min-width="124">
            <template #default="{ row }">{{ row.hosts.join('、') || '未确定' }}</template>
          </el-table-column>
          <el-table-column label="已确认依据" width="145">
            <template #default="{ row }">
              {{ row.alert_count }} 告警 · {{ row.event_count }} 事件
            </template>
          </el-table-column>
          <el-table-column label="证据 / 待确认" width="148">
            <template #default="{ row }: { row: Incident }">
              <el-tag :type="row.uncertainty.level === 'strong' ? 'info' : 'warning'" size="small">
                {{ completeness[row.uncertainty.level] }}
              </el-tag>
              {{ row.candidate_count }} 条
              <div v-if="row.legacy_window_limited" class="muted">标题候选可能不全</div>
            </template>
          </el-table-column>
          <el-table-column label="最近活动" width="175">
            <template #default="{ row }">{{ formatTime(row.latest_activity) }}</template>
          </el-table-column>
        </el-table>
        <RecordPager
          :total="data.total"
          :offset="data.offset"
          :limit="data.limit"
          :busy="loading"
          @change="search"
        />
      </template>
      <el-skeleton v-else :rows="4" animated />
    </el-card>
  </div>
</template>

<style scoped>
.break {
  flex-basis: 100%;
  height: 0;
}
.legacy {
  margin-left: auto;
  font-size: var(--text-body-sm);
}
.metrics {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(134px, 1fr));
  gap: var(--spacing-12);
  margin-bottom: var(--spacing-16);
}
:deep(.incident-row) {
  cursor: pointer;
}
</style>
