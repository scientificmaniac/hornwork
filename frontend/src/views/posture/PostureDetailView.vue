<script setup lang="ts">
import { computed, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import { postureApi } from '@/api/modules/posture';
import RecordPager from '@/components/base/RecordPager.vue';
import StatCard from '@/components/base/StatCard.vue';
import { useAsync } from '@/composables/useAsync';
import type { PostureDetail, Todo } from '@/types/posture';
import { statusLabel } from '@/utils/badge';
import { formatPercent, formatTime } from '@/utils/format';
import {
  confidenceLabel,
  riskLabels,
  severityBreakdown,
  sourceLabel,
  warnings,
} from '@/utils/posture';
import GovernanceRecords from './GovernanceRecords.vue';
import PostureDelta from './PostureDelta.vue';
import PostureHistory from './PostureHistory.vue';
import PostureSources from './PostureSources.vue';

const route = useRoute();
const router = useRouter();
const assetId = computed(() => String(route.query.asset_id || ''));
const { data, error, loading, run } = useAsync<PostureDetail | null>(null);
const gaps = computed(() => (data.value ? warnings(data.value) : []));

function load(offset = 0) {
  return run(() => postureApi.detail(assetId.value, offset));
}

function back() {
  if (String(router.options.history.state.back || '').split('?')[0] === '/posture') router.back();
  else void router.push('/posture');
}

watch(
  assetId,
  () => {
    if (route.name !== 'posture-detail') return;
    data.value = null;
    void load();
  },
  { immediate: true },
);
</script>

<template>
  <div class="stack">
    <div class="row">
      <el-button text @click="back">← 资产列表</el-button>
      <router-link to="/scan/findings">问题清单</router-link>
      <router-link to="/scan/diff">扫描快照对比</router-link>
      <router-link to="/scan/coverage">覆盖率</router-link>
      <router-link to="/scan/reports">报告</router-link>
    </div>
    <el-alert v-if="error" type="error" :title="error" :closable="false">
      <el-button size="small" @click="load()">重试</el-button>
    </el-alert>
    <template v-else-if="data">
      <el-card shadow="never">
        <template #header>
          <div class="row">
            <strong>{{ data.asset.hostname || '未命名资产' }}</strong>
            <span class="mono">{{ data.asset.asset_id }} · {{ data.asset.ip }}</span>
            <span class="muted">{{ data.asset.role }} · 关键性 {{ data.asset.criticality }}</span>
            <el-tag v-if="!data.asset.enabled" type="warning">已停用</el-tag>
          </div>
        </template>
        <div class="metrics">
          <StatCard
            label="总体状态"
            :value="riskLabels[data.overall]"
            :hint="'置信度' + confidenceLabel(data.confidence)"
            :tone="['critical', 'high'].includes(data.overall) ? 'danger' : 'warning'"
          />
          <StatCard
            label="已知开放问题"
            :value="data.open_count"
            :hint="severityBreakdown(data.by_severity) || '未发现记录，覆盖情况见下方'"
          />
          <StatCard
            label="可信证据覆盖度"
            :value="formatPercent(data.coverage, 0)"
            :hint="
              sourceLabel(data.sources.scan.state) +
                ' · 任务完成率 ' +
                formatPercent(data.task_completion_rate ?? 0, 0)
            "
          />
          <StatCard label="待处理" :value="data.pending_count" hint="仅汇总已有记录" />
        </div>
        <p>
          汇总于 {{ formatTime(data.ts) }} · 上次成功记录 {{ formatTime(data.last_success) }} · 超过
          {{ data.fresh_days }} 天的历史记录不计入当前覆盖。
        </p>
        <el-alert
          v-if="gaps.length"
          type="warning"
          show-icon
          :title="gaps.join('。')"
          :closable="false"
        />
      </el-card>
      <el-card shadow="never">
        <template #header>扫描变化</template>
        <PostureDelta :delta="data.delta" />
      </el-card>
      <el-card shadow="never">
        <template #header>待处理 · {{ data.pending_count }}</template>
        <el-table
          v-loading="loading"
          :data="data.todos"
          empty-text="暂无待办记录，请结合覆盖度判断。"
        >
          <el-table-column label="记录 / 来源" min-width="210">
            <template #default="{ row }">
              <strong>{{ row.title || row.check_id || row.id }}</strong>
              <div class="muted">
                {{ row.source === 'fim' ? '文件完整性' : '问题记录' }} · {{ row.id }}
              </div>
            </template>
          </el-table-column>
          <el-table-column label="级别 / 状态" width="154">
            <template #default="{ row }: { row: Todo }">
              {{ riskLabels[row.severity] }} · {{ statusLabel(row.status) }}
              <div v-if="row.cvss != null">CVSS {{ row.cvss }}</div>
              <span v-if="row.confidence" class="muted">{{ row.confidence }}</span>
            </template>
          </el-table-column>
          <el-table-column label="最近记录" min-width="170">
            <template #default="{ row }">
              {{ formatTime(row.ts) }}
              <div v-if="row.miss_count">本次未复现</div>
              <div v-if="row.freshness && row.freshness !== 'fresh'">
                时效{{ sourceLabel(row.freshness) }}
              </div>
            </template>
          </el-table-column>
          <el-table-column label="建议" min-width="220">
            <template #default="{ row }">
              <span v-if="row.advice_source === 'archive'">档案建议 · </span>
              {{ row.advice || '待补充' }}
            </template>
          </el-table-column>
        </el-table>
        <RecordPager
          :total="data.pending_count"
          :offset="data.offset"
          :limit="data.limit"
          :busy="loading"
          @change="load"
        />
      </el-card>
      <GovernanceRecords :key="assetId" :asset-id="assetId" @changed="load()" />
      <PostureSources :sources="data.sources" />
      <PostureHistory :asset-id="data.asset.asset_id" />
    </template>
    <el-skeleton v-else :rows="6" animated />
  </div>
</template>

<style scoped>
.stack {
  overflow-wrap: anywhere;
  font-size: var(--text-body-sm);
}
.metrics {
  display: grid;
  gap: var(--spacing-12);
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 184px), 1fr));
}
</style>
