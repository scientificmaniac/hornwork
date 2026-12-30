<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { getJson } from '@/api/client';
import RecordPager from '@/components/base/RecordPager.vue';
import { useAsync } from '@/composables/useAsync';
import { formatTime } from '@/utils/format';
import { outcomeLabels } from '@/utils/records';
import { statusLabel } from '@/utils/badge';

const tabs = {
  overdue: '到期复查',
  scheduled: '计划复查',
  cases: '未结事件',
  assets: '开放风险资产',
};
type Kind = keyof typeof tabs;
interface WorkItem {
  subject_type: 'asset' | 'incident';
  subject_id: string;
  kind: Kind;
  label: string;
  ts: string;
  priority?: string;
  detail: string;
  missing?: boolean;
  identity?: string;
}
interface Queue {
  items: WorkItem[];
  total: number;
  counts: Partial<Record<Kind, number>>;
  asset_source: string;
  reviews_available: boolean;
  ts: string;
}
const kind = ref<Kind>('overdue');
const offset = ref(0);
const { data, loading, error, run } = useAsync<Queue | null>(null);
function load(tab: Kind, start = 0) {
  kind.value = tab;
  offset.value = start;
  data.value = null;
  void run(() => getJson<Queue>('/api/governance', { kind: tab, limit: 5, offset: start }));
}
onMounted(() => load(kind.value));
function target(row: WorkItem) {
  return row.subject_type === 'asset'
    ? { name: 'posture-detail', query: { asset_id: row.subject_id } }
    : { name: 'incident-detail', query: { case_id: row.subject_id } };
}
</script>
<template>
  <el-card shadow="never">
    <template #header>
      <div class="row">
        <strong>风险治理工作台</strong>
        <router-link to="/incidents">安全事件 →</router-link>
        <router-link to="/posture">资产态势 →</router-link>
        <el-button text :loading="loading" @click="load(kind)">刷新待办</el-button>
      </div>
    </template>
    <div class="row">
      <el-button
        v-for="(label, id) in tabs"
        :key="id"
        :type="kind === id ? 'primary' : 'default'"
        :aria-pressed="kind === id"
        @click="load(id)"
      >
        {{ label }} ·
        {{
          data
            ? id === 'assets' && data.asset_source !== 'available'
              ? '未覆盖'
              : (data.counts[id] ?? 0)
            : '…'
        }}
      </el-button>
    </div>
    <el-alert v-if="error" type="error" :title="error" :closable="false" />
    <template v-if="data">
      <p v-if="data.asset_source !== 'available'" class="muted">
        {{
          data.asset_source === 'source_error' ? '资产来源异常' : '尚未覆盖资产或扫描记录'
        }}，无法判定资产风险。
      </p>
      <p v-if="!data.reviews_available" class="muted">尚未建立复查记录。</p>
      <div v-for="item in data.items" :key="item.subject_type + item.subject_id" class="task">
        <div>
          <el-tag :type="item.subject_type === 'asset' ? 'info' : 'primary'">
            {{
              item.subject_type === 'asset' ? '资产' : '事件'
            }}
          </el-tag>
          <span v-if="item.missing"> {{ item.subject_id }} · 原记录不可用</span>
          <router-link v-else :to="target(item)"> {{ item.label || item.subject_id }}</router-link>
          <el-tag v-if="item.identity === 'identity_unresolved'" type="warning">身份待核实</el-tag>
        </div>
        <span v-if="kind === 'assets'">开放 {{ item.detail }} 项</span>
        <span v-else-if="kind === 'cases'">{{ item.priority }} · {{ statusLabel(item.detail) }}</span>
        <span v-else>{{ outcomeLabels[item.detail] }}</span>
        <time :class="{ late: kind === 'overdue' }">{{ kind === 'cases' ? '创建' : kind === 'assets' ? '最近发现' : '复查' }}
          {{ formatTime(item.ts) }}</time>
      </div>
      <p
        v-if="!data.items.length && (kind !== 'assets' || data.asset_source === 'available')"
        class="muted"
      >
        本页暂无{{ tabs[kind] }}。
      </p>
      <RecordPager
        :total="data.total"
        :offset="offset"
        :limit="5"
        :busy="loading"
        @change="load(kind, $event)"
      />
      <div class="muted">
        更新于 {{ formatTime(data.ts) }} · 每个对象以最新复查安排为准，事件状态需单独更新。
      </div>
    </template>
  </el-card>
</template>
<style scoped>
.task {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto auto;
  gap: var(--spacing-16);
  align-items: center;
  padding: 12px 0;
  border-bottom: 1px solid var(--el-border-color-lighter);
  overflow-wrap: anywhere;
}
.row {
  flex-wrap: wrap;
}
.row .el-button {
  margin-left: 0;
}
.late {
  color: var(--el-color-danger);
}
@media (max-width: 740px) {
  .task {
    grid-template-columns: 1fr;
    gap: 4px;
  }
}
</style>
