<script setup lang="ts">
import { watch } from 'vue';

import { postureApi } from '@/api/modules/posture';
import RecordPager from '@/components/base/RecordPager.vue';
import { useAsync } from '@/composables/useAsync';
import type { PostureHistory } from '@/types/posture';
import { formatPercent, formatTime } from '@/utils/format';
import { deltaText, riskLabels, sourceLabel } from '@/utils/posture';

const props = defineProps<{ assetId: string }>();
const { data, loading, error, run } = useAsync<PostureHistory | null>(null);

function load(offset = 0) {
  return run(() => postureApi.history(props.assetId, offset));
}

watch(
  () => props.assetId,
  () => {
    data.value = null;
    void load();
  },
  { immediate: true },
);
</script>

<template>
  <el-card shadow="never">
    <template #header>扫描历史 · 覆盖仅代表当次记录</template>
    <el-alert v-if="error" type="error" :title="error" :closable="false">
      <el-button size="small" @click="load()">重试</el-button>
    </el-alert>
    <template v-else-if="data">
      <el-alert
        v-if="data.state === 'source_error'"
        title="历史来源异常"
        type="warning"
        :closable="false"
      />
      <el-table v-loading="loading" :data="data.items" empty-text="暂无扫描历史">
        <el-table-column label="快照" min-width="182">
          <template #default="{ row }">
            <span class="mono">{{ row.snapshot_id }}</span>
            <div>{{ formatTime(row.ts) }}</div>
          </template>
        </el-table-column>
        <el-table-column label="当次可信覆盖 / 完成率 / 时效" min-width="190">
          <template #default="{ row }">
            {{ sourceLabel(row.state) }} · {{ formatPercent(row.coverage, 0) }}
            <div>任务完成率 {{ formatPercent(row.task_completion_rate ?? 0, 0) }}</div>
            <div>{{ sourceLabel(row.freshness) }}</div>
          </template>
        </el-table-column>
        <el-table-column label="当时开放 / 最高" min-width="140">
          <template #default="{ row }: { row: PostureHistory['items'][number] }">
            {{ row.open_count }} 条 · {{ riskLabels[row.highest] }}
          </template>
        </el-table-column>
        <el-table-column label="与上一期相比" min-width="210">
          <template #default="{ row }">{{ deltaText(row.delta) }}</template>
        </el-table-column>
      </el-table>
      <RecordPager
        :total="data.total"
        :limit="data.limit"
        :offset="data.offset"
        :busy="loading"
        @change="load"
      />
    </template>
    <el-skeleton v-else :rows="3" animated />
  </el-card>
</template>
