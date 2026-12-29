<script setup lang="ts">
import { computed, reactive, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import { incidentsApi } from '@/api/modules/incidents';
import RecordPager from '@/components/base/RecordPager.vue';
import ToneBadge from '@/components/base/ToneBadge.vue';
import { useAsync } from '@/composables/useAsync';
import type { IncidentDetail } from '@/types/incidents';
import { statusLabel } from '@/utils/badge';
import { formatTime } from '@/utils/format';
import { completeness, verdictLabel } from '@/utils/incidents';
import AlertEvidenceCard from './AlertEvidenceCard.vue';

const route = useRoute();
const router = useRouter();
const { data, error, loading, run } = useAsync<IncidentDetail | null>(null);
const record = computed(() => data.value?.incident);
const params = reactive({ order: 'asc', limit: 10, offset: 0, timeline_offset: 0 });
const caseId = computed(() => String(route.query.case_id || ''));

function load() {
  return run(() => incidentsApi.detail(caseId.value, params));
}

function changePage(key: 'offset' | 'timeline_offset', offset: number) {
  params[key] = offset;
  void load();
}

function back() {
  if (String(router.options.history.state.back || '').split('?')[0] === '/incidents') router.back();
  else void router.push('/incidents');
}

watch(
  caseId,
  () => {
    if (route.name !== 'incident-detail') return;
    params.offset = params.timeline_offset = 0;
    data.value = null;
    void load();
  },
  { immediate: true },
);
</script>

<template>
  <div class="stack">
    <div class="row">
      <el-button text @click="back">← 事件列表</el-button>
      <router-link to="/detection/cases">工单</router-link>
      <router-link to="/detection/alerts">告警</router-link>
      <router-link to="/detection/events">原始事件流</router-link>
    </div>
    <el-alert v-if="error" :title="error" type="error" :closable="false">
      <el-button size="small" @click="load">重试</el-button>
    </el-alert>
    <template v-else-if="data && record">
      <el-card shadow="never">
        <template #header>
          <div class="row">
            <ToneBadge kind="severity" :value="record.severity" />
            <strong>{{ record.title || '未命名工单' }}</strong>
            <span class="mono muted">{{ record.case_id }}</span>
          </div>
        </template>
        <div class="row">
          <strong>{{ statusLabel(record.status) }} · {{ verdictLabel(record.verdict) }}</strong>
          <span>创建于 {{ formatTime(record.created_at) }}</span>
          <span>最近活动 {{ formatTime(record.latest_activity) }}</span>
        </div>
        <p>
          已确认 {{ record.alert_count }} 条告警、{{ record.event_count }} 条原始事件。 受影响主机{{
            record.hosts.length ? ' ' + record.hosts.join('、') : '尚未确定'
          }}。 另有 {{ record.candidate_count }} 条待确认关联。
        </p>
        <el-alert
          v-if="record.uncertainty.level !== 'strong'"
          :title="completeness[record.uncertainty.level]"
          :description="
            record.candidate_count
              ? '告警中的事件 ID 只能证明它引用了该原始事件，工单关联仍需人工核实。'
              : '尚无明确关联。历史工单的处理过程可能不完整。'
          "
          type="warning"
          :closable="false"
          show-icon
        />
        <p v-if="record.legacy_window_limited" class="muted">
          标题推断只核对时间窗内最近 200 条告警，候选可能不全。
        </p>
      </el-card>
      <el-card shadow="never">
        <template #header>待确认关联 · {{ record.candidate_count }}</template>
        <div v-loading="loading">
          <AlertEvidenceCard
            v-for="item in data.candidates"
            :key="item.alert_id"
            :item="item"
            :case-id="record.case_id"
          />
          <span v-if="!data.candidates.length" class="muted">本页没有待确认的告警。</span>
        </div>
        <RecordPager
          :total="record.candidate_count"
          :offset="data.offset"
          :limit="data.limit"
          :busy="loading"
          @change="changePage('offset', $event)"
        />
      </el-card>
      <el-card shadow="never">
        <template #header>
          <div class="row">
            <span>工单时间线</span>
            <el-radio-group
              v-model="params.order"
              size="small"
              @change="changePage('timeline_offset', 0)"
            >
              <el-radio-button value="asc">时间正序</el-radio-button>
              <el-radio-button value="desc">时间倒序</el-radio-button>
            </el-radio-group>
          </div>
        </template>
        <p v-if="!data.action_count" class="muted">尚无关联处置记录。</p>
        <el-timeline v-loading="loading">
          <el-timeline-item
            v-for="item in data.timeline"
            :key="[item.kind, item.seq, item.ref_id].join('/')"
            :timestamp="
              item.ts && Number.isFinite(Date.parse(item.ts)) ? formatTime(item.ts) : '时间未知'
            "
            placement="top"
          >
            <strong>{{ item.summary }}</strong>
            <span v-if="item.kind === 'action'">
              · {{ item.mode }} · {{ item.result }} · {{ item.ref_id }}</span>
          </el-timeline-item>
        </el-timeline>
        <RecordPager
          :total="data.timeline_total"
          :offset="data.timeline_offset"
          :limit="data.limit"
          :busy="loading"
          @change="changePage('timeline_offset', $event)"
        />
      </el-card>
    </template>
    <el-skeleton v-else :rows="6" animated />
  </div>
</template>

<style scoped>
.stack {
  overflow-wrap: anywhere;
  font-size: var(--text-body-sm);
}
p {
  margin: var(--spacing-12) 0;
}
</style>
