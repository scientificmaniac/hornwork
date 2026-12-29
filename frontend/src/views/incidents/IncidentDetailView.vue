<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import { incidentsApi } from '@/api/modules/incidents';
import RecordPager from '@/components/base/RecordPager.vue';
import ReviewSection from '@/components/base/ReviewSection.vue';
import ToneBadge from '@/components/base/ToneBadge.vue';
import { useAsync } from '@/composables/useAsync';
import { useAuthStore } from '@/stores/auth';
import type { IncidentDetail, IncidentDraft } from '@/types/incidents';
import { statusLabel } from '@/utils/badge';
import { formatTime } from '@/utils/format';
import {
  basisLabel,
  completeness,
  evidenceWarning,
  historyLabel,
  verdictLabel,
} from '@/utils/incidents';
import { referenceItems, refLabel, writePermission } from '@/utils/records';
import AlertEvidenceCard from './AlertEvidenceCard.vue';
import IncidentEditor from './IncidentEditor.vue';

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();
const access = computed(() => writePermission(auth.role, auth.loa));
const draft = ref<IncidentDraft | null>(null);
const { data, error, loading, run } = useAsync<IncidentDetail | null>(null);
const record = computed(() => data.value?.incident);
const offsets = {
  offset: 0,
  timeline_offset: 0,
  evidence_offset: 0,
  rejected_offset: 0,
  review_offset: 0,
};
const params = reactive({ order: 'asc', limit: 10, ...offsets });
const caseId = computed(() => String(route.query.case_id || ''));
const refs = computed(() =>
  referenceItems(
    (data.value?.evidence ?? []).flatMap((item) => [
      { ref_type: 'alert', ref_id: item.alert_id },
      ...(item.event ? [{ ref_type: 'event', ref_id: item.event.event_id }] : []),
    ]),
  ),
);

function saved() {
  draft.value = null;
  Object.assign(params, offsets, { order: 'desc' });
  void load();
}

function submitReview(body: Record<string, unknown>) {
  return incidentsApi.save(caseId.value, 'reviews', body);
}

function load() {
  return run(() => incidentsApi.detail(caseId.value, params));
}

function changePage(key: keyof typeof offsets, offset: number) {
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
    Object.assign(params, offsets);
    draft.value = null;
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
          <template v-if="access.writable">
            <el-button :disabled="loading" @click="draft = { action: 'status' }">
              更新状态与结论
            </el-button>
            <el-button :disabled="loading" @click="draft = { action: 'notes' }">添加备注</el-button>
          </template>
        </div>
        <p v-if="access.needsStrongAuth" class="muted">需使用 LOA3 强认证后才能维护事件记录。</p>
        <p>
          已确认 {{ record.alert_count }} 条告警、{{ record.event_count }} 条原始事件。 受影响主机{{
            record.hosts.length ? ' ' + record.hosts.join('、') : '尚未确定'
          }}。 另有 {{ record.candidate_count }} 条待确认关联。
        </p>
        <el-alert
          v-if="record.uncertainty.level !== 'strong'"
          :title="completeness[record.uncertainty.level]"
          :description="evidenceWarning(record.uncertainty.reasons)"
          type="warning"
          :closable="false"
          show-icon
        />
        <span v-else>{{ completeness.strong }}</span>
      </el-card>
      <el-card v-if="record.alert_count" shadow="never">
        <template #header>已确认证据 · {{ record.alert_count }}</template>
        <AlertEvidenceCard
          v-for="item in data.evidence"
          :key="item.link_id"
          :item="item"
          :case-id="record.case_id"
        >
          <el-button
            v-if="access.writable"
            :disabled="loading"
            size="small"
            @click="draft = { action: 'revoke', alertId: item.alert_id, linkId: item.link_id }"
          >
            撤销关联
          </el-button>
        </AlertEvidenceCard>
        <RecordPager
          :total="record.alert_count"
          :offset="data.evidence_offset"
          :limit="data.limit"
          :busy="loading"
          @change="changePage('evidence_offset', $event)"
        />
      </el-card>
      <el-card shadow="never">
        <template #header>待确认关联 · {{ record.candidate_count }}</template>
        <div v-loading="loading">
          <AlertEvidenceCard
            v-for="item in data.candidates"
            :key="item.alert_id"
            :item="item"
            :case-id="record.case_id"
          >
            <div v-if="access.writable" class="row">
              <el-button
                :disabled="loading"
                size="small"
                type="primary"
                @click="draft = { action: 'confirm', alertId: item.alert_id }"
              >
                确认关联
              </el-button>
              <el-button
                :disabled="loading"
                size="small"
                @click="draft = { action: 'reject', alertId: item.alert_id }"
              >
                拒绝关联
              </el-button>
            </div>
          </AlertEvidenceCard>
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
      <el-card v-if="data.rejected_total" shadow="never">
        <template #header>已拒绝 · {{ data.rejected_total }}</template>
        <article v-for="item in data.rejected" :key="item.link_id">
          <div class="row">
            <strong>告警 {{ item.alert_id }}</strong>
            <span>{{ basisLabel[item.candidate_basis] }}</span>
            <span>{{ item.actor }} · {{ formatTime(item.ts) }}</span>
            <el-button
              v-if="access.writable"
              :disabled="loading"
              size="small"
              @click="draft = { action: 'revoke', alertId: item.alert_id, linkId: item.link_id }"
            >
              撤销拒绝
            </el-button>
          </div>
          <p>{{ item.reason }}</p>
        </article>
        <RecordPager
          :total="data.rejected_total"
          :offset="data.rejected_offset"
          :limit="data.limit"
          :busy="loading"
          @change="changePage('rejected_offset', $event)"
        />
      </el-card>
      <ReviewSection
        :key="caseId"
        :target="'工单 ' + caseId"
        :items="data.reviews"
        :total="data.review_total"
        :limit="data.limit"
        :offset="data.review_offset"
        :options="refs"
        :busy="loading"
        :writable="access.writable"
        :submit="submitReview"
        @page="changePage('review_offset', $event)"
        @saved="saved"
      />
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
            <div v-if="historyLabel(item)" class="row">
              <strong>{{ historyLabel(item) }}</strong><span>{{ item.actor }}</span>
            </div>
            <span class="summary">{{ item.summary }}</span>
            <div v-if="item.payload.refs?.length" class="muted">
              当时引用 {{ item.payload.refs.map(refLabel).join('、') }}
            </div>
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
      <IncidentEditor
        v-if="draft && access.writable"
        :draft="draft"
        :record="record"
        :options="refs"
        @close="draft = null"
        @saved="saved"
      />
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
.summary {
  white-space: pre-wrap;
}
</style>
