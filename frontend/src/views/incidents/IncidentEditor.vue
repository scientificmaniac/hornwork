<script setup lang="ts">
import { computed, ref } from 'vue';

import { incidentsApi } from '@/api/modules/incidents';
import RecordDialog from '@/components/base/RecordDialog.vue';
import type { Incident, IncidentDraft } from '@/types/incidents';
import type { RecordRef } from '@/types/records';
import { transitions } from '@/utils/incidents';
import { VERDICT_OPTIONS } from '@/utils/options';
import { refLabel } from '@/utils/records';

const props = defineProps<{ draft: IncidentDraft; record: Incident; options: RecordRef[] }>();
const emit = defineEmits<{ saved: []; close: [] }>();
const { draft, record } = props;
const role = ref('supporting_alert');
const kind = ref('note');
const status = ref(record.status || 'open');
const verdict = ref(record.verdict || '');
const refs = ref<string[]>([]);
const info = {
  confirm: ['确认关联', '请核实告警与工单的关系。确认后，告警和可核实的原始事件将进入时间线。'],
  reject: ['拒绝关联', '拒绝后，此告警不再列为候选。可以在已拒绝记录中撤销。'],
  revoke: ['撤销决定', '撤销后保留操作历史。若仍符合候选条件，将重新等待人工核实。'],
  notes: ['添加备注', '只追加人工记录，不改变工单状态。'],
  status: ['更新状态与结论', '此操作会更新原工单，同时保存变更历史。'],
}[draft.action] as [string, string];

const unchanged = computed(
  () =>
    draft.action === 'status' &&
    status.value === record.status &&
    verdict.value === (record.verdict || ''),
);

function save(text: string, requestId: string) {
  const base = { request_id: requestId };
  const { action } = draft;
  let fields: Record<string, unknown>;
  if (action === 'notes') {
    fields = {
      kind: kind.value,
      summary: text,
      refs: props.options.filter((item) => refs.value.includes(refLabel(item))),
    };
  } else if (action === 'status') {
    fields = {
      status: status.value,
      verdict: verdict.value || undefined,
      reason: text,
      expected_status: record.status,
      expected_verdict: record.verdict,
    };
  } else if (action === 'revoke') {
    fields = { link_id: draft.linkId, reason: text };
  } else {
    fields = { ref_id: draft.alertId, ref_type: 'alert', role: role.value, reason: text };
  }
  return incidentsApi.save(record.case_id, action, { ...base, ...fields });
}
</script>

<template>
  <RecordDialog
    :title="info[0]"
    :target="'工单 ' + record.case_id + (draft.alertId ? ' · 告警 ' + draft.alertId : '')"
    :hint="info[1]"
    :text-label="draft.action === 'notes' ? '记录内容' : '操作理由'"
    :max-length="draft.action === 'notes' ? 2000 : 1000"
    :submit="save"
    :disabled="unchanged"
    @close="emit('close')"
    @saved="emit('saved')"
  >
    <el-form-item v-if="draft.action === 'confirm'" label="告警角色">
      <el-radio-group v-model="role">
        <el-radio-button value="supporting_alert">补充告警</el-radio-button>
        <el-radio-button value="trigger_alert">主告警</el-radio-button>
      </el-radio-group>
    </el-form-item>
    <template v-if="draft.action === 'notes'">
      <el-form-item label="记录类型">
        <el-radio-group v-model="kind">
          <el-radio-button value="note">备注</el-radio-button>
          <el-radio-button value="decision">决策</el-radio-button>
        </el-radio-group>
      </el-form-item>
      <el-form-item v-if="options.length" label="引用本页证据（可选）">
        <el-select v-model="refs" multiple aria-label="引用本页证据" placeholder="选择已确认的记录">
          <el-option
            v-for="item in options"
            :key="refLabel(item)"
            :value="refLabel(item)"
            :label="refLabel(item)"
          />
        </el-select>
      </el-form-item>
    </template>
    <template v-if="draft.action === 'status'">
      <el-form-item label="工单状态">
        <el-select v-model="status" aria-label="工单状态">
          <el-option v-for="item in transitions(record.status)" :key="item.value" v-bind="item" />
        </el-select>
      </el-form-item>
      <el-form-item label="工单结论">
        <el-select v-model="verdict" placeholder="保持未判定" aria-label="工单结论">
          <el-option v-for="item in VERDICT_OPTIONS" :key="item.value" v-bind="item" />
        </el-select>
      </el-form-item>
    </template>
  </RecordDialog>
</template>
