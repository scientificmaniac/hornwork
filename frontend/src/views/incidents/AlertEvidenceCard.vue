<script setup lang="ts">
import type { AlertEvidence } from '@/types/incidents';
import { formatTime } from '@/utils/format';
import { basisLabel, evidenceLabel } from '@/utils/incidents';

defineProps<{ item: AlertEvidence; caseId: string }>();
</script>

<template>
  <article class="evidence">
    <div class="row">
      <el-tag :type="item.status === 'confirmed' ? 'info' : 'warning'">
        {{ item.status === 'confirmed' ? '已确认' : '待确认' }}
      </el-tag>
      <strong>{{ item.rule_name || item.rule_id }}</strong>
      <span>{{ basisLabel[item.basis] }}</span>
      <span v-if="item.role">{{ item.role === 'trigger_alert' ? '主告警' : '补充告警' }}</span>
      <el-tag v-if="item.possible_recurrence" type="warning">已关闭工单可能复发</el-tag>
    </div>
    <ol class="chain">
      <li>
        <strong>{{ evidenceLabel[item.evidence_state] }}</strong>
        <div v-if="item.event_id" class="mono">{{ item.event_id }}</div>
        <template v-if="item.event">
          <div>{{ item.event.event_type }} · {{ item.event.source_layer }}</div>
          <time>{{ formatTime(item.event.ts) }}</time>
        </template>
        <span v-else-if="item.event_type">关联时摘要 · {{ item.event_type }} · {{ formatTime(item.event_ts) }}</span>
      </li>
      <li>
        <strong>告警 {{ item.alert_id }} · L{{ item.level }}</strong>
        <div v-if="item.alert_available === false">原始告警不可用，仅保留摘要</div>
        <div>{{ item.rule_id }} · {{ item.rule_version || '版本未知' }} · {{ item.engine }}</div>
        <div>{{ item.host_conflict ? '主机身份冲突' : item.host_id || '主机未确定' }}</div>
        <time>{{ formatTime(item.ts) }}</time>
      </li>
      <li>
        <strong>工单 {{ caseId }}</strong>
        <div>{{ item.status === 'confirmed' ? '人工关联' : '关联尚待人工核实' }}</div>
        <div v-if="item.actor">{{ item.actor }} · {{ formatTime(item.confirmed_at) }}</div>
        <div v-if="item.candidate_basis" class="muted">
          原依据 · {{ basisLabel[item.candidate_basis] }}
        </div>
        <p v-if="item.reason">{{ item.reason }}</p>
        <slot />
      </li>
    </ol>
  </article>
</template>

<style scoped>
.evidence {
  padding: var(--spacing-16) 0;
  border-bottom: 1px solid var(--border-soft);
  overflow-wrap: anywhere;
  font-size: var(--text-body-sm);
}
.chain {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 220px), 1fr));
  gap: var(--spacing-16);
  list-style: none;
  margin: var(--spacing-12) 0 0;
  padding: 0;
}
.chain li {
  border-left: 2px solid var(--border);
  padding-left: var(--spacing-12);
}
.chain li:last-child {
  border-left-style: dashed;
}
time {
  color: var(--text-muted);
  font-family: var(--font-mono);
  font-size: var(--text-label);
}
</style>
