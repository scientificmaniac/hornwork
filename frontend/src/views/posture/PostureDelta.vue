<script setup lang="ts">
import type { Change } from '@/types/posture';
import { deltaText, riskLabels } from '@/utils/posture';

defineProps<{ delta: Change }>();
</script>

<template>
  <div class="changes">
    <el-tag v-if="delta.state === 'partial'" type="warning">部分可比</el-tag>
    <span v-if="delta.state === 'unknown' || delta.state === 'baseline'">{{
      deltaText(delta)
    }}</span>
    <template v-else>
      <div class="row">
        <strong>新增 {{ delta.new }}</strong>
        <span v-if="delta.state === 'comparable'">已修复 {{ delta.fixed }}</span>
        <span v-else>修复待核实 {{ delta.unverified ?? 0 }}</span>
        <span>仍存在 {{ delta.persisting }}</span>
        <el-tag :type="delta.regressed ? 'danger' : 'info'">回归 {{ delta.regressed }}</el-tag>
      </div>
      <div class="muted">
        上期 {{ delta.previous_id }} · 最高级别
        {{ riskLabels[delta.previous_highest || 'unknown'] }} →
        {{ riskLabels[delta.highest || 'unknown'] }} · 覆盖变化
        {{ ((delta.coverage_change ?? 0) * 100).toFixed(1) }} 个百分点
      </div>
    </template>
  </div>
</template>

<style scoped>
.changes {
  display: grid;
  gap: var(--spacing-8);
  justify-items: start;
  overflow-wrap: anywhere;
}
</style>
