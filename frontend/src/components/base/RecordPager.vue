<script setup lang="ts">
import { computed } from 'vue';

const props = defineProps<{ total: number; offset: number; limit: number; busy?: boolean }>();
const emit = defineEmits<{ change: [offset: number] }>();
const current = computed(() => Math.floor(props.offset / props.limit) + 1);
</script>

<template>
  <div v-if="total > limit || offset > 0" class="record-pager row">
    <span class="muted">共 {{ total }} 条</span>
    <el-pagination
      small
      :disabled="busy"
      layout="prev, pager, next"
      :pager-count="5"
      :page-size="limit"
      :total="total"
      :current-page="current"
      @current-change="emit('change', ($event - 1) * limit)"
    />
    <el-button v-if="offset >= total" size="small" @click="emit('change', 0)">返回首页</el-button>
  </div>
</template>

<style scoped>
.record-pager {
  justify-content: flex-end;
  margin-top: var(--spacing-16);
  font-size: var(--text-body-sm);
}
</style>
