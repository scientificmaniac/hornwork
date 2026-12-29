<script setup lang="ts">
import { ref } from 'vue';

import type { RecordRef, Review, SaveReview } from '@/types/records';
import { formatTime } from '@/utils/format';
import { outcomeLabels, refLabel } from '@/utils/records';
import RecordDialog from './RecordDialog.vue';
import RecordPager from './RecordPager.vue';

const props = defineProps<{
  target: string;
  items: Review[];
  total: number;
  limit: number;
  offset: number;
  busy: boolean;
  options: RecordRef[];
  writable: boolean;
  submit: SaveReview;
}>();
const emit = defineEmits<{ saved: []; page: [offset: number] }>();
const editing = ref(false);
const due = ref('');
const outcome = ref('inconclusive');
const refs = ref<string[]>([]);

function open() {
  due.value = '';
  outcome.value = 'inconclusive';
  refs.value = [];
  editing.value = true;
}

function save(summary: string, requestId: string) {
  return props.submit({
    summary,
    outcome: outcome.value,
    next_due: due.value || null,
    request_id: requestId,
    evidence_refs: props.options.filter((item) => refs.value.includes(refLabel(item))),
  });
}
</script>

<template>
  <el-card shadow="never" class="reviews">
    <template #header>
      <div class="row">
        <strong>人工复查 · {{ total }}</strong>
        <el-button v-if="writable" :disabled="busy" @click="open">添加复查</el-button>
      </div>
    </template>
    <span v-if="!items.length" class="muted">本页暂无复查记录。</span>
    <article v-for="review in items" :key="review.review_id">
      <div class="row">
        <strong>{{ outcomeLabels[review.outcome] || '结论未知' }}</strong>
        <span>{{ review.actor }} · {{ formatTime(review.ts) }}</span>
        <span v-if="review.next_due" class="muted">下次复查 {{ review.next_due.slice(0, 10) }}</span>
      </div>
      <p>{{ review.summary }}</p>
      <div v-if="review.evidence_refs.length" class="muted">
        当时引用 {{ review.evidence_refs.map(refLabel).join('、') }}
      </div>
    </article>
    <RecordPager
      :limit="limit"
      :total="total"
      :offset="offset"
      :busy="busy"
      @change="emit('page', $event)"
    />
    <RecordDialog
      v-if="editing && writable"
      title="添加复查"
      :target="target"
      text-label="复查说明"
      hint="仅保存本次人工意见。不会修改原记录的状态或触发其他操作。"
      :max-length="2000"
      :submit="save"
      @close="editing = false"
      @saved="emit('saved')"
    >
      <el-form-item label="复查结论">
        <el-select v-model="outcome" aria-label="复查结论">
          <el-option v-for="(label, key) in outcomeLabels" :key="key" :label="label" :value="key" />
        </el-select>
      </el-form-item>
      <el-form-item v-if="options.length" label="引用本页证据（可选）">
        <el-select v-model="refs" multiple aria-label="引用本页证据" placeholder="选择已核实的记录">
          <el-option
            v-for="item in options"
            :key="refLabel(item)"
            :value="refLabel(item)"
            :label="refLabel(item)"
          />
        </el-select>
      </el-form-item>
      <el-form-item label="下次复查日期（可选）">
        <el-date-picker
          v-model="due"
          type="date"
          value-format="YYYY-MM-DD"
          placeholder="选择日期"
        />
      </el-form-item>
    </RecordDialog>
  </el-card>
</template>

<style scoped>
article {
  overflow-wrap: anywhere;
}
article + article {
  border-top: 1px solid var(--border-soft);
  padding-top: var(--spacing-12);
  margin-top: var(--spacing-12);
}
p {
  white-space: pre-wrap;
  margin: var(--spacing-8) 0;
}
</style>
