<script setup lang="ts">
import { ref } from 'vue';
import { ElMessage } from 'element-plus';

import { describeError } from '@/composables/useAsync';
import type { RecordChange } from '@/types/records';

const props = defineProps<{
  title: string;
  target: string;
  hint: string;
  textLabel?: string;
  maxLength?: number;
  disabled?: boolean;
  submit: (text: string, requestId: string) => Promise<RecordChange>;
}>();
const emit = defineEmits<{ close: []; saved: [] }>();
const visible = ref(true);
const busy = ref(false);
const error = ref('');
const text = ref('');
// 一次打开对应一个请求编号。响应丢失后的原样重试不会重复追加记录。
const requestId = crypto.randomUUID();

async function save() {
  if (busy.value || props.disabled || (props.textLabel && !text.value.trim())) return;
  busy.value = true;
  error.value = '';
  try {
    const response = await props.submit(text.value.trim(), requestId);
    ElMessage.success(response.changed ? '记录已保存' : '记录未变化');
    visible.value = false;
    emit('saved');
  } catch (cause) {
    error.value = describeError(cause);
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <el-dialog
    v-model="visible"
    :title="title"
    width="min(520px, 94vw)"
    append-to-body
    :close-on-click-modal="false"
    :close-on-press-escape="!busy"
    :show-close="!busy"
    @closed="emit('close')"
  >
    <el-form label-position="top" :disabled="busy" @submit.prevent="save">
      <strong class="subject">{{ target }}</strong>
      <p class="muted">{{ hint }}</p>
      <slot />
      <el-form-item v-if="textLabel" :label="textLabel" required>
        <el-input
          v-model="text"
          type="textarea"
          :rows="4"
          :aria-label="textLabel"
          :maxlength="maxLength || 1000"
          show-word-limit
          placeholder="请填写核对依据，勿粘贴凭据或原始日志"
        />
      </el-form-item>
      <el-alert v-if="error" type="error" :title="error" :closable="false" />
    </el-form>
    <template #footer>
      <el-button :disabled="busy" @click="visible = false">取消</el-button>
      <el-button
        type="primary"
        :loading="busy"
        :disabled="disabled || (!!textLabel && !text.trim())"
        @click="save"
      >
        确认提交
      </el-button>
    </template>
  </el-dialog>
</template>

<style scoped>
.subject {
  overflow-wrap: anywhere;
}
p {
  margin: var(--spacing-12) 0 var(--spacing-16);
}
</style>
