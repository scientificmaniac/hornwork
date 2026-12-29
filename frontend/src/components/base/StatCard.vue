<script setup lang="ts">
import { computed } from 'vue';

import type { Tone } from '@/types/common';

const props = withDefaults(
  defineProps<{
    label: string;
    value: string | number;
    hint?: string;
    tone?: Tone;
  }>(),
  { hint: '', tone: 'neutral' },
);

const hintText = computed(() => props.hint ?? '');
</script>

<template>
  <div class="stat-card" :data-tone="props.tone">
    <span class="stat-card__dot" aria-hidden="true" />
    <div class="stat-card__label">{{ props.label }}</div>
    <div class="stat-card__value">{{ props.value }}</div>
    <div v-if="hintText" class="stat-card__hint">{{ hintText }}</div>
  </div>
</template>

<style scoped>
/* 标准卡片：白底、1px 描边、12px 圆角、一级阴影、24px 内边距；
   hover 阴影升到 md 并上浮 2px。语义靠左上小圆点表达，不用整条色边。 */
.stat-card {
  position: relative;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-cards);
  padding: var(--spacing-24);
  min-width: 0;
  box-shadow: var(--elevation-rest);
  transition: box-shadow var(--motion-base), transform var(--motion-base),
    border-color var(--motion-base);
}

.stat-card:hover {
  box-shadow: var(--elevation-hover);
  transform: translateY(-2px);
}

.stat-card__dot {
  display: block;
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--color-slate);
  margin-bottom: var(--spacing-12);
}

.stat-card[data-tone='danger'] .stat-card__dot {
  background: var(--tone-danger);
}

.stat-card[data-tone='warning'] .stat-card__dot {
  background: var(--tone-warning);
}

.stat-card[data-tone='success'] .stat-card__dot {
  background: var(--tone-success);
}

.stat-card[data-tone='info'] .stat-card__dot {
  background: var(--color-corporate-blue);
}

.stat-card__label {
  font-size: var(--text-label);
  font-weight: var(--font-weight-medium);
  letter-spacing: var(--tracking-label);
  text-transform: uppercase;
  color: var(--text-muted);
}

.stat-card__value {
  margin-top: var(--spacing-8);
  font-size: var(--text-heading);
  font-weight: var(--font-weight-bold);
  line-height: var(--leading-heading);
  letter-spacing: var(--tracking-heading);
  color: var(--text-strong);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.stat-card__hint {
  margin-top: var(--spacing-8);
  font-size: var(--text-body-sm);
  color: var(--text-faint);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

@media (prefers-reduced-motion: reduce) {
  .stat-card:hover {
    transform: none;
  }
}
</style>
