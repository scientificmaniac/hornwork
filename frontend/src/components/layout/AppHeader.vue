<script setup lang="ts">
import { computed, ref } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { ElMessageBox } from 'element-plus';

import { useAppStore } from '@/stores/app';
import { useAuthStore } from '@/stores/auth';
import { useReport } from '@/composables/useReport';

const app = useAppStore();
const auth = useAuthStore();
const route = useRoute();
const router = useRouter();
const report = useReport();

const reloading = ref(false);

const title = computed(() => String(route.meta.title ?? '控制台'));
/** 降级认证提示：`degraded=true` 时顶栏常驻告警。 */
const degradedHint = computed(() =>
  auth.degradedReason ? `降级认证：${auth.degradedReason}` : '',
);

async function logout(): Promise<void> {
  try {
    await ElMessageBox.confirm('确认退出当前会话？', '退出登录', {
      confirmButtonText: '退出',
      cancelButtonText: '取消',
      type: 'warning',
    });
  } catch {
    return;
  }
  await auth.logout();
  await router.replace({ name: 'login' });
}

async function exportAlerts(): Promise<void> {
  reloading.value = true;
  try {
    await report.exportAs('alerts', 'jsonl', '24h');
  } finally {
    reloading.value = false;
  }
}
</script>

<template>
  <header class="header">
    <h1 class="header__title">{{ title }}</h1>
    <span v-if="degradedHint" class="header__degraded">{{ degradedHint }}</span>
    <div class="header__meta">
      <span v-if="auth.info" class="header__user" :title="`用户 ${auth.username}`">
        <span class="header__user-name">{{ auth.username }}</span>
        <span class="header__loa">{{ auth.displayLoa }}</span>
      </span>
      <el-button size="small" text :loading="reloading" @click="exportAlerts">
        导出告警
      </el-button>
      <el-button size="small" text @click="app.toggleTheme()">
        {{ app.isDark ? '浅色' : '深色' }}
      </el-button>
      <el-button size="small" @click="logout">退出</el-button>
    </div>
  </header>
</template>

<style scoped>
/* 顶栏：64px、白底、底部 1px 描边、无阴影（标准做法）。 */
.header {
  height: 64px;
  flex: 0 0 64px;
  background: var(--surface);
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  gap: var(--spacing-16);
  padding: 0 var(--spacing-32);
}

.header__title {
  margin: 0;
  font-size: var(--text-subheading);
  font-weight: var(--font-weight-semibold);
  line-height: var(--leading-subheading);
  letter-spacing: normal;
  color: var(--text-strong);
  white-space: nowrap;
}

.header__degraded {
  font-size: var(--text-label);
  font-weight: var(--font-weight-medium);
  color: var(--badge-warning-fg);
  background: var(--badge-warning-bg);
  border-radius: var(--radius-badges);
  padding: 3px 10px;
  white-space: nowrap;
}

.header__meta {
  margin-left: auto;
  display: flex;
  align-items: center;
  gap: var(--spacing-8);
}

.header__user {
  display: inline-flex;
  align-items: center;
  gap: var(--spacing-8);
  margin-right: var(--spacing-8);
  font-size: var(--text-body-sm);
  color: var(--text-muted);
}

.header__user-name {
  color: var(--text-strong);
  font-weight: var(--font-weight-medium);
}

.header__loa {
  font-family: var(--font-mono);
  font-size: var(--text-label);
  color: var(--text-faint);
  background: var(--surface-alt);
  border: 1px solid var(--border-soft);
  border-radius: var(--radius-badges);
  padding: 1px 8px;
}

@media (max-width: 900px) {
  .header {
    padding: 0 var(--spacing-16);
  }

  .header__user {
    display: none;
  }
}
</style>
