<script setup lang="ts">
import { onMounted } from 'vue';

import AppHeader from '@/components/layout/AppHeader.vue';
import AppSidebar from '@/components/layout/AppSidebar.vue';
import { useAppStore } from '@/stores/app';

const app = useAppStore();

onMounted(() => {
  // 主题在挂载时落到 <html data-theme>，避免首屏闪烁（index.html 里没有内联脚本）
  app.applyTheme();
});
</script>

<template>
  <div class="layout">
    <AppSidebar />
    <div class="layout__main">
      <AppHeader />
      <main class="layout__content">
        <div class="layout__inner">
          <router-view v-slot="{ Component }">
            <component :is="Component" />
          </router-view>
        </div>
      </main>
    </div>
  </div>
</template>

<style scoped>
.layout {
  display: flex;
  height: 100%;
  overflow: hidden;
}

.layout__main {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
}

.layout__content {
  flex: 1;
  overflow: auto;
  padding: var(--spacing-32) var(--spacing-32) var(--spacing-64);
}

/* 内容上限 1120px 居中（标准 Page max-width）；窄屏退化为 100%。 */
.layout__inner {
  width: 100%;
  max-width: var(--page-max-width);
  margin: 0 auto;
}

@media (max-width: 900px) {
  .layout__content {
    padding: var(--spacing-16) var(--spacing-16) var(--spacing-48);
  }
}
</style>
