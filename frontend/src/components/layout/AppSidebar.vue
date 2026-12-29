<script setup lang="ts">
import { computed } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import { NAV } from '@/router/nav';
import { useAppStore } from '@/stores/app';
import { useAuthStore } from '@/stores/auth';

const app = useAppStore();
const auth = useAuthStore();
const route = useRoute();
const router = useRouter();

/** 当前激活的一级域（子路由归到父级高亮）。 */
const activeDomain = computed(() => `/${route.path.split('/')[1] ?? ''}`);

function navigate(path: string): void {
  if (route.path !== path) void router.push(path);
}
</script>

<template>
  <aside class="sidebar" :class="{ 'is-collapsed': app.sidebarCollapsed }">
    <div class="sidebar__brand">
      <span class="sidebar__mark" aria-hidden="true">H</span>
      <div v-show="!app.sidebarCollapsed" class="sidebar__brand-text">
        <div class="sidebar__name">Hornwork</div>
        <div class="sidebar__sub">纵深防御控制台</div>
      </div>
    </div>

    <nav class="sidebar__nav" aria-label="主导航">
      <template v-for="item in NAV" :key="item.path">
        <template v-if="!item.children">
          <button
            type="button"
            class="sidebar__item"
            :class="{ 'is-active': activeDomain === item.path }"
            :title="item.title"
            :aria-current="activeDomain === item.path ? 'page' : undefined"
            @click="navigate(item.path)"
          >
            <span class="sidebar__item-text">{{
              app.sidebarCollapsed ? item.title.slice(0, 1) : item.title
            }}</span>
          </button>
        </template>
        <template v-else>
          <div v-show="!app.sidebarCollapsed" class="sidebar__group">{{ item.title }}</div>
          <button
            v-for="child in item.children"
            :key="child.path"
            type="button"
            class="sidebar__item sidebar__item--child"
            :class="{ 'is-active': route.path === child.path }"
            :title="`${item.title} / ${child.title}`"
            :aria-current="route.path === child.path ? 'page' : undefined"
            @click="navigate(child.path)"
          >
            <span class="sidebar__item-text">{{ child.title }}</span>
          </button>
        </template>
      </template>
    </nav>

    <div class="sidebar__foot">
      <div v-show="!app.sidebarCollapsed" class="sidebar__user">
        <span class="sidebar__user-name">{{ auth.username || '未登录' }}</span>
        <span class="sidebar__user-loa">{{ auth.displayLoa }}</span>
      </div>
      <button
        type="button"
        class="sidebar__collapse"
        :aria-label="app.sidebarCollapsed ? '展开侧栏' : '收起侧栏'"
        :aria-expanded="!app.sidebarCollapsed"
        @click="app.toggleSidebar()"
      >
        {{ app.sidebarCollapsed ? '»' : '«' }}
      </button>
    </div>
  </aside>
</template>

<style scoped>
/* 侧栏：白底 + 右侧 1px 描边，与页面同源，靠描边建立层级（标准做法）。 */
.sidebar {
  width: 232px;
  flex: 0 0 232px;
  background: var(--frame-bg);
  border-right: 1px solid var(--frame-border);
  color: var(--frame-text);
  display: flex;
  flex-direction: column;
  transition: width var(--motion-base), flex-basis var(--motion-base);
}

.sidebar.is-collapsed {
  width: 68px;
  flex-basis: 68px;
}

/* ---- 品牌区 ---- */
.sidebar__brand {
  display: flex;
  align-items: center;
  gap: var(--spacing-12);
  padding: var(--spacing-16);
  border-bottom: 1px solid var(--frame-border);
  min-height: 64px;
  overflow: hidden;
}

.sidebar__mark {
  flex: 0 0 32px;
  width: 32px;
  height: 32px;
  border-radius: var(--radius-buttons);
  background: var(--color-corporate-blue);
  color: #fff;
  font-weight: var(--font-weight-bold);
  font-size: var(--text-body-sm);
  display: grid;
  place-items: center;
  letter-spacing: 0;
}

.sidebar__brand-text {
  min-width: 0;
}

.sidebar__name {
  font-size: var(--text-body-sm);
  font-weight: var(--font-weight-semibold);
  color: var(--text-strong);
  white-space: nowrap;
  line-height: 1.3;
}

.sidebar__sub {
  font-size: var(--text-label);
  color: var(--text-faint);
  white-space: nowrap;
  line-height: 1.4;
}

/* ---- 导航 ---- */
.sidebar__nav {
  flex: 1;
  overflow-y: auto;
  padding: var(--spacing-12) var(--spacing-8);
}

.sidebar__group {
  font-size: var(--text-label);
  font-weight: var(--font-weight-medium);
  letter-spacing: var(--tracking-label);
  text-transform: uppercase;
  color: var(--text-faint);
  padding: var(--spacing-16) var(--spacing-12) var(--spacing-8);
}

.sidebar__item {
  display: block;
  width: 100%;
  text-align: left;
  border: 0;
  background: transparent;
  color: var(--frame-text);
  padding: 8px var(--spacing-12);
  border-radius: var(--radius-buttons);
  font-size: var(--text-body-sm);
  font-weight: var(--font-weight-medium);
  font-family: inherit;
  cursor: pointer;
  margin-bottom: 2px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  transition: background-color var(--motion-fast), color var(--motion-fast);
}

.sidebar__item:hover {
  background: var(--frame-bg-soft);
  color: var(--text-strong);
}

.sidebar__item.is-active {
  background: var(--frame-active);
  color: var(--color-corporate-blue);
  font-weight: var(--font-weight-semibold);
}

.sidebar__item--child {
  padding-left: var(--spacing-24);
  font-size: 13px;
}

.is-collapsed .sidebar__item--child,
.is-collapsed .sidebar__item {
  padding-left: 0;
  text-align: center;
}

/* ---- 底部 ---- */
.sidebar__foot {
  border-top: 1px solid var(--frame-border);
  padding: var(--spacing-12);
  display: flex;
  flex-direction: column;
  gap: var(--spacing-8);
  overflow: hidden;
}

.sidebar__user {
  display: flex;
  flex-direction: column;
  gap: 2px;
  overflow: hidden;
  padding: 0 2px;
}

.sidebar__user-name {
  font-size: var(--text-body-sm);
  font-weight: var(--font-weight-medium);
  color: var(--text-strong);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.sidebar__user-loa {
  font-size: var(--text-label);
  color: var(--text-faint);
}

.sidebar__collapse {
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--text-muted);
  border-radius: var(--radius-buttons);
  padding: 5px 8px;
  font-size: var(--text-body-sm);
  font-family: inherit;
  cursor: pointer;
  width: 100%;
  transition: background-color var(--motion-fast), color var(--motion-fast),
    border-color var(--motion-fast);
}

.sidebar__collapse:hover {
  color: var(--color-corporate-blue);
  border-color: var(--color-corporate-blue);
  background: var(--frame-active);
}

.sidebar__collapse:focus-visible {
  outline: none;
  box-shadow: var(--focus-ring);
}

/* 窄屏：侧栏浮层改为更窄的常驻，避免挤压内容 */
@media (max-width: 720px) {
  .sidebar {
    width: 68px;
    flex-basis: 68px;
  }
}
</style>
