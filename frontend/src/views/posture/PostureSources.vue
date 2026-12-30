<script setup lang="ts">
import type { AssetSources } from '@/types/posture';
import { formatTime } from '@/utils/format';
import { sourceLabel } from '@/utils/posture';

defineProps<{ sources: AssetSources }>();

const domains: Record<string, string> = {
  D1: '服务',
  D2: '系统补丁',
  D3: '组件',
  D4: '配置基线',
  D5: 'TLS 配置',
  D6: 'Web',
};
</script>

<template>
  <el-card shadow="never">
    <template #header>来源与覆盖缺口</template>
    <dl>
      <div>
        <dt>资产身份</dt>
        <dd>
          {{ sourceLabel(sources.identity.state) }}
          <span v-if="sources.identity.conflicts.length">
            · {{ sources.identity.conflicts.join('、') }}</span>
        </dd>
      </div>
      <div>
        <dt>扫描记录</dt>
        <dd>
          {{ sourceLabel(sources.scan.state) }} · {{ sources.scan.snapshot_id || '暂无快照' }} ·
          {{ formatTime(sources.scan.ts) }}
        </dd>
        <dd v-if="sources.scan.domains" class="row">
          <span v-for="(state, key) in sources.scan.domains" :key="key">{{ domains[key] || key }} {{ sourceLabel(state) }}</span>
        </dd>
      </div>
      <div>
        <dt>开放问题</dt>
        <dd>
          {{ sourceLabel(sources.findings.state) }} · 需核对时效
          {{ sources.findings.historical }} 条
        </dd>
      </div>
      <div>
        <dt>配置检查</dt>
        <dd>
          配置类开放问题 {{ sources.configuration.open }} 条 ·
          {{ sourceLabel(sources.configuration.state) }}
        </dd>
      </div>
      <div>
        <dt>文件完整性</dt>
        <dd>
          {{ sourceLabel(sources.fim.state) }} · 基线 {{ sources.fim.baseline_count ?? '未知' }} 条
          · 已记录偏差 {{ sources.fim.changes ?? '未知' }} 条
          <span v-if="sources.fim.last_event">
            · 最近事件 {{ formatTime(sources.fim.last_event) }}</span>
          <span v-if="sources.fim.limited"> · 结果已截断</span>
        </dd>
      </div>
      <div>
        <dt>加固记录</dt>
        <dd>{{ sourceLabel(sources.hardening.state) }} · 场景标记不能自动确定资产归属</dd>
      </div>
      <div>
        <dt>关联事件</dt>
        <dd>
          {{ sourceLabel(sources.incidents.state) }} · 待确认告警不计入资产风险
          <div v-for="item in sources.incidents.items" :key="item.case_id">
            <router-link :to="{ name: 'incident-detail', query: { case_id: item.case_id } }">
              {{
                item.case_id
              }}
            </router-link>
          </div>
        </dd>
      </div>
      <div>
        <dt>人工复查</dt>
        <dd>{{ sourceLabel(sources.reviews.state) }}</dd>
      </div>
    </dl>
  </el-card>
</template>

<style scoped>
dl {
  margin: 0;
}
dl > div {
  display: grid;
  grid-template-columns: 108px 1fr;
  gap: 6px;
  padding: var(--spacing-12) 0;
  border-bottom: 1px solid var(--border-soft);
}
dl > div:last-child {
  border-bottom: 0;
}
dt {
  color: var(--text-muted);
}
dd {
  grid-column: 2;
  margin: 0;
}
@media (max-width: 680px) {
  dl > div {
    display: block;
  }
}
</style>
