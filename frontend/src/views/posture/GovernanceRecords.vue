<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { ElMessage } from 'element-plus';
import { getJson, postJson } from '@/api/client';
import RecordPager from '@/components/base/RecordPager.vue';
import { useAsync, describeError } from '@/composables/useAsync';
import { useAuthStore } from '@/stores/auth';
import type { Change } from '@/types/posture';
import { formatTime, formatPercent } from '@/utils/format';
import { outcomeLabels, writePermission } from '@/utils/records';
import PostureDelta from './PostureDelta.vue';

interface Records {
    inventory: { namespace: string; alias: string }[];
    aliases: {
        alias_id: string;
        namespace: string;
        alias: string;
        reason: string;
        actor: string;
    }[];
    snapshots: {
        snapshot_id: string;
        ts: string;
        actor: string;
        summary: { open_count: number; coverage: number };
        delta: Change;
    }[];
    reviews: {
        review_id: string;
        ts: string;
        actor: string;
        summary: string;
        outcome: string;
        next_due?: string;
        evidence_refs: { ref_id: string }[];
    }[];
    snapshot_total: number;
    review_total: number;
}
const props = defineProps<{ assetId: string }>();
const emit = defineEmits<{ changed: [] }>();
const auth = useAuthStore();
const access = computed(() => writePermission(auth.role, auth.loa));
const { data, error, loading, run } = useAsync<Records | null>(null);
const offset = ref(0),
    busy = ref(false),
    reason = ref(''),
    alias = ref(''),
    namespace = ref('host_id');
const summary = ref(''),
    outcome = ref('inconclusive'),
    due = ref(''),
    evidence = ref('');
const names = {
    host_id: '主机 ID',
    hostname: '主机名',
    ip: 'IP 地址',
    harden_asset: '加固场景标识',
};
function load(start = 0) {
    offset.value = start;
    evidence.value = '';
    return run(() =>
        getJson<Records>('/api/posture/records', {
            asset_id: props.assetId,
            limit: 5,
            offset: start,
        }),
    );
}
async function save(
    action: 'refresh' | 'aliases' | 'reviews',
    fields: Record<string, unknown> = {},
) {
    if (busy.value) return;
    busy.value = true;
    try {
        const result = await postJson<{ changed: boolean }>('/api/posture/' + action, {
            asset_id: props.assetId,
            ...fields,
        });
        ElMessage.success(result.changed ? '记录已保存' : '输入未变，沿用已有记录');
        if (action === 'aliases') {
            reason.value = '';
            alias.value = '';
        }
        if (action === 'reviews') {
            summary.value = '';
            due.value = '';
        }
        await load();
        emit('changed');
    } catch (e) {
        ElMessage.error(describeError(e));
    } finally {
        busy.value = false;
    }
}
onMounted(() => load());
</script>
<template>
    <el-card shadow="never" v-loading="loading">
        <template #header
            ><div class="row">
                <strong>资产治理</strong>
                <el-button
                    v-if="access.writable"
                    type="primary"
                    :loading="busy"
                    @click="save('refresh')"
                    >重算并保存快照</el-button
                >
                <span class="muted">仅汇总已有记录，不触发扫描或加固</span>
            </div></template
        >
        <el-alert v-if="error" type="error" :title="error"
            ><el-button @click="load()">重试</el-button></el-alert
        >
        <template v-else-if="data">
            <p v-if="!access.writable" class="muted">
                {{ access.needsStrongAuth ? '完成强认证后可写入' : '当前角色只读' }}
            </p>
            <el-tabs>
                <el-tab-pane :label="'态势快照 · ' + data.snapshot_total">
                    <p v-if="!data.snapshots.length">本页没有快照。首次重算将建立基线。</p>
                    <article v-for="s in data.snapshots" :key="s.snapshot_id">
                        <strong>{{ formatTime(s.ts) }} · {{ s.actor }}</strong> · 开放
                        {{ s.summary.open_count }} · 覆盖 {{ formatPercent(s.summary.coverage) }}
                        <div class="muted">{{ s.snapshot_id }}</div>
                        <PostureDelta :delta="s.delta" />
                    </article>
                </el-tab-pane>
                <el-tab-pane :label="'人工复查 · ' + data.review_total">
                    <div v-if="access.writable" class="stack">
                        <div class="row">
                            <el-select v-model="outcome" aria-label="复查结论"
                                ><el-option
                                    v-for="(label, id) in outcomeLabels"
                                    :key="id"
                                    :value="id"
                                    :label="label"
                            /></el-select>
                            <el-select
                                v-model="evidence"
                                clearable
                                placeholder="引用本页快照（可选）"
                                ><el-option
                                    v-for="s in data.snapshots"
                                    :key="s.snapshot_id"
                                    :value="s.snapshot_id"
                                    :label="formatTime(s.ts) + ' · ' + s.snapshot_id.slice(0, 8)"
                            /></el-select>
                            <el-date-picker
                                v-model="due"
                                type="datetime"
                                placeholder="下次复查（可选）"
                            />
                        </div>
                        <el-input
                            v-model="summary"
                            type="textarea"
                            maxlength="2000"
                            placeholder="记录依据与下一步。复查不会改变工单状态。"
                        />
                        <div>
                            <el-button
                                type="primary"
                                :disabled="busy || !summary.trim()"
                                @click="
                                    save('reviews', {
                                        summary,
                                        outcome,
                                        next_due: due || null,
                                        evidence_refs: evidence
                                            ? [{ ref_type: 'posture_snapshot', ref_id: evidence }]
                                            : [],
                                    })
                                "
                                >保存复查</el-button
                            >
                        </div>
                    </div>
                    <article v-for="r in data.reviews" :key="r.review_id">
                        <strong>{{ outcomeLabels[r.outcome] }} · {{ r.actor }}</strong> ·
                        {{ formatTime(r.ts) }}
                        <el-tag v-if="r.next_due">下次 {{ formatTime(r.next_due) }}</el-tag>
                        <p>{{ r.summary }}</p>
                        <span v-for="e in r.evidence_refs" :key="e.ref_id" class="muted"
                            >{{ e.ref_id }}
                        </span>
                    </article>
                </el-tab-pane>
                <el-tab-pane label="身份绑定">
                    <p>
                        有效主机标识
                        <el-tag v-for="a in data.inventory" :key="a.namespace + a.alias"
                            >{{ a.namespace }} · {{ a.alias }}</el-tag
                        >
                    </p>
                    <p class="muted">
                        加固场景标识会关联所有同名运行记录。仅在确认唯一归属后绑定。撤销前请填写原因。
                    </p>
                    <div v-if="access.writable" class="row">
                        <el-select v-model="namespace" aria-label="标识类型"
                            ><el-option
                                v-for="(label, id) in names"
                                :key="id"
                                :value="id"
                                :label="label"
                        /></el-select>
                        <el-input v-model="alias" placeholder="新标识" maxlength="256" />
                        <el-input v-model="reason" placeholder="绑定或撤销原因" maxlength="1000" />
                        <el-button
                            :disabled="busy || !alias.trim() || !reason.trim()"
                            @click="save('aliases', { namespace, alias, reason })"
                            >确认绑定</el-button
                        >
                    </div>
                    <article v-for="a in data.aliases" :key="a.alias_id">
                        {{ a.namespace }} · {{ a.alias }} · {{ a.actor }} · {{ a.reason }}
                        <el-button
                            v-if="access.writable"
                            text
                            type="danger"
                            :disabled="busy || !reason.trim()"
                            @click="save('aliases', { alias_id: a.alias_id, reason })"
                            >撤销</el-button
                        >
                    </article>
                </el-tab-pane>
            </el-tabs>
            <RecordPager
                :limit="5"
                :offset="offset"
                :total="Math.max(data.snapshot_total, data.review_total)"
                :busy="busy || loading"
                @change="load"
            />
        </template>
    </el-card>
</template>
<style scoped>
article {
    padding: 14px 0;
    border-bottom: 1px solid var(--el-border-color-lighter);
    overflow-wrap: anywhere;
}
.row {
    flex-wrap: wrap;
}
.el-input,
.el-select {
    width: min(230px, 100%);
}
</style>
