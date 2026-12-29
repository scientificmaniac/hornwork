import { reactive, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import { useAsync } from './useAsync';

export interface RecordPage<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
  ts: string;
}

/** 只保留已知的筛选项。返回列表时恢复上一次提交的条件和页码。 */
export function listParams(keys: readonly string[], query: Record<string, unknown>) {
  const params: Record<string, string> = {};
  for (const key of keys) {
    const raw = query[key];
    params[key] = typeof raw === 'string' ? raw.trim() : '';
  }
  const raw = Number(query.offset);
  const offset = Number.isSafeInteger(raw) && raw >= 0 && raw < 1e10 ? raw : 0;
  return { ...params, offset, limit: 20 };
}

export function useRecordList<T extends RecordPage<unknown>>(
  keys: readonly string[],
  fetch: (params: Record<string, unknown>) => Promise<T>,
) {
  const route = useRoute();
  const router = useRouter();
  const path = route.path;
  const filter = reactive<Record<string, string>>({});
  const { data, run, loading, error } = useAsync<T | null>(null);

  function reload() {
    const params = listParams(keys, route.query);
    for (const key of keys) filter[key] = String(route.query[key] ?? '');
    return run(() => fetch(params));
  }

  function search(offset = 0) {
    const query: Record<string, string> = {};
    for (const key of keys) {
      const value = filter[key]?.trim();
      if (value) query[key] = value;
    }
    if (offset > 0) query.offset = String(offset);
    const target = { path, query };
    if (router.resolve(target).fullPath === route.fullPath) void reload();
    else void router.replace(target);
  }

  function reset() {
    for (const key of keys) filter[key] = '';
    search();
  }

  watch(
    () => route.fullPath,
    () => {
      if (route.path === path) void reload();
    },
    { immediate: true },
  );

  return { data, loading, error, filter, search, reset, reload };
}
