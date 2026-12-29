import { getJson } from '@/api/client';
import type { PostureList, PostureDetail, PostureHistory } from '@/types/posture';

export const postureApi = {
  list: (params: Record<string, unknown>) => getJson<PostureList>('/api/posture', params),
  detail: (assetId: string, offset: number) =>
    getJson<PostureDetail>('/api/posture/detail', { asset_id: assetId, offset, limit: 10 }),
  history: (assetId: string, offset: number) =>
    getJson<PostureHistory>('/api/posture/history', { asset_id: assetId, offset, limit: 10 }),
};
