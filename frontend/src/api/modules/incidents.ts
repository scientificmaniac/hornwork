import { getJson } from '@/api/client';
import type { RecordPage } from '@/composables/useRecordList';
import type { Incident, IncidentDetail } from '@/types/incidents';

export const incidentsApi = {
  list: (params: Record<string, unknown>) =>
    getJson<RecordPage<Incident>>('/api/incidents', params),
  detail: (caseId: string, params: Record<string, unknown>) =>
    getJson<IncidentDetail>('/api/incidents/detail', { ...params, case_id: caseId }),
};
