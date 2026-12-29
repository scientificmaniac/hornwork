import { getJson, postJson } from '@/api/client';
import type { RecordPage } from '@/composables/useRecordList';
import type { Incident, IncidentAction, IncidentDetail } from '@/types/incidents';
import type { RecordChange } from '@/types/records';

const endpoints: Record<IncidentAction, string> = {
  confirm: 'links',
  reject: 'links/reject',
  revoke: 'links/revoke',
  notes: 'notes',
  status: 'status',
  reviews: 'reviews',
};

export const incidentsApi = {
  list: (params: Record<string, unknown>) =>
    getJson<RecordPage<Incident>>('/api/incidents', params),
  detail: (caseId: string, params: Record<string, unknown>) =>
    getJson<IncidentDetail>('/api/incidents/detail', { ...params, case_id: caseId }),
  save: (caseId: string, action: IncidentAction, body: Record<string, unknown>) =>
    postJson<RecordChange>('/api/incidents/' + endpoints[action], { ...body, case_id: caseId }),
};
