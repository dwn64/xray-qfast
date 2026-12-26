import { z } from 'zod';

import {
  ConntrackEntrySchema,
  DiagnosticReportSchema,
  NftBatchResultSchema,
  NftForwardBackupSchema,
  NftForwardOverviewSchema,
  NftForwardRuleViewSchema,
  NftKernelInspectSchema,
  NftRuleProbeReportSchema,
  SysctlStatusSchema,
  TargetProbeResultSchema,
  type ConntrackEntry,
  type DiagnosticReport,
  type NftForwardBackup,
  type NftForwardConfig,
  type NftForwardOverview,
  type NftForwardRule,
  type NftKernelInspect,
  type NftRuleProbeReport,
  type TargetProbeResult,
} from '@/schemas/nftForward';
import { HttpUtil, type Msg } from '@/utils';
import { parseMsg } from '@/utils/zodValidate';

const JSON_HEADERS = { headers: { 'Content-Type': 'application/json' } } as const;
const ConntrackListSchema = z.array(ConntrackEntrySchema);

export async function fetchNftOverview(): Promise<NftForwardOverview> {
  const msg = await HttpUtil.get('/panel/api/nftForward/overview', undefined, { silent: true });
  if (!msg?.success || !msg.obj) {
    throw new Error(msg?.msg || 'Failed to load NFTables forwarding overview');
  }
  const validated = parseMsg(msg, NftForwardOverviewSchema, 'nftForward/overview');
  return validated.obj!;
}

export async function saveNftConfig(body: NftForwardConfig) {
  const msg = await HttpUtil.post('/panel/api/nftForward/config', body, JSON_HEADERS);
  return parseMsg(msg, NftForwardOverviewSchema, 'nftForward/config');
}

export async function applyNftEngine() {
  const msg = await HttpUtil.post('/panel/api/nftForward/apply', {}, JSON_HEADERS);
  return parseMsg(msg, NftForwardOverviewSchema, 'nftForward/apply');
}

export async function flushNftEngine() {
  const msg = await HttpUtil.post('/panel/api/nftForward/flush', {}, JSON_HEADERS);
  return parseMsg(msg, NftForwardOverviewSchema, 'nftForward/flush');
}

export async function applyNftSysctl(body: { ipv4Forward: boolean; ipv6Forward: boolean }) {
  const msg = await HttpUtil.post('/panel/api/nftForward/sysctl', body, JSON_HEADERS);
  return parseMsg(msg, SysctlStatusSchema, 'nftForward/sysctl');
}

export async function addNftRule(body: NftForwardRule) {
  const msg = await HttpUtil.post('/panel/api/nftForward/rules/add', body, JSON_HEADERS);
  return parseMsg(msg, NftForwardRuleViewSchema, 'nftForward/rules/add');
}

export async function updateNftRule(id: number, body: NftForwardRule) {
  const msg = await HttpUtil.post(`/panel/api/nftForward/rules/update/${id}`, body, JSON_HEADERS);
  return parseMsg(msg, NftForwardRuleViewSchema, 'nftForward/rules/update');
}

export async function deleteNftRule(id: number): Promise<Msg<unknown>> {
  return HttpUtil.post(`/panel/api/nftForward/rules/del/${id}`, {}, JSON_HEADERS);
}

export async function setNftRuleEnable(id: number, enable: boolean): Promise<Msg<unknown>> {
  return HttpUtil.post(`/panel/api/nftForward/rules/setEnable/${id}`, { enable }, JSON_HEADERS);
}

export async function resetNftRuleTraffic(id: number): Promise<Msg<unknown>> {
  return HttpUtil.post(`/panel/api/nftForward/rules/resetTraffic/${id}`, {}, JSON_HEADERS);
}

export async function reorderNftRules(ids: number[]): Promise<Msg<unknown>> {
  return HttpUtil.post('/panel/api/nftForward/rules/reorder', { ids }, JSON_HEADERS);
}

export async function probeNftRule(id: number): Promise<Msg<NftRuleProbeReport>> {
  const msg = await HttpUtil.post(
    `/panel/api/nftForward/rules/probe/${id}`,
    {},
    { ...JSON_HEADERS, silent: true },
  );
  return parseMsg(msg, NftRuleProbeReportSchema, 'nftForward/rules/probe');
}

export async function probeNftTarget(
  address: string,
  port: number,
): Promise<Msg<TargetProbeResult>> {
  const msg = await HttpUtil.post(
    '/panel/api/nftForward/probeTarget',
    { address, port },
    { ...JSON_HEADERS, silent: true },
  );
  return parseMsg(msg, TargetProbeResultSchema, 'nftForward/probeTarget');
}

export async function quickAddNftRules(body: {
  text: string;
  groupName: string;
  snatMode: string;
}) {
  const msg = await HttpUtil.post('/panel/api/nftForward/rules/quickAdd', body, JSON_HEADERS);
  return parseMsg(msg, NftBatchResultSchema, 'nftForward/rules/quickAdd');
}

export async function bulkNftRules(body: {
  action: 'enable' | 'disable' | 'delete' | 'resetTraffic' | 'setGroup' | 'probe';
  ids: number[];
  groupName?: string;
}) {
  const msg = await HttpUtil.post('/panel/api/nftForward/rules/bulk', body, JSON_HEADERS);
  return parseMsg(msg, NftBatchResultSchema, 'nftForward/rules/bulk');
}

export async function fetchNftInspect(): Promise<NftKernelInspect> {
  const msg = await HttpUtil.get('/panel/api/nftForward/inspect', undefined, { silent: true });
  if (!msg?.success || !msg.obj) {
    throw new Error(msg?.msg || 'Failed to inspect kernel ruleset');
  }
  const validated = parseMsg(msg, NftKernelInspectSchema, 'nftForward/inspect');
  return validated.obj!;
}

export async function fetchNftConntrack(ruleId = 0): Promise<ConntrackEntry[]> {
  const query = ruleId > 0 ? `?ruleId=${ruleId}&limit=300` : '?limit=300';
  const msg = await HttpUtil.get(`/panel/api/nftForward/conntrack${query}`, undefined, {
    silent: true,
  });
  if (!msg?.success) {
    throw new Error(msg?.msg || 'Failed to load active conntrack sessions');
  }
  const validated = parseMsg(msg, ConntrackListSchema, 'nftForward/conntrack');
  return validated.obj ?? [];
}

export async function fetchNftDiagnostics(): Promise<DiagnosticReport> {
  const msg = await HttpUtil.get('/panel/api/nftForward/diagnostics', undefined, { silent: true });
  if (!msg?.success || !msg.obj) {
    throw new Error(msg?.msg || 'Failed to run diagnostics');
  }
  const validated = parseMsg(msg, DiagnosticReportSchema, 'nftForward/diagnostics');
  return validated.obj!;
}

export async function exportNftBackup(): Promise<NftForwardBackup> {
  const msg = await HttpUtil.get('/panel/api/nftForward/export', undefined, { silent: true });
  if (!msg?.success || !msg.obj) {
    throw new Error(msg?.msg || 'Failed to export backup');
  }
  const validated = parseMsg(msg, NftForwardBackupSchema, 'nftForward/export');
  return validated.obj!;
}

export async function importNftBackup(body: {
  mode: 'merge' | 'replace';
  config?: NftForwardConfig;
  rules: NftForwardRule[];
}) {
  const msg = await HttpUtil.post('/panel/api/nftForward/import', body, JSON_HEADERS);
  return parseMsg(msg, NftBatchResultSchema, 'nftForward/import');
}
