import { z } from 'zod';

import {
  ConntrackEntrySchema,
  DiagnosticReportSchema,
  NftBatchResultSchema,
  NftForwardBackupSchema,
  NftForwardConfigSchema,
  NftForwardOverviewSchema,
  NftForwardRuleSchema,
  NftForwardRuleViewSchema,
  NftHostInterfaceSchema,
  NftKernelInspectSchema,
  NftRuleProbeReportSchema,
  SysctlStatusSchema,
  TargetEndpointSchema,
  TargetProbeResultSchema,
} from '@/generated/zod';

export {
  ConntrackEntrySchema,
  DiagnosticReportSchema,
  NftBatchResultSchema,
  NftForwardBackupSchema,
  NftForwardConfigSchema,
  NftForwardOverviewSchema,
  NftForwardRuleSchema,
  NftForwardRuleViewSchema,
  NftHostInterfaceSchema,
  NftKernelInspectSchema,
  NftRuleProbeReportSchema,
  SysctlStatusSchema,
  TargetEndpointSchema,
  TargetProbeResultSchema,
};

export type NftForwardOverview = z.infer<typeof NftForwardOverviewSchema>;
export type NftForwardConfig = z.infer<typeof NftForwardConfigSchema>;
export type NftForwardRule = z.infer<typeof NftForwardRuleSchema>;
export type NftForwardRuleView = z.infer<typeof NftForwardRuleViewSchema>;
export type NftHostInterface = z.infer<typeof NftHostInterfaceSchema>;
export type NftKernelInspect = z.infer<typeof NftKernelInspectSchema>;
export type NftRuleProbeReport = z.infer<typeof NftRuleProbeReportSchema>;
export type NftForwardBackup = z.infer<typeof NftForwardBackupSchema>;
export type NftBatchResult = z.infer<typeof NftBatchResultSchema>;
export type ConntrackEntry = z.infer<typeof ConntrackEntrySchema>;
export type DiagnosticReport = z.infer<typeof DiagnosticReportSchema>;
export type TargetEndpoint = z.infer<typeof TargetEndpointSchema>;
export type TargetProbeResult = z.infer<typeof TargetProbeResultSchema>;
export type SysctlStatus = z.infer<typeof SysctlStatusSchema>;

const PORT_SPEC_RE = /^\s*\d{1,5}(?:\s*-\s*\d{1,5})?(?:\s*,\s*\d{1,5}(?:\s*-\s*\d{1,5})?)*\s*$/;
const TABLE_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;

export function isValidListenPortSpec(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed || !PORT_SPEC_RE.test(trimmed)) return false;
  for (const token of trimmed.split(',')) {
    const part = token.trim();
    if (part.includes('-')) {
      const [startStr, endStr] = part.split('-').map((s) => s.trim());
      const start = Number(startStr);
      const end = Number(endStr);
      if (
        !Number.isInteger(start) ||
        !Number.isInteger(end) ||
        start < 1 ||
        end > 65535 ||
        start > end
      ) {
        return false;
      }
    } else {
      const port = Number(part);
      if (!Number.isInteger(port) || port < 1 || port > 65535) return false;
    }
  }
  return true;
}

export const NftRuleFormSchema = z.object({
  name: z.string().trim().min(1, 'pages.nftForward.validation.nameRequired'),
  groupName: z.string(),
  note: z.string(),
  enabled: z.boolean(),
  sortOrder: z.number().int().min(0),
  mode: z.enum(['dnat', 'redirect', 'load_balance']),
  protocol: z.enum(['both', 'tcp', 'udp']),
  addressFamily: z.enum(['auto', 'ipv4', 'ipv6', 'dual']),
  listenPort: z
    .string()
    .refine(isValidListenPortSpec, 'pages.nftForward.validation.listenPortInvalid'),
  listenInterface: z.string(),
  listenAddr: z.string(),
  targetAddr: z.string(),
  targetPort: z
    .number()
    .int()
    .min(0, 'pages.nftForward.validation.targetPortInvalid')
    .max(65535, 'pages.nftForward.validation.targetPortInvalid'),
  targetPortEnd: z
    .number()
    .int()
    .min(0, 'pages.nftForward.validation.targetPortInvalid')
    .max(65535, 'pages.nftForward.validation.targetPortInvalid'),
  lbStrategy: z.enum(['round_robin', 'source_hash', 'random', 'failover']),
  targets: z.array(
    z.object({
      address: z.string(),
      port: z.number().int().min(1).max(65535),
      weight: z.number().int().min(1).max(64),
      backup: z.boolean(),
      enabled: z.boolean(),
    }),
  ),
  snatMode: z.enum(['masquerade', 'snat', 'none']),
  snatAddr: z.string(),
  snatAddrV6: z.string(),
  outInterface: z.string(),
  mssClamp: z.boolean(),
  hairpinNat: z.boolean(),
  dscp: z.number().int().min(0).max(63),
  healthCheckEnabled: z.boolean(),
  quotaGB: z.number().min(0),
  quotaDirection: z.enum(['both', 'down', 'up']),
  expiryTime: z.number().int().min(0),
  trafficReset: z.enum(['never', 'daily', 'weekly', 'monthly']),
  trafficResetDay: z.number().int().min(1).max(31),
  upRateMBps: z.number().min(0),
  downRateMBps: z.number().min(0),
  maxConn: z.number().int().min(0),
  allowedSources: z.string(),
  blockedSources: z.string(),
});

export type NftRuleFormValues = z.infer<typeof NftRuleFormSchema>;

export const NftEngineFormSchema = z.object({
  enabled: z.boolean(),
  nftTableName: z
    .string()
    .trim()
    .regex(TABLE_NAME_RE, 'pages.nftForward.validation.tableNameInvalid'),
  autoApplyOnBoot: z.boolean(),
  autoReconcile: z.boolean(),
  autoSysctl: z.boolean(),
  allowPanelPort: z.boolean(),
  globalMssClamp: z.boolean(),
  acceptForward: z.boolean(),
  flowtableEnabled: z.boolean(),
  flowtableDevices: z.array(z.string()),
  ddnsIntervalSec: z.number().int().min(15).max(86400),
  healthIntervalSec: z.number().int().min(10).max(86400),
  healthTimeoutMs: z.number().int().min(500).max(30000),
  globalAllowlist: z.string(),
  globalBlocklist: z.string(),
});

export type NftEngineFormValues = z.infer<typeof NftEngineFormSchema>;

const BYTES_PER_GB = 1024 * 1024 * 1024;

export function parseTargetsJson(raw: string): TargetEndpoint[] {
  if (!raw || !raw.trim()) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .map((item) => TargetEndpointSchema.safeParse(item))
      .filter((res) => res.success)
      .map((res) => res.data);
  } catch {
    return [];
  }
}

export function defaultRuleFormValues(nextOrder = 1): NftRuleFormValues {
  return {
    name: '',
    groupName: '',
    note: '',
    enabled: true,
    sortOrder: nextOrder,
    mode: 'dnat',
    protocol: 'both',
    addressFamily: 'auto',
    listenPort: '',
    listenInterface: '',
    listenAddr: '',
    targetAddr: '',
    targetPort: 443,
    targetPortEnd: 0,
    lbStrategy: 'round_robin',
    targets: [{ address: '', port: 443, weight: 1, backup: false, enabled: true }],
    snatMode: 'masquerade',
    snatAddr: '',
    snatAddrV6: '',
    outInterface: '',
    mssClamp: true,
    hairpinNat: false,
    dscp: 0,
    healthCheckEnabled: true,
    quotaGB: 0,
    quotaDirection: 'both',
    expiryTime: 0,
    trafficReset: 'never',
    trafficResetDay: 1,
    upRateMBps: 0,
    downRateMBps: 0,
    maxConn: 0,
    allowedSources: '',
    blockedSources: '',
  };
}

export function ruleToFormValues(rule: NftForwardRule, clone = false): NftRuleFormValues {
  const parsedTargets = parseTargetsJson(rule.targetsJson);
  const targets =
    parsedTargets.length > 0
      ? parsedTargets.map((t) => ({
          address: t.address,
          port: t.port,
          weight: t.weight || 1,
          backup: Boolean(t.backup),
          enabled: t.enabled !== false,
        }))
      : [{ address: '', port: 443, weight: 1, backup: false, enabled: true }];

  const mode =
    rule.mode === 'redirect' || rule.mode === 'load_balance' ? rule.mode : ('dnat' as const);
  const protocol =
    rule.protocol === 'tcp' || rule.protocol === 'udp' ? rule.protocol : ('both' as const);
  const addressFamily =
    rule.addressFamily === 'ipv4' || rule.addressFamily === 'ipv6' || rule.addressFamily === 'dual'
      ? rule.addressFamily
      : ('auto' as const);
  const lbStrategy =
    rule.lbStrategy === 'source_hash' ||
    rule.lbStrategy === 'random' ||
    rule.lbStrategy === 'failover'
      ? rule.lbStrategy
      : ('round_robin' as const);
  const snatMode =
    rule.snatMode === 'snat' || rule.snatMode === 'none' ? rule.snatMode : ('masquerade' as const);
  const quotaDirection =
    rule.quotaDirection === 'down' || rule.quotaDirection === 'up'
      ? rule.quotaDirection
      : ('both' as const);
  const trafficReset =
    rule.trafficReset === 'daily' ||
    rule.trafficReset === 'weekly' ||
    rule.trafficReset === 'monthly'
      ? rule.trafficReset
      : ('never' as const);

  return {
    name: clone ? `${rule.name}-copy` : rule.name,
    groupName: rule.groupName || '',
    note: rule.note || '',
    enabled: rule.enabled,
    sortOrder: clone ? rule.sortOrder + 1 : rule.sortOrder,
    mode,
    protocol,
    addressFamily,
    listenPort: clone ? '' : rule.listenPort,
    listenInterface: rule.listenInterface || '',
    listenAddr: rule.listenAddr || '',
    targetAddr: rule.targetAddr || '',
    targetPort: rule.targetPort,
    targetPortEnd: rule.targetPortEnd || 0,
    lbStrategy,
    targets,
    snatMode,
    snatAddr: rule.snatAddr || '',
    snatAddrV6: rule.snatAddrV6 || '',
    outInterface: rule.outInterface || '',
    mssClamp: rule.mssClamp,
    hairpinNat: rule.hairpinNat,
    dscp: rule.dscp || 0,
    healthCheckEnabled: rule.healthCheckEnabled,
    quotaGB: rule.quotaBytes > 0 ? Number((rule.quotaBytes / BYTES_PER_GB).toFixed(3)) : 0,
    quotaDirection,
    expiryTime: rule.expiryTime || 0,
    trafficReset,
    trafficResetDay: rule.trafficResetDay || 1,
    upRateMBps: rule.upRateKBps > 0 ? Number((rule.upRateKBps / 1024).toFixed(2)) : 0,
    downRateMBps: rule.downRateKBps > 0 ? Number((rule.downRateKBps / 1024).toFixed(2)) : 0,
    maxConn: rule.maxConn || 0,
    allowedSources: rule.allowedSources || '',
    blockedSources: rule.blockedSources || '',
  };
}

export function formValuesToRulePayload(
  values: NftRuleFormValues,
  existing?: NftForwardRule | null,
): NftForwardRule {
  return {
    id: existing?.id ?? 0,
    name: values.name.trim(),
    groupName: values.groupName.trim(),
    note: values.note.trim(),
    enabled: values.enabled,
    pausedReason: existing?.pausedReason ?? '',
    sortOrder: values.sortOrder,
    mode: values.mode,
    protocol: values.protocol,
    addressFamily: values.addressFamily,
    listenAddr: values.listenAddr.trim(),
    listenInterface: values.listenInterface.trim(),
    listenPort: values.listenPort.trim(),
    targetAddr: values.targetAddr.trim(),
    targetPort: Number(values.targetPort) || 0,
    targetPortEnd: Number(values.targetPortEnd) || 0,
    targetsJson: JSON.stringify(
      values.targets
        .filter((t) => t.address.trim() !== '')
        .map((t) => ({
          address: t.address.trim(),
          port: Number(t.port) || 443,
          weight: Number(t.weight) || 1,
          backup: Boolean(t.backup),
          enabled: Boolean(t.enabled),
          resolvedIpv4: '',
          resolvedIpv6: '',
          latencyMs: 0,
          lastError: '',
        })),
    ),
    lbStrategy: values.lbStrategy,
    snatMode: values.snatMode,
    snatAddr: values.snatAddr.trim(),
    snatAddrV6: values.snatAddrV6.trim(),
    outInterface: values.outInterface.trim(),
    hairpinNat: values.hairpinNat,
    mssClamp: values.mssClamp,
    dscp: Number(values.dscp) || 0,
    maxConn: Number(values.maxConn) || 0,
    upRateKBps: values.upRateMBps > 0 ? Math.round(values.upRateMBps * 1024) : 0,
    downRateKBps: values.downRateMBps > 0 ? Math.round(values.downRateMBps * 1024) : 0,
    allowedSources: values.allowedSources.trim(),
    blockedSources: values.blockedSources.trim(),
    upBytes: existing?.upBytes ?? 0,
    downBytes: existing?.downBytes ?? 0,
    upPackets: existing?.upPackets ?? 0,
    downPackets: existing?.downPackets ?? 0,
    quotaBytes: values.quotaGB > 0 ? Math.round(values.quotaGB * BYTES_PER_GB) : 0,
    quotaDirection: values.quotaDirection,
    expiryTime: Number(values.expiryTime) || 0,
    trafficReset: values.trafficReset,
    trafficResetDay: Number(values.trafficResetDay) || 1,
    lastResetAt: existing?.lastResetAt ?? 0,
    resolvedIpv4: existing?.resolvedIpv4 ?? '',
    resolvedIpv6: existing?.resolvedIpv6 ?? '',
    lastResolvedAt: existing?.lastResolvedAt ?? 0,
    resolveError: existing?.resolveError ?? '',
    healthCheckEnabled: values.healthCheckEnabled,
    healthStatus: existing?.healthStatus ?? 'unknown',
    latencyMs: existing?.latencyMs ?? 0,
    lastCheckedAt: existing?.lastCheckedAt ?? 0,
    healthError: existing?.healthError ?? '',
    createdAt: existing?.createdAt ?? 0,
    updatedAt: existing?.updatedAt ?? 0,
  };
}

export function configToEngineFormValues(cfg: NftForwardConfig): NftEngineFormValues {
  const devices = cfg.flowtableDevices
    ? cfg.flowtableDevices
        .split(/[\s,;]+/)
        .map((s) => s.trim())
        .filter(Boolean)
    : [];
  return {
    enabled: cfg.enabled,
    nftTableName: cfg.nftTableName || 'xui_nft_forward',
    autoApplyOnBoot: cfg.autoApplyOnBoot,
    autoReconcile: cfg.autoReconcile,
    autoSysctl: cfg.autoSysctl,
    allowPanelPort: cfg.allowPanelPort,
    globalMssClamp: cfg.globalMssClamp,
    acceptForward: cfg.acceptForward,
    flowtableEnabled: cfg.flowtableEnabled,
    flowtableDevices: devices,
    ddnsIntervalSec: cfg.ddnsIntervalSec || 60,
    healthIntervalSec: cfg.healthIntervalSec || 30,
    healthTimeoutMs: cfg.healthTimeoutMs || 3000,
    globalAllowlist: cfg.globalAllowlist || '',
    globalBlocklist: cfg.globalBlocklist || '',
  };
}

export function engineFormToConfigPayload(
  values: NftEngineFormValues,
  existing?: NftForwardConfig,
): NftForwardConfig {
  return {
    id: existing?.id ?? 1,
    enabled: values.enabled,
    nftTableName: values.nftTableName.trim(),
    autoApplyOnBoot: values.autoApplyOnBoot,
    autoReconcile: values.autoReconcile,
    autoSysctl: values.autoSysctl,
    allowPanelPort: values.allowPanelPort,
    globalMssClamp: values.globalMssClamp,
    acceptForward: values.acceptForward,
    flowtableEnabled: values.flowtableEnabled,
    flowtableDevices: values.flowtableDevices.join(','),
    ddnsIntervalSec: Number(values.ddnsIntervalSec) || 60,
    healthIntervalSec: Number(values.healthIntervalSec) || 30,
    healthTimeoutMs: Number(values.healthTimeoutMs) || 3000,
    globalAllowlist: values.globalAllowlist.trim(),
    globalBlocklist: values.globalBlocklist.trim(),
    updatedAt: existing?.updatedAt ?? 0,
  };
}
