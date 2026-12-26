import { describe, expect, it } from 'vitest';

import {
  configToEngineFormValues,
  engineFormToConfigPayload,
  formValuesToRulePayload,
  isValidListenPortSpec,
  NftEngineFormSchema,
  ruleToFormValues,
  type NftForwardConfig,
  type NftForwardRule,
} from '@/schemas/nftForward';

describe('nftForward schemas and form adapters', () => {
  it('validates single ports, contiguous ranges, and multi-port sets while rejecting invalid specs', () => {
    expect(isValidListenPortSpec('10001')).toBe(true);
    expect(isValidListenPortSpec('20000-20100')).toBe(true);
    expect(isValidListenPortSpec('8080, 8443, 9000-9005')).toBe(true);

    expect(isValidListenPortSpec('')).toBe(false);
    expect(isValidListenPortSpec('0')).toBe(false);
    expect(isValidListenPortSpec('70000')).toBe(false);
    expect(isValidListenPortSpec('500-400')).toBe(false);
    expect(isValidListenPortSpec('8080,')).toBe(false);
    expect(isValidListenPortSpec('443; drop table')).toBe(false);
  });

  it('converts quota GB and rate MB/s cleanly and preserves counters on edit while clearing listenPort on clone', () => {
    const stored: NftForwardRule = {
      id: 7,
      name: 'HK-Relay',
      groupName: 'HK',
      note: 'Transit',
      enabled: true,
      pausedReason: '',
      sortOrder: 3,
      mode: 'dnat',
      protocol: 'both',
      addressFamily: 'dual',
      listenAddr: '',
      listenInterface: 'eth0',
      listenPort: '10007',
      targetAddr: 'relay.example.com',
      targetPort: 443,
      targetPortEnd: 0,
      targetsJson: '[]',
      lbStrategy: 'round_robin',
      snatMode: 'masquerade',
      snatAddr: '',
      snatAddrV6: '',
      outInterface: '',
      hairpinNat: true,
      mssClamp: true,
      dscp: 46,
      maxConn: 250,
      upRateKBps: 10240,
      downRateKBps: 51200,
      allowedSources: '10.0.0.0/8',
      blockedSources: '',
      upBytes: 123456,
      downBytes: 789012,
      upPackets: 100,
      downPackets: 200,
      quotaBytes: 10 * 1024 * 1024 * 1024,
      quotaDirection: 'both',
      expiryTime: 0,
      trafficReset: 'monthly',
      trafficResetDay: 15,
      lastResetAt: 0,
      resolvedIpv4: '203.0.113.20',
      resolvedIpv6: '',
      lastResolvedAt: 1700000000000,
      resolveError: '',
      healthCheckEnabled: true,
      healthStatus: 'healthy',
      latencyMs: 12,
      lastCheckedAt: 1700000000000,
      healthError: '',
      createdAt: 1700000000000,
      updatedAt: 1700000000000,
    };

    const editForm = ruleToFormValues(stored, false);
    expect(editForm.quotaGB).toBe(10);
    expect(editForm.upRateMBps).toBe(10);
    expect(editForm.downRateMBps).toBe(50);

    const editedPayload = formValuesToRulePayload(editForm, stored);
    expect(editedPayload.id).toBe(7);
    expect(editedPayload.upBytes).toBe(123456);
    expect(editedPayload.downBytes).toBe(789012);
    expect(editedPayload.quotaBytes).toBe(10 * 1024 * 1024 * 1024);
    expect(editedPayload.upRateKBps).toBe(10240);

    const clonedForm = ruleToFormValues(stored, true);
    expect(clonedForm.name).toBe('HK-Relay-copy');
    expect(clonedForm.listenPort).toBe('');
    const clonedPayload = formValuesToRulePayload({ ...clonedForm, listenPort: '10008' }, null);
    expect(clonedPayload.id).toBe(0);
    expect(clonedPayload.upBytes).toBe(0);
    expect(clonedPayload.downBytes).toBe(0);
  });

  it('validates engine table identifiers and round-trips flowtable device lists', () => {
    expect(NftEngineFormSchema.shape.nftTableName.safeParse('xui_nft_forward').success).toBe(true);
    expect(NftEngineFormSchema.shape.nftTableName.safeParse('9bad-name').success).toBe(false);

    const cfg: NftForwardConfig = {
      id: 1,
      enabled: true,
      nftTableName: 'xui_nft_forward',
      autoApplyOnBoot: true,
      autoReconcile: true,
      autoSysctl: true,
      globalMssClamp: true,
      acceptForward: true,
      allowPanelPort: false,
      flowtableEnabled: true,
      flowtableDevices: 'eth0, eth1',
      ddnsIntervalSec: 60,
      healthIntervalSec: 30,
      healthTimeoutMs: 3000,
      globalAllowlist: '198.51.100.1',
      globalBlocklist: '203.0.113.0/24',
      updatedAt: 1700000000000,
    };

    const formVals = configToEngineFormValues(cfg);
    expect(formVals.flowtableDevices).toEqual(['eth0', 'eth1']);
    const roundTripped = engineFormToConfigPayload(formVals, cfg);
    expect(roundTripped.flowtableDevices).toBe('eth0,eth1');
  });
});
