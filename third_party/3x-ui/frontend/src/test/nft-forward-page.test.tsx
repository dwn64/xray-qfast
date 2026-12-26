import { act, fireEvent, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import NftForwardPage from '@/pages/nft-forward/NftForwardPage';
import { HttpUtil, Msg } from '@/utils';
import { renderWithProviders } from './test-utils';

vi.mock('@/api/queries/useAllSettings', () => ({
  useAllSettings: () => ({ allSetting: {} }),
}));

const MOCK_OVERVIEW = {
  config: {
    id: 1,
    enabled: true,
    nftTableName: 'xui_nft_forward',
    autoApplyOnBoot: true,
    autoReconcile: true,
    autoSysctl: true,
    globalMssClamp: true,
    acceptForward: true,
    allowPanelPort: false,
    flowtableEnabled: false,
    flowtableDevices: '',
    ddnsIntervalSec: 60,
    healthIntervalSec: 30,
    healthTimeoutMs: 3000,
    globalAllowlist: '',
    globalBlocklist: '',
    updatedAt: 1700000000000,
  },
  rules: [
    {
      id: 1,
      name: 'HK-BGP-Primary',
      groupName: 'HK-Relay',
      note: 'Hong Kong node',
      enabled: true,
      pausedReason: '',
      sortOrder: 1,
      mode: 'dnat',
      protocol: 'both',
      addressFamily: 'auto',
      listenAddr: '',
      listenInterface: 'eth0',
      listenPort: '10001',
      targetAddr: '203.0.113.20',
      targetPort: 443,
      targetPortEnd: 0,
      targetsJson: '[]',
      lbStrategy: 'round_robin',
      snatMode: 'masquerade',
      snatAddr: '',
      snatAddrV6: '',
      outInterface: '',
      hairpinNat: false,
      mssClamp: true,
      dscp: 0,
      maxConn: 0,
      upRateKBps: 0,
      downRateKBps: 0,
      allowedSources: '',
      blockedSources: '',
      upBytes: 1048576,
      downBytes: 5242880,
      upPackets: 500,
      downPackets: 1500,
      quotaBytes: 0,
      quotaDirection: 'both',
      expiryTime: 0,
      trafficReset: 'never',
      trafficResetDay: 1,
      lastResetAt: 0,
      resolvedIpv4: '203.0.113.20',
      resolvedIpv6: '',
      lastResolvedAt: 1700000000000,
      resolveError: '',
      healthCheckEnabled: true,
      healthStatus: 'healthy',
      latencyMs: 14,
      lastCheckedAt: 1700000000000,
      healthError: '',
      createdAt: 1700000000000,
      updatedAt: 1700000000000,
      upSpeedBps: 10240,
      downSpeedBps: 20480,
      activeConns: 4,
      nftSnippet:
        'meta l4proto { tcp, udp } th dport 10001 ct mark set 0x58500001 dnat ip to 203.0.113.20:443',
    },
    {
      id: 2,
      name: 'QFast-LocalHop',
      groupName: 'Hop',
      note: '',
      enabled: true,
      pausedReason: '',
      sortOrder: 2,
      mode: 'redirect',
      protocol: 'udp',
      addressFamily: 'dual',
      listenAddr: '',
      listenInterface: '',
      listenPort: '30000-40000',
      targetAddr: '',
      targetPort: 443,
      targetPortEnd: 0,
      targetsJson: '[]',
      lbStrategy: 'round_robin',
      snatMode: 'masquerade',
      snatAddr: '',
      snatAddrV6: '',
      outInterface: '',
      hairpinNat: false,
      mssClamp: true,
      dscp: 0,
      maxConn: 0,
      upRateKBps: 0,
      downRateKBps: 0,
      allowedSources: '',
      blockedSources: '',
      upBytes: 0,
      downBytes: 0,
      upPackets: 0,
      downPackets: 0,
      quotaBytes: 0,
      quotaDirection: 'both',
      expiryTime: 0,
      trafficReset: 'never',
      trafficResetDay: 1,
      lastResetAt: 0,
      resolvedIpv4: '',
      resolvedIpv6: '',
      lastResolvedAt: 0,
      resolveError: '',
      healthCheckEnabled: true,
      healthStatus: 'healthy',
      latencyMs: 1,
      lastCheckedAt: 1700000000000,
      healthError: '',
      createdAt: 1700000000000,
      updatedAt: 1700000000000,
      upSpeedBps: 0,
      downSpeedBps: 0,
      activeConns: 0,
      nftSnippet: 'meta l4proto udp udp dport 30000-40000 ct mark set 0x58500002 redirect to :443',
    },
  ],
  groups: ['HK-Relay', 'Hop'],
  interfaces: [{ name: 'eth0', up: true, ipv4: ['192.0.2.10'], ipv6: [] }],
  engine: {
    nftAvailable: true,
    nftVersion: 'nftables v1.1.6',
    tableActive: true,
    activeRuleCount: 2,
    totalRuleCount: 2,
    healthyCount: 2,
    unhealthyCount: 0,
    pausedCount: 0,
    totalUpBytes: 1048576,
    totalDownBytes: 5242880,
    totalUpSpeedBps: 10240,
    totalDownSpeedBps: 20480,
    panelPort: 2053,
    lastAppliedAt: 1700000000000,
    lastApplyError: '',
    sysctl: {
      ipv4Forward: true,
      ipv6Forward: true,
      conntrackCount: 32,
      conntrackMax: 65536,
      sysctlWritableV4: true,
      sysctlWritableV6: true,
      kernelRelease: '6.8.0',
    },
  },
};

describe('NftForwardPage', () => {
  const postedCalls: { url: string; data: unknown }[] = [];

  beforeEach(() => {
    postedCalls.length = 0;
    vi.spyOn(HttpUtil, 'get').mockImplementation(async (url: string) => {
      if (url === '/panel/api/nftForward/overview') {
        return new Msg(true, '', MOCK_OVERVIEW);
      }
      if (url === '/panel/api/nftForward/inspect') {
        return new Msg(true, '', {
          compiledScript: 'table inet xui_nft_forward {\n}\n',
          liveKernelRuleset: 'table inet xui_nft_forward {\n  chain prerouting {}\n}\n',
          checkOk: true,
          checkError: '',
          warnings: [],
          tables: [{ family: 'inet', name: 'xui_nft_forward', managed: true }],
        });
      }
      if (url === '/panel/api/nftForward/diagnostics') {
        return new Msg(true, '', {
          healthy: true,
          nftAvailable: true,
          nftVersion: 'nftables v1.1.6',
          netlinkPermitted: true,
          flowtableSupported: false,
          tableActive: true,
          otherTables: [],
          sysctl: MOCK_OVERVIEW.engine.sysctl,
          checks: [
            {
              key: 'nft_binary',
              status: 'ok',
              title: 'nftables CLI',
              detail: 'nftables v1.1.6',
              suggestion: '',
            },
          ],
        });
      }
      if (url.startsWith('/panel/api/nftForward/conntrack')) {
        return new Msg(true, '', [
          {
            ruleId: 1,
            ruleName: 'HK-BGP-Primary',
            family: 'ipv4',
            protocol: 'tcp',
            state: 'ESTABLISHED',
            timeoutSec: 3600,
            clientAddr: '198.51.100.77',
            clientPort: 54321,
            listenAddr: '192.0.2.10',
            listenPort: 10001,
            targetAddr: '203.0.113.20',
            targetPort: 443,
            upPackets: 12,
            upBytes: 2048,
            downPackets: 20,
            downBytes: 32768,
          },
        ]);
      }
      return new Msg(true, '', null);
    });

    vi.spyOn(HttpUtil, 'post').mockImplementation(async (url: string, data?: unknown) => {
      postedCalls.push({ url, data });
      if (url === '/panel/api/nftForward/rules/add') {
        return new Msg(true, 'added', {
          ...MOCK_OVERVIEW.rules[0],
          ...(data as Record<string, unknown>),
          id: 3,
        });
      }
      if (
        url === '/panel/api/nftForward/rules/quickAdd' ||
        url === '/panel/api/nftForward/rules/bulk' ||
        url === '/panel/api/nftForward/import'
      ) {
        return new Msg(true, 'ok', { affected: 2 });
      }
      return new Msg(true, 'ok', MOCK_OVERVIEW);
    });
  });

  it('renders rules, filters by keyword, and submits a new DNAT rule through the modal', async () => {
    renderWithProviders(
      <MemoryRouter initialEntries={['/nft-forward']}>
        <NftForwardPage />
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByText('HK-BGP-Primary')).toBeTruthy();
      expect(screen.getByText('QFast-LocalHop')).toBeTruthy();
    });

    const searchInput = screen.getByPlaceholderText(
      'Search name, port, target IP/domain, group...',
    );
    fireEvent.change(searchInput, { target: { value: '30000' } });

    await waitFor(() => {
      expect(screen.queryByText('HK-BGP-Primary')).toBeNull();
      expect(screen.getByText('QFast-LocalHop')).toBeTruthy();
    });

    fireEvent.change(searchInput, { target: { value: '' } });

    fireEvent.click(screen.getByRole('button', { name: /Add Rule/i }));

    const nameInput = await screen.findByLabelText(/Rule Name/i);
    const listenInput = screen.getByLabelText(/Listen Port \/ Range/i);
    const targetInput = screen.getByLabelText(/Target IP or Domain/i);

    fireEvent.change(nameInput, { target: { value: 'JP-Tokyo-01' } });
    fireEvent.change(listenInput, { target: { value: '12001' } });
    fireEvent.change(targetInput, { target: { value: '198.51.100.88' } });

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    });

    await waitFor(() => {
      const addCall = postedCalls.find((c) => c.url === '/panel/api/nftForward/rules/add');
      expect(addCall).toBeDefined();
      const payload = addCall!.data as Record<string, unknown>;
      expect(payload.name).toBe('JP-Tokyo-01');
      expect(payload.listenPort).toBe('12001');
      expect(payload.targetAddr).toBe('198.51.100.88');
      expect(payload.targetPort).toBe(443);
    });
  });

  it('switches to Kernel & Diagnostics tab and displays compiled nftables script', async () => {
    renderWithProviders(
      <MemoryRouter initialEntries={['/nft-forward']}>
        <NftForwardPage />
      </MemoryRouter>,
    );

    await screen.findByText('HK-BGP-Primary');

    fireEvent.click(screen.getByRole('tab', { name: 'Kernel & Diagnostics' }));

    await waitFor(() => {
      expect(screen.getByText('nft -c Syntax Valid')).toBeTruthy();
      expect(screen.getAllByText(/table inet xui_nft_forward/).length).toBeGreaterThanOrEqual(2);
    });
  });

  it('submits batch quick-add lines, updates global engine ACL, and displays active conntrack sessions', async () => {
    renderWithProviders(
      <MemoryRouter initialEntries={['/nft-forward']}>
        <NftForwardPage />
      </MemoryRouter>,
    );

    await screen.findByText('HK-BGP-Primary');

    fireEvent.click(screen.getByRole('button', { name: /Batch Quick Add/i }));
    const quickLines = await screen.findByLabelText(/One rule per line/i);
    fireEvent.change(quickLines, {
      target: { value: '15001 203.0.113.99:443 SG-Relay-1\n15002 :8443 udp Hop-SG' },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    });

    await waitFor(() => {
      const quickCall = postedCalls.find((c) => c.url === '/panel/api/nftForward/rules/quickAdd');
      expect(quickCall).toBeDefined();
      expect((quickCall!.data as { text: string }).text).toContain('SG-Relay-1');
    });

    fireEvent.click(screen.getByRole('tab', { name: 'Engine & Global ACL' }));
    const blocklistInput = await screen.findByLabelText(/Global Blocked IPs/i);
    fireEvent.change(blocklistInput, { target: { value: '203.0.113.250/32' } });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Save/i }));
    });

    await waitFor(() => {
      const cfgCall = postedCalls.find((c) => c.url === '/panel/api/nftForward/config');
      expect(cfgCall).toBeDefined();
      expect((cfgCall!.data as { globalBlocklist: string }).globalBlocklist).toBe(
        '203.0.113.250/32',
      );
    });

    fireEvent.click(screen.getByRole('tab', { name: 'Active Sessions' }));
    await waitFor(() => {
      expect(screen.getByText('198.51.100.77:54321')).toBeTruthy();
      expect(screen.getByText('ESTABLISHED')).toBeTruthy();
      expect(screen.getAllByText('203.0.113.20:443').length).toBeGreaterThanOrEqual(1);
    });
  });
});
