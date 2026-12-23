import { describe, expect, it } from 'vitest';

import { buildQFastURI, genQFastInboundLinks } from '@/lib/xray/qfast-link';
import { composeInboundTag } from '@/lib/xray/inbound-tag';
import { createDefaultQFastInboundSettings } from '@/lib/xray/inbound-defaults';
import { normalizeQFastForWire } from '@/lib/xray/stream-wire-normalize';
import { isInboundMultiUser } from '@/pages/inbounds/list/helpers';
import { InboundSettingsSchema } from '@/schemas/protocols/inbound';
import { QFastStreamSettingsSchema } from '@/schemas/protocols/stream/qfast';
import type { Inbound } from '@/schemas/api/inbound';

describe('qfast share URI and schema', () => {
  it('omits defaults for aegis-128l + zero-retx', () => {
    const uri = buildQFastURI({
      psk: 'my pass',
      host: 'example.com',
      port: 443,
      qfastSettings: { cipher: 'aegis-128l', priority: 'zero-retx', mtu: 0 },
      remark: 'HK QFast',
    });
    expect(uri).toBe('qfast://my%20pass@example.com:443#HK%20QFast');
  });

  it('emits concise priority=bandwidth for bandwidth preset with IPv6', () => {
    const uri = buildQFastURI({
      psk: 'secret+key/1=',
      host: '2001:db8::1',
      port: 8443,
      qfastSettings: { cipher: 'aegis-128l', priority: 'bandwidth' },
      remark: 'BW',
    });
    expect(uri).toBe('qfast://secret%2Bkey%2F1%3D@[2001:db8::1]:8443?priority=bandwidth#BW');
  });

  it('emits full custom parameters matching docs/QFAST.md', () => {
    const uri = buildQFastURI({
      psk: 'p1',
      host: 'node.example.com',
      port: 443,
      qfastSettings: {
        cipher: 'aes-128-gcm',
        congestion: 'brutal',
        upMbps: 50,
        downMbps: 200,
        brutalLossComp: true,
        mtu: 1180,
        replayWindowSec: 120,
        keepAliveSec: 0,
        idleTimeoutSec: 60,
        udpIdleTimeoutSec: 120,
        streamReceiveWindow: 32 * 1024 * 1024,
        connReceiveWindow: 64 * 1024 * 1024,
        fec: {
          mode: 'auto',
          profile: 'extreme',
          maxOverhead: 40,
          flushMs: 6,
          smallThreshold: 192,
          firstPktDup: false,
        },
      },
      remark: 'Custom',
    });
    expect(uri).toBe(
      'qfast://p1@node.example.com:443?cipher=aes-128-gcm&cc=brutal&up=50&down=200&loss_comp=1&fec=auto&fec_profile=extreme&fec_max=40&flush=6&small=192&dup=0&mtu=1180&rw=120&keepalive=0&idle=60&udp_idle=120&swin=32&cwin=64#Custom',
    );
  });

  it('emits fixed FEC D:P and bbr profile', () => {
    const uri = buildQFastURI({
      psk: 'k2',
      host: '198.51.100.10',
      port: 9000,
      qfastSettings: {
        cipher: 'chacha20-poly1305',
        congestion: 'bbr',
        bbrProfile: 'conservative',
        replayWindowSec: 0,
        fec: { mode: 'fixed', dataShards: 8, parityShards: 2 },
      },
      remark: 'Fixed',
    });
    expect(uri).toBe(
      'qfast://k2@198.51.100.10:9000?cipher=chacha20-poly1305&cc=bbr&bbr=conservative&fec=8:2&rw=0#Fixed',
    );
  });

  it('generates per-client and legacy single-PSK links from QFast inbounds', () => {
    const legacyInbound = {
      protocol: 'qfast',
      listen: '203.0.113.5',
      port: 443,
      remark: 'Edge',
      shareAddrStrategy: 'listen',
      shareAddr: '',
      settings: { psk: 'edge-secret' },
      streamSettings: {
        network: 'qfast',
        security: 'none',
        qfastSettings: { cipher: 'aegis-128l', priority: 'zero-retx' },
      },
    } as unknown as Inbound;
    const legacyLinks = genQFastInboundLinks({
      inbound: legacyInbound,
      remark: 'Edge',
      fallbackHostname: 'panel.example.com',
    });
    expect(legacyLinks).toHaveLength(1);
    expect(legacyLinks[0].link).toBe('qfast://edge-secret@203.0.113.5:443#Edge');

    const multiInbound = {
      ...legacyInbound,
      settings: {
        clients: [{ email: 'alice@qf', password: 'alice-psk', enable: true }],
      },
    } as unknown as Inbound;
    const aliceLinks = genQFastInboundLinks({
      inbound: multiInbound,
      remark: 'Edge',
      fallbackHostname: 'panel.example.com',
      clientPassword: 'alice-psk',
      clientEmail: 'alice@qf',
    });
    expect(aliceLinks).toHaveLength(1);
    expect(aliceLinks[0].link).toBe('qfast://alice-psk@203.0.113.5:443#Edge-alice%40qf');
  });

  it('validates multi-user schemas, defaults, wire normalization, and UDP auto tag', () => {
    expect(isInboundMultiUser({ protocol: 'qfast' })).toBe(true);
    expect(createDefaultQFastInboundSettings()).toEqual({ clients: [] });
    expect(
      InboundSettingsSchema.safeParse({ protocol: 'qfast', settings: { clients: [] } }).success,
    ).toBe(true);
    expect(
      InboundSettingsSchema.safeParse({
        protocol: 'qfast',
        settings: { clients: [{ email: 'alice', password: 'secret' }] },
      }).success,
    ).toBe(true);
    expect(
      InboundSettingsSchema.safeParse({
        protocol: 'qfast',
        settings: { clients: [{ email: 'alice', password: '' }] },
      }).success,
    ).toBe(false);
    expect(QFastStreamSettingsSchema.safeParse({ cipher: 'aegis-128l', mtu: 700 }).success).toBe(
      false,
    );
    expect(
      QFastStreamSettingsSchema.safeParse({
        cipher: 'aegis-128l',
        fec: { mode: 'fixed', dataShards: 30, parityShards: 20 },
      }).success,
    ).toBe(false);
    expect(
      normalizeQFastForWire({
        cipher: 'aegis-128l',
        priority: 'zero-retx',
        mtu: 0,
        upMbps: 0,
        brutalLossComp: false,
        strictAntiAmplification: undefined,
        fec: { mode: '', maxOverhead: 0, flushMs: 0, firstPktDup: undefined },
      }),
    ).toEqual({ cipher: 'aegis-128l', priority: 'zero-retx' });
    expect(
      normalizeQFastForWire(
        {
          cipher: 'aegis-128l',
          priority: 'zero-retx',
          maxIncomingStreams: 2048,
          strictAntiAmplification: true,
        },
        'outbound',
      ),
    ).toEqual({ cipher: 'aegis-128l', priority: 'zero-retx' });
    expect(composeInboundTag({ port: 443, nodeId: null, protocol: 'qfast' })).toBe('in-443-udp');
  });
});
