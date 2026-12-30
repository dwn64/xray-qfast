import { describe, expect, it } from 'vitest';

import { buildQFastV2URI, genQFastV2InboundLinks } from '@/lib/xray/qfastv2-link';
import { genQFastInboundLinks } from '@/lib/xray/qfast-link';
import { composeInboundTag } from '@/lib/xray/inbound-tag';
import { createDefaultInboundSettings } from '@/lib/xray/inbound-defaults';
import { parseLinkParts } from '@/lib/xray/link-label';
import { normalizeQFastV2ForWire } from '@/lib/xray/stream-wire-normalize';
import { isInboundMultiUser } from '@/pages/inbounds/list/helpers';
import { InboundSettingsSchema } from '@/schemas/protocols/inbound';
import { QFastV2StreamSettingsSchema } from '@/schemas/protocols/stream/qfastv2';
import type { Inbound } from '@/schemas/api/inbound';

describe('qfastv2 share URI and schema', () => {
  it('omits defaults for aegis-128l + zero-retx + maxMTU 1452', () => {
    const uri = buildQFastV2URI({
      psk: 'my pass',
      host: 'example.com',
      port: 443,
      qfastv2Settings: {
        cipher: 'aegis-128l',
        priority: 'zero-retx',
        maxMTU: 1452,
        congestion: 'auto',
        fec: { mode: 'auto' },
      },
      remark: 'HK QFAST V2',
    });
    expect(uri).toBe('qfastv2://my%20pass@example.com:443#HK%20QFAST%20V2');
  });

  it('emits concise priority=bandwidth for bandwidth preset with IPv6', () => {
    const uri = buildQFastV2URI({
      psk: 'secret+key/1=',
      host: '2001:db8::1',
      port: 8443,
      qfastv2Settings: { cipher: 'aegis-128l', priority: 'bandwidth' },
      remark: 'BW',
    });
    expect(uri).toBe('qfastv2://secret%2Bkey%2F1%3D@[2001:db8::1]:8443?priority=bandwidth#BW');
  });

  it('emits full custom V2 parameters matching docs/QFASTV2.md', () => {
    const uri = buildQFastV2URI({
      psk: 'p1',
      host: 'node.example.com',
      port: 443,
      qfastv2Settings: {
        cipher: 'aes-128-gcm',
        priority: 'bandwidth',
        congestion: 'brutal',
        upMbps: 50,
        downMbps: 200,
        brutalLossComp: true,
        maxMTU: 1360,
        replayWindowSec: 120,
        keepAliveSec: 0,
        idleTimeoutSec: 60,
        udpIdleTimeoutSec: 120,
        streamReceiveWindow: 32 * 1024 * 1024,
        connReceiveWindow: 64 * 1024 * 1024,
        fec: {
          mode: 'auto',
          maxOverhead: 40,
        },
      },
      remark: 'Custom',
    });
    expect(uri).toBe(
      'qfastv2://p1@node.example.com:443?cipher=aes-128-gcm&priority=bandwidth&cc=brutal&up=50&down=200&loss_comp=1&fec_max=40&max_mtu=1360&rw=120&keepalive=0&idle=60&udp_idle=120&swin=32&cwin=64#Custom',
    );
  });

  it('emits fec=off and reno + rw=0 + min maxMTU', () => {
    const uri = buildQFastV2URI({
      psk: 'k2',
      host: '198.51.100.10',
      port: 9000,
      qfastv2Settings: {
        cipher: 'chacha20-poly1305',
        congestion: 'reno',
        maxMTU: 1200,
        replayWindowSec: 0,
        fec: { mode: 'off', maxOverhead: 50 },
      },
      remark: 'Reno',
    });
    expect(uri).toBe(
      'qfastv2://k2@198.51.100.10:9000?cipher=chacha20-poly1305&cc=reno&fec=off&max_mtu=1200&rw=0#Reno',
    );
  });

  it('omits loss_comp when congestion is not brutal', () => {
    const uri = buildQFastV2URI({
      psk: 'k4',
      host: '198.51.100.10',
      port: 443,
      qfastv2Settings: {
        congestion: 'auto',
        brutalLossComp: true,
      },
    });
    expect(uri).toBe('qfastv2://k4@198.51.100.10:443');
  });

  it('generates per-client and single-PSK links from QFAST V2 inbounds with strict V1 isolation', () => {
    const v2SingleInbound = {
      protocol: 'qfastv2',
      listen: '203.0.113.5',
      port: 443,
      remark: 'EdgeV2',
      shareAddrStrategy: 'listen',
      shareAddr: '',
      settings: { psk: 'edge-v2-secret' },
      streamSettings: {
        network: 'qfastv2',
        security: 'none',
        qfastv2Settings: { cipher: 'aegis-128l', priority: 'zero-retx', maxMTU: 1360 },
      },
    } as unknown as Inbound;
    const singleLinks = genQFastV2InboundLinks({
      inbound: v2SingleInbound,
      remark: 'EdgeV2',
      fallbackHostname: 'panel.example.com',
    });
    expect(singleLinks).toHaveLength(1);
    expect(singleLinks[0].link).toBe(
      'qfastv2://edge-v2-secret@203.0.113.5:443?max_mtu=1360#EdgeV2',
    );

    // V1 link generator must strictly ignore V2 inbounds, and vice versa.
    expect(
      genQFastInboundLinks({
        inbound: v2SingleInbound,
        remark: 'EdgeV2',
        fallbackHostname: 'panel.example.com',
      }),
    ).toEqual([]);
    expect(
      genQFastV2InboundLinks({
        inbound: { ...v2SingleInbound, protocol: 'qfast' } as unknown as Inbound,
        remark: 'EdgeV1',
        fallbackHostname: 'panel.example.com',
      }),
    ).toEqual([]);

    const multiInbound = {
      ...v2SingleInbound,
      settings: {
        clients: [{ email: 'alice@qf2', password: 'alice-v2-psk', enable: true }],
      },
    } as unknown as Inbound;
    const aliceLinks = genQFastV2InboundLinks({
      inbound: multiInbound,
      remark: 'EdgeV2',
      fallbackHostname: 'panel.example.com',
      clientPassword: 'alice-v2-psk',
      clientEmail: 'alice@qf2',
    });
    expect(aliceLinks).toHaveLength(1);
    expect(aliceLinks[0].link).toBe(
      'qfastv2://alice-v2-psk@203.0.113.5:443?max_mtu=1360#EdgeV2-alice%40qf2',
    );
  });

  it('validates V2 schemas, rejects V1 fields, normalizes wire output, and formats labels/tags', () => {
    expect(isInboundMultiUser({ protocol: 'qfastv2' })).toBe(true);
    expect(createDefaultInboundSettings('qfastv2')).toEqual({ clients: [] });
    expect(
      InboundSettingsSchema.safeParse({ protocol: 'qfastv2', settings: { clients: [] } }).success,
    ).toBe(true);
    expect(
      InboundSettingsSchema.safeParse({
        protocol: 'qfastv2',
        settings: { clients: [{ email: 'alice', password: 'secret' }] },
      }).success,
    ).toBe(true);
    expect(
      InboundSettingsSchema.safeParse({
        protocol: 'qfastv2',
        settings: { clients: [{ email: 'alice', password: '' }] },
      }).success,
    ).toBe(false);

    // maxMTU bounds: 0 or 1200..1452
    expect(
      QFastV2StreamSettingsSchema.safeParse({ cipher: 'aegis-128l', maxMTU: 1199 }).success,
    ).toBe(false);
    expect(
      QFastV2StreamSettingsSchema.safeParse({ cipher: 'aegis-128l', maxMTU: 1453 }).success,
    ).toBe(false);
    expect(
      QFastV2StreamSettingsSchema.safeParse({ cipher: 'aegis-128l', maxMTU: 1360 }).success,
    ).toBe(true);
    // Strict rejection of V1-only fields on V2
    expect(QFastV2StreamSettingsSchema.safeParse({ cipher: 'aegis-128l', mtu: 1400 }).success).toBe(
      false,
    );
    expect(
      QFastV2StreamSettingsSchema.safeParse({ cipher: 'aegis-128l', congestion: 'bbr' }).success,
    ).toBe(false);
    expect(
      QFastV2StreamSettingsSchema.safeParse({
        cipher: 'aegis-128l',
        fec: { mode: 'fixed' },
      }).success,
    ).toBe(false);

    expect(
      normalizeQFastV2ForWire({
        cipher: 'aegis-128l',
        priority: 'zero-retx',
        maxMTU: 0,
        upMbps: 0,
        brutalLossComp: false,
        strictAntiAmplification: undefined,
        fec: { mode: '', maxOverhead: 0 },
      }),
    ).toEqual({ cipher: 'aegis-128l', priority: 'zero-retx' });
    expect(
      normalizeQFastV2ForWire(
        {
          cipher: 'aegis-128l',
          priority: 'zero-retx',
          maxIncomingStreams: 2048,
          strictAntiAmplification: true,
          fec: { mode: 'off', maxOverhead: 40 },
        },
        'outbound',
      ),
    ).toEqual({ cipher: 'aegis-128l', priority: 'zero-retx', fec: { mode: 'off' } });

    expect(composeInboundTag({ port: 443, nodeId: null, protocol: 'qfastv2' })).toBe('in-443-udp');
    expect(parseLinkParts('qfastv2://secret@example.com:443#V2Node')).toEqual({
      protocol: 'QFAST V2',
      network: 'UDP',
      security: '',
      remark: 'V2Node',
      port: '443',
    });
  });
});
