import type { Inbound } from '@/schemas/api/inbound';
import type { QFastInboundSettings } from '@/schemas/protocols/inbound/qfast';
import type { QFastStreamSettings } from '@/schemas/protocols/stream/qfast';

import { formatUrlHost, resolveAddr } from './inbound-link';

export interface BuildQFastURIInput {
  psk: string;
  host: string;
  port: number;
  qfastSettings?: Partial<QFastStreamSettings> | Record<string, unknown>;
  remark?: string;
}

export interface QFastEndpointLink {
  address: string;
  port: number;
  remark: string;
  link: string;
}

function normOpt(v: unknown): string {
  return typeof v === 'string' ? v.trim().toLowerCase() : '';
}

function numOpt(v: unknown): number | undefined {
  return typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : undefined;
}

function buildQFastParams(qs: Record<string, unknown> | undefined): Array<[string, string]> {
  if (!qs) return [];
  const params: Array<[string, string]> = [];
  const add = (k: string, v: string) => params.push([k, v]);

  const cipher = normOpt(qs.cipher);
  if (cipher && cipher !== 'aegis-128l') add('cipher', cipher);

  const priority = normOpt(qs.priority) || 'zero-retx';
  let rawCC = normOpt(qs.congestion);
  if (rawCC === 'dynamic-brutal') rawCC = 'auto-bandwidth';
  const cc = rawCC || (priority === 'bandwidth' ? 'auto-bandwidth' : 'auto');
  const bbrProf = normOpt(qs.bbrProfile);

  const fec =
    qs.fec && typeof qs.fec === 'object' && !Array.isArray(qs.fec)
      ? (qs.fec as Record<string, unknown>)
      : undefined;
  let rawFecMode = normOpt(fec?.mode);
  let rawFecProfile = normOpt(fec?.profile);
  if (rawFecMode === 'eco') {
    rawFecMode = 'auto';
    if (!rawFecProfile) rawFecProfile = 'balanced';
  }
  if (rawFecProfile === 'eco') rawFecProfile = 'balanced';
  const fecMode = rawFecMode || 'auto';
  const fecProfile =
    fecMode === 'auto' && !rawFecProfile
      ? priority === 'bandwidth'
        ? 'bandwidth'
        : 'zero-retx'
      : rawFecProfile;

  const pureZeroRetx = cc === 'auto' && fecMode === 'auto' && fecProfile === 'zero-retx';
  const pureBandwidth = cc === 'auto-bandwidth' && fecMode === 'auto' && fecProfile === 'bandwidth';

  if (pureBandwidth) {
    add('priority', 'bandwidth');
  } else if (!pureZeroRetx) {
    if (cc !== 'auto') add('cc', cc);
    if (cc === 'bbr' && bbrProf && bbrProf !== 'aggressive') add('bbr', bbrProf);
  }

  const maxUp = numOpt(qs.maxUpMbps);
  const up = maxUp && maxUp > 0 ? maxUp : (numOpt(qs.upMbps) ?? 0);
  if (up > 0) add('up', String(up));

  const maxDown = numOpt(qs.maxDownMbps);
  const down = maxDown && maxDown > 0 ? maxDown : (numOpt(qs.downMbps) ?? 0);
  if (down > 0) add('down', String(down));

  if (qs.brutalLossComp === true) add('loss_comp', '1');

  if (!pureZeroRetx && !pureBandwidth) {
    if (fecMode === 'off') {
      add('fec', 'off');
    } else if (fecMode === 'fixed') {
      let d = numOpt(fec?.dataShards) ?? 0;
      let p = numOpt(fec?.parityShards) ?? 0;
      if (d <= 0) {
        d = 8;
        if (p <= 0) p = 2;
      }
      add('fec', `${d}:${p}`);
    } else if (fecMode === 'auto' && fecProfile !== 'zero-retx') {
      add('fec', 'auto');
      add('fec_profile', fecProfile);
    }
  }

  const fecMax = numOpt(fec?.maxOverhead) ?? 0;
  if (fecMax > 0) add('fec_max', String(fecMax));

  const flush = numOpt(fec?.flushMs) ?? 0;
  if (flush > 0) add('flush', String(flush));

  const small = numOpt(fec?.smallThreshold) ?? 0;
  if (small > 0 && small !== 256) add('small', String(small));

  if (fec?.firstPktDup === false) add('dup', '0');

  const mtu = numOpt(qs.mtu) ?? 0;
  if (mtu >= 860 && mtu <= 1500 && mtu !== 1280) add('mtu', String(mtu));

  const rw = numOpt(qs.replayWindowSec);
  if (rw !== undefined && rw >= 0 && rw !== 300) add('rw', String(rw));

  const ka = numOpt(qs.keepAliveSec);
  if (ka !== undefined && ka >= 0 && ka !== 10) add('keepalive', String(ka));

  const idle = numOpt(qs.idleTimeoutSec) ?? 0;
  if (idle > 0 && idle !== 30) add('idle', String(idle));

  const udpIdle = numOpt(qs.udpIdleTimeoutSec) ?? 0;
  if (udpIdle > 0 && udpIdle !== 60) add('udp_idle', String(udpIdle));

  const swinBytes = numOpt(qs.streamReceiveWindow) ?? 0;
  if (swinBytes >= 1048576) add('swin', String(Math.floor(swinBytes / 1048576)));

  const cwinBytes = numOpt(qs.connReceiveWindow) ?? 0;
  if (cwinBytes >= 1048576) add('cwin', String(Math.floor(cwinBytes / 1048576)));

  return params;
}

// Encodes a QFast endpoint into a qfast:// share URI matching docs/QFAST.md §5.
export function buildQFastURI(input: BuildQFastURIInput): string {
  const { psk, host, port, qfastSettings, remark = '' } = input;
  if (!psk || !host || port <= 0) return '';
  const params = buildQFastParams(qfastSettings as Record<string, unknown> | undefined);
  const query = params.map(([k, v]) => `${k}=${v}`).join('&');
  let uri = `qfast://${encodeURIComponent(psk)}@${formatUrlHost(host)}:${port}`;
  if (query) uri += `?${query}`;
  if (remark) uri += `#${encodeURIComponent(remark)}`;
  return uri;
}

export interface GenQFastLinksInput {
  inbound: Inbound;
  remark?: string;
  hostOverride?: string;
  fallbackHostname: string;
  clientPassword?: string;
  clientEmail?: string;
}

export function genQFastInboundLinks(input: GenQFastLinksInput): QFastEndpointLink[] {
  const {
    inbound,
    remark = '',
    hostOverride = '',
    fallbackHostname,
    clientPassword = '',
    clientEmail = '',
  } = input;
  if (inbound.protocol !== 'qfast') return [];
  const settings = inbound.settings as QFastInboundSettings;
  const stream = inbound.streamSettings as
    | {
        qfastSettings?: Record<string, unknown>;
        externalProxy?: Array<{ dest: string; port: number; remark?: string }>;
      }
    | undefined;
  const qs = stream?.qfastSettings;
  const hasClients = Array.isArray(settings.clients) && settings.clients.length > 0;
  const psk =
    clientPassword ||
    (!hasClients ? settings.psk || (typeof qs?.psk === 'string' ? qs.psk : '') : '');
  if (!psk) return [];

  const baseRemark = [remark, clientEmail].filter(Boolean).join('-');
  const externals = stream?.externalProxy;
  const endpoints =
    Array.isArray(externals) && externals.length > 0
      ? externals.map((ep) => ({
          address: ep.dest,
          port: ep.port,
          remark: [baseRemark, ep.remark ?? ''].filter(Boolean).join('-'),
        }))
      : [
          {
            address: resolveAddr(inbound, hostOverride, fallbackHostname),
            port: inbound.port,
            remark: baseRemark,
          },
        ];

  return endpoints
    .filter((e) => e.address && e.port > 0)
    .map((e) => ({
      ...e,
      link: buildQFastURI({
        psk,
        host: e.address,
        port: e.port,
        qfastSettings: qs,
        remark: e.remark,
      }),
    }))
    .filter((e) => e.link.length > 0);
}
