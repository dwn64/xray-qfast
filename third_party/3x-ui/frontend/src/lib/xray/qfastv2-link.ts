import type { Inbound } from '@/schemas/api/inbound';
import type { QFastInboundSettings } from '@/schemas/protocols/inbound/qfast';
import type { QFastV2StreamSettings } from '@/schemas/protocols/stream/qfastv2';

import { formatUrlHost, resolveAddr } from './inbound-link';

export interface BuildQFastV2URIInput {
  psk: string;
  host: string;
  port: number;
  qfastv2Settings?: Partial<QFastV2StreamSettings> | Record<string, unknown>;
  remark?: string;
}

export interface QFastV2EndpointLink {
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

function buildQFastV2Params(qs: Record<string, unknown> | undefined): Array<[string, string]> {
  if (!qs) return [];
  const params: Array<[string, string]> = [];
  const add = (k: string, v: string) => params.push([k, v]);

  const cipher = normOpt(qs.cipher);
  if (cipher && cipher !== 'aegis-128l') add('cipher', cipher);

  const priority = normOpt(qs.priority);
  if (priority === 'bandwidth') add('priority', 'bandwidth');

  const cc = normOpt(qs.congestion);
  if (cc === 'brutal' || cc === 'reno') add('cc', cc);

  const maxUp = numOpt(qs.maxUpMbps);
  const up = maxUp && maxUp > 0 ? maxUp : (numOpt(qs.upMbps) ?? 0);
  if (up > 0) add('up', String(up));

  const maxDown = numOpt(qs.maxDownMbps);
  const down = maxDown && maxDown > 0 ? maxDown : (numOpt(qs.downMbps) ?? 0);
  if (down > 0) add('down', String(down));

  if (cc === 'brutal' && qs.brutalLossComp === true) add('loss_comp', '1');

  const fec =
    qs.fec && typeof qs.fec === 'object' && !Array.isArray(qs.fec)
      ? (qs.fec as Record<string, unknown>)
      : undefined;
  const fecMode = normOpt(fec?.mode);
  if (fecMode === 'off') {
    add('fec', 'off');
  } else {
    const fecMax = numOpt(fec?.maxOverhead) ?? 0;
    if (fecMax >= 1 && fecMax <= 100) add('fec_max', String(fecMax));
  }

  const maxMTU = numOpt(qs.maxMTU) ?? 0;
  if (maxMTU >= 1200 && maxMTU < 1452) add('max_mtu', String(maxMTU));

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

// Encodes a QFAST V2 endpoint into a qfastv2:// share URI matching docs/QFASTV2.md §5.
export function buildQFastV2URI(input: BuildQFastV2URIInput): string {
  const { psk, host, port, qfastv2Settings, remark = '' } = input;
  if (!psk || !host || port <= 0) return '';
  const params = buildQFastV2Params(qfastv2Settings as Record<string, unknown> | undefined);
  const query = params.map(([k, v]) => `${k}=${v}`).join('&');
  let uri = `qfastv2://${encodeURIComponent(psk)}@${formatUrlHost(host)}:${port}`;
  if (query) uri += `?${query}`;
  if (remark) uri += `#${encodeURIComponent(remark)}`;
  return uri;
}

export interface GenQFastV2LinksInput {
  inbound: Inbound;
  remark?: string;
  hostOverride?: string;
  fallbackHostname: string;
  clientPassword?: string;
  clientEmail?: string;
}

export function genQFastV2InboundLinks(input: GenQFastV2LinksInput): QFastV2EndpointLink[] {
  const {
    inbound,
    remark = '',
    hostOverride = '',
    fallbackHostname,
    clientPassword = '',
    clientEmail = '',
  } = input;
  if (inbound.protocol !== 'qfastv2') return [];
  const settings = inbound.settings as QFastInboundSettings;
  const stream = inbound.streamSettings as
    | {
        qfastv2Settings?: Record<string, unknown>;
        externalProxy?: Array<{ dest: string; port: number; remark?: string }>;
      }
    | undefined;
  const qs = stream?.qfastv2Settings;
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
      link: buildQFastV2URI({
        psk,
        host: e.address,
        port: e.port,
        qfastv2Settings: qs,
        remark: e.remark,
      }),
    }))
    .filter((e) => e.link.length > 0);
}
