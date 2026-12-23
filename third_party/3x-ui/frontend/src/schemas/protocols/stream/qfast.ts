import { z } from 'zod';

export const QFAST_CIPHERS = [
  'aegis-128l',
  'aes-128-gcm',
  'aes-256-gcm',
  'chacha20-poly1305',
] as const;

export const QFAST_PRIORITIES = ['zero-retx', 'bandwidth'] as const;

export const QFAST_CONGESTIONS = [
  '',
  'auto',
  'auto-bandwidth',
  'dynamic-brutal',
  'brutal',
  'bbr',
  'reno',
] as const;

export const QFAST_BBR_PROFILES = ['', 'aggressive', 'standard', 'conservative'] as const;

export const QFAST_FEC_MODES = ['', 'auto', 'fixed', 'off', 'eco'] as const;

export const QFAST_FEC_PROFILES = [
  '',
  'zero-retx',
  'bandwidth',
  'balanced',
  'eco',
  'extreme',
] as const;

export const QFastFECSettingsSchema = z
  .object({
    mode: z.enum(QFAST_FEC_MODES).optional(),
    profile: z.enum(QFAST_FEC_PROFILES).optional(),
    maxOverhead: z.number().int().min(0).max(100).optional(),
    dataShards: z.number().int().min(0).max(32).optional(),
    parityShards: z.number().int().min(0).max(32).optional(),
    flushMs: z.number().int().min(0).max(100).optional(),
    firstPktDup: z.boolean().optional(),
    smallThreshold: z
      .number()
      .int()
      .refine((v) => v === 0 || (v >= 64 && v <= 600), 'pages.inbounds.form.qfast.smallRange')
      .optional(),
  })
  .superRefine((fec, ctx) => {
    const d = fec.dataShards ?? 0;
    const p = fec.parityShards ?? 0;
    if (d + p > 48) {
      ctx.addIssue({
        code: 'custom',
        path: ['parityShards'],
        message: 'pages.inbounds.form.qfast.shardsLimit',
      });
    }
  });
export type QFastFECSettings = z.infer<typeof QFastFECSettingsSchema>;

export const QFastStreamSettingsSchema = z.object({
  cipher: z.enum(QFAST_CIPHERS).default('aegis-128l'),
  priority: z.enum(['', ...QFAST_PRIORITIES]).optional(),
  mtu: z
    .number()
    .int()
    .refine((v) => v === 0 || (v >= 860 && v <= 1500), 'pages.inbounds.form.qfast.mtuRange')
    .optional(),
  congestion: z.enum(QFAST_CONGESTIONS).optional(),
  bbrProfile: z.enum(QFAST_BBR_PROFILES).optional(),
  upMbps: z.number().int().min(0).optional(),
  downMbps: z.number().int().min(0).optional(),
  maxUpMbps: z.number().int().min(0).optional(),
  maxDownMbps: z.number().int().min(0).optional(),
  brutalLossComp: z.boolean().optional(),
  fec: QFastFECSettingsSchema.optional(),
  replayWindowSec: z.number().int().min(0).optional(),
  idleTimeoutSec: z.number().int().min(0).optional(),
  keepAliveSec: z.number().int().min(0).optional(),
  udpIdleTimeoutSec: z.number().int().min(0).optional(),
  streamReceiveWindow: z.number().int().min(0).optional(),
  connReceiveWindow: z.number().int().min(0).optional(),
  maxIncomingStreams: z.number().int().min(0).optional(),
  strictAntiAmplification: z.boolean().optional(),
});
export type QFastStreamSettings = z.infer<typeof QFastStreamSettingsSchema>;
