import { z } from 'zod';

export const QFASTV2_CIPHERS = [
  'aegis-128l',
  'aes-128-gcm',
  'aes-256-gcm',
  'chacha20-poly1305',
] as const;

export const QFASTV2_PRIORITIES = ['zero-retx', 'bandwidth'] as const;

export const QFASTV2_CONGESTIONS = ['', 'auto', 'brutal', 'reno'] as const;

export const QFASTV2_FEC_MODES = ['', 'auto', 'off'] as const;

export const QFastV2FECSettingsSchema = z
  .object({
    mode: z.enum(QFASTV2_FEC_MODES).optional(),
    maxOverhead: z.number().int().min(0).max(100).optional(),
  })
  .strict();
export type QFastV2FECSettings = z.infer<typeof QFastV2FECSettingsSchema>;

export const QFastV2StreamSettingsSchema = z
  .object({
    psk: z.string().optional(),
    cipher: z.enum(QFASTV2_CIPHERS).default('aegis-128l'),
    priority: z.enum(['', ...QFASTV2_PRIORITIES]).optional(),
    maxMTU: z
      .number()
      .int()
      .refine((v) => v === 0 || (v >= 1200 && v <= 1452), 'pages.inbounds.form.qfastv2.maxMtuRange')
      .optional(),
    congestion: z.enum(QFASTV2_CONGESTIONS).optional(),
    upMbps: z.number().int().min(0).optional(),
    downMbps: z.number().int().min(0).optional(),
    maxUpMbps: z.number().int().min(0).optional(),
    maxDownMbps: z.number().int().min(0).optional(),
    brutalLossComp: z.boolean().optional(),
    fec: QFastV2FECSettingsSchema.optional(),
    replayWindowSec: z.number().int().min(0).optional(),
    idleTimeoutSec: z.number().int().min(0).optional(),
    keepAliveSec: z.number().int().min(0).optional(),
    udpIdleTimeoutSec: z.number().int().min(0).optional(),
    streamReceiveWindow: z.number().int().min(0).optional(),
    connReceiveWindow: z.number().int().min(0).optional(),
    maxIncomingStreams: z.number().int().min(0).optional(),
    strictAntiAmplification: z.boolean().optional(),
  })
  .strict();
export type QFastV2StreamSettings = z.infer<typeof QFastV2StreamSettingsSchema>;
