import { z } from 'zod';

export const QFastClientSchema = z.object({
  password: z.string().min(1),
  email: z.string().min(1),
  limitIp: z.number().int().min(0).default(0),
  totalGB: z.number().int().min(0).default(0),
  expiryTime: z.number().int().default(0),
  enable: z.boolean().default(true),
  tgId: z
    .union([z.number(), z.string()])
    .transform((v) => Number(v) || 0)
    .default(0),
  subId: z.string().default(''),
  comment: z.string().default(''),
  reset: z.number().int().min(0).default(0),
  created_at: z.number().int().optional(),
  updated_at: z.number().int().optional(),
});
export type QFastClient = z.infer<typeof QFastClientSchema>;

export const QFastInboundSettingsSchema = z.object({
  clients: z.array(QFastClientSchema).default([]),
  // Optional legacy single-PSK credential for backward compatibility with existing single-PSK inbounds.
  psk: z.string().trim().optional(),
});
export type QFastInboundSettings = z.infer<typeof QFastInboundSettingsSchema>;
