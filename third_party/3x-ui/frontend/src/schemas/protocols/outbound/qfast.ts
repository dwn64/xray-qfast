import { z } from 'zod';

import { PortSchema } from '@/schemas/primitives';

// QFast outbound names its server target and PSK; AEAD cipher, priority,
// congestion control and adaptive FEC knobs live on streamSettings.qfastSettings.
export const QFastOutboundSettingsSchema = z.object({
  address: z.string().min(1),
  port: PortSchema,
  psk: z.string().min(1),
});
export type QFastOutboundSettings = z.infer<typeof QFastOutboundSettingsSchema>;
