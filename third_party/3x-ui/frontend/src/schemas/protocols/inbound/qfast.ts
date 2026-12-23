import { z } from 'zod';

export const QFastInboundSettingsSchema = z.object({
  psk: z.string().trim().min(1, 'pages.inbounds.form.qfast.pskRequired'),
});
export type QFastInboundSettings = z.infer<typeof QFastInboundSettingsSchema>;
