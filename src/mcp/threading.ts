// Required Notice: Copyright Regun Software SRL (https://carapa.ai)
import { z } from 'zod';

// Only message IDs may enter these headers, never arbitrary header text.
export const messageIdSchema = z
  .string()
  .max(998)
  .regex(/^<[^<>\s]+@[^<>\s]+>$/);
export const threadingSchema = {
  inReplyTo: messageIdSchema.optional(),
  references: z.array(messageIdSchema).max(100).optional(),
};

export function validateThreading(input: {
  inReplyTo?: string;
  references?: string[];
}) {
  return z.object(threadingSchema).parse(input);
}
