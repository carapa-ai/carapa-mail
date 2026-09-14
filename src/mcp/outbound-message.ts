// Required Notice: Copyright Regun Software SRL (https://carapa.ai)
import MailComposer from 'nodemailer/lib/mail-composer/index.js';
import { validateThreading } from './threading.js';

export async function buildOutboundMessage(input: {
  from: string;
  to: string;
  subject: string;
  body: string;
  html?: string;
  messageId: string;
  inReplyTo?: string;
  references?: string[];
}): Promise<Buffer> {
  const threading = validateThreading(input);
  return new MailComposer({
    from: input.from,
    to: input.to,
    subject: input.subject,
    text: input.body,
    html: input.html,
    messageId: input.messageId,
    ...threading,
    disableFileAccess: true,
    disableUrlAccess: true,
  })
    .compile()
    .build();
}
