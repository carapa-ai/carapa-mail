// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import type { ImapFlow } from 'imapflow';
import type { FilterRule } from '../types.js';

/** Only explicit sender/domain block rules authorize automatic permanent deletion. */
export async function deleteBlacklistedMessage(client: ImapFlow, rule: FilterRule | null, uid: number): Promise<boolean> {
  if (!rule || rule.type !== 'block' || rule.match_field !== 'from' || rule.direction === 'outbound') return false;
  if (!client.capabilities.has('UIDPLUS')) throw new Error('UIDPLUS required to delete without expunging unrelated messages');
  if (!await client.messageDelete([uid], { uid: true })) throw new Error('Server did not confirm blacklist deletion');
  return true;
}
