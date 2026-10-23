// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

/**
 * Deterministic "unreadable language" check: flags inbound mail whose letters are
 * mostly written in a Unicode script the recipient did not allow (e.g. allow only
 * Latin → Japanese, Chinese, Korean, Cyrillic, Arabic… mail is flagged).
 */

const LABELS: Record<string, string> = {
  Han: 'Chinese/Japanese (Han)',
  Hiragana: 'Japanese (Hiragana)',
  Katakana: 'Japanese (Katakana)',
  Hangul: 'Korean (Hangul)',
};

/** Scripts named in the reason; any other disallowed letter is still counted, as "other". */
const REPORTED_SCRIPTS = [
  'Han', 'Hiragana', 'Katakana', 'Hangul', 'Cyrillic', 'Greek', 'Arabic', 'Hebrew', 'Thai',
  'Devanagari', 'Bengali', 'Tamil', 'Telugu', 'Armenian', 'Georgian', 'Ethiopic', 'Khmer', 'Lao', 'Myanmar',
].map(name => ({ name, re: new RegExp(`^\\p{Script=${name}}$`, 'u') }));

const LETTER = /\p{L}/u;
const NEUTRAL = /[\p{Script=Common}\p{Script=Inherited}]/u;
const URLS_AND_ADDRESSES = /\b(?:https?:\/\/|www\.)\S+|\S+@\S+\.\S+/gi;

export interface ForeignScriptResult {
  /** Share of letters (0..1) written in disallowed scripts. */
  share: number;
  /** Disallowed scripts found, most frequent first. */
  scripts: string[];
}

/** Returns a regex matching one letter of the allowed scripts, or null for an empty list. Throws on unknown names. */
export function allowedScriptsPattern(scripts: string[]): RegExp | null {
  if (scripts.length === 0) return null;
  return new RegExp(`[${scripts.map(s => `\\p{Script=${s}}`).join('')}]`, 'u');
}

function measure(text: string, allowed: RegExp): { letters: number; foreign: number; counts: Map<string, number> } {
  const counts = new Map<string, number>();
  let letters = 0;
  let foreign = 0;
  for (const ch of text.replace(URLS_AND_ADDRESSES, ' ')) {
    if (!LETTER.test(ch) || NEUTRAL.test(ch)) continue;
    letters++;
    if (allowed.test(ch)) continue;
    foreign++;
    const name = REPORTED_SCRIPTS.find(s => s.re.test(ch))?.name ?? 'other';
    counts.set(name, (counts.get(name) ?? 0) + 1);
  }
  return { letters, foreign, counts };
}

/**
 * Flags the mail when the subject, or subject + body together, has at least
 * `minShare` of its letters in disallowed scripts. Minimum foreign-letter counts
 * keep a stray name or signature from tripping the check.
 */
export function detectForeignScript(
  subject: string,
  body: string,
  allowed: RegExp,
  minShare: number,
): ForeignScriptResult | null {
  const subj = measure(subject, allowed);
  const all = measure(`${subject}\n${body}`, allowed);
  const subjShare = subj.letters ? subj.foreign / subj.letters : 0;
  const allShare = all.letters ? all.foreign / all.letters : 0;

  const flagged = (subj.foreign >= 3 && subjShare >= minShare) || (all.foreign >= 10 && allShare >= minShare);
  if (!flagged) return null;

  const scripts = [...all.counts.entries()].sort((a, b) => b[1] - a[1]).map(([name]) => name);
  return { share: Math.max(subjShare, allShare), scripts };
}

export function describeScripts(scripts: string[]): string {
  return scripts.map(s => LABELS[s] ?? s).join(', ');
}
