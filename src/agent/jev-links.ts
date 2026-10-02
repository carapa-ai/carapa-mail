// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

/**
 * Deterministic link handling for the JEV (Laya) backend.
 *
 * Laya over-reacts to full URL strings in the body (a trusted receipt link alone can flip
 * every threat question to 1.0), so under the JEV backend the body is sent with links
 * replaced by `[link N]` placeholders and the links are evaluated separately — the model
 * sees only the domain plus a deterministic verdict from the url-scanner (trusted
 * whitelist / typosquat / DGA / IP / shortener heuristics). Domain verdicts are cached in
 * `store/jev-domain-verdicts.json` so repeat domains are never re-analyzed.
 */

import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { extractUrls, analyzeUrl } from '../email/url-scanner.js';
import { logger } from '../logger.js';

export interface DomainVerdict {
  domain: string;
  trusted: boolean;
  risks: string[];
  checkedAt: number;
}

const CACHE_PATH = join(process.cwd(), 'store', 'jev-domain-verdicts.json');

let cache: Record<string, DomainVerdict> | null = null;

function loadCache(): Record<string, DomainVerdict> {
  if (cache) return cache;
  try {
    if (existsSync(CACHE_PATH)) {
      cache = JSON.parse(readFileSync(CACHE_PATH, 'utf8')) as Record<string, DomainVerdict>;
    }
  } catch (err: any) {
    logger.warn('jev-links', `Could not read domain cache at ${CACHE_PATH}: ${err.message} — starting fresh`);
  }
  cache = cache ?? {};
  return cache;
}

function saveCache(): void {
  try {
    mkdirSync(dirname(CACHE_PATH), { recursive: true });
    writeFileSync(CACHE_PATH, JSON.stringify(cache, null, 2));
  } catch (err: any) {
    logger.warn('jev-links', `Could not persist domain cache at ${CACHE_PATH}: ${err.message}`);
  }
}

/** Deterministic verdict for a domain, cached on first sight. */
export function verdictForDomain(domain: string): DomainVerdict {
  const c = loadCache();
  const hit = c[domain];
  if (hit) return hit;
  let risks: string[];
  try {
    const scanned = analyzeUrl(`https://${domain}`);
    risks = scanned.risks;
  } catch {
    risks = ['unparseable domain'];
  }
  const verdict: DomainVerdict = { domain, trusted: risks.length === 0, risks, checkedAt: Date.now() };
  c[domain] = verdict;
  saveCache();
  return verdict;
}

export interface JevLinkAnalysis {
  /** Body with every URL replaced by `[link N]` placeholders. */
  strippedBody: string;
  /** Compact "Links found:" section, or null when the body has no URLs. */
  linkSection: string | null;
}

/** Replace URLs in `body` with placeholders and build the separate link-verdict section. */
export function analyzeLinks(body: string): JevLinkAnalysis {
  const urls = extractUrls(body);
  if (urls.length === 0) return { strippedBody: body, linkSection: null };

  let stripped = body;
  const lines: string[] = [];
  urls.forEach((url, i) => {
    const label = `[link ${i + 1}]`;
    stripped = stripped.split(url).join(label);
    let domain = 'invalid';
    try {
      domain = new URL(url).hostname.toLowerCase();
    } catch {
      /* keep 'invalid' */
    }
    const v = verdictForDomain(domain);
    // Neutral wording: Laya over-fires on phrases like "trusted domain" in the prompt.
    lines.push(`  ${i + 1}. ${domain} ${v.trusted ? '(no risk found)' : `(risk: ${v.risks.join(', ')})`}`);
  });

  return { strippedBody: stripped, linkSection: `Links found in the email:\n${lines.join('\n')}` };
}
