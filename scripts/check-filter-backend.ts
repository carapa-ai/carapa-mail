// Preflight for the eval scripts: exit non-zero if the configured filter backend is unreachable
// (e.g. unknown model → 404), so evals don't run dozens of cases against a dead backend.
import { checkModelConnection } from '../src/agent/filter.js';
import { jevSystemOne } from '../src/agent/jev-filter.js';
import { AI_FILTER_BACKEND, ANTHROPIC_MODEL, JEV_URL } from '../src/config.js';

const target = AI_FILTER_BACKEND === 'jev' ? `JEV @ ${JEV_URL}` : `model ${ANTHROPIC_MODEL}`;
let res = await checkModelConnection();
if (res.ok && AI_FILTER_BACKEND === 'jev') {
  // JEV has no health endpoint, so make one minimal real request (≈ $0.0001): this catches a bad
  // key (401), no credits (402), wrong JEV_ENDPOINT (404) or an unreachable relay (502) before the evals run.
  try {
    await jevSystemOne('ping', {
      ping: { type: 'noul', instructions: 'Is `body` a greeting?', criteria: { true: 'a greeting', false: 'not a greeting' } },
    });
  } catch (err: any) {
    res = { ok: false, message: err.message };
  }
}
if (!res.ok) {
  console.error(`✖ Filter backend unavailable (${target}): ${res.message}`);
  console.error('  Aborting eval run.');
  process.exit(1);
}
console.log(`✔ Filter backend reachable (${target})`);
