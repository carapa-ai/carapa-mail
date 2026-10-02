// Required Notice: Copyright Regun Software SRL (https://carapa.ai)
//
// Opt-in concurrency for the LLM/JEV eval suites. `bun test` runs the tests of a file one after
// another, so with a slow backend (e.g. ~0.3–0.9 s per JEV call) a 29-case eval is dominated by
// latency. With EVAL_CONCURRENCY=N all cases are started up-front through a pool of N workers on
// the first call; each test then just awaits its own (already running) result.
//
//   EVAL_CONCURRENCY=8 bun test:jev -de     # scripts also raise MAX_PARALLEL_AI_CALLS to match
//
// Default (unset / 1) keeps the original serial behaviour.

export const EVAL_CONCURRENCY = Math.max(1, parseInt(process.env.EVAL_CONCURRENCY || '1', 10) || 1);

export function makeEvalRunner<C, R>(cases: C[], run: (c: C) => Promise<R>): (c: C) => Promise<R> {
  if (EVAL_CONCURRENCY <= 1) return run;

  let started: Map<C, Promise<R>> | null = null;
  const start = (): Map<C, Promise<R>> => {
    const map = new Map<C, Promise<R>>();
    const queue = [...cases];
    const settle = new Map<C, { resolve: (r: R) => void; reject: (e: unknown) => void }>();
    for (const c of cases) {
      map.set(c, new Promise<R>((resolve, reject) => settle.set(c, { resolve, reject })));
      map.get(c)!.catch(() => {}); // rejection is surfaced to the test that awaits it
    }
    const worker = async () => {
      for (let c = queue.shift(); c !== undefined; c = queue.shift()) {
        try {
          settle.get(c)!.resolve(await run(c));
        } catch (err) {
          settle.get(c)!.reject(err);
        }
      }
    };
    for (let i = 0; i < Math.min(EVAL_CONCURRENCY, cases.length); i++) void worker();
    return map;
  };

  return (c: C) => {
    started ??= start();
    return started.get(c) ?? run(c);
  };
}
