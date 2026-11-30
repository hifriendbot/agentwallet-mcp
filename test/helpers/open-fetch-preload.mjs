/**
 * TEST ONLY. Preloaded with `node --import` by tests that have to drive
 * pay_x402 or quote_x402 against a paywall on 127.0.0.1.
 *
 * The SSRF guard refuses loopback, which is the point of it, and it has no
 * switch that turns it off: a switch would be something an agent could be
 * talked into setting. So a test that needs a local paywall does not weaken
 * the build; it swaps the guard module for a pass-through at import time, in
 * its own child process, from outside the package (test/ is not published).
 * The guard itself is covered by test/ssrf-guard.test.mjs and
 * test/final-url-guard.test.mjs against the real module.
 */
import { registerHooks } from 'node:module';

const stub = new URL('./ssrf-guard-open.mjs', import.meta.url).href;

registerHooks({
  resolve(specifier, context, nextResolve) {
    const r = nextResolve(specifier, context);
    return /\/build\/ssrf-guard\.js$/.test(r.url) ? { ...r, url: stub, shortCircuit: true } : r;
  },
});
