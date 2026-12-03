/**
 * TEST ONLY. Preloaded with `node --import` by tests that need the real
 * safeFetch (its redirect loop, the headers it keeps per hop, the final URL
 * it records) against servers on 127.0.0.1.
 *
 * open-fetch-preload.mjs swaps the whole guard module for a plain fetch that
 * follows no redirect, so it cannot show what happens on a redirect. This
 * one keeps build/ssrf-guard.js as built and changes one function in memory,
 * in the test's own child process: resolvePublicUrl answers 127.0.0.1 for
 * the literal 127.0.0.1 and for any name under .test (a top-level domain
 * reserved for testing, RFC 2606), over http or https, and refuses every
 * other host. No DNS lookup is made and no request can leave the machine.
 * Nothing on disk changes, and the build has no switch for this (test/ is
 * not published).
 */
import { registerHooks } from 'node:module';

const NEEDLE = 'export async function resolvePublicUrl(url) {';

registerHooks({
  load(url, context, nextLoad) {
    const r = nextLoad(url, context);
    if (!/\/build\/ssrf-guard\.js$/.test(url)) return r;
    const source = String(r.source);
    if (!source.includes(NEEDLE)) throw new Error('loopback-resolve-preload: resolvePublicUrl was not found in build/ssrf-guard.js');
    return {
      ...r,
      source: source.replace(NEEDLE, NEEDLE + `
    {
        const testUrl = new URL(url);
        const testHost = testUrl.hostname.toLowerCase().replace(/\\.+$/, '');
        if (testHost === '127.0.0.1' || testHost.endsWith('.test')) return { target: testUrl, addresses: [{ address: '127.0.0.1', family: 4 }] };
        throw new Error('loopback-resolve-preload: only 127.0.0.1 and names under .test are reachable in this test');
    }`),
    };
  },
});
