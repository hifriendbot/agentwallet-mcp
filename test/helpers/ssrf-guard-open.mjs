/**
 * TEST ONLY. Stands in for build/ssrf-guard.js when a test preloads
 * open-fetch-preload.mjs: everything the real module exports, with the two
 * functions that refuse private addresses replaced by a plain fetch, so a
 * paywall on 127.0.0.1 can be paid end to end. The "?real" query keeps the
 * preload's hook from sending this import back here.
 */
export * from '../../build/ssrf-guard.js?real';

export async function assertPublicUrl() { /* any address, in tests */ }

export async function safeFetch(url, options = {}) {
  return fetch(url, { ...options, redirect: 'manual' });
}
