/**
 * 1.14.19 regression tests for a report received against 1.14.16 and still
 * true of 1.14.18 (reported privately 2026-12-01).
 *
 * AGENTWALLET_MAX_TX_TOKEN priced token transfers and approvals. Calldata it
 * could not price was refused at a token contract or at Permit2 and passed at
 * any other contract, on the reasoning that such a call "can only pull what an
 * approval already allows". Aave Pool.withdraw(asset, amount, to) (0x69328dec)
 * needs no approval: it redeems the wallet's own deposit and pays the
 * underlying to `to`. In local mode with the cap as the only guard (no
 * AGENTWALLET_POLICY), a position of any size could be sent to any receiver in
 * one call. The spend policy has priced this shape since 1.14.10; the local
 * cap now prices it too, on the asset its first word names.
 *
 * Every refusal below happens in the guard, before any signature. The RPC is a
 * loopback mock that only answers decimals() probes.
 *
 * Run: node test/audit-11419.test.mjs
 */
import assert from 'node:assert/strict';
import http from 'node:http';

const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';      // Base USDC, 6 decimals, in the registry
const POOL = '0xA238Dd80C259a72e81d7e4664a9801593F98d1c5';      // Aave V3 Pool on Base: declines decimals()
const TOKENLIKE = '0x1111111111111111111111111111111111111111'; // answers decimals() = 18: a token contract
const UNSURE = '0x2222222222222222222222222222222222222222';    // the node cannot say (rate limited)
const ODD_ASSET = '0x3333333333333333333333333333333333333333'; // declines decimals(): priced at 0 decimals
const PERMIT2 = '0x000000000022D473030F116dDEE9F6B43aC78BA3';
const ATTACKER = '0x000000000000000000000000000000000000dEaD';
const MAX = (1n << 256n) - 1n;

const rpcLog = [];
const rpc = http.createServer((req, res) => {
  let b = ''; req.on('data', (c) => { b += c; });
  req.on('end', () => {
    const r = JSON.parse(b);
    const send = (payload) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ jsonrpc: '2.0', id: r.id, ...payload })); };
    rpcLog.push(r.method);
    if (r.method === 'eth_chainId') return send({ result: '0x2105' });
    if (r.method === 'eth_call' && r.params?.[0]?.data === '0x313ce567') {
      const to = String(r.params[0].to || '').toLowerCase();
      if (to === POOL.toLowerCase() || to === ODD_ASSET.toLowerCase()) return send({ error: { code: 3, message: 'execution reverted' } });
      if (to === TOKENLIKE.toLowerCase()) return send({ result: '0x' + '0'.repeat(62) + '12' });
      if (to === UNSURE.toLowerCase()) return send({ error: { code: -32005, message: 'rate limited' } });
    }
    send({ error: { code: -32601, message: `mock: ${r.method} not served` } });
  });
});
await new Promise((r) => rpc.listen(0, '127.0.0.1', r));

process.env.AGENTWALLET_RPC_8453 = `http://127.0.0.1:${rpc.address().port}`;
process.env.AGENTWALLET_PRIVATE_KEY = '0x' + '3'.repeat(64); // throwaway; nothing below is ever signed
process.env.AGENTWALLET_MAX_TX_TOKEN = '1';
delete process.env.AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS;
delete process.env.AGENTWALLET_POLICY;

const { localSend } = await import('../build/local-wallet.js');

const word = (v) => (typeof v === 'bigint' ? v.toString(16) : v.toLowerCase().replace(/^0x/, '')).padStart(64, '0');
const withdraw = (asset, amount, to) => '0x69328dec' + word(asset) + word(amount) + word(to);

let passed = 0;
let failed = 0;
async function check(name, fn) {
  try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n')[0].slice(0, 300)}`); }
}
async function outcome(to, data) {
  try { await localSend(8453, to, 0n, data); return { guard: false, message: 'sent' }; } catch (e) { return { guard: /Blocked by local guard|AGENTWALLET_MAX_TX_TOKEN/.test(e.message), message: e.message }; }
}

console.log('\n== Aave Pool.withdraw under AGENTWALLET_MAX_TX_TOKEN = 1 (no policy) ==');

await check('1,000 USDC withdrawn to a stranger is refused by the cap', async () => {
  const o = await outcome(POOL, withdraw(USDC, 1_000_000_000n, ATTACKER));
  assert.equal(o.guard, true, o.message);
  assert.match(o.message, /Aave withdrawal of 1000000000 base units exceeds AGENTWALLET_MAX_TX_TOKEN \(1, evaluated at 6 decimals\)/);
});

await check('an amount of uint256.max (the whole position) is refused and says why', async () => {
  const o = await outcome(POOL, withdraw(USDC, MAX, ATTACKER));
  assert.equal(o.guard, true, o.message);
  assert.match(o.message, /uint256\.max asks for the whole position/);
});

await check('one base unit over the cap is refused', async () => {
  const o = await outcome(POOL, withdraw(USDC, 1_000_001n, ATTACKER));
  assert.equal(o.guard, true, o.message);
  assert.match(o.message, /exceeds AGENTWALLET_MAX_TX_TOKEN/);
});

await check('exactly the cap passes the guard (it fails later, at the mock RPC)', async () => {
  const o = await outcome(POOL, withdraw(USDC, 1_000_000n, ATTACKER));
  assert.equal(o.guard, false, o.message);
});

await check('0.5 USDC passes the guard', async () => {
  const o = await outcome(POOL, withdraw(USDC, 500_000n, ATTACKER));
  assert.equal(o.guard, false, o.message);
});

await check('an asset that declines decimals() is priced at 0 decimals, so 5 units exceed a cap of 1', async () => {
  const o = await outcome(POOL, withdraw(ODD_ASSET, 5n, ATTACKER));
  assert.equal(o.guard, true, o.message);
  assert.match(o.message, /evaluated at 0 decimals/);
});

await check('a truncated amount word is refused, not read short', async () => {
  const o = await outcome(POOL, '0x69328dec' + word(USDC) + 'ff'.repeat(31));
  assert.equal(o.guard, true, o.message);
  assert.match(o.message, /truncated/);
});

console.log('\n== what did not change ==');

await check('the same selector aimed at a token contract is still refused as unpriced calldata', async () => {
  const o = await outcome(TOKENLIKE, withdraw(USDC, 1n, ATTACKER));
  assert.equal(o.guard, true, o.message);
  assert.match(o.message, /not one AGENTWALLET_MAX_TX_TOKEN can price/);
});

await check('the same selector aimed at Permit2 is still refused', async () => {
  const o = await outcome(PERMIT2, withdraw(USDC, 1n, ATTACKER));
  assert.equal(o.guard, true, o.message);
  assert.match(o.message, /Permit2/);
});

await check('a target the node cannot classify refuses rather than allows', async () => {
  const o = await outcome(UNSURE, withdraw(USDC, 1n, ATTACKER));
  assert.equal(o.guard, true, o.message);
  assert.match(o.message, /could not be reached to classify the target/);
});

await check('another call to the pool (supply) still passes the guard: it can only pull what an approval allows', async () => {
  const supply = '0x617ba037' + word(USDC) + word(1_000_000_000n) + word(ATTACKER) + word(0n);
  const o = await outcome(POOL, supply);
  assert.equal(o.guard, false, o.message);
});

await check('a plain USDC transfer over the cap is still refused', async () => {
  const o = await outcome(USDC, '0xa9059cbb' + word(ATTACKER) + word(2_000_000n));
  assert.equal(o.guard, true, o.message);
  assert.match(o.message, /token transfer of 2000000 base units exceeds/);
});

await check('nothing was signed or broadcast against the mock', async () => {
  assert.equal(rpcLog.includes('eth_sendRawTransaction'), false, rpcLog.join(','));
});

rpc.close();
console.log(`\naudit-11419: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
