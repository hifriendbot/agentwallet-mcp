/**
 * 1.14.20 regression tests for a report received against 1.14.19 (reported
 * privately 2026-12-01).
 *
 * The policy decodes the calls that pay a position OUT (ERC-4626 redeem and
 * withdraw, Aave Pool.withdraw) and checks their receiver against the
 * recipient lists. The calls that pay IN and name the account credited
 * (ERC-4626 deposit and mint, Aave supply) were not decoded. At a contract
 * the operator listed in contracts.allow they went out as unpriced calls with
 * the account word never read, so a deposit drawn on the wallet's standing
 * approval could credit the position to any address, one in recipients.deny
 * included, under a recipients.allow that named the wallet alone.
 *
 * A. The account an ERC-4626 or Aave v3 inflow credits is checked as a
 *    recipient. Nothing is reserved for it: the approval the call draws on
 *    was counted when it was granted.
 * B. The same for Morpho Blue and Compound III, whose borrow and withdraw
 *    calls pay the wallet's position or new debt to a receiver with no
 *    approval behind them, and whose manager grants (setAuthorization, allow)
 *    hand the positions to another account.
 * C. Any other calldata the policy cannot price is refused when one of its
 *    32-byte argument words is an address in recipients.deny.
 * D. A multicall is read call by call: a wrapped call the policy prices is
 *    refused, and A to C apply to each wrapped call.
 *
 * Hosted mode against a loopback mock custodian: a call "went out" when the
 * mock received it.
 *
 * Run: node test/audit-11420.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { encodeAbiParameters } from 'viem';

let passed = 0;
let failed = 0;
const check = (name, fn) => { try { fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 6).join('\n        ')}`); } };

const dir = mkdtempSync(join(tmpdir(), 'agw-11420-'));
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';   // Base USDC
const POOL = '0xA238Dd80C259a72e81d7e4664a9801593F98d1c5';   // Aave V3 Pool on Base
const VAULT = '0x4444444444444444444444444444444444444444';  // stands for an ERC-4626 vault
const MORPHO = '0xBBBBBbbBBb9cC5e90e3b3Af64bdAF62C37EEFFCb'; // Morpho Blue
const COMET = '0x8888888888888888888888888888888888888888';  // stands for a Compound III market
const ROUTER = '0x5555555555555555555555555555555555555555'; // stands for any other listed protocol
const UNLISTED = '0x6666666666666666666666666666666666666666';
const WALLET = '0x1111111111111111111111111111111111111111';  // the wallet's own address, the only allowed recipient
const STRANGER = '0x000000000000000000000000000000000000dEaD';
const OTHER = '0x7777777777777777777777777777777777777777';

function callTools(calls, env, { waitMs = 8000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['build/index.js'], { env: { ...process.env, ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.on('data', (d) => { out += d.toString(); });
    child.stderr.on('data', (d) => { err += d.toString(); });
    const send = (msg) => child.stdin.write(JSON.stringify(msg) + '\n');
    send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '1' } } });
    send({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} });
    calls.forEach((c, i) => send({ jsonrpc: '2.0', id: 100 + i, method: 'tools/call', params: c }));
    const want = calls.length;
    const answered = () => out.split('\n').filter((l) => /"id":1\d\d/.test(l)).length >= want;
    const poll = setInterval(() => { if (answered()) { clearInterval(poll); child.kill(); } }, 50);
    const timer = setTimeout(() => { child.kill(); }, waitMs);
    child.on('exit', (code) => {
      clearTimeout(timer); clearInterval(poll);
      const responses = out.split('\n').filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
      resolve({ responses, stderr: err, code });
    });
    child.on('error', reject);
  });
}
const byId = (r, id = 100) => r.responses.find((x) => x.id === id);
const rawText = (resp) => resp?.result?.content?.[0]?.text ?? JSON.stringify(resp?.error ?? resp ?? null);
const textOf = (resp) => { try { return JSON.parse(resp?.result?.content?.[0]?.text); } catch { return null; } };
// One session per call: the SDK runs a session's calls concurrently.
const one = (call, env, waitMs = 8000) => callTools([call], env, { waitMs });
const policyEnv = (name, policy, base) => {
  const f = join(dir, `${name}.json`);
  writeFileSync(f, JSON.stringify(policy));
  return { ...base, AGENTWALLET_POLICY: f, AGENTWALLET_LEDGER: join(dir, `${name}-ledger.jsonl`) };
};
const ledgerLines = (env) => (existsSync(env.AGENTWALLET_LEDGER) ? readFileSync(env.AGENTWALLET_LEDGER, 'utf8').split('\n').filter(Boolean).length : 0);

const sends = [];
const api = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    if (req.method === 'POST' && req.url.startsWith('/wallets/')) sends.push({ path: req.url, body: JSON.parse(raw || '{}') });
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(req.method === 'POST' ? { success: true, tx_hash: '0x' + 'ab'.repeat(32), chain_id: 8453 } : { ok: true, id: 1, address: '0x9999999999999999999999999999999999999998' }));
  });
});
await new Promise((r) => api.listen(0, '127.0.0.1', r));
const base = { AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p', AGENTWALLET_TOKEN_RISK: '0' };

const pad32 = (hex) => hex.replace(/^0x/, '').toLowerCase().padStart(64, '0');
const word = (n) => BigInt(n).toString(16).padStart(64, '0');
const send = (to, data, value = '0') => ({ name: 'send_transaction', arguments: { wallet_id: 1, chain_id: 8453, to, value, data } });
const simulate = (to, data) => ({ name: 'simulate_transaction', arguments: { wallet_id: 1, to, value: '0', data, chain_id: 8453 } });

const TEN = 10_000_000; // 10 USDC
const PERMIT_TAIL = word(1900000000) + word(27) + word(1) + word(2); // deadline, v, r, s
const MARKET = pad32(USDC) + pad32(OTHER) + pad32(OTHER) + pad32(OTHER) + word(860000000000000000n); // loanToken, collateralToken, oracle, irm, lltv
const BYTES_EMPTY = (headWords) => word(headWords * 32) + word(0);

/* [name, contract, calldata builder taking the account the call credits or pays] */
const INFLOWS = [
  ['ERC-4626 deposit(assets, receiver)', VAULT, (a) => '0x6e553f65' + word(TEN) + pad32(a)],
  ['ERC-4626 mint(shares, receiver)', VAULT, (a) => '0x94bf804d' + word(TEN) + pad32(a)],
  ['Aave supply(asset, amount, onBehalfOf, referral)', POOL, (a) => '0x617ba037' + pad32(USDC) + word(TEN) + pad32(a) + word(0)],
  ['Aave deposit(asset, amount, onBehalfOf, referral)', POOL, (a) => '0xe8eda9df' + pad32(USDC) + word(TEN) + pad32(a) + word(0)],
  ['Aave supplyWithPermit', POOL, (a) => '0x02c205f0' + pad32(USDC) + word(TEN) + pad32(a) + word(0) + PERMIT_TAIL],
  ['Aave repay(asset, amount, rateMode, onBehalfOf)', POOL, (a) => '0x573ade81' + pad32(USDC) + word(TEN) + word(2) + pad32(a)],
  ['Aave repayWithPermit', POOL, (a) => '0xee3e210b' + pad32(USDC) + word(TEN) + word(2) + pad32(a) + PERMIT_TAIL],
];
const MORPHO_CALLS = [
  ['Morpho supply(market, assets, shares, onBehalf, data)', MORPHO, (a) => '0xa99aad89' + MARKET + word(TEN) + word(0) + pad32(a) + BYTES_EMPTY(9)],
  ['Morpho supplyCollateral(market, assets, onBehalf, data)', MORPHO, (a) => '0x238d6579' + MARKET + word(TEN) + pad32(a) + BYTES_EMPTY(8)],
  ['Morpho repay(market, assets, shares, onBehalf, data)', MORPHO, (a) => '0x20b76e81' + MARKET + word(TEN) + word(0) + pad32(a) + BYTES_EMPTY(9)],
  ['Morpho borrow(market, assets, shares, onBehalf, receiver)', MORPHO, (a) => '0x50d8cd4b' + MARKET + word(TEN) + word(0) + pad32(WALLET) + pad32(a)],
  ['Morpho withdraw(market, assets, shares, onBehalf, receiver)', MORPHO, (a) => '0x5c2bea49' + MARKET + word(TEN) + word(0) + pad32(WALLET) + pad32(a)],
  ['Morpho withdrawCollateral(market, assets, onBehalf, receiver)', MORPHO, (a) => '0x8720316d' + MARKET + word(TEN) + pad32(WALLET) + pad32(a)],
  ['Morpho setAuthorization(authorized, true)', MORPHO, (a) => '0xeecea000' + pad32(a) + word(1)],
  ['Compound withdrawTo(to, asset, amount)', COMET, (a) => '0xc3b35a7e' + pad32(a) + pad32(USDC) + word(TEN)],
  ['Compound withdrawFrom(src, to, asset, amount)', COMET, (a) => '0x26441318' + pad32(WALLET) + pad32(a) + pad32(USDC) + word(TEN)],
  ['Compound supplyTo(dst, asset, amount)', COMET, (a) => '0x4232cd63' + pad32(a) + pad32(USDC) + word(TEN)],
  ['Compound supplyFrom(from, dst, asset, amount)', COMET, (a) => '0x90323177' + pad32(WALLET) + pad32(a) + pad32(USDC) + word(TEN)],
  ['Compound transferAsset(dst, asset, amount)', COMET, (a) => '0x439e2e45' + pad32(a) + pad32(USDC) + word(TEN)],
  ['Compound transferAssetFrom(src, dst, asset, amount)', COMET, (a) => '0xc1ee2c18' + pad32(WALLET) + pad32(a) + pad32(USDC) + word(TEN)],
  ['Compound allow(manager, true)', COMET, (a) => '0x110496e5' + pad32(a) + word(1)],
];
const ALL = [...INFLOWS, ...MORPHO_CALLS];

const LISTED = ['8453:' + POOL, '8453:' + VAULT, '8453:' + MORPHO, '8453:' + COMET, '8453:' + ROUTER];
const allowOnly = policyEnv('allow', { version: 1, budget: { daily: '100' }, recipients: { allow: [WALLET] }, contracts: { allow: LISTED } }, base);
const denyOnly = policyEnv('deny', { version: 1, recipients: { deny: [STRANGER] }, contracts: { allow: LISTED } }, base);
const openCalls = policyEnv('open', { version: 1, unknown_calls: 'allow', recipients: { allow: [WALLET] } }, base);
const noLists = policyEnv('nolists', { version: 1, budget: { daily: '100' }, contracts: { allow: LISTED } }, base);

/* A and B: the account a listed protocol call credits or pays */

console.log('\nA, B. The account a deposit, supply, repayment, borrow, withdrawal or manager grant names is checked as a recipient\n');

const refusedAllow = [];
for (const [name, to, build] of ALL) refusedAllow.push([name, await one(send(to, build(STRANGER)), allowOnly)]);
const refusedDeny = [];
for (const [name, to, build] of ALL) refusedDeny.push([name, await one(send(to, build(STRANGER)), denyOnly)]);
const refusedOpen = [];
for (const [name, to, build] of [INFLOWS[0], INFLOWS[2], MORPHO_CALLS[3]]) refusedOpen.push([name, await one(send(to, build(STRANGER)), openCalls)]);
const upperCase = await one(send(POOL, '0x617BA037' + pad32(USDC) + word(TEN) + pad32(STRANGER).toUpperCase() + word(0)), allowOnly);
const truncated = await one(send(POOL, '0x617ba037' + pad32(USDC) + word(TEN) + pad32(STRANGER).slice(0, 62)), allowOnly);
const simRefused = await one(simulate(POOL, INFLOWS[2][2](STRANGER)), allowOnly);
const simDenied = await one(simulate(VAULT, INFLOWS[0][2](STRANGER)), denyOnly);
const sendsAfterRefused = sends.length;
const ledgerAfterRefused = ledgerLines(allowOnly);

check('a stranger named as the credited account is refused under recipients.allow, for every shape', () => {
  for (const [name, r] of refusedAllow) {
    assert.match(rawText(byId(r)), /recipients\.allow/, `${name}: ${rawText(byId(r))}`);
    assert.match(rawText(byId(r)), /Nothing was signed/, name);
    assert.doesNotMatch(rawText(byId(r)), /tx_hash/, name);
  }
});
check('an address in recipients.deny named as the credited account is refused, for every shape', () => {
  for (const [name, r] of refusedDeny) {
    assert.match(rawText(byId(r)), /recipients\.deny/, `${name}: ${rawText(byId(r))}`);
    assert.doesNotMatch(rawText(byId(r)), /tx_hash/, name);
  }
});
check('the same under unknown_calls "allow" with no contract listed', () => {
  for (const [name, r] of refusedOpen) {
    assert.match(rawText(byId(r)), /recipients\.allow/, `${name}: ${rawText(byId(r))}`);
    assert.doesNotMatch(rawText(byId(r)), /tx_hash/, name);
  }
});
check('an upper-case selector and account word are read the same way', () => {
  assert.match(rawText(byId(upperCase)), /recipients\.allow/, rawText(byId(upperCase)));
  assert.doesNotMatch(rawText(byId(upperCase)), /tx_hash/);
});
check('a truncated account word is refused, not read short', () => {
  assert.match(rawText(byId(truncated)), /truncated/, rawText(byId(truncated)));
  assert.doesNotMatch(rawText(byId(truncated)), /tx_hash/);
});
check('simulate_transaction reports the refusal and names the account', () => {
  const s = textOf(byId(simRefused));
  assert.ok(s, rawText(byId(simRefused)));
  assert.equal(s.ok, false);
  assert.match(s.policy, /recipients\.allow/);
  assert.equal(String(s.moves?.credits?.[0]?.account).toLowerCase(), STRANGER.toLowerCase());
  const d = textOf(byId(simDenied));
  assert.ok(d, rawText(byId(simDenied)));
  assert.equal(d.ok, false);
  assert.match(d.policy, /recipients\.deny/);
});
check('none of the refused calls reached the custodian, and the ledger holds no line for them', () => {
  assert.equal(sendsAfterRefused, 0, JSON.stringify(sends.map((s) => s.body?.data?.slice(0, 10))));
  assert.equal(ledgerAfterRefused, 0);
});

console.log('\nControls: what still goes out\n');

const okSelf = [];
for (const [name, to, build] of ALL) okSelf.push([name, await one(send(to, build(WALLET)), allowOnly)]);
const sendsAfterSelf = sends.length;
const ledgerAfterSelf = ledgerLines(allowOnly);
const okNoLists = [];
for (const [name, to, build] of [INFLOWS[0], INFLOWS[2], MORPHO_CALLS[3]]) okNoLists.push([name, await one(send(to, build(STRANGER)), noLists)]);
const okNoPolicy = await one(send(POOL, INFLOWS[2][2](STRANGER)), base);
const okRevoke = await one(send(MORPHO, '0xeecea000' + pad32(STRANGER) + word(0)), allowOnly);
const okRevokeComet = await one(send(COMET, '0x110496e5' + pad32(STRANGER) + word(0)), allowOnly);
const okOtherUnderDeny = await one(send(POOL, INFLOWS[2][2](OTHER)), denyOnly);
const unlisted = await one(send(UNLISTED, INFLOWS[2][2](WALLET)), allowOnly);
const simOk = await one(simulate(POOL, INFLOWS[2][2](WALLET)), allowOnly);

// Since 1.14.37 a manager grant is refused under a policy whoever it names; every other shape goes out.
// Since 1.14.42 a call that carries a permit is an approval of the pool as well, so the pool has to be an allowed recipient.
const isPermit = (name) => /WithPermit/.test(name) && name.startsWith('Aave');
const isGrant = (name) => /setAuthorization\(authorized, true\)|allow\(manager, true\)/.test(name);
check('every shape but a manager grant goes out when the credited account is the allowed one', () => {
  for (const [name, r] of okSelf) {
    if (isGrant(name)) assert.match(rawText(byId(r)), /standing grant/, `${name}: ${rawText(byId(r))}`);
    else if (isPermit(name)) assert.match(rawText(byId(r)), new RegExp(`does not allow recipient ${POOL}`, 'i'), `${name}: ${rawText(byId(r))}`);
    else assert.match(rawText(byId(r)), /tx_hash/, `${name}: ${rawText(byId(r))}`);
  }
  assert.equal(okSelf.filter(([name]) => isGrant(name)).length, 2);
  assert.equal(okSelf.filter(([name]) => isPermit(name)).length, 2);
  assert.equal(sendsAfterSelf - sendsAfterRefused, ALL.length - 4);
});
check('those calls reserve nothing: the approval they draw on was counted when it was granted', () => {
  assert.equal(ledgerAfterSelf, 0);
});
check('a policy with no recipient lists is unchanged', () => {
  for (const [name, r] of okNoLists) assert.match(rawText(byId(r)), /tx_hash/, `${name}: ${rawText(byId(r))}`);
});
check('no policy is unchanged', () => {
  assert.match(rawText(byId(okNoPolicy)), /tx_hash/, rawText(byId(okNoPolicy)));
});
check('Morpho setAuthorization(account, false) and Compound allow(account, false) take a grant away and go out', () => {
  assert.match(rawText(byId(okRevoke)), /tx_hash/, rawText(byId(okRevoke)));
  assert.match(rawText(byId(okRevokeComet)), /tx_hash/, rawText(byId(okRevokeComet)));
});
check('under recipients.deny alone an account that is not denied goes out', () => {
  assert.match(rawText(byId(okOtherUnderDeny)), /tx_hash/, rawText(byId(okOtherUnderDeny)));
});
check('an unlisted contract is still refused for not being listed (1.14.11)', () => {
  assert.match(rawText(byId(unlisted)), /contracts\.allow/, rawText(byId(unlisted)));
  assert.doesNotMatch(rawText(byId(unlisted)), /tx_hash/);
});
check('simulate_transaction passes the allowed account and reports it', () => {
  const s = textOf(byId(simOk));
  assert.ok(s, rawText(byId(simOk)));
  assert.equal(s.policy, 'ok');
  assert.equal(String(s.moves?.credits?.[0]?.account).toLowerCase(), WALLET.toLowerCase());
});

/* C: recipients.deny against the argument words of any other unpriced call */

console.log('\nC. An address in recipients.deny inside calldata the policy cannot price\n');

// a swap of a protocol the table does not know (the Uniswap and Balancer swaps are read since the third round, test/audit-11420c): (tokenIn, tokenOut, fee, recipient, amountIn, amountOutMin, limit)
const swap = (recipient) => '0x1a2b3c4d' + pad32(USDC) + pad32(OTHER) + word(500) + pad32(recipient) + word(TEN) + word(0) + word(0);
const sendsBeforeC = sends.length;
const cDenied = await one(send(ROUTER, swap(STRANGER)), denyOnly);
const cDeniedUpper = await one(send(ROUTER, swap(STRANGER).toUpperCase().replace('0X', '0x')), denyOnly);
const cSim = await one(simulate(ROUTER, swap(STRANGER)), denyOnly);
const sendsAfterCRefused = sends.length;
const cOther = await one(send(ROUTER, swap(OTHER)), denyOnly);
const cUnaligned = await one(send(ROUTER, '0x1a2b3c4d' + 'ff' + pad32(STRANGER) + word(0)), denyOnly);
const cAllowList = await one(send(ROUTER, swap(STRANGER)), allowOnly);
const cShort = await one(send(ROUTER, '0x00'), denyOnly);

check('a call whose argument word is a denied address is refused at a listed contract', () => {
  for (const [name, r] of [['as sent', cDenied], ['upper case', cDeniedUpper]]) {
    assert.match(rawText(byId(r)), /recipients\.deny/, `${name}: ${rawText(byId(r))}`);
    assert.match(rawText(byId(r)), /Nothing was signed/, name);
    assert.doesNotMatch(rawText(byId(r)), /tx_hash/, name);
  }
  assert.equal(sendsAfterCRefused - sendsBeforeC, 0);
});
check('simulate_transaction reports it', () => {
  const s = textOf(byId(cSim));
  assert.ok(s, rawText(byId(cSim)));
  assert.equal(s.ok, false);
  assert.match(s.policy, /recipients\.deny/);
});
check('controls: another address goes out, and so does calldata with no selector', () => {
  assert.match(rawText(byId(cOther)), /tx_hash/, rawText(byId(cOther)));
  assert.match(rawText(byId(cShort)), /tx_hash/, rawText(byId(cShort)));
});
check('an address at an offset that is not a multiple of 32 is seen too (since 1.14.30; it was a stated limit before)', () => {
  assert.match(rawText(byId(cUnaligned)), /recipients\.deny/, rawText(byId(cUnaligned)));
  assert.doesNotMatch(rawText(byId(cUnaligned)), /tx_hash/);
});
check('stated limit: recipients.allow binds the shapes the policy decodes, not the words of a shape it does not know', () => {
  assert.match(rawText(byId(cAllowList)), /tx_hash/, rawText(byId(cAllowList)));
});

/* D: multicall */

console.log('\nD. A multicall is read call by call\n');

const multi = (calls) => '0xac9650d8' + encodeAbiParameters([{ type: 'bytes[]' }], [calls]).slice(2);
const multiDeadline = (calls) => '0x5ae401dc' + encodeAbiParameters([{ type: 'uint256' }, { type: 'bytes[]' }], [1900000000n, calls]).slice(2);
const multiHash = (calls) => '0x1f0464d1' + encodeAbiParameters([{ type: 'bytes32' }, { type: 'bytes[]' }], ['0x' + '00'.repeat(32), calls]).slice(2);
const redeem = (receiver) => '0xba087652' + word(TEN) + pad32(receiver) + pad32(WALLET);
const transfer = (to) => '0xa9059cbb' + pad32(to) + word(TEN);
const approve = (spender) => '0x095ea7b3' + pad32(spender) + word(TEN);
const deposit = INFLOWS[0][2];

const sendsBeforeD = sends.length;
const dPriced = [
  ['a redeem to a stranger', await one(send(VAULT, multi([redeem(STRANGER)])), allowOnly)],
  ['a redeem to the wallet itself', await one(send(VAULT, multi([redeem(WALLET)])), allowOnly)],
  ['a transfer', await one(send(VAULT, multi([deposit(WALLET), transfer(STRANGER)])), allowOnly)],
  ['an approval', await one(send(VAULT, multiDeadline([approve(STRANGER)])), allowOnly)],
  ['a nested multicall', await one(send(VAULT, multi([multi([deposit(WALLET)])])), allowOnly)],
  ['a redeem, policy with no lists', await one(send(VAULT, multiHash([redeem(STRANGER)])), noLists)],
];
const dAccount = [
  ['multicall(bytes[])', await one(send(VAULT, multi([deposit(WALLET), deposit(STRANGER)])), allowOnly)],
  ['multicall(uint256,bytes[])', await one(send(VAULT, multiDeadline([deposit(STRANGER)])), allowOnly)],
  ['multicall(bytes32,bytes[])', await one(send(VAULT, multiHash([deposit(STRANGER)])), allowOnly)],
];
const dDeniedAccount = await one(send(VAULT, multi([deposit(STRANGER)])), denyOnly);
const dDeniedWord = await one(send(ROUTER, multi([swap(STRANGER)])), denyOnly);
const dMalformed = await one(send(VAULT, '0xac9650d8' + word(32) + word(5) + word(0)), allowOnly);
const dSim = await one(simulate(VAULT, multi([redeem(STRANGER)])), allowOnly);
const sendsAfterDRefused = sends.length;
const dOkSelf = await one(send(VAULT, multi([deposit(WALLET), deposit(WALLET)])), allowOnly);
const dOkUnknown = await one(send(ROUTER, multiDeadline([swap(OTHER)])), denyOnly);
const dOkEmpty = await one(send(ROUTER, multi([])), allowOnly);
const dNoPolicy = await one(send(VAULT, multi([redeem(STRANGER)])), base);
const dUnlisted = await one(send(UNLISTED, multi([deposit(WALLET)])), allowOnly);
api.close();

check('a multicall that wraps a call the policy prices is refused, whoever the call pays', () => {
  for (const [name, r] of dPriced) {
    assert.match(rawText(byId(r)), /only when it is sent on its own/, `${name}: ${rawText(byId(r))}`);
    assert.match(rawText(byId(r)), /Nothing was signed/, name);
    assert.doesNotMatch(rawText(byId(r)), /tx_hash/, name);
  }
});
check('the account a wrapped deposit credits is checked, in all three multicall shapes', () => {
  for (const [name, r] of dAccount) {
    assert.match(rawText(byId(r)), /recipients\.allow/, `${name}: ${rawText(byId(r))}`);
    assert.doesNotMatch(rawText(byId(r)), /tx_hash/, name);
  }
  assert.match(rawText(byId(dDeniedAccount)), /recipients\.deny/, rawText(byId(dDeniedAccount)));
});
check('a denied address in the argument words of a wrapped call is refused', () => {
  assert.match(rawText(byId(dDeniedWord)), /recipients\.deny/, rawText(byId(dDeniedWord)));
  assert.doesNotMatch(rawText(byId(dDeniedWord)), /tx_hash/);
});
check('a multicall that cannot be decoded is refused', () => {
  assert.match(rawText(byId(dMalformed)), /could not be decoded/, rawText(byId(dMalformed)));
  assert.doesNotMatch(rawText(byId(dMalformed)), /tx_hash/);
});
check('simulate_transaction answers with the same refusal (as an error, the way truncated calldata is)', () => {
  assert.match(rawText(byId(dSim)), /only when it is sent on its own/, rawText(byId(dSim)));
  assert.doesNotMatch(rawText(byId(dSim)), /"policy": "ok"/);
});
check('none of the refused multicalls reached the custodian', () => {
  assert.equal(sendsAfterDRefused - sendsBeforeD, 0, JSON.stringify(sends.slice(sendsBeforeD).map((x) => x.body?.data?.slice(0, 10))));
});
check('controls: a multicall of allowed deposits, of calls the policy does not know, and an empty one go out', () => {
  for (const [name, r] of [['deposits to the wallet', dOkSelf], ['unknown calls', dOkUnknown], ['empty', dOkEmpty]]) assert.match(rawText(byId(r)), /tx_hash/, `${name}: ${rawText(byId(r))}`);
});
check('control: no policy is unchanged', () => {
  assert.match(rawText(byId(dNoPolicy)), /tx_hash/, rawText(byId(dNoPolicy)));
});
check('control: a multicall to an unlisted contract is still refused for not being listed', () => {
  assert.match(rawText(byId(dUnlisted)), /contracts\.allow/, rawText(byId(dUnlisted)));
});

console.log(`\naudit-11420: ${passed} passed, ${failed} failed\n`);
process.exit(failed ? 1 : 0);
