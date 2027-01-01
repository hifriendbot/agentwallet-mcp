/**
 * 1.14.35 regression tests. Each section has a control that held before
 * 1.14.35 and checks that 1.14.34 does not pass.
 *
 * T. Text shown to a person or handed to the agent carries no character that
 *    draws nothing: the tag block, the direction marks, the zero-width
 *    characters, the variation selectors and half a surrogate pair are
 *    removed. Ordinary text outside the basic plane stays.
 * N. A host entry that no URL's host can equal stops the server: an IPv4
 *    address in hex, octal, one number or a short form, and an IPv6 address
 *    in a long spelling. An IPv6 address in the URL's own spelling loads and
 *    binds. An IPv6 address that only wraps an IPv4 one is that IPv4 host.
 * U. "unpriced_spends": "refuse" written in the file holds with no dollar
 *    limit beside it: a token outside the registry, an NFT and the coin of a
 *    chain with no native_budget are refused. The default is unchanged.
 * G. The token a listed protocol call takes from the wallet or pays out of
 *    its position is held to assets.allow, and a contract in contracts.deny
 *    is refused as an argument of a call the policy cannot price.
 * H. The caller's "accept" or "content-type" in another case replaces the
 *    default: it is the same purchase, not a second one.
 * K. Two Solana recipients that differ only in the case of a letter are two
 *    requirements, not one.
 * L. On an OP Stack chain the L1 data fee counts toward the fee cap, and a
 *    send is refused when the chain's fee oracle cannot be read.
 * Q. quote_x402 refuses an amount above the local per-transaction token cap
 *    and a requirement too large to echo, as pay_x402 does.
 *
 * U, G, H, K, L and Q drive build/index.js in child processes that carry
 * none of this process's AGENTWALLET_* variables. Every mock is on
 * 127.0.0.1; the keys are throwaway and what they sign goes to the loopback
 * mocks only.
 *
 * Run: node test/audit-11435.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import bs58 from 'bs58';
import { Keypair } from '@solana/web3.js';
import { encodeAbiParameters, keccak256, toFunctionSelector } from 'viem';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const policyModule = await import('../build/policy.js');
const { parsePolicy, hostAllowed, hostOf, canonicalHost, perHostRules } = policyModule;
const textModule = await import('../build/text.js');
const { printableText, printableLine, printableLabel, printableJson } = textModule;
const dir = mkdtempSync(join(tmpdir(), 'agw-11435-'));
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };

const KEY = '0x' + '1'.repeat(64); // throwaway
const SELLER = '0x000000000000000000000000000000000000dEaD';
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913'; // Base USDC
const WETH = '0x4200000000000000000000000000000000000006'; // Base WETH
const OTHER = '0x50c5725949A6F0c72E6C4a641F24049A917DB0Cb'; // a token the registry does not hold
const POOL = '0xA238Dd80C259a72e81d7e4664a9801593F98d1c5';
const PAYEE = '0x3333333333333333333333333333333333333333';

/** An environment for a child that carries none of this process's AGENTWALLET_* variables. */
const cleanEnv = (extra = {}) => {
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  return { ...e, AGENTWALLET_TOKEN_RISK: '0', ...extra };
};

/** One server process; the calls are made one after another. */
async function session(env, calls, { preload = false } = {}) {
  const child = spawn(process.execPath, preload ? ['--import', PRELOAD, INDEX] : [INDEX], { env, stdio: ['pipe', 'pipe', 'pipe'] });
  let buf = '';
  let stderr = '';
  let id = 0;
  const pending = new Map();
  const write = (msg) => child.stdin.write(JSON.stringify(msg) + '\n');
  child.stdin.on('error', () => {});
  child.stdout.on('data', (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + 1);
      let m;
      try { m = JSON.parse(line); } catch { continue; }
      if (m.method === 'elicitation/create' && m.id !== undefined) write({ jsonrpc: '2.0', id: m.id, result: { action: 'cancel' } });
      else if (pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
    }
  });
  child.stderr.on('data', (d) => { stderr += d; });
  const exited = new Promise((r) => child.on('exit', r));
  const call = (method, params) => new Promise((resolve) => {
    const n = ++id;
    pending.set(n, resolve);
    write({ jsonrpc: '2.0', id: n, method, params });
    setTimeout(() => { if (pending.has(n)) { pending.delete(n); resolve({ error: { message: 'no answer in 45 s; stderr: ' + stderr.slice(-400) } }); } }, 45000);
  });
  const text = (r) => String(r.result?.content?.[0]?.text ?? JSON.stringify(r.error ?? r));
  await call('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
  write({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} });
  const out = [];
  for (const c of calls) out.push(text(await call('tools/call', c)));
  child.kill();
  await exited;
  return { out, stderr };
}

/* T. text */
console.log('\nT. Characters that draw nothing are removed\n');

const cp = (...n) => String.fromCodePoint(...n);
const TAG_SEND = cp(0xe0073, 0xe0065, 0xe006e, 0xe0064); // "send" in the tag block
const INVISIBLE = [0xad, 0x34f, 0x61c, 0x115f, 0x1160, 0x17b4, 0x180e, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0x2060, 0x2064, 0x206a, 0x3164, 0xfe0f, 0xffa0, 0xfff9, 0x1bca0, 0x1d173, 0xe0001, 0xe0020, 0xe007f, 0xe0100];

await check('the tag block is removed from a line, a text and a label, with nothing put in its place', () => {
  for (const f of [printableLine, printableText, printableLabel]) assert.equal(f(`pay${TAG_SEND} now`), 'pay now', f.name);
});
await check('every invisible character in the list is removed, one at a time', () => {
  for (const c of INVISIBLE) {
    const s = `a${cp(c)}b`;
    assert.equal(printableText(s), 'ab', `U+${c.toString(16)} survived printableText`);
    assert.equal(printableLine(s), 'ab', `U+${c.toString(16)} survived printableLine`);
    assert.equal(printableLabel(s), 'ab', `U+${c.toString(16)} survived printableLabel`);
  }
});
await check('half a surrogate pair standing alone is removed', () => {
  assert.equal(printableText('a' + String.fromCharCode(0xdb40) + 'b'), 'ab');
  assert.equal(printableText('a' + String.fromCharCode(0xdc73) + 'b'), 'ab');
});
await check('a tool result built with the JSON replacer carries none of them, in a value or in a key', () => {
  const out = JSON.stringify({ description: `weather${TAG_SEND}`, [`sym${cp(0x200b)}bol`]: `USDC${cp(0x200e)}` }, printableJson);
  assert.equal(out, '{"description":"weather","symbol":"USDC"}');
});
await check('control: ordinary text stays, outside the basic plane included, and a control character is still replaced', () => {
  const s = `Caf${cp(0xe9)} ${cp(0x65e5, 0x672c)} ${cp(0x1f600)} ${cp(0x10348)}`;
  assert.equal(printableText(s), s);
  assert.equal(printableLine(s), s);
  assert.equal(printableLine('a' + cp(0x1b) + '[2Jb'), 'a [2Jb');
  assert.equal(printableText('a\nb' + cp(0x202e) + 'c'), 'a\nbc');
  assert.equal(printableLine('a\nb'), 'a b');
});

/* N. host entries */
console.log('\nN. A host entry no URL can equal stops the server\n');

const loads = (policy) => parsePolicy(JSON.stringify({ version: 1, ...policy }));
const refuses = (policy, pattern) => assert.throws(() => loads(policy), pattern);

await check('an IPv4 address in hex, in one number, in octal or in a short form is refused in hosts.deny, and the error names the spelling to write', () => {
  refuses({ hosts: { deny: ['0x08080808'] } }, /hosts\.deny: "0x08080808".*write "8\.8\.8\.8"/);
  refuses({ hosts: { deny: ['134744072'] } }, /write "8\.8\.8\.8"/);
  refuses({ hosts: { deny: ['010.0.0.1'] } }, /write "8\.0\.0\.1"/);
  refuses({ hosts: { deny: ['1.2.3.04'] } }, /write "1\.2\.3\.4"/);
  refuses({ hosts: { deny: ['123.456'] } }, /write "123\.0\.1\.200"/);
});
await check('the same entries are refused in hosts.allow and as a per_host key', () => {
  refuses({ hosts: { allow: ['0x08080808'] } }, /hosts\.allow: "0x08080808"/);
  refuses({ per_host: { '0x08080808': { daily: '0.10' } } }, /per_host: "0x08080808"/);
  refuses({ per_host: { '134744072': { per_payment: '0.10' } } }, /per_host: "134744072"/);
});
await check('a name no URL can carry is refused: a last part that is a number and no address, alone or under a wildcard', () => {
  refuses({ hosts: { deny: ['foo.123'] } }, /no URL can name this host/);
  refuses({ hosts: { deny: ['*.0x7f.1'] } }, /hosts\.deny: "\*\.0x7f\.1"/);
});
await check('control: a hostname, a wildcard, a dotted address and a name in upper case still load and still match', () => {
  const p = loads({ hosts: { deny: ['api.example.com', '*.example.org', '8.8.8.8', 'API.Example.NET'] }, per_host: { 'pay.example.com': { daily: '1' } } });
  for (const u of ['https://api.example.com/x', 'https://a.example.org/', 'https://8.8.8.8/', 'https://0x08080808/', 'https://api.example.net./']) assert.equal(hostAllowed(p, hostOf(u)).ok, false, u);
  assert.equal(hostAllowed(p, hostOf('https://example.org/')).ok, true);
  assert.equal(perHostRules(p, hostOf('https://PAY.example.com./x')).length, 1);
});
await check('an IPv6 address in the URL\'s own spelling loads in hosts.deny and per_host, and binds every spelling of that address', () => {
  const p = loads({ hosts: { deny: ['[2606:4700:4700::1111]'] }, per_host: { '[2001:db8::1]': { daily: '0.10' } } });
  assert.equal(hostAllowed(p, hostOf('https://[2606:4700:4700::1111]/x')).ok, false);
  assert.equal(hostAllowed(p, hostOf('https://[2606:4700:4700:0:0:0:0:1111]/x')).ok, false);
  assert.equal(hostAllowed(p, hostOf('https://[2606:4700:4700::1001]/x')).ok, true);
  assert.equal(perHostRules(p, hostOf('http://[2001:DB8:0::1]:8080/')).length, 1);
});
await check('an IPv6 address in a long spelling is refused and the error names the short one; text in brackets that is no address is refused', () => {
  refuses({ hosts: { deny: ['[2606:4700:4700:0:0:0:0:1111]'] } }, /write "\[2606:4700:4700::1111\]"/);
  refuses({ hosts: { deny: ['[1::2::3]'] } }, /not an IPv6 address/);
  refuses({ hosts: { deny: ['[::ffff:203.0.113.7]'] } }, /write "203\.0\.113\.7"/);
});
await check('an IPv6 address that only wraps an IPv4 one is that IPv4 host to hosts.deny and to per_host', () => {
  const p = loads({ hosts: { deny: ['203.0.113.7'] }, per_host: { '198.51.100.9': { per_payment: '0.10' } } });
  assert.equal(canonicalHost('[::ffff:cb00:7107]'), '203.0.113.7');
  assert.equal(hostAllowed(p, hostOf('https://[::ffff:203.0.113.7]/pay')).ok, false);
  assert.equal(hostAllowed(p, hostOf('https://[::ffff:cb00:7107]/pay')).ok, false);
  assert.equal(perHostRules(p, hostOf('https://[::ffff:198.51.100.9]/pay')).length, 1);
});
await check('control: any other IPv6 address stays its own host, in brackets', () => {
  assert.equal(canonicalHost('[2606:4700:4700::1111]'), '[2606:4700:4700::1111]');
  assert.equal(hostOf('https://[2606:4700:4700::1111]:8443/x'), '[2606:4700:4700::1111]');
  assert.equal(hostOf('https://Example.com./'), 'example.com');
  // Since 1.14.38 the translated and compatible forms are unwrapped too: the connection layer connects both to the IPv4 address.
  assert.equal(canonicalHost('[::102:304]'), '1.2.3.4');
  assert.equal(canonicalHost('[::ffff:0:102:304]'), '1.2.3.4');
  assert.equal(canonicalHost('[2001:4860:4860::8888]'), '[2001:4860:4860::8888]', 'an address that carries no IPv4 address stays as written');
});

/* The hosted API: records every send and sign it is asked for. */
const custodian = [];
const api = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    res.setHeader('content-type', 'application/json');
    const m = /^\/wallets\/1\/(send|sign)/.exec(req.url);
    if (req.method === 'POST' && m) {
      const body = json(raw) || {};
      custodian.push({ op: m[1], body });
      return res.end(JSON.stringify({ success: true, tx_hash: '0x' + custodian.length.toString(16).padStart(64, '0'), chain_id: Number(body.chain_id) || 8453 }));
    }
    if (req.method === 'POST') return res.end(JSON.stringify({ success: true, result: '0x', chain_id: 8453 }));
    res.end(JSON.stringify({ id: 1, address: '0x1111111111111111111111111111111111111111' }));
  });
});
await new Promise((r) => api.listen(0, '127.0.0.1', r));
const HOSTED = { AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p' };
const policyEnv = (name, policy) => {
  const file = join(dir, `${name}.json`);
  writeFileSync(file, JSON.stringify({ version: 1, ...policy }));
  return cleanEnv({ ...HOSTED, AGENTWALLET_POLICY: file, AGENTWALLET_LEDGER: join(dir, `${name}-ledger.jsonl`) });
};
const word = (v) => BigInt(v).toString(16).padStart(64, '0');
const addr = (a) => a.slice(2).toLowerCase().padStart(64, '0');
const send = (to, data, extra = {}) => ({ name: 'send_transaction', arguments: { wallet_id: 1, to, chain_id: 8453, value: '0', ...(data ? { data } : {}), ...extra } });
/** Runs the calls under the policy and says, for each, whether the custodian was asked to send. */
async function underPolicy(name, policy, calls) {
  const before = custodian.length;
  const sent = [];
  const out = [];
  const env = policyEnv(name, policy);
  // One session, and the custodian's count after each call tells which went out.
  const child = await session(env, calls);
  out.push(...child.out);
  const made = custodian.slice(before);
  let k = 0;
  for (const text of child.out) {
    const went = /"tx_hash"/.test(text) && !/policy/.test(text.slice(0, 40));
    sent.push(went && k < made.length ? (k++, true) : false);
  }
  return { out, sent, made, stderr: child.stderr };
}

/* U. the word "refuse" */
console.log('\nU. "unpriced_spends": "refuse" holds with no dollar limit beside it\n');

const erc20Transfer = (to, amount) => '0xa9059cbb' + addr(to) + word(amount);
const nftTransfer = (from, to, id) => '0x42842e0e' + addr(from) + addr(to) + word(id);
{
  const calls = [
    send(OTHER, erc20Transfer(PAYEE, 10n ** 19n)),
    send(OTHER, nftTransfer('0x1111111111111111111111111111111111111111', PAYEE, 7)),
    { name: 'send_transaction', arguments: { wallet_id: 1, to: PAYEE, chain_id: 1, value: '1000' } },
    { name: 'send_transaction', arguments: { wallet_id: 1, to: PAYEE, chain_id: 8453, value: '1000' } },
    { name: 'spend_policy', arguments: {} },
  ];
  const word1 = await underPolicy('u-word', { unpriced_spends: 'refuse', native_budget: { 8453: { daily: '0.01' } } }, calls);
  const dump = (r) => JSON.stringify({ out: r.out.map((x) => x.slice(0, 260)), made: r.made.length, stderr: r.stderr.slice(-300) });

  await check('a token outside the registry is refused under the word and a native_budget alone', () => {
    assert.match(word1.out[0], /unpriced_spends to \\?"refuse\\?"/, dump(word1));
    assert.match(word1.out[0], /not a registry stablecoin/, dump(word1));
  });
  await check('an NFT transfer is refused the same way', () => {
    assert.match(word1.out[1], /unpriced_spends to \\?"refuse\\?"/, dump(word1));
  });
  await check('the coin of a chain with no native_budget is refused, and the refusal names the entry to add', () => {
    assert.match(word1.out[2], /native_budget\.1/, dump(word1));
    assert.match(word1.out[2], /unpriced_spends to \\?"refuse\\?"/, dump(word1));
  });
  await check('control: the coin of the chain that has a native_budget is counted and sent', () => {
    assert.equal(word1.made.length, 1, dump(word1));
    assert.equal(String(word1.made[0]?.body?.chain_id), '8453', dump(word1));
    assert.match(word1.out[3], /tx_hash/, dump(word1));
  });
  await check('spend_policy reports the word as before', () => {
    assert.equal(json(word1.out[4])?.policy?.unpriced_spends ?? json(word1.out[4])?.unpriced_spends, 'refuse', word1.out[4].slice(0, 300));
  });

  const byDefault = await underPolicy('u-default', { native_budget: { 8453: { daily: '0.01' } } }, calls.slice(0, 1));
  await check('control: with no word written and no dollar limit, the same token transfer goes out as documented', () => {
    assert.equal(byDefault.made.length, 1, dump(byDefault));
  });
  const allowed = await underPolicy('u-allow', { unpriced_spends: 'allow', budget: { daily: '1' } }, calls.slice(0, 1));
  await check('control: the word "allow" beside a budget lets it through', () => {
    assert.equal(allowed.made.length, 1, dump(allowed));
  });
  const perHost = await underPolicy('u-perhost', { unpriced_spends: 'refuse', per_host: { 'api.example.com': { daily: '0.10' } } }, calls.slice(0, 1));
  await check('the word beside a per_host entry refuses a direct transfer, which names no host', () => {
    assert.equal(perHost.made.length, 0, dump(perHost));
    assert.match(perHost.out[0], /unpriced_spends to \\?"refuse\\?"/, dump(perHost));
  });
}

/* G. the token a listed protocol call moves */
console.log('\nG. A listed protocol call is held to assets.allow and contracts.deny\n');

const MARKET = (loan, collateral) => addr(loan) + addr(collateral) + addr('0x' + '77'.repeat(20)) + addr('0x' + '88'.repeat(20)) + word(86n * 10n ** 16n);
const morphoBorrow = (loan) => '0x50d8cd4b' + MARKET(loan, USDC) + word(1000) + word(0) + addr('0x1111111111111111111111111111111111111111') + addr(PAYEE);
const morphoWithdrawCollateral = (collateral) => '0x8720316d' + MARKET(USDC, collateral) + word(1000) + addr('0x1111111111111111111111111111111111111111') + addr(PAYEE);
const cometWithdrawTo = (asset) => '0xc3b35a7e' + addr(PAYEE) + addr(asset) + word(1000);
const aaveSupply = (asset) => '0x617ba037' + addr(asset) + word(1000) + addr('0x1111111111111111111111111111111111111111') + word(0);
const v3Path = (...tokens) => '0x' + tokens.map((t) => t.slice(2).toLowerCase()).join('000bb8');
const v3ExactInput = (path) => '0xc04b8d59' + encodeAbiParameters([{ type: 'tuple', components: [{ type: 'bytes' }, { type: 'address' }, { type: 'uint256' }, { type: 'uint256' }, { type: 'uint256' }] }], [[path, PAYEE, 9999999999n, 1000n, 0n]]).slice(2);
const v3ExactOutput = (path) => '0xf28c0498' + encodeAbiParameters([{ type: 'tuple', components: [{ type: 'bytes' }, { type: 'address' }, { type: 'uint256' }, { type: 'uint256' }, { type: 'uint256' }] }], [[path, PAYEE, 9999999999n, 1000n, 5000n]]).slice(2);
const v2Swap = (path) => '0x38ed1739' + encodeAbiParameters([{ type: 'uint256' }, { type: 'uint256' }, { type: 'address[]' }, { type: 'address' }, { type: 'uint256' }], [1000n, 0n, path, PAYEE, 9999999999n]).slice(2);
const balancerBatch = (assets) => '0x945bcec9' + encodeAbiParameters(
  [{ type: 'uint8' }, { type: 'tuple[]', components: [{ type: 'bytes32' }, { type: 'uint256' }, { type: 'uint256' }, { type: 'uint256' }, { type: 'bytes' }] }, { type: 'address[]' }, { type: 'tuple', components: [{ type: 'address' }, { type: 'bool' }, { type: 'address' }, { type: 'bool' }] }, { type: 'int256[]' }, { type: 'uint256' }],
  [0, [['0x' + '99'.repeat(32), 0n, 1n, 1000n, '0x']], assets, ['0x1111111111111111111111111111111111111111', false, PAYEE, false], [1000n, 0n], 9999999999n],
).slice(2);
const multicall = (...calls) => '0xac9650d8' + encodeAbiParameters([{ type: 'bytes[]' }], [calls]).slice(2);
const unknownCall = (...words) => '0xdeadbeef' + words.map(addr).join('');

{
  const onlyUsdc = { assets: { allow: [`8453:${USDC}`] }, contracts: { allow: [`8453:${POOL}`] } };
  const refusedCalls = [
    ['a Morpho borrow of another loan token', morphoBorrow(OTHER)],
    ['a Morpho withdrawCollateral of another collateral', morphoWithdrawCollateral(OTHER)],
    ['a Compound withdrawTo of another asset', cometWithdrawTo(OTHER)],
    ['an Aave supply of another reserve', aaveSupply(OTHER)],
    ['a Uniswap V3 exactInput whose path starts with another token', v3ExactInput(v3Path(OTHER, USDC))],
    ['a Uniswap V3 exactOutput whose path ends with another token', v3ExactOutput(v3Path(USDC, OTHER))],
    ['a V2 swap whose path starts with another token', v2Swap([OTHER, USDC])],
    ['a Balancer batchSwap that lists another asset', balancerBatch([OTHER, USDC])],
    ['an Aave supply of another reserve inside a multicall', multicall(aaveSupply(OTHER))],   // a Compound withdrawTo is not wrapped at all since 1.14.50
  ];
  const r = await underPolicy('g-assets', onlyUsdc, refusedCalls.map(([, data]) => send(POOL, data)));
  const dump = (x, i) => JSON.stringify({ out: x.out[i]?.slice(0, 320), made: x.made.length, stderr: x.stderr.slice(-200) });
  for (let i = 0; i < refusedCalls.length; i++) {
    await check(`under assets.allow of USDC alone, ${refusedCalls[i][0]} is refused`, () => {
      assert.match(r.out[i], /assets\.allow/, dump(r, i));
      assert.match(r.out[i], new RegExp(OTHER.toLowerCase()), dump(r, i));
    });
  }
  await check('none of those calls reached the custodian', () => { assert.equal(r.made.length, 0, JSON.stringify(r.made).slice(0, 300)); });

  const passingCalls = [
    ['a Morpho borrow of USDC', morphoBorrow(USDC)],
    ['a Compound withdrawTo of USDC', cometWithdrawTo(USDC)],
    ['a Uniswap V3 exactInput that sells USDC for another token', v3ExactInput(v3Path(USDC, OTHER))],
    ['a V2 swap that sells USDC for another token', v2Swap([USDC, OTHER])],
  ];
  const ok = await underPolicy('g-assets-ok', onlyUsdc, passingCalls.map(([, data]) => send(POOL, data)));
  await check('control: the same shapes moving USDC go out, a swap that sells USDC for another token included', () => {
    assert.equal(ok.made.length, passingCalls.length, JSON.stringify(ok.out.map((x) => x.slice(0, 200))));
  });

  // Every other shape in the table, once with another token where the call takes or pays one, and where it has a buying side, once selling USDC.
  const ME = '0x1111111111111111111111111111111111111111';
  const tuple = (...types) => ({ type: 'tuple', components: types.map((type) => (typeof type === 'string' ? { type } : type)) });
  const enc = (selector, types, values) => selector + encodeAbiParameters(types.map((type) => (typeof type === 'string' ? { type } : type)), values).slice(2);
  const FUNDS = tuple('address', 'bool', 'address', 'bool');
  const balancerSwap = (assetIn, assetOut) => enc('0x52bbbe29', [tuple('bytes32', 'uint8', 'address', 'address', 'uint256', 'bytes'), FUNDS, 'uint256', 'uint256'], [['0x' + '99'.repeat(32), 0, assetIn, assetOut, 1000n, '0x'], [ME, false, PAYEE, false], 0n, 9999999999n]);
  const singleHop = (selector, tokenIn, tokenOut) => selector + addr(tokenIn) + addr(tokenOut) + word(3000) + addr(PAYEE) + word(9999999999n) + word(1000) + word(0) + word(0);
  const router02Path = (path) => enc('0xb858183f', [tuple('bytes', 'address', 'uint256', 'uint256')], [[path, PAYEE, 1000n, 0n]]);
  const moreRefused = [
    ['an Aave flashLoan of another reserve', enc('0xab9c4b5d', ['address', 'address[]', 'uint256[]', 'uint256[]', 'address', 'bytes', 'uint16'], [PAYEE, [USDC, OTHER], [1n, 1n], [0n, 0n], ME, '0x', 0])],
    ['a Balancer swap that sells another asset', balancerSwap(OTHER, USDC)],
    ['a Balancer joinPool with another asset', enc('0xb95cac28', ['bytes32', 'address', 'address', tuple('address[]', 'uint256[]', 'bytes', 'bool')], ['0x' + '99'.repeat(32), ME, PAYEE, [[USDC, OTHER], [1n, 1n], '0x', false]])],
    ['a Balancer exitPool with another asset', enc('0x8bdb3913', ['bytes32', 'address', 'address', tuple('address[]', 'uint256[]', 'bytes', 'bool')], ['0x' + '99'.repeat(32), ME, PAYEE, [[OTHER], [1n], '0x', false]])],
    ['a Balancer manageUserBalance operation in another asset', enc('0x0e8e3e84', [{ type: 'tuple[]', components: [{ type: 'uint8' }, { type: 'address' }, { type: 'uint256' }, { type: 'address' }, { type: 'address' }] }], [[[0, OTHER, 1n, ME, PAYEE]]])],
    ['a Uniswap V3 exactInputSingle that sells another token', singleHop('0x414bf389', OTHER, USDC)],
    ['a SwapRouter02 exactInput whose path starts with another token', router02Path(v3Path(OTHER, USDC))],
    ['a SwapRouter02 V2 swap whose path starts with another token', enc('0x472b43f3', ['uint256', 'uint256', 'address[]', 'address'], [1000n, 0n, [OTHER, USDC], PAYEE])],
    ['a V2 addLiquidity with another token on one side', '0xe8e33700' + addr(USDC) + addr(OTHER) + word(1) + word(1) + word(0) + word(0) + addr(PAYEE) + word(9999999999n)],
    ['a V3 position mint with another token on one side', '0x88316456' + addr(USDC) + addr(OTHER) + word(3000) + word(0) + word(0) + word(1) + word(1) + word(0) + word(0) + addr(PAYEE) + word(9999999999n)],
  ];
  const more = await underPolicy('g-assets-more', onlyUsdc, moreRefused.map(([, data]) => send(POOL, data)));
  for (let i = 0; i < moreRefused.length; i++) {
    await check(`under assets.allow of USDC alone, ${moreRefused[i][0]} is refused`, () => {
      assert.match(more.out[i], /assets\.allow/, dump(more, i));
      assert.match(more.out[i], new RegExp(OTHER.toLowerCase()), dump(more, i));
    });
  }
  const moreOk = await underPolicy('g-assets-more-ok', onlyUsdc, [
    send(POOL, balancerSwap(USDC, OTHER)),
    send(POOL, singleHop('0x414bf389', USDC, OTHER)),
    send(POOL, router02Path(v3Path(USDC, OTHER))),
  ]);
  await check('control: a Balancer swap, a single-hop swap and a SwapRouter02 path that sell USDC go out', () => {
    assert.equal(more.made.length, 0, JSON.stringify(more.made).slice(0, 300));
    assert.equal(moreOk.made.length, 3, JSON.stringify(moreOk.out.map((x) => x.slice(0, 200))));
  });

  const cut = await underPolicy('g-assets-cut', onlyUsdc, [send(POOL, v3ExactInput(v3Path(USDC, OTHER)).slice(0, 10 + 64 * 3))]);
  await check('a call whose token cannot be decoded is refused rather than passed unread', () => {
    assert.equal(cut.made.length, 0, cut.out[0].slice(0, 300));
    assert.match(cut.out[0], /could not be decoded|truncated|standard encoding/, cut.out[0].slice(0, 300));
  });

  const denyWeth = { contracts: { allow: [`8453:${POOL}`], deny: [`8453:${WETH}`] } };
  const d = await underPolicy('g-deny', denyWeth, [
    send(POOL, morphoBorrow(WETH)),
    send(POOL, v3ExactInput(v3Path(USDC, WETH, OTHER))),
    send(POOL, unknownCall(WETH, PAYEE)),
    send(POOL, multicall(unknownCall(PAYEE, WETH))),
    send(POOL, morphoBorrow(OTHER)),
    send(POOL, unknownCall(OTHER, PAYEE)),
  ]);
  await check('a token in contracts.deny is refused as the loan token of a borrow at a listed pool', () => {
    assert.match(d.out[0], /contracts\.deny/, d.out[0].slice(0, 300));
  });
  await check('and in the middle of a swap path, as a word of a call the table does not know, and inside a multicall', () => {
    for (const i of [1, 2, 3]) assert.match(d.out[i], /contracts\.deny/, `${i}: ${d.out[i].slice(0, 300)}`);
  });
  await check('control: with no assets.allow, calls that name no denied contract go out as before', () => {
    assert.equal(d.made.length, 2, JSON.stringify(d.out.map((x) => x.slice(0, 160))));
  });
  const otherChain = await underPolicy('g-deny-chain', { contracts: { allow: [`8453:${POOL}`], deny: [`1:${WETH}`] } }, [send(POOL, morphoBorrow(WETH))]);
  await check('control: a deny entry for another chain does not bind this one', () => {
    assert.equal(otherChain.made.length, 1, otherChain.out[0].slice(0, 300));
  });
  await check('deniedContractWord reads an address at any byte and respects the chain prefix', () => {
    const { deniedContractWord } = policyModule;
    const p = parsePolicy(JSON.stringify({ version: 1, contracts: { deny: [`8453:${WETH}`, OTHER] } }));
    assert.equal(deniedContractWord(p, '0xdeadbeef' + 'ab' + WETH.slice(2) + 'cd', 8453), WETH.toLowerCase());
    assert.equal(deniedContractWord(p, '0xdeadbeef' + addr(WETH), 1), null);
    assert.equal(deniedContractWord(p, '0xdeadbeef' + addr(OTHER), 1), OTHER.toLowerCase());
    assert.equal(deniedContractWord(p, '0xdeadbeef' + addr(USDC), 8453), null);
  });
}

/* A node for local mode: chain by path, and an OP Stack fee oracle whose answer the path chooses. */
const UPPER_BOUND = toFunctionSelector('function getL1FeeUpperBound(uint256)');
const L1_FEE = toFunctionSelector('function getL1Fee(bytes)');
const ORACLE = '0x420000000000000000000000000000000000000f';
const oracleCalls = [];
const rawSent = [];
const evmNode = createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    const msg = JSON.parse(body);
    const mode = req.url.split('/')[1] || 'small';
    const one = (m) => {
      const ok = (result) => ({ jsonrpc: '2.0', id: m.id, result });
      const err = (message) => ({ jsonrpc: '2.0', id: m.id, error: { code: -32000, message } });
      if (m.method === 'eth_chainId') return ok(mode === 'eth' ? '0x1' : '0x2105');
      if (m.method === 'eth_getTransactionCount') return ok('0x0');
      if (m.method === 'eth_getCode') return ok('0x');
      if (m.method === 'eth_getBalance') return ok('0x' + (10n ** 19n).toString(16));
      if (m.method === 'eth_estimateGas') return ok('0x5208');
      if (m.method === 'eth_maxPriorityFeePerGas' || m.method === 'eth_gasPrice') return ok('0x3b9aca00');
      if (m.method === 'eth_getBlockByNumber') return ok({ number: '0x1', baseFeePerGas: '0x3b9aca00', timestamp: '0x1', gasLimit: '0x1c9c380', gasUsed: '0x0', hash: '0x' + '11'.repeat(32), parentHash: '0x' + '00'.repeat(32), transactions: [] });
      if (m.method === 'eth_sendRawTransaction') { rawSent.push({ mode, raw: m.params[0] }); return ok(keccak256(m.params[0])); }
      if (m.method === 'eth_call') {
        const to = String(m.params?.[0]?.to || '').toLowerCase();
        const data = String(m.params?.[0]?.data || '');
        if (to === ORACLE) {
          oracleCalls.push({ mode, selector: data.slice(0, 10) });
          const answer = (wei) => ok('0x' + wei.toString(16).padStart(64, '0'));
          if (mode === 'none') return err('execution reverted');
          if (mode === 'bare') return ok('0x'); // no code at the oracle's address
          if (mode === 'big') return answer(2n * 10n ** 16n);
          if (mode === 'old') return data.startsWith(UPPER_BOUND) ? err('execution reverted') : data.startsWith(L1_FEE) ? answer(7n * 10n ** 12n) : ok('0x');
          return data.startsWith(UPPER_BOUND) ? answer(3n * 10n ** 12n) : ok('0x');
        }
        return ok('0x');
      }
      return { jsonrpc: '2.0', id: m.id, error: { code: -32601, message: 'mock: ' + m.method + ' not served' } };
    };
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(Array.isArray(msg) ? msg.map(one) : one(msg)));
  });
});
await new Promise((r) => evmNode.listen(0, '127.0.0.1', r));
const NODE = `http://127.0.0.1:${evmNode.address().port}`;

/* A paywall: every path asks for payment; the paths differ in what they ask. */
const paidHits = [];
let solPayTo = '';
let solPayToNext = '';
const paywall = createServer((req, res) => {
  req.on('data', () => {});
  req.on('end', () => {
    res.setHeader('content-type', 'application/json');
    const path = req.url.split('?')[0];
    const header = req.headers['x-payment'];
    if (!header) {
      res.statusCode = 402;
      const usdc = (raw, more = {}) => ({ scheme: 'exact', network: 'base', maxAmountRequired: String(raw), asset: USDC, payTo: SELLER, maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' }, ...more });
      const accept = path === '/sol' ? { scheme: 'exact', network: 'solana', maxAmountRequired: '1000', payTo: solPayTo, maxTimeoutSeconds: 300 }
        : path === '/half' ? usdc(500000)
        : path === '/cheap' ? usdc(50000)
        : path === '/huge' ? usdc(10000, { outputSchema: { junk: 'x'.repeat(40000) } })
        : usdc(10000);
      return res.end(JSON.stringify({ x402Version: 1, error: 'payment required', accepts: [accept] }));
    }
    let payload = null;
    try { payload = JSON.parse(Buffer.from(String(header), 'base64').toString('utf8')).payload; } catch { payload = null; }
    if (path === '/sol' && solPayToNext) solPayTo = solPayToNext;
    paidHits.push({ path, accept: req.headers.accept ?? null, contentType: req.headers['content-type'] ?? null, nonce: payload?.authorization?.nonce ?? null, txHash: payload?.txHash ?? payload?.transaction ?? null });
    if (path === '/usdc' || path === '/post') return res.end(JSON.stringify({ delivered: true }));
    res.statusCode = 402;
    res.end(JSON.stringify({ x402Version: 1, error: 'payment not received', accepts: [] }));
  });
});
await new Promise((r) => paywall.listen(0, '127.0.0.1', r));
const at = (p) => `http://127.0.0.1:${paywall.address().port}${p}`;
const pay = (url, extra = {}) => ({ name: 'pay_x402', arguments: { url, wallet_id: 1, ...extra } });
const withHeaders = (h) => ({ headers: JSON.stringify(h) });
const localEnv = (extra = {}) => cleanEnv({ AGENTWALLET_PRIVATE_KEY: KEY, AGENTWALLET_RPC_8453: `${NODE}/small/`, AGENTWALLET_API_URL: 'http://127.0.0.1:9', ...extra });

/* H. the defaults give way to the caller's spelling */
console.log('\nH. A default header written in another case is the same purchase\n');

{
  const start = paidHits.length;
  const r = await session(localEnv(), [
    pay(at('/usdc'), withHeaders({ 'X-Account': 'alice' })),
    pay(at('/usdc'), withHeaders({ 'X-Account': 'alice', accept: 'application/json' })),
    pay(at('/usdc'), withHeaders({ 'X-Account': 'alice', ACCEPT: 'application/json' })),
    pay(at('/usdc'), withHeaders({ 'X-Account': 'alice', accept: 'text/plain' })),
    pay(at('/post'), { method: 'POST', body: '{"q":1}' }),
    pay(at('/post'), { method: 'POST', body: '{"q":1}', ...withHeaders({ 'content-type': 'application/json' }) }),
  ], { preload: true });
  const rows = r.out.map(json);
  const hits = paidHits.slice(start);
  const dump = () => JSON.stringify({ hits, out: r.out.map((x) => x.slice(0, 200)), stderr: r.stderr.slice(-300) });

  await check('control: the first call signs one authorization', () => {
    assert.equal(rows[0]?.payment_made, true, dump());
    assert.equal(rows[0]?.authorization_reused, false, dump());
  });
  await check('"accept" in lower case is the same purchase: one value on the wire and the first authorization re-sent', () => {
    assert.equal(hits[1]?.accept, 'application/json', dump());
    assert.equal(rows[1]?.authorization_reused, true, dump());
    assert.equal(hits[1]?.nonce, hits[0]?.nonce, dump());
  });
  await check('"ACCEPT" in upper case too', () => {
    assert.equal(hits[2]?.accept, 'application/json', dump());
    assert.equal(rows[2]?.authorization_reused, true, dump());
    assert.equal(hits[2]?.nonce, hits[0]?.nonce, dump());
  });
  await check('control: another Accept value is another purchase, sent as the caller wrote it', () => {
    assert.equal(hits[3]?.accept, 'text/plain', dump());
    assert.equal(rows[3]?.authorization_reused, false, dump());
    assert.notEqual(hits[3]?.nonce, hits[0]?.nonce, dump());
  });
  await check('"content-type" in lower case on a request with a body is the same purchase as the default', () => {
    assert.equal(hits[5]?.contentType, 'application/json', dump());
    assert.equal(rows[5]?.authorization_reused, true, dump());
    assert.equal(hits[5]?.nonce, hits[4]?.nonce, dump());
  });
}

/* K. Solana recipients that differ only in case */
console.log('\nK. Two Solana recipients that differ only in case are two requirements\n');

{
  // A valid address and a second one that differs from it in the case of one letter and still decodes to 32 bytes.
  let A = '';
  let B = '';
  for (let tries = 0; tries < 200 && !B; tries++) {
    A = Keypair.generate().publicKey.toBase58();
    for (let i = 0; i < A.length && !B; i++) {
      const c = A[i];
      const flipped = c === c.toLowerCase() ? c.toUpperCase() : c.toLowerCase();
      if (flipped === c || !/^[1-9A-HJ-NP-Za-km-z]$/.test(flipped)) continue;
      const candidate = A.slice(0, i) + flipped + A.slice(i + 1);
      try { if (bs58.decode(candidate).length === 32) B = candidate; } catch { /* not base58 */ }
    }
  }
  // The endpoint names A until it has been paid once, then B.
  solPayTo = A;
  solPayToNext = B;
  const beforeTwo = custodian.length;
  const start = paidHits.length;
  const env = cleanEnv({ ...HOSTED, AGENTWALLET_AUTOPAY_ASSETS: 'native' });
  const two = await session(env, [pay(at('/sol')), pay(at('/sol'))], { preload: true });
  const rows = two.out.map(json);
  const dump = () => JSON.stringify({ A, B, rows: two.out.map((x) => x.slice(0, 400)), sends: custodian.slice(beforeTwo), hits: paidHits.slice(start), stderr: two.stderr.slice(-300) });

  await check('the two addresses differ only in case and are both 32 bytes', () => {
    assert.notEqual(A, B);
    assert.equal(A.toLowerCase(), B.toLowerCase());
    assert.equal(bs58.decode(B).length, 32);
  });
  await check('control: the first call broadcasts one transfer to the first recipient', () => {
    assert.equal(custodian.slice(beforeTwo)[0]?.body?.to, A, dump());
    assert.match(String(rows[0]?.tx_hash), /^0x[0-9a-f]{64}$/, dump());
  });
  await check('a requirement naming the other recipient is not taken for the one already paid', () => {
    assert.notEqual(rows[1]?.authorization_reused, true, dump());
    assert.equal(rows[1]?.payment_made, false, dump());
    assert.match(String(rows[1]?.error), /does not expire|different|another/i, dump());
  });
  await check('one transfer in all in that session: nothing was sent to the second recipient unasked', () => {
    assert.equal(custodian.length - beforeTwo, 1, dump());
  });
}

/* L. the L1 data fee of an OP Stack chain */
console.log('\nL. The L1 data fee counts toward the fee cap on an OP Stack chain\n');

{
  const transfer = (chain_id = 8453) => ({ name: 'send_transaction', arguments: { wallet_id: 0, to: PAYEE, chain_id, value: '1' } });
  const simulate = { name: 'simulate_transaction', arguments: { wallet_id: 0, to: PAYEE, chain_id: 8453, value: '1' } };
  const run = (mode, calls, extra = {}) => session(cleanEnv({ AGENTWALLET_PRIVATE_KEY: KEY, AGENTWALLET_RPC_8453: `${NODE}/${mode}/`, AGENTWALLET_RPC_1: `${NODE}/eth/`, AGENTWALLET_API_URL: 'http://127.0.0.1:9', ...extra }), calls);
  const sentIn = (mode) => rawSent.filter((x) => x.mode === mode).length;

  const small = await run('small', [transfer(), simulate]);
  await check('control: a small L1 data fee passes, and the result carries it inside the worst case', () => {
    const row = json(small.out[0]);
    assert.match(String(row?.tx_hash), /^0x[0-9a-f]{64}$/, small.out[0].slice(0, 400) + small.stderr.slice(-200));
    assert.equal(row?.l1_data_fee, '0.000003', small.out[0].slice(0, 400));
    assert.equal(Number(row?.worst_case_fee) > 0.000003, true, small.out[0].slice(0, 400));
    assert.equal(sentIn('small'), 1);
  });
  await check('simulate_transaction reports the same fee', () => {
    const row = json(small.out[1]);
    assert.equal(row?.l1_data_fee, '0.000003', small.out[1].slice(0, 400));
    assert.equal(row?.guards?.fee_cap, 'ok', small.out[1].slice(0, 400));
  });

  const big = await run('big', [transfer(), simulate]);
  await check('an L1 data fee above the cap refuses the send before anything is signed', () => {
    assert.match(big.out[0], /L1 data fee of 0\.02/, big.out[0].slice(0, 400));
    assert.match(big.out[0], /AGENTWALLET_MAX_FEE_NATIVE/, big.out[0].slice(0, 400));
    assert.equal(sentIn('big'), 0);
  });
  await check('and simulate_transaction says the fee cap would refuse', () => {
    const row = json(big.out[1]);
    assert.equal(row?.ok, false, big.out[1].slice(0, 400));
    assert.match(String(row?.guards?.fee_cap), /would refuse/, big.out[1].slice(0, 400));
  });
  const raised = await run('big', [transfer()], { AGENTWALLET_MAX_FEE_NATIVE: '0.05' });
  await check('control: the operator raising the cap lets the same send out', () => {
    assert.match(String(json(raised.out[0])?.tx_hash), /^0x[0-9a-f]{64}$/, raised.out[0].slice(0, 400));
  });

  const none = await run('none', [transfer(), simulate]);
  await check('a fee oracle that cannot be read refuses the send', () => {
    assert.match(none.out[0], /fee oracle could not be read/, none.out[0].slice(0, 400));
    assert.equal(sentIn('none'), 0);
    assert.equal(json(none.out[1])?.ok, false, none.out[1].slice(0, 400));
    assert.match(String(json(none.out[1])?.stage), /l1_data_fee/, none.out[1].slice(0, 400));
  });

  const old = await run('old', [transfer()]);
  await check('a chain whose oracle has no upper-bound reading is asked for its estimate of the bytes', () => {
    assert.equal(json(old.out[0])?.l1_data_fee, '0.000007', old.out[0].slice(0, 400));
    assert.deepEqual(oracleCalls.filter((c) => c.mode === 'old').map((c) => c.selector), [UPPER_BOUND, L1_FEE, '0x275aedd2']); // the last is getOperatorFee (1.14.41)
  });

  const bare = await run('bare', [transfer()]);
  await check('control: a development chain under the same id, with no oracle contract, takes no L1 fee and the send goes out', () => {
    const row = json(bare.out[0]);
    assert.match(String(row?.tx_hash), /^0x[0-9a-f]{64}$/, bare.out[0].slice(0, 400));
    assert.equal(row?.l1_data_fee, '0', bare.out[0].slice(0, 400));
  });

  const mainnet = await run('small', [transfer(1)]);
  await check('control: a chain that is not an OP Stack chain asks no oracle and reports no L1 fee', () => {
    const row = json(mainnet.out[0]);
    assert.match(String(row?.tx_hash), /^0x[0-9a-f]{64}$/, mainnet.out[0].slice(0, 400));
    assert.equal('l1_data_fee' in row, false);
    assert.equal(oracleCalls.filter((c) => c.mode === 'eth').length, 0);
  });
}

/* Q. the quote and the payment agree */
console.log('\nQ. quote_x402 refuses what the local cap and the echo bound refuse\n');

{
  const quote = (p) => ({ name: 'quote_x402', arguments: { url: at(p) } });
  const env = localEnv({ AGENTWALLET_MAX_AUTOPAY: '1', AGENTWALLET_MAX_TX_TOKEN: '0.1' });
  const r = await session(env, [quote('/half'), quote('/cheap'), quote('/huge'), pay(at('/half'))], { preload: true });
  const rows = r.out.map(json);
  const dump = (i) => r.out[i].slice(0, 500) + r.stderr.slice(-200);

  await check('a price within the auto-pay cap and above the local token cap is not quoted as payable', () => {
    assert.equal(rows[0]?.would_pay, false, dump(0));
    assert.match(JSON.stringify(rows[0]?.refusals), /AGENTWALLET_MAX_TX_TOKEN/, dump(0));
  });
  await check('control: a price under both caps is quoted as payable', () => {
    assert.equal(rows[1]?.would_pay, true, dump(1));
  });
  await check('a requirement too large to echo is not quoted as payable', () => {
    assert.equal(rows[2]?.would_pay, false, dump(2));
    assert.match(JSON.stringify(rows[2]?.refusals), /bytes once echoed/, dump(2));
  });
  await check('control: pay_x402 refuses the first of those on the same cap, so the two now agree', () => {
    assert.match(r.out[3], /AGENTWALLET_MAX_TX_TOKEN/, dump(3));
    assert.notEqual(rows[3]?.payment_made, true, dump(3));
  });
}

evmNode.close();
paywall.close();
api.close();

console.log(`\n${passed} passed, ${failed} failed`);
process.exitCode = failed ? 1 : 0;
