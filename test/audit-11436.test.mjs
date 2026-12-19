/**
 * 1.14.36 regression tests. Each section has a control that held before
 * 1.14.36 and checks that 1.14.35 does not pass.
 *
 * M. The rest of the decoded protocol family is held to assets.allow: the
 *    token a sweepToken pays out, the collateral a buyCollateral buys, the
 *    asset of the two-argument Compound supply and withdraw, the chain's coin
 *    an unwrapWETH9 or a V2 removeLiquidityETH pays out, and, by the contract
 *    called, the shapes that move a token their calldata does not name
 *    (an ERC-4626 deposit or mint, a V3 position collect or
 *    increaseLiquidity, a buyCollateral's base asset).
 * W. An unwrap of the chain's wrapped coin is held to assets.allow, and a
 *    short amount word is refused with or without a policy.
 * D. A policy with a key written twice does not load.
 * O. An IPv6 address that only wraps an IPv4 one is the same resource to the
 *    one-live-authorization key and to an approval's URL.
 * Q. quote_x402 does not name an emailed approval for a payment it cannot
 *    cover, pay_x402 says the same, and a quote for an "upto" option says
 *    what it did not read.
 *
 * M, W and Q drive build/index.js in child processes that carry none of this
 * process's AGENTWALLET_* variables. Every mock is on 127.0.0.1; nothing is
 * signed with a real key and nothing leaves the machine.
 *
 * Run: node test/audit-11436.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodeAbiParameters } from 'viem';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const { parsePolicy, duplicateJsonKey, recipientAllowed, hostOf } = await import('../build/policy.js');
const { authorizationResource, approvalResourceUrl } = await import('../build/x402-payment.js');
const dir = mkdtempSync(join(tmpdir(), 'agw-11436-'));
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };

const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913'; // Base USDC
const WETH = '0x4200000000000000000000000000000000000006'; // Base WETH
const OTHER = '0x50c5725949A6F0c72E6C4a641F24049A917DB0Cb'; // a token the policy does not list
const POOL = '0xA238Dd80C259a72e81d7e4664a9801593F98d1c5';  // the one listed contract
const PAYEE = '0x3333333333333333333333333333333333333333';
const SELLER = '0x000000000000000000000000000000000000dEaD';
const DEAD = '0x000000000000000000000000000000000000dEaD';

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

/* The hosted API: records every request, and answers a send or a sign. */
const custodian = [];
const apiRequests = [];
const api = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    res.setHeader('content-type', 'application/json');
    apiRequests.push({ method: req.method, url: req.url });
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
/** Runs the calls in one session and reports what the custodian was asked to send. */
async function run(env, calls) {
  const before = custodian.length;
  const child = await session(env, calls);
  return { out: child.out, made: custodian.slice(before), stderr: child.stderr };
}
const underPolicy = (name, policy, calls) => run(policyEnv(name, policy), calls);
const multicall = (...calls) => '0xac9650d8' + encodeAbiParameters([{ type: 'bytes[]' }], [calls]).slice(2);

/* M. the rest of the decoded family */
console.log('\nM. The rest of the decoded protocol family is held to assets.allow\n');

const MAX128 = (1n << 128n) - 1n;
const sweepToken = (token) => '0xdf2ab5bb' + addr(token) + word(0) + addr(PAYEE);
const sweepTokenWithFee = (token) => '0xe0e189a0' + addr(token) + word(0) + addr(PAYEE) + word(100) + addr(PAYEE);
const sweepTokenToCaller = (token) => '0xe90a182f' + addr(token) + word(0);
const unwrapWETH9 = () => '0x49404b7c' + word(0) + addr(PAYEE);
const unwrapWETH9WithFee = () => '0x9b2c0a37' + word(0) + addr(PAYEE) + word(100) + addr(PAYEE);
const unwrapWETH9ToCaller = () => '0x49616997' + word(0);
const buyCollateral = (asset) => '0xe4e6e779' + addr(asset) + word(0) + word(1000) + addr(PAYEE);
const cometSupply = (asset) => '0xf2b9fdb8' + addr(asset) + word(1000);
const cometWithdraw = (asset) => '0xf3fef3a3' + addr(asset) + word(1000);
const removeLiquidityETH = (selector, token) => selector + addr(token) + word(1000) + word(0) + word(0) + addr(PAYEE) + word(9999999999n);
const vaultDeposit = () => '0x6e553f65' + word(1000) + addr(PAYEE);
const vaultMint = () => '0x94bf804d' + word(1000) + addr(PAYEE);
const v3Collect = () => '0xfc6f7865' + word(7) + addr(PAYEE) + word(MAX128) + word(MAX128);
const v3Increase = () => '0x219f5d17' + word(7) + word(1000) + word(1000) + word(0) + word(0) + word(9999999999n);
const cometWithdrawTo = (asset) => '0xc3b35a7e' + addr(PAYEE) + addr(asset) + word(1000);

{
  const onlyUsdc = { assets: { allow: [`8453:${USDC}`] }, contracts: { allow: [`8453:${POOL}`] } };
  const dump = (x, i) => JSON.stringify({ out: x.out[i]?.slice(0, 360), made: x.made.length, stderr: x.stderr.slice(-200) });

  const namedToken = [
    ['a sweepToken of another token', sweepToken(OTHER)],
    ['a sweepTokenWithFee of another token', sweepTokenWithFee(OTHER)],
    ['a two-argument sweepToken of another token', sweepTokenToCaller(OTHER)],
    ['a Compound III buyCollateral of another collateral', buyCollateral(OTHER)],
    ['a two-argument Compound supply of another asset', cometSupply(OTHER)],
    ['a two-argument Compound withdraw of another asset', cometWithdraw(OTHER)],
    ['a sweepToken of another token inside a multicall', multicall(sweepToken(OTHER))],
  ];
  const a = await underPolicy('m-named', onlyUsdc, namedToken.map(([, data]) => send(POOL, data)));
  for (let i = 0; i < namedToken.length; i++) {
    await check(`under assets.allow of USDC alone, ${namedToken[i][0]} is refused`, () => {
      assert.match(a.out[i], /assets\.allow/, dump(a, i));
      assert.match(a.out[i], new RegExp(OTHER.toLowerCase()), dump(a, i));
    });
  }

  const paysCoin = [
    ['an unwrapWETH9', unwrapWETH9()],
    ['an unwrapWETH9WithFee', unwrapWETH9WithFee()],
    ['a one-argument unwrapWETH9', unwrapWETH9ToCaller()],
    ['a V2 removeLiquidityETH of a USDC pair', removeLiquidityETH('0x02751cec', USDC)],
    ['a V2 removeLiquidityETHWithPermit of a USDC pair', removeLiquidityETH('0xded9382a', USDC) + word(0) + word(27) + word(1) + word(1)],
    ['a V2 removeLiquidityETH (fee on transfer) of a USDC pair', removeLiquidityETH('0xaf2979eb', USDC)],
    ['a V2 removeLiquidityETHWithPermit (fee on transfer) of a USDC pair', removeLiquidityETH('0x5b0d5984', USDC) + word(0) + word(27) + word(1) + word(1)],
    ['an unwrapWETH9 at the end of a multicall', multicall(unwrapWETH9())],
  ];
  const b = await underPolicy('m-coin', onlyUsdc, paysCoin.map(([, data]) => send(POOL, data)));
  for (let i = 0; i < paysCoin.length; i++) {
    await check(`without "native" on the list, ${paysCoin[i][0]} is refused: it pays out the chain's coin`, () => {
      assert.match(b.out[i], /assets\.allow/, dump(b, i));
      assert.match(b.out[i], /the chain's coin|asset native/, dump(b, i));
    });
  }

  const unnamed = [
    ['an ERC-4626 deposit', vaultDeposit()],
    ['an ERC-4626 mint', vaultMint()],
    ['a V3 position collect', v3Collect()],
    ['a V3 position increaseLiquidity', v3Increase()],
    ['a buyCollateral of USDC collateral, whose base asset is not named', buyCollateral(USDC)],
    ['an ERC-4626 deposit inside a multicall', multicall(vaultDeposit())],
  ];
  const c = await underPolicy('m-unnamed', onlyUsdc, unnamed.map(([, data]) => send(POOL, data)));
  for (let i = 0; i < unnamed.length; i++) {
    await check(`${unnamed[i][0]} is refused until the contract itself is on assets.allow`, () => {
      assert.match(c.out[i], /assets\.allow/, dump(c, i));
      assert.match(c.out[i], /does not name/, dump(c, i));
      assert.match(c.out[i], new RegExp(POOL.toLowerCase()), dump(c, i));
    });
  }
  await check('none of those calls reached the custodian', () => {
    assert.equal(a.made.length + b.made.length + c.made.length, 0, JSON.stringify([a.made, b.made, c.made]).slice(0, 300));
  });

  const listed = { assets: { allow: [`8453:${USDC}`, '8453:native', `8453:${POOL}`] }, contracts: { allow: [`8453:${POOL}`] } };
  const okCalls = [sweepToken(USDC), sweepTokenToCaller(USDC), unwrapWETH9(), unwrapWETH9ToCaller(), removeLiquidityETH('0x02751cec', USDC), vaultDeposit(), vaultMint(), v3Collect(), v3Increase(), buyCollateral(USDC), cometSupply(USDC), cometWithdraw(USDC), multicall(sweepToken(USDC), unwrapWETH9())];
  const ok = await underPolicy('m-listed', listed, okCalls.map((data) => send(POOL, data)));
  await check('control: with USDC, native and the contract on the list, every one of those shapes goes out', () => {
    assert.equal(ok.made.length, okCalls.length, JSON.stringify(ok.out.map((x) => x.slice(0, 160))));
  });
  const stillOther = await underPolicy('m-listed-other', listed, [send(POOL, sweepToken(OTHER)), send(POOL, buyCollateral(OTHER)), send(POOL, cometWithdrawTo(OTHER))]);
  await check('and a token that is not on that list is still refused in a word', () => {
    assert.equal(stillOther.made.length, 0, JSON.stringify(stillOther.out.map((x) => x.slice(0, 160))));
    for (const text of stillOther.out) assert.match(text, new RegExp(OTHER.toLowerCase()));
  });
  const usdcOnly = await underPolicy('m-usdc', onlyUsdc, [send(POOL, sweepToken(USDC)), send(POOL, cometSupply(USDC)), send(POOL, cometWithdrawTo(USDC))]);
  await check('control: under USDC alone, the shapes that name USDC go out', () => {
    assert.equal(usdcOnly.made.length, 3, JSON.stringify(usdcOnly.out.map((x) => x.slice(0, 160))));
  });
  const noList = await underPolicy('m-nolist', { contracts: { allow: [`8453:${POOL}`] } }, [send(POOL, sweepToken(OTHER)), send(POOL, unwrapWETH9()), send(POOL, vaultDeposit()), send(POOL, v3Collect()), send(POOL, buyCollateral(OTHER))]);
  await check('control: with no assets.allow the same calls go out as before', () => {
    assert.equal(noList.made.length, 5, JSON.stringify(noList.out.map((x) => x.slice(0, 160))));
  });
  const cut = await underPolicy('m-cut', onlyUsdc, [send(POOL, sweepToken(USDC).slice(0, 10 + 40))]);
  await check('a sweepToken cut short is refused rather than passed with its token unread', () => {
    assert.equal(cut.made.length, 0, cut.out[0].slice(0, 300));
    assert.match(cut.out[0], /could not be decoded|truncated/, cut.out[0].slice(0, 300));
  });
  const denied = await underPolicy('m-recipient', { ...listed, recipients: { deny: [PAYEE] } }, [send(POOL, vaultDeposit())]);
  await check('control: the receiver of a deposit is still held to the recipient lists', () => {
    assert.equal(denied.made.length, 0, denied.out[0].slice(0, 300));
    assert.match(denied.out[0], /recipients\.deny/, denied.out[0].slice(0, 300));
  });
}

/* W. the unwrap of the wrapped coin */
console.log('\nW. An unwrap is held to assets.allow, and a short amount word is refused\n');

{
  const unwrap = (amount) => '0x2e1a7d4d' + word(amount);
  const tool = { name: 'unwrap_eth', arguments: { wallet_id: 1, amount: '0.5', chain_id: 8453 } };
  const onlyUsdc = { assets: { allow: [`8453:${USDC}`] } };

  const r = await underPolicy('w-usdc', onlyUsdc, [send(WETH, unwrap(1000)), tool]);
  await check('under assets.allow of USDC alone, an unwrap sent as calldata is refused', () => {
    assert.match(r.out[0], /assets\.allow/, r.out[0].slice(0, 300));
    assert.match(r.out[0], new RegExp(WETH.toLowerCase()), r.out[0].slice(0, 300));
  });
  await check('and so is the unwrap_eth tool', () => {
    assert.match(r.out[1], /assets\.allow/, r.out[1].slice(0, 300));
    assert.equal(r.made.length, 0, JSON.stringify(r.made).slice(0, 200));
  });
  const ok = await underPolicy('w-weth', { assets: { allow: [`8453:${USDC}`, `8453:${WETH}`] } }, [send(WETH, unwrap(1000)), tool]);
  await check('control: with the wrapped coin on the list both go out', () => {
    assert.equal(ok.made.length, 2, JSON.stringify(ok.out.map((x) => x.slice(0, 200))));
  });
  const budget = await underPolicy('w-budget', { budget: { daily: '1' } }, [send(WETH, unwrap(1000))]);
  await check('control: with no assets.allow an unwrap goes out under a budget, and reserves nothing', () => {
    assert.equal(budget.made.length, 1, budget.out[0].slice(0, 300));
  });

  const short = await underPolicy('w-short', { budget: { daily: '1' } }, [send(WETH, '0x2e1a7d4d0001'), send(WETH, '0x2e1a7d4d')]);
  await check('under a policy, an unwrap with a short amount word is refused', () => {
    for (const text of short.out) assert.match(text, /truncated/, text.slice(0, 300));
    assert.equal(short.made.length, 0);
  });
  const bare = await run(cleanEnv({ ...HOSTED }), [send(WETH, '0x2e1a7d4d0001'), send(WETH, unwrap(1000)), send(OTHER, '0x2e1a7d4d0001')]);
  await check('with no policy, the short word is refused too', () => {
    assert.match(bare.out[0], /truncated/, bare.out[0].slice(0, 300));
  });
  await check('control: with no policy, a whole unwrap goes out, and the same selector at another contract is not read as one', () => {
    assert.equal(bare.made.length, 2, JSON.stringify(bare.out.map((x) => x.slice(0, 200))));
  });
}

/* D. a key written twice */
console.log('\nD. A policy with a key written twice does not load\n');

await check('"budget" twice at the top is refused and the error names the field', () => {
  assert.throws(() => parsePolicy('{"version":1,"budget":{"daily":"0.10"},"budget":{"daily":"5000"}}'), /policy field budget: this key is written twice/);
});
await check('"recipients" twice is refused: the deny list written first would have been dropped', () => {
  assert.throws(() => parsePolicy(`{"version":1,"recipients":{"deny":["${DEAD}"]},"recipients":{"deny":[]}}`), /policy field recipients: this key is written twice/);
});
await check('a key twice inside one object is refused with its path', () => {
  assert.throws(() => parsePolicy(`{"version":1,"recipients":{"deny":["${DEAD}"],"deny":[]}}`), /policy field recipients\.deny: this key is written twice/);
  assert.throws(() => parsePolicy('{"version":1,"per_host":{"a.example.com":{"per_payment":"1"},"a.example.com":{"per_payment":"1000"}}}'), /policy field per_host\.a\.example\.com/);
  assert.throws(() => parsePolicy('{"version":1,"budget":{"daily":"5","daily":"5000"}}'), /policy field budget\.daily/);
  assert.throws(() => parsePolicy('{"version":1,"hosts":{"deny":["evil.example.com"],"deny":[]}}'), /policy field hosts\.deny/);
});
await check('an escaped spelling of a key is the same key', () => {
  assert.throws(() => parsePolicy('{"version":1,"budget":{"daily":"0.10"},"bud\\u0067et":{"daily":"5000"}}'), /policy field budget: this key is written twice/);
});
await check('two keys with the same value are refused as well: the file says something twice, and one of them is a mistake', () => {
  assert.throws(() => parsePolicy('{"version":1,"version":1}'), /policy field version: this key is written twice/);
});
await check('control: the same key in two different objects loads, and both lists bind', () => {
  const p = parsePolicy(`{\n  "version": 1,\n  "hosts": { "deny": ["evil.example.com"] },\n  "recipients": { "deny": ["${DEAD}"] },\n  "budget": { "daily": "0.10" }\n}`);
  assert.equal(recipientAllowed(p, DEAD).ok, false);
  assert.equal(p.hosts.deny[0], 'evil.example.com');
  assert.equal(hostOf('https://evil.example.com/'), 'evil.example.com');
});
await check('control: text that only looks like a key, inside a string, is not one', () => {
  assert.equal(duplicateJsonKey('{"a":"\\"a\\":1, \\"a\\":2","b":"{\\"b\\":1}","c":["a","a",{"a":1},{"a":2}]}'), null);
  assert.equal(duplicateJsonKey('{"a\\\\":1,"a":2,"a\\"":3}'), null);
  assert.equal(duplicateJsonKey('[{"k":1},{"k":2}]'), null);
  assert.equal(duplicateJsonKey('  {  }  '), null);
  assert.equal(duplicateJsonKey('{"n":-1.5e3,"t":true,"f":false,"z":null,"e":{},"l":[]}'), null);
});
await check('the reader finds a repeat at any depth and gives its path', () => {
  assert.equal(duplicateJsonKey('{"a":{"b":[{"c":1},{"d":1,"d":2}]}}'), 'a.b[1].d');
  assert.equal(duplicateJsonKey('{"a":1,"b":{"x":1},"a":2}'), 'a');
  assert.equal(duplicateJsonKey('{"":1,"":2}'), '');
  assert.equal(duplicateJsonKey('{"__proto__":1,"__proto__":2}'), '__proto__');
});
await check('the server does not start on such a file, and says why', () => {
  const file = join(dir, 'dup.json');
  writeFileSync(file, `{"version":1,"budget":{"daily":"0.10"},"recipients":{"deny":["${DEAD}"]},"budget":{"daily":"5000"}}`);
  const r = spawnSync(process.execPath, [INDEX], { env: cleanEnv({ ...HOSTED, AGENTWALLET_POLICY: file }), input: '', timeout: 30000, encoding: 'utf8' });
  assert.notEqual(r.status, 0, `status ${r.status}; stderr ${String(r.stderr).slice(-300)}`);
  assert.match(String(r.stderr), /budget: this key is written twice/, String(r.stderr).slice(-400));
});

/* O. one resource, whichever way the address is written */
console.log('\nO. An IPv6 address that only wraps an IPv4 one is the same resource\n');

await check('the authorization key reads [::ffff:a.b.c.d] as a.b.c.d, in either spelling', () => {
  assert.equal(authorizationResource('https://203.0.113.7/pay?x=1'), 'https://203.0.113.7/pay?x=1');
  assert.equal(authorizationResource('https://[::ffff:203.0.113.7]/pay?x=1'), 'https://203.0.113.7/pay?x=1');
  assert.equal(authorizationResource('https://[::ffff:cb00:7107]/pay?x=1'), 'https://203.0.113.7/pay?x=1');
  assert.equal(authorizationResource('https://[0:0:0:0:0:ffff:cb00:7107]:8443/pay'), 'https://203.0.113.7:8443/pay');
});
await check('so does the URL an approval is stored and compared with', () => {
  assert.equal(approvalResourceUrl('https://[::ffff:203.0.113.7]/pay?x=1'), approvalResourceUrl('https://203.0.113.7/pay'));
  assert.equal(approvalResourceUrl('https://[::ffff:203.0.113.7]/pay'), 'https://203.0.113.7/pay');
});
await check('the key and the policy agree on the host', () => {
  for (const u of ['https://[::ffff:203.0.113.7]/pay', 'https://203.0.113.7/pay', 'https://Example.com./pay', 'https://[2606:4700:4700::1111]/pay']) {
    assert.equal(new URL(authorizationResource(u)).hostname.replace(/\.$/, ''), new URL(`https://${hostOf(u)}/`).hostname, u);
  }
});
await check('control: any other IPv6 address stays its own resource, a trailing dot is still dropped, and a port is kept', () => {
  assert.equal(authorizationResource('https://[2606:4700:4700::1111]/pay'), 'https://[2606:4700:4700::1111]/pay');
  assert.equal(authorizationResource('https://[::102:304]/pay'), 'https://1.2.3.4/pay'); // the compatible form is the IPv4 host since 1.14.38
  assert.equal(authorizationResource('https://[2001:4860:4860::8888]/pay'), 'https://[2001:4860:4860::8888]/pay');
  assert.equal(authorizationResource('https://api.example.com./pay?a=1'), 'https://api.example.com/pay?a=1');
  assert.equal(authorizationResource('https://API.example.com:8443/it%65m'), 'https://api.example.com:8443/item');
  assert.notEqual(authorizationResource('https://203.0.113.7/pay'), authorizationResource('https://203.0.113.8/pay'));
});

/* Q. the quote, the payment and the approval that cannot cover it */
console.log('\nQ. quote_x402 does not name an approval that cannot cover the payment\n');

const SOL_PAYEE = '7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU';
const FACILITATOR = '0x4444444444444444444444444444444444444444';
const paywall = createServer((req, res) => {
  req.on('data', () => {});
  req.on('end', () => {
    res.setHeader('content-type', 'application/json');
    res.statusCode = 402;
    const path = req.url.split('?')[0];
    const accept = path === '/sol-big' ? { scheme: 'exact', network: 'solana', maxAmountRequired: '2000000000', payTo: SOL_PAYEE, maxTimeoutSeconds: 300 }
      : path === '/eth-big' ? { scheme: 'exact', network: 'base', maxAmountRequired: '2000000000000000000', payTo: SELLER, maxTimeoutSeconds: 300 }
      : path === '/usdc-big' ? { scheme: 'exact', network: 'base', maxAmountRequired: '5000000', asset: USDC, payTo: SELLER, maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' } }
      : path === '/upto' ? { scheme: 'upto', network: 'base', maxAmountRequired: '10000', asset: USDC, payTo: SELLER, maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2', facilitatorAddress: FACILITATOR } }
      : { scheme: 'exact', network: 'base', maxAmountRequired: '10000', asset: USDC, payTo: SELLER, maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' } };
    res.end(JSON.stringify({ x402Version: 1, error: 'payment required', accepts: [accept] }));
  });
});
await new Promise((r) => paywall.listen(0, '127.0.0.1', r));
const at = (p) => `http://127.0.0.1:${paywall.address().port}${p}`;

{
  const quote = (p) => ({ name: 'quote_x402', arguments: { url: at(p) } });
  const pay = (p, extra = {}) => ({ name: 'pay_x402', arguments: { url: at(p), wallet_id: 1, ...extra } });
  const env = cleanEnv({ ...HOSTED, AGENTWALLET_AUTOPAY_ASSETS: 'native', AGENTWALLET_MAX_AUTOPAY: '1' });
  const beforeRequests = apiRequests.length;
  const beforeSends = custodian.length;
  const r = await session(env, [quote('/sol-big'), quote('/eth-big'), quote('/usdc-big'), quote('/upto'), quote('/usdc'), pay('/sol-big'), pay('/eth-big')], { preload: true });
  const rows = r.out.map(json);
  const dump = (i) => r.out[i].slice(0, 600) + r.stderr.slice(-200);

  await check('a hosted quote for a Solana payment above the cap is not payable, and names no approval', () => {
    assert.equal(rows[0]?.would_pay, false, dump(0));
    assert.match(JSON.stringify(rows[0]?.refusals), /emailed approval cannot cover it/, dump(0));
    assert.equal(rows[0]?.requires_human_approval, null, dump(0));
  });
  await check('the same for a payment in the chain\'s coin above the cap', () => {
    assert.equal(rows[1]?.would_pay, false, dump(1));
    assert.match(JSON.stringify(rows[1]?.refusals), /broadcast transfer/, dump(1));
    assert.equal(rows[1]?.requires_human_approval, null, dump(1));
  });
  await check('control: a signed USDC payment above the cap is still quoted with the emailed approval', () => {
    assert.equal(rows[2]?.would_pay, true, dump(2));
    assert.match(String(rows[2]?.requires_human_approval), /email its owner/, dump(2));
  });
  await check('a quote for an "upto" option says the Permit2 allowance was not read', () => {
    assert.equal(rows[3]?.scheme, 'upto', dump(3));
    assert.match(String(rows[3]?.needs_permit2_allowance), /does not read the allowance/, dump(3));
    assert.match(String(rows[3]?.needs_permit2_allowance), /permit2_approval_needed/, dump(3));
  });
  await check('control: a quote for an "exact" option carries no such note', () => {
    assert.equal(rows[4]?.would_pay, true, dump(4));
    assert.equal('needs_permit2_allowance' in rows[4], false, dump(4));
  });
  await check('pay_x402 refuses the two broadcast payments above the cap and says an approval cannot cover them', () => {
    for (const i of [5, 6]) {
      assert.equal(rows[i]?.payment_made, false, dump(i));
      assert.match(String(rows[i]?.error), /emailed approval cannot cover it/, dump(i));
      assert.doesNotMatch(String(rows[i]?.error), /Pass request_approval=true/, dump(i));
    }
  });
  await check('nothing was sent and no approval was requested for them', () => {
    assert.equal(custodian.length - beforeSends, 0);
    assert.equal(apiRequests.slice(beforeRequests).filter((q) => /\/approvals/.test(q.url)).length, 0, JSON.stringify(apiRequests.slice(beforeRequests)));
  });
}

paywall.close();
api.close();

console.log(`\n${passed} passed, ${failed} failed`);
process.exitCode = failed ? 1 : 0;
