/**
 * 1.14.49 regression tests.
 *
 * A. An IPv6 address outside 2000::/3, or inside 2001::/23, is not a public
 *    one for pay_x402.
 * B. A key or a passphrase written into a setting that takes the path of a
 *    file is not printed, not made into a file and not reported.
 * C. A ledger reached through a link has one lock, and a spend whose line does
 *    not follow the last one is refused.
 *
 * Nothing leaves the machine; the keys and the passphrase are throwaways.
 *
 * Run: node test/audit-11449-misc.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs, { existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, symlinkSync, unlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isPrivateAddress, resolvePublicUrl } from '../build/ssrf-guard.js';
import { encryptKeyfile } from '../build/keyfile.js';
import { Ledger } from '../build/ledger.js';

let passed = 0;
let failed = 0;
let skipped = 0;
class Skip extends Error {}
const check = async (name, fn) => {
  try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) {
    if (e instanceof Skip) { skipped++; console.log(`  SKIP  ${name} (${e.message})`); return; }
    failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`);
  }
};

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const dir = realpathSync.native(mkdtempSync(join(tmpdir(), 'agw-11449m-')));
let folders = 0;
const folder = () => { const d = join(dir, `d${++folders}`); mkdirSync(d, { mode: 0o700 }); return d; };

try {
  console.log('\nA. IPv6 addresses that are not public\n');
  {
    const outside = ['4000::1', '6000::1', '8000::1', 'a000::1', 'c000::1', 'e000::1', 'f000::1', 'fe00::1', '200:1234::1', '300::1', '400::1', '1000::1', '1fff:ffff::1', '100:0:0:1::1', '1::1', '64:ff9c::1', '::1:0:0:0', '[4000::1]', '4000:0:0:0:0:0:0:1', '4000::5efe:808:808', '4000::ffff:8.8.8.8'];
    await check('an address outside 2000::/3 is refused', () => { for (const a of outside) assert.equal(isPrivateAddress(a), true, a); });
    await check('and so is the rest of 2001::/23, the protocol assignments', () => { for (const a of ['2001:1::1', '2001:1::2', '2001:4:112::1', '2001:5::1', '2001:30::1', '2001:100::1', '2001:1ff:ffff::1']) assert.equal(isPrivateAddress(a), true, a); });
    await check('a URL that names one is refused before anything connects', async () => {
      for (const u of ['https://[4000::1]/', 'https://[200:1234::1]/x', 'https://[2001:1::1]/']) await assert.rejects(resolvePublicUrl(u), /private\/internal address/, u);
    });
    const real = ['2001:4860:4860::8888', '2607:f8b0:4004:c07::65', '2a00:1450:4001:82a::200e', '2404:6800:4004:80a::200e', '2800:3f0:4001:80f::200e', '2c0f:fb50:4002:800::200e', '2606:4700:4700::1111', '2400:cb00:2048:1::c629:d7a2', '2a06:98c1:3120::3',
      '2600:1f18:22ba:8c00::1', '2600:9000:2000::1', '2406:da18::1', '2a05:d018::1', '2603:1030:20e::1', '2a01:111:f100::1', '2620:1ec:c11::200', '2620:fe::fe', '2a04:4e42::81', '2600:1400::1', '2a02:26f0::1', '2604:a880::1', '2a09:8280:1::1', '2600:3c00::1',
      '2a01:4f8::1', '2001:41d0::1', '2001:470::1', '2001:67c:2e8:22::c100:68b', '2001:200::1', '2001:500:88:200::8', '2001:7fd::1', '2001:da8::1', '2003::1', '240e::1', '2408:8000::1', '2620:0:862:ed1a::1', '3000::1', '3ffe::1', '2606:4700::5efe:808:808'];
    await check('addresses of large providers and registries pass', () => { for (const a of real) assert.equal(isPrivateAddress(a), false, a); });
    await check('a public IPv4 address inside an IPv6 one is still judged as IPv4', async () => {
      for (const a of ['::ffff:8.8.8.8', '::ffff:0:8.8.8.8', '::8.8.8.8', '::ffff:808:808', '8.8.8.8']) assert.equal(isPrivateAddress(a), false, a);
      for (const a of ['::ffff:10.0.0.1', '::ffff:0:10.0.0.1', '::127.0.0.1', '64:ff9b::8.8.8.8', '64:ff9b:1::1', '2002:808:808::1', '2001:0:1::1', 'fd00::1', 'fe80::1%eth0', '::', '::1']) assert.equal(isPrivateAddress(a), true, a);
      assert.deepEqual((await resolvePublicUrl('https://[::ffff:8.8.8.8]/')).addresses, [{ address: '8.8.8.8', family: 4 }]);
    });
  }

  console.log('\nB. A secret in a setting that takes a path\n');
  {
    const KEY = '0x' + '42'.repeat(32);
    const PASSPHRASE = 'correct horse battery staple';
    const SOL = { base58: '4'.repeat(88), base64: 'Q'.repeat(86) + '==', array: JSON.stringify(Array(64).fill(66)) };
    const home = folder();
    const plain = join(home, 'plain.key');
    const sealed = join(home, 'sealed.json');
    writeFileSync(plain, KEY, { mode: 0o600 });
    writeFileSync(sealed, encryptKeyfile(KEY, PASSPHRASE, 'evm'), { mode: 0o600 });
    /** Everything the program writes until it ends (its input is closed, so a server that starts ends by itself), and the folder it was started in. */
    const start = (env, args = [], input = '') => {
      const e = { ...process.env };
      for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
      const cwd = folder();
      const r = spawnSync(process.execPath, [INDEX, ...args], { cwd, env: { ...e, AGENTWALLET_API_URL: 'http://127.0.0.1:9', ...env }, input, encoding: 'utf8', timeout: 60_000 });
      return { said: r.stdout + r.stderr, code: r.status, cwd };
    };
    const hidden = (r, secret, ...says) => {
      assert.ok(!r.said.includes(secret), `it printed the value: ${r.said.slice(0, 500)}`);
      assert.equal(r.code, 1, r.said.slice(0, 500));
      for (const re of says) assert.match(r.said, re);
    };
    for (const [setting, secret, more, instead] of [
      ['AGENTWALLET_KEYFILE', KEY, {}, /a key belongs in AGENTWALLET_PRIVATE_KEY/],
      ['AGENTWALLET_KEYFILE', PASSPHRASE, {}, /a key belongs in AGENTWALLET_PRIVATE_KEY/],
      ['AGENTWALLET_SOLANA_KEYFILE', SOL.base58, {}, /a key belongs in AGENTWALLET_SOLANA_KEY/],
      ['AGENTWALLET_SOLANA_KEYFILE', SOL.base64, {}, /a key belongs in AGENTWALLET_SOLANA_KEY/],
      ['AGENTWALLET_SOLANA_KEYFILE', SOL.array, {}, /a key belongs in AGENTWALLET_SOLANA_KEY/],
      ['AGENTWALLET_KEYFILE_PASSPHRASE_FILE', PASSPHRASE, { AGENTWALLET_KEYFILE: sealed }, /a passphrase belongs in AGENTWALLET_KEYFILE_PASSPHRASE/],
      ['AGENTWALLET_KEYFILE_PASSPHRASE_FILE', PASSPHRASE, { AGENTWALLET_SOLANA_KEYFILE: sealed }, /a passphrase belongs in AGENTWALLET_KEYFILE_PASSPHRASE/],
    ]) {
      await check(`${setting} holding ${secret === PASSPHRASE ? 'a passphrase' : 'a key'}${more.AGENTWALLET_SOLANA_KEYFILE ? ' (Solana keyfile)' : ''}: refused, not printed`, () => hidden(start({ ...more, [setting]: secret }), secret, new RegExp(`file that ${setting} names \\(E`), instead));
    }
    for (const secret of [KEY, KEY.slice(2), ...Object.values(SOL)]) {
      await check(`AGENTWALLET_LEDGER holding a key (${secret.slice(0, 2)}, ${secret.length} characters): refused, no file made of it`, () => {
        const r = start({ AGENTWALLET_LEDGER: secret });
        assert.deepEqual(readdirSync(r.cwd), []);
        hidden(r, secret, /AGENTWALLET_LEDGER takes the path of a file/);
      });
    }
    for (const [how, value, secret] of [['in double quotes', `"${KEY}"`, KEY], ['in single quotes', `'${SOL.base58}'`, SOL.base58], ['with 0X in front', KEY.replace('0x', '0X'), KEY.slice(2)], ['as base64 without its padding', SOL.base64.replace(/=+$/, ''), SOL.base64.replace(/=+$/, '')]]) {
      await check(`a key ${how} in AGENTWALLET_LEDGER or AGENTWALLET_POLICY: refused, not printed`, () => {
        const r = start({ AGENTWALLET_LEDGER: value });
        assert.deepEqual(readdirSync(r.cwd), []);
        hidden(r, secret, /AGENTWALLET_LEDGER takes the path of a file/);
        hidden(start({ AGENTWALLET_POLICY: value }), secret, /AGENTWALLET_POLICY takes the path of a file/);
      });
    }
    await check('AGENTWALLET_POLICY holding a key: refused, not printed', () => hidden(start({ AGENTWALLET_POLICY: KEY }), KEY, /AGENTWALLET_POLICY takes the path of a file/));
    await check('the policy\'s own "ledger" holding a key: refused, not printed', () => {
      const p = join(home, 'keyed.json');
      writeFileSync(p, JSON.stringify({ version: 1, ledger: KEY }));
      hidden(start({ AGENTWALLET_POLICY: p }), KEY, /policy field ledger takes the path of a file/);
      assert.ok(!existsSync(join(home, KEY)));
    });
    await check('encrypt-keyfile given the key instead of its file: refused, not printed', () => {
      const r = start({ AGENTWALLET_KEYFILE_PASSPHRASE: PASSPHRASE }, ['encrypt-keyfile', KEY, 'out.json']);
      hidden(r, KEY, /file that <plain-keyfile> names \(ENOENT: no such file or directory\)/);
      assert.deepEqual(readdirSync(r.cwd), []);
    });

    await check('a mistyped path is told how it was read', () => {
      let r = start({ AGENTWALLET_KEYFILE: 'keys/plian.key' });
      hidden(r, 'plian', /ENOENT: no such file or directory/, /not a full path, so it was looked for from the folder/);
      assert.ok(r.said.includes(r.cwd), r.said);
      r = start({ AGENTWALLET_KEYFILE: join(home, 'plian.key') });
      hidden(r, 'plian', /ENOENT: no such file or directory/, /taken exactly as written/);
      hidden(start({ AGENTWALLET_KEYFILE: home }), home, /names \(E/);
    });
    await check('a mistyped policy path is still named', () => assert.match(start({ AGENTWALLET_POLICY: 'missing.json' }).said, /AGENTWALLET_POLICY: could not read missing\.json/));
    await check('a keyfile that is there and does not open is still named', () => {
      const r = start({ AGENTWALLET_KEYFILE: sealed, AGENTWALLET_KEYFILE_PASSPHRASE: 'not the passphrase' });
      assert.ok(r.said.includes(sealed), r.said);
      assert.match(r.said, /wrong passphrase or a damaged file/);
    });
    await check('right paths start the server, relative or full', () => {
      const pass = join(home, 'pass.txt');
      writeFileSync(pass, PASSPHRASE + '\n', { mode: 0o600 });
      const ledger = join(home, 'a'.repeat(64) + '.jsonl');
      const r = start({ AGENTWALLET_KEYFILE: sealed, AGENTWALLET_KEYFILE_PASSPHRASE_FILE: pass, AGENTWALLET_LEDGER: ledger });
      assert.match(r.said, /LOCAL signing mode\. EVM 0x/);
      assert.ok(existsSync(ledger));
      const rel = start({ AGENTWALLET_KEYFILE: plain, AGENTWALLET_LEDGER: 'ledger.jsonl' });
      assert.match(rel.said, /LOCAL signing mode\. EVM 0x/);
      assert.deepEqual(readdirSync(rel.cwd), ['ledger.jsonl']);
    });
  }

  console.log('\nC. One ledger under two names\n');
  {
    const spend = { tool: 'pay_x402', mode: 'local', wallet: 'local', chainId: 8453, asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', assetLabel: 'USDC', raw: '600000', decimals: 6, usd: '0.6', to: '0x5555555555555555555555555555555555555555', host: null, resource: null, method: 'eip3009' };
    const limits = { usd: { daily: '1' }, unpriced: 'refuse' };
    const LOCKED = /locked by another agentwallet-mcp process/;
    /** Two folders and one ledger file, in the first. */
    const two = () => { const a = folder(), b = folder(); const f = join(a, 'ledger.jsonl'); writeFileSync(f, '', { mode: 0o600 }); return [f, join(b, 'ledger.jsonl')]; };
    /** While a server on `f` holds its lock, does one on `g` write? */
    const waits = (f, g) => {
      const unlock = new Ledger(f).lock();
      try { assert.throws(() => new Ledger(g, null, { lockWaitMs: 200 }).reserve(spend, limits), LOCKED); } finally { unlock(); }
      const G = new Ledger(g);
      assert.equal(G.reserve(spend, limits), 1);
      assert.throws(() => new Ledger(f).reserve(spend, limits), /budget of 1 would be exceeded/);
      G.settle(1, 'paid', null);
      const after = new Ledger(f);
      assert.equal(after.integrity, null);
      assert.equal(after.size(), 2);
    };
    const link = (to, at) => { try { symlinkSync(to, at, 'file'); } catch (e) { if (e.code === 'EPERM' || e.code === 'EACCES') throw new Skip('this system does not allow a symbolic link here'); throw e; } };
    const console2 = (fn) => { const lines = []; const was = console.error; console.error = (l) => { lines.push(String(l)); }; try { fn(); } finally { console.error = was; } return lines; };
    /**
     * Run `fn` while the file system leads the one name `from` to `to`, as a
     * symbolic link does, on a system that does not let this user make one.
     * Only the exact name is led on: "<from>.lock" is a name of its own.
     */
    const led = (from, to, fn, more = {}) => {
      const was = { ...fs };
      const go = (p) => (p === from ? to : p);
      const names = ['existsSync', 'readFileSync', 'openSync', 'appendFileSync', 'statSync', 'realpathSync'];
      for (const k of names) fs[k] = (p, ...rest) => { more[k]?.(p); return was[k](go(p), ...rest); };
      fs.realpathSync.native = (p) => was.realpathSync.native(go(p));
      syncBuiltinESMExports();
      try { return fn(); } finally { for (const k of names) fs[k] = was[k]; syncBuiltinESMExports(); }
    };

    await check('one name: the second server waits', () => { const [f] = two(); waits(f, f); });
    await check('a symbolic link: the second server waits', () => { const [f, g] = two(); link(f, g); waits(f, g); assert.deepEqual(readdirSync(join(g, '..')), ['ledger.jsonl']); });
    await check('a symbolic link to a file that is not there yet: it is created, and the lock is the same', () => {
      const [f, g] = two();
      unlinkSync(f); link(f, g);
      const G = new Ledger(g);
      assert.ok(existsSync(f));
      const unlock = G.lock();
      try { assert.ok(existsSync(f + '.lock')); } finally { unlock(); }
      waits(f, g);
    });
    await check('a name the file system leads to the same file: the second server waits', () => { const [f, g] = two(); led(g, f, () => waits(f, g)); assert.deepEqual(readdirSync(join(g, '..')), []); });
    await check('a path that became a link after the start takes the lock of the file it leads to now', () => {
      const [f, g] = two();
      writeFileSync(g, '', { mode: 0o600 });
      const G = new Ledger(g, null, { lockWaitMs: 200 });
      led(g, f, () => { const unlock = new Ledger(f).lock(); try { assert.throws(() => G.reserve(spend, limits), LOCKED); } finally { unlock(); } });
    });
    await check('a link into a folder where no lock can be made: refused, nothing recorded, the message says what is needed', () => {
      const [f, g] = two();
      const deny = { openSync: (p) => { if (p === f + '.lock') throw Object.assign(new Error(`EACCES: permission denied, open '${p}'`), { code: 'EACCES', syscall: 'open' }); } };
      led(g, f, () => assert.throws(() => new Ledger(g).reserve(spend, limits), /could not be created: EACCES.*Nothing was recorded.*create files in that folder/), deny);
      assert.equal(readFileSync(f, 'utf8'), '');
    });
    await check('a folder reached through a link or a junction: one lock', () => {
      const [f] = two();
      const j = join(dir, `j${++folders}`);
      symlinkSync(join(f, '..'), j, 'junction');
      waits(f, join(j, 'ledger.jsonl'));
    });
    await check('a stale lock beside the file is cleared through the link as well', () => {
      const [f, g] = two();
      writeFileSync(f + '.lock', '1 dead');
      const old = (Date.now() - 120_000) / 1000;
      utimesSync(f + '.lock', old, old);
      led(g, f, () => assert.equal(new Ledger(g).reserve(spend, limits), 1));
      assert.ok(!existsSync(f + '.lock'));
    });

    /** Server A has read the ledger under its lock and is about to write when B, under another name, writes. */
    const overtaken = (f, g) => {
      const A = new Ledger(f), B = new Ledger(g);
      const held = A.assertLockHeld;
      let b = null;
      A.assertLockHeld = function () { held.call(this); if (b === null) b = B.reserve(spend, limits); };
      let a, why = '';
      try { a = A.reserve(spend, limits); } catch (e) { why = e.message; }
      assert.equal(b, 1);
      assert.equal(a, undefined, 'both reserved 0.6 of a budget of 1');
      assert.match(why, /does not follow the last one and does not count\. If it was a new spend, that spend was not signed/);
      assert.throws(() => B.reserve({ ...spend, raw: '100000', usd: '0.1' }, limits), /not intact \(chain broken at line 2/);
      const repaired = f + '.repaired';
      writeFileSync(repaired, readFileSync(f, 'utf8').split('\n')[0] + '\n', { mode: 0o600 });
      const R = new Ledger(repaired);
      assert.equal(R.integrity, null);
      assert.equal(R.size(), 1);
    };
    await check('two hard links, two spends at one moment: one of them is refused', () => { const [f, g] = two(); linkSync(f, g); console2(() => overtaken(f, g)); });
    await check('the same payment written twice in the same millisecond: not both', () => {
      const [f, g] = two();
      linkSync(f, g);
      const now = Date.prototype.toISOString;
      Date.prototype.toISOString = () => '2026-01-01T00:00:00.000Z';
      try { console2(() => overtaken(f, g)); } finally { Date.prototype.toISOString = now; }
      const [first, second] = readFileSync(f, 'utf8').split('\n');
      assert.equal(first, second);
    });
    await check('and the line that came first is the one that counts, after earlier ones too', () => {
      const [f, g] = two();
      linkSync(f, g);
      console2(() => {
        const one = { ...spend, raw: '10000', usd: '0.01', host: 'b\u00fccher.example' };
        const L = new Ledger(f);
        for (let i = 1; i <= 5; i++) assert.equal(L.reserve(one, limits), i);
        L.void(5, 'not sent');
        assert.equal(new Ledger(g).reserve(one, limits), 7);
        assert.equal(L.reserve(one, limits), 8);
        assert.equal(new Ledger(g).integrity, null);
      });
    });
    await check('two processes released together on two hard links: never both, and exactly one of two different payments, in 24 pairs', async () => {
      const child = join(dir, 'child.mjs');
      writeFileSync(child, `import { Ledger } from ${JSON.stringify(new URL('../build/ledger.js', import.meta.url).href)};
        const L = new Ledger(process.argv[2]); process.stdout.write('ready\\n');
        process.stdin.once('data', () => { try { console.log('RESERVED ' + L.reserve({ ...${JSON.stringify(spend)}, host: process.argv[3] }, ${JSON.stringify(limits)})); } catch (e) { console.log('REFUSED ' + e.message); } process.exit(0); });`);
      // Two equal lines (one payment written twice in one millisecond) are both refused, so only different payments always leave one.
      const seen = { different: [], same: [] };
      for (let n = 0; n < 24; n++) {
        const kind = n % 2 ? 'same' : 'different';
        const [f, g] = two();
        linkSync(f, g);
        const cs = [f, g].map((p, i) => spawn(process.execPath, [child, p, `host${kind === 'same' ? 0 : i}.example`], { stdio: ['pipe', 'pipe', 'ignore'] }));
        const outs = ['', ''];
        const ends = cs.map((c) => new Promise((r) => c.on('close', r)));
        await Promise.all(cs.map((c, i) => new Promise((r) => c.stdout.on('data', (d) => { outs[i] += d; if (outs[i].includes('ready')) r(); }))));
        for (const c of cs) c.stdin.write('go\n');
        await Promise.all(ends);
        seen[kind].push(outs.filter((o) => o.includes('RESERVED')).length);
      }
      assert.ok(seen.different.every((n) => n === 1) && seen.same.every((n) => n <= 1), `spends reserved per pair: ${JSON.stringify(seen)}`);
    });
    await check('a second hard link is said on stderr, once, and the server starts and spends', () => {
      const [f, g] = two();
      linkSync(f, g);
      const lines = console2(() => { assert.equal(new Ledger(f).reserve(spend, limits), 1); new Ledger(f); });
      assert.equal(lines.length, 1, lines.join('\n'));
      assert.match(lines[0], /has 2 names on disk \(hard links\)/);
      const e = { ...process.env };
      for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
      const r = spawnSync(process.execPath, [INDEX], { env: { ...e, AGENTWALLET_API_URL: 'http://127.0.0.1:9', AGENTWALLET_PRIVATE_KEY: '0x' + '42'.repeat(32), AGENTWALLET_LEDGER: g }, input: '', encoding: 'utf8', timeout: 60_000 });
      assert.equal(r.status, 0, r.stderr);
      assert.match(r.stderr, /has 2 names on disk/);
      assert.match(r.stderr, /LOCAL signing mode/);
    });
    await check('a ledger with one name draws no warning', () => { const [f] = two(); assert.deepEqual(console2(() => { new Ledger(f).reserve(spend, limits); }), []); });
    await check('a ledger removed while the server runs is still reported as that', () => {
      const [f] = two();
      const L = new Ledger(f);
      L.reserve(spend, limits);
      unlinkSync(f);
      assert.throws(() => L.reserve(spend, limits), /the file was removed while this process was running/);
      assert.deepEqual(readdirSync(join(f, '..')), []);
    });
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed${skipped ? `, ${skipped} skipped` : ''}`);
process.exit(failed ? 1 : 0);
