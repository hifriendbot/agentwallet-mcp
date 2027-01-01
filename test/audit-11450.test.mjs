/**
 * 1.14.50 regression tests.
 *
 * A key in any form the key settings read, or a recovery phrase, written into
 * a setting that takes the path of a file is not printed, not made into a
 * file and not reported; a real path is still taken, and a mistyped .json
 * path is still named. A passphrase has no form to recognize: it is hidden in
 * AGENTWALLET_POLICY, and as a ledger it is a file name like any other.
 *
 * Nothing leaves the machine; the keys and the passphrase are throwaways.
 *
 * Run: node test/audit-11450.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { looksLikeKey } from '../build/keyfile.js';

const require = createRequire(import.meta.url);
const { Keypair } = require('@solana/web3.js');
const bs58 = require('bs58').default ?? require('bs58');

let passed = 0;
let failed = 0;
let skipped = 0;
const check = async (name, fn) => {
  try { if (await fn() === 'skip') { skipped++; console.log(`  SKIP  ${name}`); } else { passed++; console.log(`  PASS  ${name}`); } } catch (e) {
    failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`);
  }
};

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const dir = realpathSync.native(mkdtempSync(join(tmpdir(), 'agw-11450-')));
let folders = 0;
const folder = () => { const d = join(dir, `d${++folders}`); mkdirSync(d, { mode: 0o700 }); return d; };

// Real key pairs made from fixed bytes: the base64 of the first begins with "/".
const pair = (first) => { const seed = Buffer.alloc(32, 7); seed[0] = first; return Buffer.from(Keypair.fromSeed(seed).secretKey); };
const SLASH = pair(0xff);
const PLAIN = pair(0x10);
const s64 = SLASH.toString('base64');
const p64 = PLAIN.toString('base64');
const s96 = Buffer.concat([SLASH, SLASH.subarray(32)]).toString('base64');
const cut = (s, i, x) => s.slice(0, i) + x + s.slice(i);
const FORMS = {
  'base64 that begins with a slash, without its padding': s64.slice(0, 86),
  'base64 with one of its two = signs': s64.slice(0, 87),
  'base64 over two lines': cut(s64, 64, '\n'),
  'base64 over two Windows lines': cut(p64, 64, '\r\n'),
  'base64 whose line break became a space': cut(p64, 64, ' '),
  'base64 without padding over two lines': cut(p64.slice(0, 86), 64, '\n'),
  'base64 with an indented second line': cut(p64, 44, '\n    '),
  'the 96-byte export over two lines': cut(s96, 76, '\n'),
  'base64 with - and _': s64.replaceAll('+', '-').replaceAll('/', '_'),
  'base58 over two lines': cut(bs58.encode(PLAIN), 44, '\n'),
  'hex over two lines': cut('0x' + '4a'.repeat(32), 34, '\n'),
  'base64 with the comma of the line it stood on': `${p64},`,
  'base64url without padding': PLAIN.toString('base64url'),
  'a whole line of an .env file': `AGENTWALLET_PRIVATE_KEY="0x${'4a'.repeat(32)}"`,
  'a recovery phrase': 'letter advice cage absurd amount doctor acoustic avoid letter advice cage above',
};
// Recognized the same way; the server is not started for each.
const MORE = [
  '/' + 'A'.repeat(85), '/' + 'A'.repeat(85) + '==', '//' + 'A'.repeat(84), '//' + 'A'.repeat(84) + '==', '///' + 'A'.repeat(83) + '==', '//host/' + 'A'.repeat(79) + '==', // the folder is the root, or would be a machine on the network
  `${p64};`, `"${p64}",`, `"${p64}`, `\u201c${p64}\u201d`, `<${p64}>`, `\`${p64}\``, `${p64}\\n`, `${p64}\u200b`, cut(p64, 30, '\u200b'), cut(p64, 64, '\\\n'), `export KEY=${p64}`,
  `0x${'4a'.repeat(32)},`, '0x' + '4a'.repeat(64), `${bs58.encode(PLAIN)}.`, Buffer.concat([PLAIN, PLAIN.subarray(32)]).toString('base64url'), Buffer.concat([PLAIN, PLAIN.subarray(32)]).toString('base64url') + '=', `${JSON.stringify([...PLAIN])},`,
];
const PASSPHRASE = 'correct horse battery staple';

/** Starts the server, asks it for spend_policy, and returns everything it wrote and the folder it ran in. */
const start = (env, cwd = folder()) => new Promise((done) => {
  const e = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('AGENTWALLET_')));
  const p = spawn(process.execPath, [INDEX], { cwd, env: { ...e, AGENTWALLET_API_URL: 'http://127.0.0.1:9', ...env } });
  let said = '';
  const timer = setTimeout(() => p.kill(), 60_000);
  p.stderr.on('data', (d) => { said += d; });
  p.stdout.on('data', (d) => { said += d; if (said.includes('"id":2')) p.stdin.end(); });
  p.stdin.on('error', () => {});
  p.on('close', (code) => { clearTimeout(timer); done({ said, code, cwd }); });
  for (const m of [
    { id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'test', version: '1' } } },
    { method: 'notifications/initialized' },
    { id: 2, method: 'tools/call', params: { name: 'spend_policy', arguments: {} } },
  ]) p.stdin.write(JSON.stringify({ jsonrpc: '2.0', ...m }) + '\n');
});
/** Compared without white space and with every slash the same way round, since a path is rewritten before it is printed. */
const flat = (s) => s.replace(/\\[nr]/g, '').replace(/[\\/]+/g, '/').replace(/\s+/g, '');
const hidden = (r, secret, says) => {
  const f = flat(secret.replace(/^[A-Z_]+=/, '')); // the name of a setting may be printed, what it holds may not
  for (const part of [f.slice(0, 20), f.slice(-20)]) assert.ok(!flat(r.said).includes(part), `it printed the value: ${r.said.slice(0, 400)}`);
  assert.equal(r.code, 1, r.said.slice(0, 400));
  assert.match(r.said, says);
};

try {
  console.log('\nA. A secret in a setting that takes a path\n');
  await check('the key forms are recognized', () => { for (const [n, v] of Object.entries(FORMS)) for (const w of [v, `"${v}"`, `'${v}'`, ` ${v}\n`]) assert.equal(looksLikeKey(w), true, n); for (const v of MORE) assert.equal(looksLikeKey(v), true, v); });
  const list = Object.entries(FORMS);
  for (let i = 0; i < list.length; i += 3) await Promise.all(list.slice(i, i + 3).map(([name, v]) => check(`${name}: refused in all three settings, not printed, no file made of it`, async () => {
    let r = await start({ AGENTWALLET_LEDGER: v });
    hidden(r, v, /AGENTWALLET_LEDGER takes the path of a file/);
    assert.deepEqual(readdirSync(r.cwd), []);
    hidden(await start({ AGENTWALLET_POLICY: v }), v, /AGENTWALLET_POLICY takes the path of a file/);
    const d = folder();
    writeFileSync(join(d, 'policy.json'), JSON.stringify({ version: 1, ledger: v }));
    r = await start({ AGENTWALLET_POLICY: join(d, 'policy.json') }, d);
    hidden(r, v, /policy field ledger takes the path of a file/);
    assert.deepEqual(readdirSync(d), ['policy.json']);
  })));
  await check('a passphrase in AGENTWALLET_POLICY: not printed, and the reason is said', async () => hidden(await start({ AGENTWALLET_POLICY: PASSPHRASE }), PASSPHRASE, /Could not read the file that AGENTWALLET_POLICY names \(ENOENT: no such file or directory\).*a key or a passphrase has a setting of its own/));

  console.log('\nB. A path is still a path\n');
  await check('a mistyped policy path is still named', async () => {
    for (const f of ['polcy.json', 'conf/POLICY.JSON', '"/etc/agentwallet/policy.json"', 'policy.json;']) {
      const r = await start({ AGENTWALLET_POLICY: f });
      assert.equal(r.code, 1);
      assert.ok(r.said.includes(`AGENTWALLET_POLICY: could not read ${f}`), r.said);
    }
  });
  await check('ordinary paths are not taken for keys', () => {
    for (const p of ['policy.json', './policy', 'ledger.jsonl', '/var/lib/agentwallet/ledger.jsonl', 'C:\\Users\\me\\My Files\\agentwallet ledger.jsonl', '~/Library/Application Support/agentwallet/ledger.jsonl', '/Users/me/Library/Application Support/Agent Wallet/ledger', '', '/', './' + p64.slice(0, 86), './' + 'folder/'.repeat(12) + 'a', 'agentwallet ledger', 'state/' + 'ab'.repeat(32) + '.jsonl', 'my old agent wallet spend ledger', 'C:\\agentwallet\\ledger', '\\\\server\\share\\ledger.jsonl']) assert.equal(looksLikeKey(p), false, p);
  });
  // The one path that has the letters and the length of a base64 key: the folder it is in decides.
  for (const length of [86, 128]) await check(`a full path of ${length} letters, digits and slashes in a folder that exists is used`, async () => {
    const tmp = realpathSync.native(tmpdir());
    const base = tmp.replace(/^[A-Za-z]:/, '').replaceAll('\\', '/') + `/agw${process.pid}x${length}`;
    const path = `${base}/`.padEnd(length, 'L1a');
    // On Windows such a path has no drive letter, so it is on the drive this runs from.
    if (!/^[A-Za-z0-9/]+$/.test(path) || path.length !== length || base.length + 1 >= length || (process.platform === 'win32' && process.cwd()[0].toLowerCase() !== tmp[0].toLowerCase())) return 'skip';
    assert.equal(looksLikeKey(path), true, 'with no such folder it may be a key');
    mkdirSync(base);
    try {
      assert.equal(looksLikeKey(path), false);
      const r = await start({ AGENTWALLET_LEDGER: path });
      assert.equal(r.code, 0, r.said.slice(0, 400));
      assert.ok(existsSync(path));
    } finally { rmSync(base, { recursive: true, force: true }); }
  });
} finally {
  rmSync(dir, { recursive: true, force: true });
}
console.log(`\n${passed} passed, ${failed} failed${skipped ? `, ${skipped} skipped` : ''}`);
process.exit(failed ? 1 : 0);
