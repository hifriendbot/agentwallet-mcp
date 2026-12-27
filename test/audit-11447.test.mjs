/**
 * 1.14.47 regression tests: the permit inside an Aave deposit or repayment is
 * counted until it is mined, when an allowance increase to the same contract
 * is held to AGENTWALLET_MAX_TX_TOKEN.
 *
 * The node is a mock on 127.0.0.1; the key is a throwaway.
 *
 * Run: node test/audit-11447.test.mjs
 */
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { encodeFunctionData, keccak256, parseAbi } from 'viem';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 6).join('\n        ')}`); } };

const CHAIN = 59144; // no L1 fee oracle, no coin contract
const POOL = '0x3333333333333333333333333333333333333333';
const OTHER = '0x5555555555555555555555555555555555555555';
const tokens = new Set();
const word = (v) => BigInt(v).toString(16).padStart(64, '0');
const chain = { mined: 3, sent: [], allowance: 0n };
const node = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const one = (m) => {
      const ok = (result) => ({ jsonrpc: '2.0', id: m.id, result });
      switch (m.method) {
        case 'eth_chainId': return ok('0x' + CHAIN.toString(16));
        case 'eth_getTransactionCount': return ok('0x' + (m.params[1] === 'pending' ? 3 + chain.sent.length : chain.mined).toString(16));
        case 'eth_getBalance': return ok('0x' + (10n ** 21n).toString(16));
        case 'eth_estimateGas': return ok('0x5208');
        case 'eth_maxPriorityFeePerGas': case 'eth_gasPrice': return ok('0xf4240');
        case 'eth_getBlockByNumber': return ok({ number: '0x1', baseFeePerGas: '0xf4240', timestamp: '0x1', gasLimit: '0x1c9c380', gasUsed: '0x0', hash: '0x' + '11'.repeat(32), parentHash: '0x' + '00'.repeat(32), transactions: [] });
        case 'eth_getCode': return ok('0x');
        case 'eth_getTransactionByHash': return ok(chain.sent.includes(m.params[0]) ? { hash: m.params[0], blockNumber: null } : null);
        case 'eth_sendRawTransaction': { const hash = keccak256(m.params[0]); chain.sent.push(hash); return ok(hash); }
        case 'eth_call': {
          const data = String(m.params[0]?.data || '');
          if (data.startsWith('0x313ce567')) return tokens.has(String(m.params[0].to).toLowerCase()) ? ok('0x' + word(6)) : { jsonrpc: '2.0', id: m.id, error: { code: 3, message: 'execution reverted', data: '0x' } };
          if (data.startsWith('0xdd62ed3e')) return ok('0x' + word(chain.allowance));
          return ok('0x');
        }
        default: return { jsonrpc: '2.0', id: m.id, error: { code: -32601, message: `mock: ${m.method} not served` } };
      }
    };
    const msg = JSON.parse(raw);
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(Array.isArray(msg) ? msg.map(one) : one(msg)));
  });
});
await new Promise((r) => node.listen(0, '127.0.0.1', r));
for (const k of Object.keys(process.env)) if (k.startsWith('AGENTWALLET_')) delete process.env[k];
process.env.AGENTWALLET_PRIVATE_KEY = '0x' + '42'.repeat(32); // a throwaway test key
process.env.AGENTWALLET_MAX_TX_TOKEN = '1'; // 1,000,000 base units at 6 decimals
process.env[`AGENTWALLET_RPC_${CHAIN}`] = `http://127.0.0.1:${node.address().port}/`;
const { localSend, getLocalAddress } = await import('../build/local-wallet.js');

const abi = parseAbi([
  'function increaseAllowance(address,uint256)',
  'function supplyWithPermit(address,uint256,address,uint16,uint256,uint8,bytes32,bytes32)',
  'function repayWithPermit(address,uint256,uint256,address,uint256,uint8,bytes32,bytes32)',
  'function selfPermit(address,uint256,uint256,uint8,bytes32,bytes32)',
]);
const enc = (functionName, ...args) => encodeFunctionData({ abi, functionName, args });
const own = getLocalAddress();
const sig = [27, '0x' + '11'.repeat(32), '0x' + '22'.repeat(32)];
const PERMITS = {
  supplyWithPermit: (t, n) => enc('supplyWithPermit', t, n, own, 0, 9999999999n, ...sig),
  repayWithPermit: (t, n) => enc('repayWithPermit', t, n, 2n, own, 9999999999n, ...sig),
  selfPermit: (t, n) => enc('selfPermit', t, n, 9999999999n, ...sig),
};
let no = 0;
const nextToken = () => { const t = '0x' + (0xe000 + ++no).toString(16).padStart(40, '0'); tokens.add(t); return t; };
const send = async (to, data) => { const before = chain.sent.length; try { await localSend(CHAIN, to, 0n, data); assert.equal(chain.sent.length, before + 1); return 'sent'; } catch (e) { assert.equal(chain.sent.length, before); return String(e.message); } };
const PART = 900000n;

console.log('\nThe permit in a deposit or a repayment, and an increase behind it\n');
for (const [name, permit] of Object.entries(PERMITS)) {
  await check(`${name}: an increase to the same contract is judged with the permit counted`, async () => {
    const t = nextToken();
    assert.equal(await send(POOL, permit(t, PART)), 'sent');
    assert.match(await send(t, enc('increaseAllowance', POOL, PART)), /standing allowance of 1800000 /);
    assert.equal(await send(t, enc('increaseAllowance', POOL, 100000n)), 'sent'); // up to the cap it passes
  });
  await check(`${name}: control: another spender, and another token, are not held by it`, async () => {
    const t = nextToken();
    assert.equal(await send(POOL, permit(t, PART)), 'sent');
    assert.equal(await send(t, enc('increaseAllowance', OTHER, PART)), 'sent');
    assert.equal(await send(nextToken(), enc('increaseAllowance', POOL, PART)), 'sent');
  });
  await check(`${name}: control: once it is mined the node's own figure counts`, async () => {
    const t = nextToken();
    assert.equal(await send(POOL, permit(t, PART)), 'sent');
    const realNow = Date.now;
    Date.now = () => realNow() + 6 * 60 * 1000;
    chain.mined = 3 + chain.sent.length;
    try { assert.equal(await send(t, enc('increaseAllowance', POOL, PART)), 'sent'); } finally { Date.now = realNow; }
  });
}

node.closeAllConnections?.();
node.close();
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
