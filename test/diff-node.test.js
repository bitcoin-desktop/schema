// tools/diff-node.mjs, which compares this engine with a Bitcoin Core node, on three recorded blocks
// of a real regtest node: that they match, that it notices any difference, and that it runs from the
// command line against a server answering like that node.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { execFile } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { createKernel } from '../codec/kernel.js';
import { compareBlock } from '../tools/diff-node.mjs';

const load = async (p) => JSON.parse(await readFile(new URL('../' + p, import.meta.url), 'utf8'));
const k = createKernel({ core: await load('schema/core.jsonld'), proof: await load('schema/proof.jsonld'), script: await load('schema/script.jsonld'),
  chain: await load('schema/chain.jsonld'), validate: await load('schema/validate.jsonld'), network: 'btc:regtest' });
const recorded = await load('test/vectors/core-blocks.json');
const headerAt = (h) => (recorded.headers[h] ? k.codec.decode('BlockHeader', recorded.headers[h]) : null);

test('three blocks of a Bitcoin Core node: everything it reports is the same', () => {
  for (const b of recorded.blocks) {
    const r = compareBlock(k, { ...b, headerAt });
    assert.deepEqual(r.differences, []);
    assert.deepEqual(r.skipped, ['timewarp'], 'a testnet4 rule: every other one gave a verdict');
    assert.ok(r.compared > 100);
  }
  const types = new Set(recorded.blocks.flatMap((b) => b.core.tx.flatMap((t) => t.vin.map((v) => v.prevout?.scriptPubKey.type))));
  for (const t of ['pubkeyhash', 'scripthash', 'witness_v0_keyhash', 'witness_v1_taproot']) assert.ok(types.has(t), `spends ${t}`);
});

test('any value that differs is reported, and nothing else', () => {
  const [, block] = recorded.blocks; // spends every address type
  const change = (v) => (typeof v === 'number' ? v + 1 : typeof v === 'boolean' ? !v : v.replace(/.$/, (c) => (c === '0' ? '1' : '0')));
  const one = (where, field, edit) => {
    const b = structuredClone(block);
    edit(b);
    const { differences } = compareBlock(k, { ...b, headerAt });
    assert.deepEqual(differences.map((d) => [d.where, d.field]), [[where, field]], `${where} ${field}`);
  };
  for (const f of ['hash', 'version', 'previousblockhash', 'merkleroot', 'time', 'nonce', 'bits', 'target', 'nTx', 'size', 'weight', 'strippedsize', 'mediantime']) {
    if (f !== 'hash') one('block', f, (b) => { b.core[f] = change(b.core[f]); });
    else assert.ok(compareBlock(k, { ...block, core: { ...block.core, hash: change(block.core.hash) }, headerAt }).differences.some((d) => d.field === 'hash')); // also the filter's key
  }
  for (const f of ['subsidy', 'totalfee']) one('block', f, (b) => { b.stats[f]++; });
  one('block', 'filter', (b) => { b.filter.filter = change(b.filter.filter); });
  for (const f of ['txid', 'hash', 'version', 'locktime', 'size', 'vsize', 'weight', 'fee']) one('tx 1', f, (b) => { b.core.tx[1][f] = change(b.core.tx[1][f]); });
  one('tx 1 input 0', 'sequence', (b) => { b.core.tx[1].vin[0].sequence++; });
  one('tx 1 input 0', 'scriptSig', (b) => { b.core.tx[1].vin[0].scriptSig.hex += '00'; });
  one('tx 1 input 0', 'witness', (b) => { b.core.tx[1].vin[0].txinwitness = ['00']; });
  one('tx 0 input 0', 'coinbase', (b) => { b.core.tx[0].vin[0].coinbase += '00'; });
  one('tx 1 input 0', 'address', (b) => { b.core.tx[1].vin[0].prevout.scriptPubKey.address = 'x'; });
  one('tx 1 output 0', 'value', (b) => { b.core.tx[1].vout[0].value += 1e-8; });
  one('tx 1 output 0', 'scriptPubKey', (b) => { b.core.tx[1].vout[0].scriptPubKey.hex += '00'; });
  one('tx 1 output 0', 'address', (b) => { delete b.core.tx[1].vout[0].scriptPubKey.address; });
});

test('a block one of our rules refuses is reported', () => {
  const b = structuredClone(recorded.blocks[1]);
  const prevout = b.core.tx[1].vin[0].prevout;
  prevout.generated = true; // as if it were spent too soon after being mined
  assert.deepEqual(compareBlock(k, { ...b, headerAt }).differences.map((d) => d.where), ['context rules']);
});

test('from the command line: exit code 0 when all is the same, 1 when not, 2 when it cannot compare', async () => {
  const [a, b, c] = recorded.blocks, byHash = new Map(recorded.blocks.map((x) => [x.core.hash, x]));
  const hashes = recorded.headers.map((h) => k.codec.blockHash(k.codec.decode('BlockHeader', h)));
  let lie = false, filters = true;
  const answer = (method, params) => {
    if (method === 'getblockcount') return hashes.length - 1;
    if (method === 'getblockhash') return hashes[params[0]];
    if (method === 'getblockheader') return recorded.headers[hashes.indexOf(params[0])];
    const x = byHash.get(params[0]);
    if (!x) return undefined;
    if (method === 'getblock') return params[1] === 0 ? x.raw : { ...x.core, weight: x.core.weight + (lie ? 4 : 0) };
    if (method === 'getblockstats') return x.stats;
    if (method === 'getblockfilter' && filters) return x.filter;
    return undefined;
  };
  const server = http.createServer(async (req, res) => {
    if (req.headers.authorization !== `Basic ${btoa('user:pass')}`) { res.writeHead(401).end(); return; }
    let body = '';
    for await (const chunk of req) body += chunk;
    res.end(JSON.stringify(JSON.parse(body).map(({ id, method, params }) => {
      const result = answer(method, params);
      return result === undefined ? { id, result: null, error: { code: -1, message: 'no' } } : { id, result, error: null };
    }).reverse())); // in any order: they are matched by id
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const run = (args = [], auth = 'user:pass') => new Promise((resolve) => execFile(process.execPath,
    [fileURLToPath(new URL('../tools/diff-node.mjs', import.meta.url)), '--rpc', `127.0.0.1:${server.address().port}`, ...args, '--network', 'btc:regtest'],
    { env: { ...process.env, RPC_AUTH: auth } }, (e, out, err) => resolve({ code: e?.code ?? 0, out, err })));
  try {
    let r = await run(['--last', '3']);
    assert.equal(r.code, 0, r.err);
    assert.match(r.out, /3 blocks, \d+ transactions, \d+ comparisons, 0 differences\n/);
    r = await run(['--from', String(b.core.height), '--to', String(b.core.height)]);
    assert.match(r.out, /^1 blocks/m);
    filters = false;
    assert.match((await run(['--last', '1'])).out, /no block filter index/);
    lie = true;
    r = await run(['--last', '2']);
    assert.equal(r.code, 1);
    assert.match(r.out, new RegExp(`block, weight: Core ${c.core.weight + 4}, ours ${c.core.weight}`));
    lie = false;
    assert.deepEqual([(await run([], 'user:wrong')).code, (await run(['--network', 'btc:mainnet'])).code, (await run(['--from', '900'])).code, (await run(['--last', 'x'])).code], [2, 2, 2, 2]);
  } finally { server.close(); }
  assert.ok(a.core.height < b.core.height);
});
