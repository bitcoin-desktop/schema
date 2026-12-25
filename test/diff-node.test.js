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
import { compareBlock, compareChain, rpcClient, NodeError } from '../tools/diff-node.mjs';

const load = async (p) => JSON.parse(await readFile(new URL('../' + p, import.meta.url), 'utf8'));
const k = createKernel({ core: await load('schema/core.jsonld'), proof: await load('schema/proof.jsonld'), script: await load('schema/script.jsonld'),
  chain: await load('schema/chain.jsonld'), validate: await load('schema/validate.jsonld'), network: 'btc:regtest' });
const recorded = await load('test/vectors/core-blocks.json');
const headerAt = (h) => (recorded.headers[h] ? k.codec.decode('BlockHeader', recorded.headers[h]) : null);

test('three blocks of a Bitcoin Core node: everything it reports is the same', () => {
  for (const b of recorded.blocks) {
    const r = compareBlock(k, { ...b, headerAt });
    assert.deepEqual(r.differences, []);
    assert.deepEqual([r.undecided, r.missing], [[], []]);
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
  one('tx 1 input 0', 'type', (b) => { b.core.tx[1].vin[0].prevout.scriptPubKey.type = 'x'; });
  one('tx 1 output 0', 'type', (b) => { b.core.tx[1].vout[0].scriptPubKey.type = 'x'; });
  one('tx 1 output 0', 'address', (b) => { delete b.core.tx[1].vout[0].scriptPubKey.address; });
});

test('a block one of our rules refuses is reported', () => {
  const b = structuredClone(recorded.blocks[1]);
  const prevout = b.core.tx[1].vin[0].prevout;
  prevout.generated = true; // as if it were spent too soon after being mined
  assert.deepEqual(compareBlock(k, { ...b, headerAt }).differences.map((d) => d.where), ['context rules']);
});

// answers like the recorded node; `change(method, result, params)` may alter or replace a result
const hashes = recorded.headers.map((h) => k.codec.blockHash(k.codec.decode('BlockHeader', h)));
const stub = (change = (_, r) => r) => {
  const call = async (method, ...params) => {
    const x = recorded.blocks.find((b) => b.core.hash === params[0]);
    const r = { getblockhash: () => hashes[params[0]], getblockheader: () => recorded.headers[hashes.indexOf(params[0])],
      getblock: () => (params[1] === 0 ? x.raw : structuredClone(x.core)), getblockstats: () => x.stats, getblockfilter: () => x.filter }[method]();
    return change(method, r, params);
  };
  return { call, batch: (calls) => Promise.all(calls.map((c) => call(...c))) };
};
const HEIGHTS = recorded.blocks.map((b) => b.core.height);

test('a block our engine fails on is a difference, and the next ones are still compared', async () => {
  const seen = [];
  const t = await compareChain(k, stub((m, r, p) => (m === 'getblock' && p[1] === 0 && p[0] === hashes[HEIGHTS[1]] ? r + '00' : r)), HEIGHTS, (b) => seen.push(b));
  assert.equal(t.differences, 1);
  assert.deepEqual(seen.map((b) => [b.height, b.differences.length]), HEIGHTS.map((h, i) => [h, i === 1 ? 1 : 0]));
  assert.match(seen[1].differences[0].ours, /^threw: .*trailing/);
});

test('a rule we cannot decide is named and not counted as the same', () => {
  const [, , b] = recorded.blocks, was = compareBlock(k, { ...b, headerAt });
  const checks = k.blocks.contextChecks, real = checks['btc:rule-blockctx-sequence-locks'];
  checks['btc:rule-blockctx-sequence-locks'] = () => null;
  try {
    const r = compareBlock(k, { ...b, headerAt });
    assert.deepEqual([r.undecided, r.compared, r.differences], [['sequence-locks'], was.compared - 1, []]);
  } finally { checks['btc:rule-blockctx-sequence-locks'] = real; }
});

test('fields a Core version does not report are named; its signed version numbers are not a difference', () => {
  const b = structuredClone(recorded.blocks[1]);
  delete b.core.target;
  let r = compareBlock(k, { ...b, headerAt });
  assert.deepEqual([r.missing, r.differences], [['target'], []]);
  const block = k.codec.decode('Block', b.raw);
  block.transactions[1].version = -1;
  b.raw = k.codec.encodeHex('Block', block);
  b.core.tx[1].version = -1; // as before Core 28
  r = compareBlock(k, { ...b, headerAt });
  assert.ok(!r.differences.some((d) => d.field === 'version'));
});

test('headers are read again when the node\'s chain changed under us', async () => {
  let changed = false;
  const t = await compareChain(k, stub((m, r, p) => {
    if (m === 'getblockhash' && p[0] === HEIGHTS[0]) changed = true; // read after the headers
    return m === 'getblockheader' && !changed && p[0] === hashes[HEIGHTS[0] - 1] ? recorded.headers[5] : r;
  }), HEIGHTS);
  assert.equal(t.differences, 0);
});

test('the headers the rules look back at are there, and not many more', async () => {
  const period = { ...k, headers: Object.assign(Object.create(k.headers), { interval: 13 }), params: { ...k.params } }; // 102 is 7*13+11, 103 the last of its period, 104 the first of the next
  for (const [minDifficulty, want] of [[false, 13 + 2], [true, 15]]) {
    period.params.allowMinDifficultyBlocks = minDifficulty;
    const asked = [];
    await compareChain(period, stub((m, r, p) => { if (m === 'getblockheader') asked.push(hashes.indexOf(p[0])); return r; }), HEIGHTS);
    assert.ok(asked.includes(91), 'the first block of the period');
    assert.equal(new Set(asked).size, asked.length, 'each header once');
    assert.ok(asked.length <= want, `${asked.length} headers`);
  }
});

test('filters: an index that is off or still being built is said, not taken for a match', async () => {
  for (const [message, calls] of [['Index is not enabled for filtertype basic', 1], ['Filter not found. Block filters are still in the process of being indexed.', 3]]) {
    let asked = 0;
    const t = await compareChain(k, stub((m, r) => { if (m === 'getblockfilter') { asked++; throw new NodeError(message); } return r; }), HEIGHTS);
    assert.deepEqual([t.filters, t.differences, asked], [0, 0, calls]);
  }
  await assert.rejects(() => compareChain(k, stub((m, r) => { if (m === 'getblock') throw new NodeError('Block not available (pruned data)'); return r; }), HEIGHTS), /pruned/);
});

test('a server that is silent, or not Bitcoin Core, gives a clear error', async () => {
  for (const [handler, error] of [[() => {}, /no answer for 0.2 s/], [(q, r) => r.end('<html>hi</html>'), /not a Bitcoin Core reply: <html>/], [(q, r) => r.writeHead(503).end('Loading'), /HTTP 503 Loading/]]) {
    const server = http.createServer(handler);
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    try {
      await assert.rejects(() => rpcClient({ address: `127.0.0.1:${server.address().port}`, auth: 'user:secret', timeout: 200 }).call('getblockcount'),
        (e) => e instanceof NodeError && error.test(e.message) && !e.message.includes('secret'));
    } finally { server.closeAllConnections(); server.close(); }
  }
});

test('from the command line: exit code 0 when all is the same, 1 when not, 2 when it cannot compare', async () => {
  const [a, b, c] = recorded.blocks, byHash = new Map(recorded.blocks.map((x) => [x.core.hash, x]));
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
      return result === undefined ? { id, result: null, error: { code: -1, message: 'Index is not enabled for filtertype basic' } } : { id, result, error: null };
    }).reverse())); // in any order: they are matched by id
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const run = (args = [], auth = 'user:pass') => new Promise((resolve) => execFile(process.execPath,
    [fileURLToPath(new URL('../tools/diff-node.mjs', import.meta.url)), '--rpc', `127.0.0.1:${server.address().port}`, ...args, '--network', 'btc:regtest'],
    { env: { ...process.env, RPC_AUTH: auth } }, (e, out, err) => resolve({ code: e?.code ?? 0, out, err })));
  try {
    let r = await run(['--last', '3']);
    assert.equal(r.code, 0, r.err);
    assert.match(r.out, /3 blocks, \d+ transactions, \d+ comparisons, 0 differences\n$/);
    r = await run(['--from', String(b.core.height), '--to', String(b.core.height)]);
    assert.match(r.out, /^1 blocks/m);
    filters = false;
    assert.match((await run(['--last', '1'])).out, /filters compared in 0 of 1 blocks/);
    lie = true;
    r = await run(['--last', '2']);
    assert.equal(r.code, 1);
    assert.match(r.out, new RegExp(`block, weight: Core ${c.core.weight + 4}, ours ${c.core.weight}`));
    lie = false;
    assert.deepEqual([(await run([], 'user:wrong')).code, (await run(['--network', 'btc:mainnet'])).code, (await run(['--from', '900'])).code, (await run(['--last', 'x'])).code,
      (await run(['--form', '1'])).code, (await run(['--from', '102', '--last', '1'])).code, (await run(['--to', '105'])).code], [2, 2, 2, 2, 2, 2, 2]);
  } finally { server.close(); }
  assert.ok(a.core.height < b.core.height);
});
