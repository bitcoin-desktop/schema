#!/usr/bin/env node
// Compare this engine with a real Bitcoin Core node, block by block. Core
// has accepted every block on its chain and reports what it worked out about
// each: hashes, sizes, fees, addresses. Every value we also work out must be
// the same, and none of our rules may refuse the block.
//
//   node tools/diff-node.mjs --network btc:mainnet --cookie ~/.bitcoin/.cookie --last 20
//
//   --rpc host:port    default 127.0.0.1:8332
//   --cookie file      Core's .cookie, or set RPC_AUTH=user:password
//   --from N --to N    a range; or --last N (default 10); or --sample N,
//                      spread evenly over the chain
//   --kernel file.js   for a network this repo doesn't have: a module with
//                      loadKernel(), which returns what createKernel does
//
// Read-only. The node needs the blocks and their undo data (not pruned away).
// Exit code: 0 all the same, 1 differences, 2 couldn't compare.

import { readFile } from 'node:fs/promises';
import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { createKernel } from '../codec/kernel.js';
import { GcsFilter } from '../codec/filters.js';
import { bytesToHex } from '../codec/hash.js';

const sats = (btc) => Math.round(btc * 1e8);

// Everything Core reports about one block that we can work out too.
//   raw      the block, hex
//   core     getblock <hash> 3
//   stats    getblockstats <hash> ["subsidy","totalfee"]
//   filter   getblockfilter <hash>, or null if the node has no index
//   headerAt height -> decoded header, for what the header rules look back at
// Returns { compared, differences: [{ where, field, core, ours }], skipped: [rule labels] }.
export function compareBlock(k, { raw, core, stats = null, filter = null, headerAt }) {
  const { codec, headers, blocks, script } = k;
  const differences = [], skipped = [];
  let compared = 0;
  const same = (where, field, theirs, ours) => {
    if (theirs === undefined) return; // this Core version doesn't report it
    compared++;
    if (theirs !== ours) differences.push({ where, field, core: theirs, ours });
  };
  const { height } = core;
  const block = codec.decode('Block', raw), { header } = block;
  const txids = block.transactions.map((tx) => codec.txid(tx));

  same('block', 'bytes', raw, codec.encodeHex('Block', block));
  same('block', 'hash', core.hash, codec.blockHash(header));
  same('block', 'version', core.version, header.version);
  same('block', 'previousblockhash', core.previousblockhash, header.prevBlockHash);
  same('block', 'merkleroot', core.merkleroot, codec.merkleRoot(txids));
  same('block', 'time', core.time, header.time);
  same('block', 'nonce', core.nonce, header.nonce);
  same('block', 'bits', core.bits, header.bits.toString(16).padStart(8, '0'));
  same('block', 'target', core.target, codec.expandCompact(header.bits).toString(16).padStart(64, '0'));
  same('block', 'nTx', core.nTx, block.transactions.length);
  same('block', 'size', core.size, raw.length / 2);
  same('block', 'weight', core.weight, blocks.blockWeight(block));
  same('block', 'strippedsize', core.strippedsize, (blocks.blockWeight(block) - raw.length / 2) / 3);
  const before = [];
  for (let h = Math.max(0, height - 11); h < height; h++) before.push(headerAt(h));
  same('block', 'mediantime', core.mediantime, headers.medianTimePast([...before, header]));

  const utxo = new Map(), prevoutScripts = [];
  core.tx.forEach((theirs, i) => {
    const tx = block.transactions[i], where = `tx ${i}`;
    if (!tx) return;
    same(where, 'txid', theirs.txid, txids[i]);
    same(where, 'hash', theirs.hash, codec.wtxid(tx));
    same(where, 'version', theirs.version, tx.version >>> 0);
    same(where, 'locktime', theirs.locktime, tx.lockTime);
    same(where, 'size', theirs.size, codec.txSize(tx));
    same(where, 'vsize', theirs.vsize, codec.txVsize(tx));
    same(where, 'weight', theirs.weight, codec.txWeight(tx));
    same(where, 'inputs', theirs.vin.length, tx.inputs.length);
    same(where, 'outputs', theirs.vout.length, tx.outputs.length);
    let spent = 0;
    theirs.vin.forEach((vin, n) => {
      const input = tx.inputs[n], at = `${where} input ${n}`;
      if (!input) return;
      same(at, 'sequence', vin.sequence, input.sequence);
      same(at, 'witness', (vin.txinwitness ?? []).join(), (tx.witness?.[n] ?? []).join());
      if (vin.coinbase !== undefined) { same(at, 'coinbase', vin.coinbase, input.scriptSig); return; }
      same(at, 'scriptSig', vin.scriptSig.hex, input.scriptSig);
      same(at, 'txid', vin.txid, input.prevout.txid);
      same(at, 'vout', vin.vout, input.prevout.vout);
      const { prevout } = vin;
      if (!prevout) throw new Error(`no undo data for block ${height}`);
      const output = { value: sats(prevout.value), scriptPubKey: prevout.scriptPubKey.hex };
      spent += output.value;
      prevoutScripts.push(output.scriptPubKey);
      same(at, 'address', prevout.scriptPubKey.address ?? null, script.classify(output.scriptPubKey).address);
      if (prevout.height < height) utxo.set(`${vin.txid}:${vin.vout}`, { output, height: prevout.height, coinbase: prevout.generated });
    });
    theirs.vout.forEach((vout, n) => {
      const output = tx.outputs[n], at = `${where} output ${n}`;
      if (!output) return;
      same(at, 'value', sats(vout.value), output.value);
      same(at, 'scriptPubKey', vout.scriptPubKey.hex, output.scriptPubKey);
      same(at, 'address', vout.scriptPubKey.address ?? null, script.classify(output.scriptPubKey).address);
    });
    if (i > 0) same(where, 'fee', sats(theirs.fee), spent - tx.outputs.reduce((s, o) => s + o.value, 0));
  });

  // Core accepted the block, so every rule must be true, or null if we can't decide it
  const rules = (part, { results }) => {
    for (const r of results) {
      compared++;
      if (r.ok === false) differences.push({ where: part, field: r.label, core: 'accepted', ours: r.error });
      else if (r.ok === null) skipped.push(r.label);
    }
  };
  if (height > 0) { // Core doesn't check the genesis block either
    rules('header rules', headers.validateChain([header], {
      startHeight: height, prevContext: before, chainAt: headerAt, now: Math.floor(Date.now() / 1000),
    })[0]);
    rules('block rules', blocks.validateBlockStructure(block));
    const context = blocks.validateBlockContext(block, { height, utxo, mtp: headers.medianTimePast(before) });
    rules('context rules', context);
    same('block', 'totalfee', stats?.totalfee, context.spending.fees);
  }
  same('block', 'subsidy', stats?.subsidy, blocks.subsidy(height));
  if (filter) {
    const fc = new GcsFilter();
    same('block', 'filter', filter.filter, bytesToHex(fc.encode(fc.keyFor(core.hash), fc.basicItems(block, prevoutScripts))));
  }
  return { compared, differences, skipped };
}

// A JSON-RPC client for the few read-only calls we need, many at a time.
export function rpcClient({ address, auth }) {
  // a new connection each time: checking a full block can take longer than Core keeps an idle one open
  const post = (body) => new Promise((resolve, reject) => {
    const req = http.request(`http://${address}/`, { method: 'POST', auth, agent: false, headers: { 'content-type': 'application/json' } }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('error', reject);
      res.on('end', () => {
        if (res.statusCode === 401) reject(new Error(`${address}: wrong cookie or password`));
        else if (res.statusCode !== 200) reject(new Error(`${address}: HTTP ${res.statusCode}`));
        else resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      });
    });
    req.on('error', (e) => reject(new Error(`${address}: ${e.message}`)));
    req.end(body);
  });
  const batch = async (calls) => {
    const res = await post(JSON.stringify(calls.map(([method, ...params], id) => ({ jsonrpc: '2.0', id, method, params }))));
    const out = new Array(calls.length);
    for (const r of res) out[r.id] = r;
    return out.map((r, i) => {
      if (r.error) throw Object.assign(new Error(`${calls[i][0]}: ${r.error.message}`), { code: r.error.code });
      return r.result;
    });
  };
  return { batch, call: async (...c) => (await batch([c]))[0] };
}

// Compare the blocks at `heights` (ascending); onBlock gets each result.
export async function compareChain(k, rpc, heights, onBlock = () => {}) {
  const known = new Map(); // height -> decoded header
  const { interval } = k.headers;
  const loadHeaders = async (height) => {
    // as far back as the difficulty rule may look: the period of the block before, and 11 for the median time
    const from = Math.max(0, Math.min(height - 11, Math.floor((height - 1) / interval) * interval));
    for (const h of known.keys()) if (h < from) known.delete(h);
    const need = [];
    for (let h = from; h < height; h++) if (!known.has(h)) need.push(h);
    for (let i = 0; i < need.length; i += 500) {
      const part = need.slice(i, i + 500);
      const hashes = await rpc.batch(part.map((h) => ['getblockhash', h]));
      const raw = await rpc.batch(hashes.map((h) => ['getblockheader', h, false]));
      part.forEach((h, n) => known.set(h, k.codec.decode('BlockHeader', raw[n])));
    }
  };
  let hasFilters = true;
  const totals = { blocks: 0, transactions: 0, compared: 0, differences: 0, skipped: {} };
  for (const height of heights) {
    await loadHeaders(height);
    const hash = await rpc.call('getblockhash', height);
    // undo data doesn't exist for the genesis block, nor its statistics
    const [raw, core, stats] = await rpc.batch([['getblock', hash, 0], ['getblock', hash, 3],
      ...(height > 0 ? [['getblockstats', hash, ['subsidy', 'totalfee']]] : [])]);
    const filter = hasFilters ? await rpc.call('getblockfilter', hash).catch((e) => {
      if (e.code === undefined) throw e;
      hasFilters = false; // no -blockfilterindex
      return null;
    }) : null;
    const result = compareBlock(k, { raw, core, stats, filter, headerAt: (h) => known.get(h) ?? null });
    totals.blocks++;
    totals.transactions += core.nTx;
    totals.compared += result.compared;
    totals.differences += result.differences.length;
    for (const label of result.skipped) totals.skipped[label] = (totals.skipped[label] ?? 0) + 1;
    onBlock({ height, hash, nTx: core.nTx, ...result });
  }
  return { ...totals, filters: hasFilters };
}

async function main(args) {
  const opt = (name, fallback = null) => { const i = args.indexOf(`--${name}`); return i < 0 ? fallback : args[i + 1]; };
  const number = (name, fallback) => {
    const v = Number(opt(name, fallback));
    if (!Number.isInteger(v) || v < 0) throw new Error(`--${name} needs a whole number`);
    return v;
  };
  const load = async (p) => JSON.parse(await readFile(new URL(`../schema/${p}.jsonld`, import.meta.url), 'utf8'));
  const auth = process.env.RPC_AUTH ?? (opt('cookie') && (await readFile(opt('cookie'), 'utf8')).trim());
  if (!auth) throw new Error('give --cookie <file>, or set RPC_AUTH=user:password');
  const k = opt('kernel')
    ? await (await import(pathToFileURL(opt('kernel')))).loadKernel()
    : createKernel({ core: await load('core'), proof: await load('proof'), script: await load('script'), chain: await load('chain'),
      validate: await load('validate'), network: opt('network', 'btc:mainnet') });
  const rpc = rpcClient({ address: opt('rpc', '127.0.0.1:8332'), auth });

  const [tip, genesis] = await rpc.batch([['getblockcount'], ['getblockhash', 0]]);
  if (k.params.genesisHash && genesis !== k.params.genesisHash) throw new Error(`the node is on another network than ${k.network}`);
  let heights;
  if (opt('sample') != null) {
    const n = Math.min(number('sample'), tip + 1);
    heights = [...new Set(Array.from({ length: n }, (_, i) => (n === 1 ? tip : Math.round(i * tip / (n - 1)))))];
  } else {
    const to = Math.min(number('to', tip), tip);
    const from = opt('from') != null ? number('from') : Math.max(0, to - number('last', 10) + 1);
    heights = Array.from({ length: Math.max(0, to - from + 1) }, (_, i) => from + i);
  }
  if (!heights.length) throw new Error('no blocks in that range');

  const short = (v) => { const s = String(v); return s.length > 80 ? `${s.slice(0, 77)}…` : s; };
  const t = await compareChain(k, rpc, heights, (b) => {
    console.log(`${b.height} ${b.hash} ${b.nTx} tx: ${b.differences.length ? `${b.differences.length} DIFFERENT` : `${b.compared} the same`}`);
    for (const d of b.differences.slice(0, 20)) console.log(`  ${d.where}, ${d.field}: Core ${short(d.core)}, ours ${short(d.ours)}`);
  });
  console.log(`\n${t.blocks} blocks, ${t.transactions} transactions, ${t.compared} comparisons, ${t.differences} differences${t.filters ? '' : ' (no block filter index on this node)'}`);
  for (const [label, n] of Object.entries(t.skipped)) console.log(`  no verdict from us: ${label}, in ${n} blocks`);
  return t.differences ? 1 : 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).then((code) => { process.exitCode = code; }, (e) => { console.error(e.message); process.exitCode = 2; });
}
