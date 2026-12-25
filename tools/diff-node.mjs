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
//   --from N [--to N]  a range, up to the tip by default; or --last N
//                      (default 10); or --sample N, spread over the chain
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

// our names for output types -> Core's
export const CORE_TYPES = {
  p2pk: 'pubkey', p2pkh: 'pubkeyhash', p2sh: 'scripthash', p2wpkh: 'witness_v0_keyhash', p2wsh: 'witness_v0_scripthash', p2tr: 'witness_v1_taproot',
  anchor: 'anchor', multisig: 'multisig', nulldata: 'nulldata', 'witness-unknown': 'witness_unknown', nonstandard: 'nonstandard',
};
const sats = (btc) => (btc === undefined ? undefined : Math.round(btc * 1e8));

// The node couldn't give us what we need. Any other error while comparing a
// block is our engine failing on a block Core accepted: a difference.
export class NodeError extends Error {}

// Everything Core reports about one block that we can work out too.
//   raw      the block, hex
//   core     getblock <hash> 3
//   stats    getblockstats <hash> ["subsidy","totalfee"]
//   filter   getblockfilter <hash>, or null if the node has no index
//   headerAt height -> decoded header, for what the header rules look back at
// Returns { compared, differences: [{ where, field, core, ours }],
//   undecided: labels of rules we couldn't decide, missing: fields this Core version doesn't report }.
export function compareBlock(k, { raw, core, stats = null, filter = null, headerAt }) {
  const { codec, headers, blocks, script } = k;
  const differences = [], undecided = [], missing = new Set();
  let compared = 0;
  const same = (where, field, theirs, ours) => {
    if (theirs === undefined) { missing.add(field); return; }
    compared++;
    if (theirs !== ours) differences.push({ where, field, core: theirs, ours });
  };
  const { height } = core;
  const block = codec.decode('Block', raw), { header } = block;
  const txids = block.transactions.map((tx) => codec.txid(tx));

  same('block', 'bytes', raw, codec.encodeHex('Block', block));
  same('block', 'hash', core.hash, codec.blockHash(header));
  same('block', 'version', core.version, header.version);
  if (height > 0) same('block', 'previousblockhash', core.previousblockhash, header.prevBlockHash);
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
    same(where, 'version', theirs.version === undefined ? undefined : theirs.version >>> 0, tx.version >>> 0); // signed before Core 28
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
      if (!prevout) throw new NodeError(`no spent coins for block ${height}: it was pruned, or this Core is older than 23`);
      const output = { value: sats(prevout.value), scriptPubKey: prevout.scriptPubKey.hex };
      spent += output.value;
      prevoutScripts.push(output.scriptPubKey);
      const { type, address } = script.classify(output.scriptPubKey);
      same(at, 'type', prevout.scriptPubKey.type, CORE_TYPES[type]);
      same(at, 'address', prevout.scriptPubKey.address ?? null, address);
      if (prevout.height < height) utxo.set(`${vin.txid}:${vin.vout}`, { output, height: prevout.height, coinbase: prevout.generated });
    });
    theirs.vout.forEach((vout, n) => {
      const output = tx.outputs[n], at = `${where} output ${n}`;
      if (!output) return;
      same(at, 'value', sats(vout.value), output.value);
      same(at, 'scriptPubKey', vout.scriptPubKey.hex, output.scriptPubKey);
      const { type, address } = script.classify(output.scriptPubKey);
      same(at, 'type', vout.scriptPubKey.type, CORE_TYPES[type]);
      same(at, 'address', vout.scriptPubKey.address ?? null, address);
    });
    if (i > 0) same(where, 'fee', sats(theirs.fee), spent - tx.outputs.reduce((s, o) => s + o.value, 0));
  });

  // Core accepted the block, so every rule must be true. null means that it doesn't
  // apply here (not active yet, or nothing to check), or that we can't decide it.
  const applies = ({ rule, label }) => {
    const { activationParam } = ruleById(k).get(rule) ?? {};
    if (activationParam && height < k.params[activationParam]) return false;
    if (label === 'timewarp') return !!k.params.timewarpFix;
    return label !== 'witness-commitment'; // null only for a block without one
  };
  const rules = (part, { results }) => {
    for (const r of results) {
      if (r.ok !== null) compared++;
      else if (applies(r)) undecided.push(r.label);
      if (r.ok === false) differences.push({ where: part, field: r.label, core: 'accepted', ours: r.error });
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
    same('block', 'subsidy', stats?.subsidy, blocks.subsidy(height));
  }
  if (filter) {
    const fc = new GcsFilter();
    same('block', 'filter', filter.filter, bytesToHex(fc.encode(fc.keyFor(core.hash), fc.basicItems(block, prevoutScripts))));
  }
  return { compared, differences, undecided, missing: [...missing] };
}

const ruleMaps = new WeakMap(); // kernel -> its rules by @id
function ruleById(k) {
  if (!ruleMaps.has(k)) {
    ruleMaps.set(k, new Map([...k.schemas.validate['@graph'].filter((n) => n['@type'] === 'RuleSet').flatMap((s) => s.rules ?? [])].map((r) => [r['@id'], r])));
  }
  return ruleMaps.get(k);
}

// A JSON-RPC client for the few read-only calls we need, many at a time.
export function rpcClient({ address, auth, timeout = 120000 }) {
  // a new connection each time: checking a full block can take longer than Core keeps an idle one open
  const post = (body) => new Promise((resolve, reject) => {
    const req = http.request(`http://${address}/`, { method: 'POST', auth, agent: false, headers: { 'content-type': 'application/json' } }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('error', (e) => reject(new NodeError(`${address}: ${e.message}`)));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        const start = text.slice(0, 100).replace(/\s+/g, ' ');
        if (res.statusCode === 401) { reject(new NodeError(`${address}: wrong cookie or password`)); return; }
        if (res.statusCode !== 200) { reject(new NodeError(`${address}: HTTP ${res.statusCode} ${start}`)); return; }
        try {
          const replies = JSON.parse(text);
          if (!Array.isArray(replies)) throw new Error('not a list');
          resolve(replies);
        } catch { reject(new NodeError(`${address}: not a Bitcoin Core reply: ${start}`)); }
      });
    });
    req.setTimeout(timeout, () => req.destroy(new Error(`no answer for ${timeout / 1000} s`)));
    req.on('error', (e) => reject(new NodeError(`${address}: ${e.message}`)));
    req.end(body);
  });
  const batch = async (calls) => {
    const res = await post(JSON.stringify(calls.map(([method, ...params], id) => ({ jsonrpc: '2.0', id, method, params }))));
    const out = new Array(calls.length);
    for (const r of res) out[r.id] = r;
    return out.map((r, i) => {
      if (!r) throw new NodeError(`${calls[i][0]}: no reply`);
      if (r.error) throw new NodeError(`${calls[i][0]}: ${r.error.message}`);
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
    // 11 back for the median time, and the first block of the period the block before is in, for a new
    // difficulty and BIP 54; the rest of that period too where there are minimum-difficulty blocks
    const wanted = new Set();
    const first = Math.floor((height - 1) / interval) * interval;
    const from = k.params.allowMinDifficultyBlocks ? Math.min(height - 11, first) : height - 11;
    for (let h = Math.max(0, from); h < height; h++) wanted.add(h);
    if (height > 0) wanted.add(first);
    for (const h of known.keys()) if (!wanted.has(h)) known.delete(h);
    const need = [...wanted].filter((h) => !known.has(h));
    for (let i = 0; i < need.length; i += 500) {
      const part = need.slice(i, i + 500);
      const hashes = await rpc.batch(part.map((h) => ['getblockhash', h]));
      const raw = await rpc.batch(hashes.map((h) => ['getblockheader', h, false]));
      part.forEach((h, n) => known.set(h, k.codec.decode('BlockHeader', raw[n])));
    }
  };
  let hasFilters = true;
  const totals = { blocks: 0, transactions: 0, compared: 0, differences: 0, undecided: {}, missing: new Set(), filters: 0 };
  const failed = (e) => { // our engine threw
    if (e instanceof NodeError) throw e;
    return { compared: 0, differences: [{ where: 'block', field: 'our engine', core: 'accepted', ours: `threw: ${e.message}` }], undecided: [], missing: [] };
  };
  for (const height of heights) {
    let hash, raw, core, stats, result = null;
    for (let attempt = 0; attempt < 3; attempt++) {
      try { await loadHeaders(height); } catch (e) { result = failed(e); }
      hash = await rpc.call('getblockhash', height);
      // there are no statistics for the genesis block, which has no undo data
      [raw, core, stats] = await rpc.batch([['getblock', hash, 0], ['getblock', hash, 3],
        ...(height > 0 ? [['getblockstats', hash, ['subsidy', 'totalfee']]] : [])]);
      // the node's chain may have changed since we read the headers: read them again
      if (result || height === 0 || k.codec.blockHash(known.get(height - 1)) === core.previousblockhash) break;
      known.clear();
    }
    const filter = hasFilters ? await rpc.call('getblockfilter', hash).catch((e) => {
      if (/not enabled/.test(e.message)) hasFilters = false; // no -blockfilterindex
      else if (!/index/.test(e.message)) throw e; // otherwise still being built
      return null;
    }) : null;
    if (!result) {
      try { result = compareBlock(k, { raw, core, stats, filter, headerAt: (h) => known.get(h) ?? null }); } catch (e) { result = failed(e); }
    }
    totals.blocks++;
    totals.transactions += core.nTx;
    totals.compared += result.compared;
    totals.differences += result.differences.length;
    if (filter) totals.filters++;
    for (const label of result.undecided) totals.undecided[label] = (totals.undecided[label] ?? 0) + 1;
    for (const field of result.missing) totals.missing.add(field);
    onBlock({ height, hash, nTx: core.nTx, ...result });
  }
  return totals;
}

const OPTIONS = ['network', 'rpc', 'cookie', 'from', 'to', 'last', 'sample', 'kernel'];

async function main(args) {
  const given = new Map();
  for (let i = 0; i < args.length; i += 2) {
    const name = args[i].replace(/^--/, '');
    if (!args[i].startsWith('--') || !OPTIONS.includes(name)) throw new Error(`unknown option ${args[i]} (there are: ${OPTIONS.map((o) => `--${o}`).join(' ')})`);
    if (args[i + 1] === undefined) throw new Error(`--${name} needs a value`);
    given.set(name, args[i + 1]);
  }
  if (['from', 'last', 'sample'].filter((o) => given.has(o)).length > 1) throw new Error('give only one of --from, --last and --sample');
  if (given.has('to') && given.has('sample')) throw new Error('--to does not go with --sample');
  const opt = (name, fallback = null) => given.get(name) ?? fallback;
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
    const to = number('to', tip);
    if (to > tip) throw new Error(`the node's tip is ${tip}`);
    const from = opt('from') != null ? number('from') : Math.max(0, to - number('last', 10) + 1);
    heights = Array.from({ length: Math.max(0, to - from + 1) }, (_, i) => from + i);
  }
  if (!heights.length) throw new Error('no blocks in that range');

  const short = (v) => { const s = String(v); return s.length > 80 ? `${s.slice(0, 77)}…` : s; };
  const t = await compareChain(k, rpc, heights, (b) => {
    console.log(`${b.height} ${b.hash} ${b.nTx} tx: ${b.differences.length ? `${b.differences.length} DIFFERENT` : `${b.compared} the same`}${b.undecided.length ? `, UNDECIDED: ${b.undecided.join(', ')}` : ''}`);
    for (const d of b.differences.slice(0, 20)) console.log(`  ${d.where}, ${d.field}: Core ${short(d.core)}, ours ${short(d.ours)}`);
  });
  console.log(`\n${t.blocks} blocks, ${t.transactions} transactions, ${t.compared} comparisons, ${t.differences} differences`);
  for (const [label, n] of Object.entries(t.undecided)) console.log(`  we couldn't decide: ${label}, in ${n} blocks`);
  if (t.missing.size) console.log(`  not reported by this Core version, so not compared: ${[...t.missing].join(', ')}`);
  if (t.filters < t.blocks) console.log(`  block filters compared in ${t.filters} of ${t.blocks} blocks (they need -blockfilterindex)`);
  return t.differences ? 1 : 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.stdout.on('error', () => process.exit(2)); // e.g. piped to head
  main(process.argv.slice(2)).then((code) => { process.exitCode = code; }, (e) => { console.error(e.message); process.exitCode = 2; });
}
