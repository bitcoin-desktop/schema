// The block sigop cost limit, with P2SH and witness sigops: blocks at the limit and one step over it,
// judged by Bitcoin Core, and what each kind of spend adds.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createKernel } from '../codec/kernel.js';

const load = async (p) => JSON.parse(await readFile(new URL('../' + p, import.meta.url), 'utf8'));
const k = createKernel({ core: await load('schema/core.jsonld'), proof: await load('schema/proof.jsonld'), script: await load('schema/script.jsonld'),
  chain: await load('schema/chain.jsonld'), validate: await load('schema/validate.jsonld'), network: 'btc:regtest' });

const header = { version: 4, prevBlockHash: '00'.repeat(32), merkleRoot: '00'.repeat(32), time: 0, bits: 0x207fffff, nonce: 0 };
const coinbase = { version: 2, inputs: [{ prevout: { txid: '00'.repeat(32), vout: 0xffffffff }, scriptSig: '5151', sequence: 0xffffffff }], outputs: [{ value: 0, scriptPubKey: '51' }], lockTime: 0 };
function judge(v, drop = 0, cb = coinbase) {
  const txs = v.txs.map((h) => k.codec.decode('Transaction', h)), inputs = txs.flatMap((t) => t.inputs);
  const utxo = new Map(inputs.map((i, n) => [`${i.prevout.txid}:${i.prevout.vout}`, { outpoint: i.prevout, height: 1, coinbase: false, output: { value: 5000000000, scriptPubKey: v.spent[n] } }]).slice(drop));
  const { results } = k.blocks.validateBlockContext({ header, transactions: [cb, ...txs] }, { height: 200, utxo, mtp: 0 });
  return Object.fromEntries(results.map((r) => [r.rule, r]));
}

const { vectors } = await load('test/vectors/block-sigops.json');
for (const v of vectors) {
  test(`${v.name}, cost ${v.cost}: Bitcoin Core ${v.accepted ? 'accepts' : 'refuses'} it`, () => {
    const r = judge(v);
    assert.equal(r['btc:rule-blockctx-sigops'].ok, v.accepted);
    assert.equal(r['btc:rule-blockctx-sigops'].error, v.accepted ? null : 'bad-blk-sigops');
    assert.equal(r['btc:rule-blockctx-scripts'].ok, true); // nothing else is wrong with it
  });
}

test('with an input unresolved: skipped under the limit, refused when the rest is already over', () => {
  assert.equal(judge(vectors[1], 1)['btc:rule-blockctx-sigops'].ok, null);
  const over = structuredClone(vectors[1]);
  const t = k.codec.decode('Transaction', over.txs[0]); // one more input like the first
  t.inputs.push({ ...t.inputs[0], prevout: { txid: 'cc'.repeat(32), vout: 0 } }); t.witness.push(t.witness[0]);
  over.txs = [k.codec.encodeHex('Transaction', t)]; over.spent.push(over.spent[0]);
  assert.equal(judge(over, 1)['btc:rule-blockctx-sigops'].ok, false);
});

test('legacy sigops share the limit with the rest', () => {
  const one = { ...coinbase, outputs: [{ value: 0, scriptPubKey: 'ac' }] }; // a CHECKSIG in an output: cost 4
  for (const v of vectors.filter((x) => x.cost === 80000)) assert.equal(judge(v, 0, one)['btc:rule-blockctx-sigops'].ok, false, v.name);
});

test('what a spend adds', () => {
  const cost = (...a) => k.blocks.spentSigOpCost(...a), h20 = 'ab'.repeat(20), h32 = 'ab'.repeat(32), p2sh = `a914${h20}87`;
  assert.equal(cost(`0014${h20}`, '', ['', '']), 1);                    // P2WPKH
  assert.equal(cost(p2sh, `160014${h20}`, ['', '']), 1);                // P2SH-P2WPKH
  assert.equal(cost(`0020${h32}`, '', ['', '52ae']), 2);                // P2WSH, OP_2 CHECKMULTISIG
  assert.equal(cost(`0020${h32}`, '', []), 0);
  assert.equal(cost(`5120${h32}`, '', ['ac'.repeat(9)]), 0);           // taproot
  assert.equal(cost(p2sh, '02' + '52ae'), 8);                           // P2SH, OP_2 CHECKMULTISIG
  assert.equal(cost(p2sh, '01' + 'ae'), 80);                            // no count before it: 20
  assert.equal(cost(p2sh, '01ac' + '51'), 0);                           // the last push is OP_1: no script
  assert.equal(cost(p2sh, '01ac' + '61'), 0);                           // not push-only
  assert.equal(cost(p2sh, '01ac' + '05ac'), 0);                         // truncated
  assert.equal(cost('76a914' + h20 + '88ac', '', []), 0);               // the legacy count has it
  assert.equal(cost(p2sh, '01ac', [], new Set()), 0);                   // the P2SH exception block
});
