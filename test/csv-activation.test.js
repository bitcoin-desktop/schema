// Relative locks (BIP68) count only from the CSV height, judged by Bitcoin Core on both sides of it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createKernel } from '../codec/kernel.js';

const load = async (p) => JSON.parse(await readFile(new URL('../' + p, import.meta.url), 'utf8'));
const { vectors } = await load('test/vectors/csv-activation.json');
const chain = await load('schema/chain.jsonld');
chain['@graph'].find((n) => n['@id'] === 'btc:regtest').csvHeight = vectors[0].csvHeight; // Core's -testactivationheight
const k = createKernel({ core: await load('schema/core.jsonld'), proof: await load('schema/proof.jsonld'), script: await load('schema/script.jsonld'),
  chain, validate: await load('schema/validate.jsonld'), network: 'btc:regtest' });

const header = { version: 4, prevBlockHash: '00'.repeat(32), merkleRoot: '00'.repeat(32), time: 0, bits: 0x207fffff, nonce: 0 };
const coinbase = { version: 2, inputs: [{ prevout: { txid: '00'.repeat(32), vout: 0xffffffff }, scriptSig: '5151', sequence: 0xffffffff }], outputs: [{ value: 0, scriptPubKey: '51' }], lockTime: 0 };

for (const v of vectors) {
  test(`block ${v.height} (CSV from ${v.csvHeight}), a lock of ${v.lock} on a coin from block ${v.coinHeight}: Bitcoin Core ${v.accepted ? 'accepts' : 'refuses'} it`, () => {
    const tx = k.codec.decode('Transaction', v.tx), at = tx.inputs[0].prevout;
    const utxo = new Map([[`${at.txid}:${at.vout}`, { outpoint: at, height: v.coinHeight, coinbase: true, output: { value: 5000000000, scriptPubKey: '51' } }]]);
    const { results } = k.blocks.validateBlockContext({ header, transactions: [coinbase, tx] }, { height: v.height, utxo, mtp: 0 });
    const r = results.find((x) => x.rule === 'btc:rule-blockctx-sequence-locks');
    assert.equal(r.ok, v.height < v.csvHeight ? null : v.accepted); // null: not in force yet
    assert.equal(r.error, v.reason);
  });
}
