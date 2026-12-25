// The transaction version is unsigned (Core's uint32_t): 0x80000000 and up are versions above 2, so
// relative locks (BIP68) and OP_CHECKSEQUENCEVERIFY (BIP112) apply to them.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createKernel } from '../codec/kernel.js';

const load = async (p) => JSON.parse(await readFile(new URL('../' + p, import.meta.url), 'utf8'));
const k = createKernel({ core: await load('schema/core.jsonld'), proof: await load('schema/proof.jsonld'), script: await load('schema/script.jsonld'),
  chain: await load('schema/chain.jsonld'), validate: await load('schema/validate.jsonld'), network: 'btc:regtest' });

const header = { version: 4, prevBlockHash: '00'.repeat(32), merkleRoot: '00'.repeat(32), time: 0, bits: 0x207fffff, nonce: 0 };
const coinbase = { version: 2, inputs: [{ prevout: { txid: '00'.repeat(32), vout: 0xffffffff }, scriptSig: '5151', sequence: 0xffffffff }], outputs: [{ value: 0, scriptPubKey: '51' }], lockTime: 0 };

for (const v of (await load('test/vectors/tx-version-locks.json')).vectors) {
  test(`version 0x${v.version.toString(16)}, ${v.name}: Bitcoin Core ${v.accepted ? 'accepts' : 'refuses'} it`, () => {
    const tx = k.codec.decode('Transaction', v.tx), at = tx.inputs[0].prevout;
    assert.equal(k.codec.encodeHex('Transaction', tx, { legacy: true }), v.tx); // the version survives the round trip
    const utxo = new Map([[`${at.txid}:${at.vout}`, { outpoint: at, height: v.coinHeight, coinbase: true, output: { value: 5000000000, scriptPubKey: v.scriptPubKey } }]]);
    const { results } = k.blocks.validateBlockContext({ header, transactions: [coinbase, tx] }, { height: v.height, utxo, mtp: 0 });
    const ok = (rule) => results.find((r) => r.rule === `btc:rule-blockctx-${rule}`).ok;
    assert.equal(ok('sequence-locks'), v.reason !== 'bad-txns-nonfinal');
    assert.equal(ok('scripts'), v.reason == null || v.reason === 'bad-txns-nonfinal');
  });
}
