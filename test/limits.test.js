// The coinbase height's exact encoding (BIP34) and the stack limits (520 bytes per item, 1,000 items),
// each case judged by Bitcoin Core.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createKernel } from '../codec/kernel.js';

const load = async (p) => JSON.parse(await readFile(new URL('../' + p, import.meta.url), 'utf8'));
const k = createKernel({ core: await load('schema/core.jsonld'), proof: await load('schema/proof.jsonld'), script: await load('schema/script.jsonld'),
  chain: await load('schema/chain.jsonld'), validate: await load('schema/validate.jsonld'), network: 'btc:regtest' });
const { heights, spends } = await load('test/vectors/limits.json');

const header = { version: 4, prevBlockHash: '00'.repeat(32), merkleRoot: '00'.repeat(32), time: 0, bits: 0x207fffff, nonce: 0 };
for (const v of heights) {
  test(`coinbase height ${v.height}, ${v.name}: Bitcoin Core ${v.accepted ? 'accepts' : 'refuses'} it`, () => {
    const coinbase = { version: 2, inputs: [{ prevout: { txid: '00'.repeat(32), vout: 0xffffffff }, scriptSig: v.scriptSig, sequence: 0xffffffff }], outputs: [{ value: 0, scriptPubKey: '51' }], lockTime: 0 };
    const { results } = k.blocks.validateBlockContext({ header, transactions: [coinbase] }, { height: v.height, utxo: new Map(), mtp: 0 });
    const r = results.find((x) => x.rule === 'btc:rule-blockctx-bip34-height');
    assert.equal(r.ok, v.accepted);
    assert.equal(r.error, v.reason);
  });
}

for (const v of spends) {
  test(`${v.name}: Bitcoin Core ${v.accepted ? 'accepts' : 'refuses'} it`, () => {
    const tx = k.codec.decode('Transaction', v.tx), prevout = { value: v.value, scriptPubKey: v.scriptPubKey };
    const r = k.blocks.interpreter.verifyInput(tx, 0, prevout, [prevout]);
    assert.equal(r.ok, v.accepted, r.error ?? r.reason);
    if (!v.accepted) assert.equal(r.error, v.reason.includes('Push value') ? 'PUSH_SIZE' : 'stack size');
  });
}
