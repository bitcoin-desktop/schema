// Which coinbase witness and commitment combinations a block may have, before and after segwit
// (Core's CheckWitnessMalleation). Each block is judged by Bitcoin Core.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createKernel } from '../codec/kernel.js';

const load = async (p) => JSON.parse(await readFile(new URL('../' + p, import.meta.url), 'utf8'));
const { vectors } = await load('test/vectors/witness-reserved.json');
const chain = await load('schema/chain.jsonld');
chain['@graph'].find((n) => n['@id'] === 'btc:regtest').segwitHeight = vectors[0].segwitHeight; // Core's -testactivationheight
const k = createKernel({ core: await load('schema/core.jsonld'), proof: await load('schema/proof.jsonld'), script: await load('schema/script.jsonld'),
  chain, validate: await load('schema/validate.jsonld'), network: 'btc:regtest' });

for (const v of vectors) {
  test(`block ${v.height} (segwit from ${v.segwitHeight}), ${v.name}: Bitcoin Core ${v.core ? 'refuses' : 'accepts'} it`, () => {
    const block = k.codec.decode('Block', v.block);
    assert.equal(k.codec.encodeHex('Block', block), v.block);
    const { results } = k.blocks.validateBlockContext(block, { height: v.height, utxo: new Map(), mtp: 0 });
    const { ok } = results.find((r) => r.rule === 'btc:rule-blockctx-witness-commitment');
    assert.equal(ok === false, v.core !== null);
  });
}
