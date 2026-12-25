// Light-client proofs: which partial merkle trees are allowed, above all how many transactions one may
// claim. Judged by Bitcoin Core's own CPartialMerkleTree.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { Codec } from '../codec/codec.js';
import { SpvEngine } from '../codec/spv.js';

const load = async (p) => JSON.parse(await readFile(new URL('../' + p, import.meta.url), 'utf8'));
const codec = new Codec(await load('schema/core.jsonld'), await load('schema/proof.jsonld'));
codec.setChainParams((await load('schema/chain.jsonld'))['@graph'].find((n) => n['@id'] === 'btc:mainnet'));
const spv = SpvEngine.fromSchemas(codec, await load('schema/validate.jsonld'));

for (const v of (await load('test/vectors/partial-merkle-trees.json')).vectors) {
  test(`${v.name}: Bitcoin Core ${v.core ? 'accepts' : 'refuses'} it`, () => {
    const { wellFormed, root, matches } = spv.extract(v);
    assert.equal(wellFormed, v.core !== null);
    if (v.core) assert.deepEqual({ root, matches }, v.core);
  });
}

test('a count that is missing or not a whole number is refused', () => {
  for (const txCount of [undefined, null, NaN, Infinity, -1, 0.5, 1.5, '0', '1', 1n, []]) {
    assert.equal(spv.extract({ txCount, hashes: ['11'.repeat(32)], flags: '01' }).wellFormed, false, String(txCount));
  }
});

test('a real header doesn\'t make its merkle root pass as a transaction', async () => {
  const { header } = codec.decode('MerkleBlock', (await load('test/vectors/merkleblock-block100000.json')).hex);
  const txid = header.merkleRoot;
  for (const txCount of [4, 2 ** 31, 2 ** 32 - 1]) {
    const mb = codec.decode('MerkleBlock', codec.encodeHex('MerkleBlock', { header, txCount, hashes: [txid], flags: '01' }));
    const res = spv.verify(mb, { txid });
    assert.equal(res.ok, false, String(txCount));
    assert.equal(res.results.find((r) => r.rule === 'btc:rule-spv-tree').ok, false, String(txCount));
  }
});
