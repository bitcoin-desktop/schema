// The target in `bits` must be in range before the hash is compared with it (Core's CheckProofOfWork).
// Without that, a header claiming an easy target needs no real work. Judged by Bitcoin Core.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { Codec } from '../codec/codec.js';
import { HeaderEngine } from '../codec/headers.js';
import { SpvEngine } from '../codec/spv.js';

const load = async (p) => JSON.parse(await readFile(new URL('../' + p, import.meta.url), 'utf8'));
const core = await load('schema/core.jsonld'), proof = await load('schema/proof.jsonld');
const chain = await load('schema/chain.jsonld'), validate = await load('schema/validate.jsonld');
const params = (id) => chain['@graph'].find((n) => n['@id'] === id);
const bound = (id) => { const c = new Codec(core, proof); c.setChainParams(params(id)); return c; };

for (const v of (await load('test/vectors/pow-targets.json')).vectors) {
  test(`${v.network}, bits ${v.bits}: Bitcoin Core says ${v.core}`, () => {
    const codec = bound(v.network), header = codec.decode('BlockHeader', v.header);
    assert.equal(header.bits.toString(16).padStart(8, '0'), v.bits);
    assert.equal(codec.checkProofOfWork(header), v.core !== 'high-hash');
    const headers = HeaderEngine.fromSchemas(codec, chain, validate, v.network);
    assert.equal(headers.checks['btc:rule-header-pow']({ header }), v.core !== 'high-hash');
  });
}

test('each network\'s own limit is allowed, and one step easier is not', () => {
  const ids = chain['@graph'].filter((n) => n.powLimit).map((n) => n['@id']);
  assert.equal(ids.length, 5);
  for (const id of ids) {
    const codec = bound(id), limit = BigInt('0x' + params(id).powLimit);
    const bits = HeaderEngine.fromSchemas(codec, chain, validate, id).compactFromTarget(limit);
    assert.equal(codec.targetFor(bits), codec.expandCompact(bits), id);
    const easier = (bits & 0x7fffff) === 0x7fffff ? bits + 0x01000000 - 0x7fffff + 0x8000 : bits + 1; // the next exponent, sign bit clear
    assert.ok(codec.expandCompact(easier) > limit, id);
    assert.equal(codec.targetFor(easier), null, id);
  }
});

test('a made-up light-client proof is refused', () => {
  const codec = bound('btc:mainnet'), spv = SpvEngine.fromSchemas(codec, validate), txid = 'ba'.repeat(32);
  const header = { version: 1, prevBlockHash: '0'.repeat(64), merkleRoot: txid, time: 1700000000, bits: 0x207fffff, nonce: 0 };
  while (BigInt('0x' + codec.blockHash(header)) > codec.expandCompact(header.bits)) header.nonce++; // about 2 tries
  const res = spv.verify({ header, txCount: 1, hashes: [txid], flags: '01' }, { txid });
  assert.equal(res.ok, false);
  assert.deepEqual(res.results.filter((r) => r.ok === false).map((r) => r.rule), ['btc:rule-spv-pow']);
});

test('light-client proofs need a codec that knows its network', async () => {
  const codec = new Codec(core, proof), spv = SpvEngine.fromSchemas(codec, validate);
  const v = await load('test/vectors/merkleblock-block100000.json'), mb = codec.decode('MerkleBlock', v.hex);
  assert.throws(() => spv.verify(mb, { txid: v.txid }), /setChainParams/);
  codec.setChainParams(params('btc:mainnet'));
  assert.equal(spv.verify(mb, { txid: v.txid }).ok, true);
});
