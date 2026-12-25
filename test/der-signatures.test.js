// Before BIP66, Core read signatures with a lax DER parser; from its height they must be strict DER.
// Each encoding is judged by Bitcoin Core on both sides of the height.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createKernel } from '../codec/kernel.js';
import { hexToBytes } from '../codec/hash.js';
import { parseDerSignature } from '../codec/secp256k1.js';

const load = async (p) => JSON.parse(await readFile(new URL('../' + p, import.meta.url), 'utf8'));
const { vectors } = await load(process.env.VEC ?? 'test/vectors/der-signatures.json');
const chain = await load('schema/chain.jsonld');
chain['@graph'].find((n) => n['@id'] === 'btc:regtest').bip66Height = vectors[0].bip66Height; // Core's -testactivationheight
const k = createKernel({ core: await load('schema/core.jsonld'), proof: await load('schema/proof.jsonld'), script: await load('schema/script.jsonld'),
  chain, validate: await load('schema/validate.jsonld'), network: 'btc:regtest' });

const header = { version: 4, prevBlockHash: '00'.repeat(32), merkleRoot: '00'.repeat(32), time: 0, bits: 0x207fffff, nonce: 0 };
const coinbase = { version: 2, inputs: [{ prevout: { txid: '00'.repeat(32), vout: 0xffffffff }, scriptSig: '5151', sequence: 0xffffffff }], outputs: [{ value: 0, scriptPubKey: '51' }], lockTime: 0 };

for (const v of vectors) {
  test(`block ${v.height} (BIP66 from ${v.bip66Height}), ${v.name}: Bitcoin Core ${v.accepted ? 'accepts' : 'refuses'} it`, () => {
    const tx = k.codec.decode('Transaction', v.tx), at = tx.inputs[0].prevout;
    const utxo = new Map([[`${at.txid}:${at.vout}`, { outpoint: at, height: 1, coinbase: true, output: { value: v.value, scriptPubKey: v.scriptPubKey } }]]);
    const { results } = k.blocks.validateBlockContext({ header, transactions: [coinbase, tx] }, { height: v.height, utxo, mtp: 0 });
    assert.equal(results.find((r) => r.rule === 'btc:rule-blockctx-scripts').ok, v.accepted);
  });
}

test('an r or s out of range is read as 0, so a verify backend never sees more than 32 bytes', () => {
  const int = (hex) => '02' + (hex.length / 2).toString(16).padStart(2, '0') + hex;
  const read = (r, s) => parseDerSignature(hexToBytes('30' + ((int(r) + int(s)).length / 2).toString(16).padStart(2, '0') + int(r) + int(s)));
  const n = 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141', x = '11'.repeat(32), zero = { r: 0n, s: 0n };
  assert.deepEqual(read('01' + x, x), zero); // strict DER, so it gets past BIP66: cut to 32 bytes it would be another r
  assert.deepEqual(read(x, '01' + x), zero);
  assert.deepEqual(read('00' + n, x), zero);
  assert.deepEqual(read('00' + n.slice(0, -1) + '0', x), { r: BigInt('0x' + n) - 1n, s: BigInt('0x' + x) });
});
