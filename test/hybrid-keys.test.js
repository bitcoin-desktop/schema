// 65-byte public keys: the 06/07 marker must match y's parity, as in libsecp256k1. Judged by Bitcoin Core.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createKernel } from '../codec/kernel.js';
import { hexToBytes } from '../codec/hash.js';
import { parsePubkey } from '../codec/secp256k1.js';

const load = async (p) => JSON.parse(await readFile(new URL('../' + p, import.meta.url), 'utf8'));
const k = createKernel({ core: await load('schema/core.jsonld'), proof: await load('schema/proof.jsonld'), script: await load('schema/script.jsonld'),
  chain: await load('schema/chain.jsonld'), validate: await load('schema/validate.jsonld'), network: 'btc:regtest' });

for (const v of (await load('test/vectors/hybrid-keys.json')).vectors) {
  test(`${v.name}: Bitcoin Core ${v.accepted ? 'accepts' : 'refuses'} it`, () => {
    const tx = k.codec.decode('Transaction', v.tx), prevout = { value: v.value, scriptPubKey: v.scriptPubKey };
    const r = k.blocks.interpreter.verifyInput(tx, 0, prevout, [prevout], k.blocks.scriptFlags(200));
    assert.equal(r.ok, v.accepted, r.error ?? r.reason);
  });
}

test('x and y must be below the field prime', () => {
  const P = 2n ** 256n - 2n ** 32n - 977n, h = (n) => n.toString(16).padStart(64, '0');
  const pow = (b, e) => { let r = 1n; for (; e > 0n; e >>= 1n, b = b * b % P) if (e & 1n) r = r * b % P; return r; };
  const key = (x, y) => parsePubkey(hexToBytes('04' + h(x) + h(y)));
  const y1 = pow(8n, (P + 1n) / 4n); // x = 1
  assert.deepEqual(key(1n, y1), [1n, y1]);
  assert.equal(key(P + 1n, y1), null);
  let y = 1n, x; // the first small y on the curve: x is a cube root of y^2 - 7
  do { y++; x = pow((y * y - 7n + P) % P, (P + 2n) / 9n); } while ((x * x * x + 7n - y * y) % P !== 0n);
  assert.deepEqual(key(x, y), [x, y]);
  assert.equal(key(x, P + y), null);
});
