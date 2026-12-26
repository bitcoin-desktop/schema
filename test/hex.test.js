// Hex both ways: the runtime's own conversion and the tables give the same.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { bytesToHex, hexToBytes } from '../codec/hash.js';

const every = Uint8Array.from({ length: 256 }, (_, i) => i);
const own = { from: Uint8Array.fromHex, to: Uint8Array.prototype.toHex };
const without = (fn) => { // as in a runtime that has no conversion of its own
  delete Uint8Array.fromHex; delete Uint8Array.prototype.toHex;
  try { fn(); } finally {
    if (own.from) Object.defineProperty(Uint8Array, 'fromHex', { value: own.from, configurable: true, writable: true });
    if (own.to) Object.defineProperty(Uint8Array.prototype, 'toHex', { value: own.to, configurable: true, writable: true });
  }
};
const check = () => {
  for (const b of [every, new Uint8Array(0), ...Array.from({ length: 50 }, (_, n) => new Uint8Array(randomBytes(n * 7)))]) {
    const hex = Buffer.from(b).toString('hex');
    assert.equal(bytesToHex(b), hex);
    assert.deepEqual(hexToBytes(hex), b); assert.deepEqual(hexToBytes(hex.toUpperCase()), b);
  }
  assert.equal(bytesToHex([1, 255]), '01ff'); // a plain array will do
  assert.throws(() => hexToBytes('abc'), /odd-length/);
  for (const bad of ['zz', '0g', 'g0', ' 1', '0x', '-1', '1\u0131', '\uff11\uff11']) assert.throws(() => hexToBytes(bad), SyntaxError, bad);
};
test('hex, as this runtime does it', check);
test('hex, from the tables', () => without(check));
