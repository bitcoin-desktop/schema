// The testnet5 overlay, against headers from a Bitcoin Core node. Most BIP 54 rules are not in it: see its comment.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createKernel } from '../../codec/kernel.js';
import { P2pEngine } from '../../codec/p2p.js';

const load = async (p) => JSON.parse(await readFile(new URL(p, new URL('../..', import.meta.url)), 'utf8'));
const overlay = await load('schema/overlays/testnet5.jsonld');
const [core, proof, script, chain, validate, p2p] = await Promise.all(['core', 'proof', 'script', 'chain', 'validate', 'p2p'].map((n) => load(`schema/${n}.jsonld`)));
const { first, retargets } = await load('test/vectors/testnet5/headers.json');
const kernel = createKernel({ core, proof, script, chain, validate, network: 'btc:testnet5', overlays: [{ graph: overlay }] });
const { codec, params, headers: engine } = kernel, dec = (hex) => codec.decode('BlockHeader', hex);

test('testnet5: one network is added, and the base has none of it', () => {
  assert.deepEqual(overlay['@graph'].map((n) => n['@id']), ['btc:testnet5']);
  assert.ok(!chain['@graph'].some((n) => n['@id'] === 'btc:testnet5'));
  assert.throws(() => createKernel({ core, proof, script, chain, validate, network: 'btc:testnet5' }));
  const signet = chain['@graph'].find((n) => n['@id'] === 'btc:signet');
  for (const field of Object.keys(signet)) assert.ok(field in params || ['signetChallenge'].includes(field), `testnet5 has no ${field}`);
});

test('testnet5: magic, port and first block', () => {
  assert.deepEqual([params.magic, params.port, params.bech32Hrp], ['46495645', 18353, 'tb']);
  assert.equal(codec.blockHash(dec(first[0])), params.genesisHash);
  assert.equal(dec(first[0]).bits, engine.compactFromTarget(BigInt(`0x${params.powLimit}`)));
  assert.equal(P2pEngine.fromSchemas(codec, p2p, kernel.schemas.chain, 'btc:testnet5').params.magic, params.magic);
});

test('testnet5: headers 11 to 15 follow the header rules', () => {
  const headers = first.map(dec);
  const check = (list) => engine.validateChain(list.slice(11), { startHeight: 11, prevContext: list.slice(0, 11), now: headers.at(-1).time + 600 }).map((r) => r.ok);
  assert.deepEqual(check(headers), [true, true, true, true, true]);
  assert.equal(check(headers.with(13, { ...headers[13], bits: 0x1d00ffff }))[2], false);
});

test('testnet5: the first five retargets', () => {
  assert.equal(retargets.length, 5);
  for (const { height, epochFirst, epochLast, next } of retargets) assert.equal(engine.expectedBits(dec(epochLast), height - 1, dec(epochFirst)), dec(next).bits, `block ${height}`);
  const [before, last] = retargets.slice(-2); // the earlier ones all reach the limit of four times
  assert.notEqual(engine.expectedBits(dec(last.epochLast), last.height - 1, dec(before.epochFirst)), dec(last.next).bits);
  assert.ok(new Set(retargets.map((r) => dec(r.next).bits)).size > 1, 'the difficulty never moved: this proves nothing');
});
