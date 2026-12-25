// A signature hash must follow the transaction it's given, also when the same object was hashed before
// with other contents (#96). Hashes shared between inputs are kept only in a `cache` the caller passes.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createKernel } from '../codec/kernel.js';
import { bytesToHex, hexToBytes, hash160, sha256 } from '../codec/hash.js';

const load = async (p) => JSON.parse(await readFile(new URL('../' + p, import.meta.url), 'utf8'));
const k = createKernel({ core: await load('schema/core.jsonld'), proof: await load('schema/proof.jsonld'), script: await load('schema/script.jsonld'),
  chain: await load('schema/chain.jsonld'), validate: await load('schema/validate.jsonld'), network: 'btc:mainnet' });
const it = k.interpreter;
const signed = (await load('test/vectors/bip341.json')).keyPathSpending[0]; // 9 inputs, 2 outputs
const fresh = () => ({ tx: k.codec.decode('Transaction', signed.auxiliary.fullySignedTx),
  prevouts: signed.given.utxosSpent.map((u) => ({ value: u.amountSats, scriptPubKey: u.scriptPubKey })) });
const unifiedSpend = (await load('test/vectors/knots/unified-spends.json')).spends[0];

const code = '76a914' + '11'.repeat(20) + '88ac';
const MESSAGES = {
  'BIP 143': (tx, prevouts, i, o) => it.sighashWitnessV0(tx, i, code, prevouts[i].value, 1, o),
  'BIP 341': (tx, prevouts, i, o) => it.sighashTaproot(tx, i, prevouts, 1, o),
  unified: (tx, prevouts, i, o) => it.sighashUnified(tx, i, prevouts, 0x21, 2, o),
};
const CHANGES = {
  'an output value': ({ tx }) => { tx.outputs[0].value -= 1000; },
  'an output script': ({ tx }) => { tx.outputs[0].scriptPubKey = '51'; },
  'another input\'s sequence': ({ tx }) => { tx.inputs[1].sequence ^= 1; },
  'another input\'s coin': ({ tx }) => { tx.inputs[1].prevout.vout += 1; },
  'the number of inputs': ({ tx, prevouts }) => { tx.inputs.pop(); prevouts.pop(); },
  'another input\'s amount': ({ prevouts }) => { prevouts[1].value += 1; },
  'another input\'s script': ({ prevouts }) => { prevouts[1].scriptPubKey = '51'; },
};

for (const [name, message] of Object.entries(MESSAGES)) {
  for (const [what, change] of Object.entries(CHANGES)) {
    test(`${name}: changing ${what} on the same object gives the hash of the changed transaction`, () => {
      const used = fresh(), before = bytesToHex(message(used.tx, used.prevouts, 0));
      change(used);
      const other = fresh();
      change(other);
      const want = bytesToHex(message(other.tx, other.prevouts, 0));
      assert.equal(bytesToHex(message(used.tx, used.prevouts, 0)), want);
      const committed = name !== 'BIP 143' || !/amount|input's script/.test(what); // BIP 143 leaves out the other prevouts
      assert.equal(want !== before, committed);
    });
  }

  test(`${name}: a shared cache gives the same hashes`, () => {
    const { tx, prevouts } = fresh(), cache = {};
    tx.inputs.forEach((_, i) => assert.equal(bytesToHex(message(tx, prevouts, i, { cache })), bytesToHex(message(tx, prevouts, i))));
    assert.ok(Object.keys(cache).length >= 3);
  });
}

test('a verified transaction stops verifying once it is changed', () => {
  const taproot = fresh(), i = taproot.prevouts.findIndex((p, n) => p.scriptPubKey.startsWith('5120') && [0, 1].includes(signed.inputSpending.find((s) => s.given.txinIndex === n)?.given.hashType));
  const unified = { tx: k.codec.decode('Transaction', unifiedSpend.hex), prevouts: unifiedSpend.prevouts };
  for (const [{ tx, prevouts }, n, opts] of [[taproot, i, {}], [unified, 0, { unifiedSighash: true }]]) {
    const ok = () => it.verifyInput(tx, n, prevouts[n], prevouts, null, opts).ok;
    assert.equal(ok(), true);
    tx.outputs[0].value -= 1;
    assert.equal(ok(), false);
    tx.outputs[0].value += 1;
    assert.equal(ok(), true);
  }
});

test('verifyInput fills the cache it is given, on every path to a signature hash', async () => {
  const pub = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', der = '3006020101020101';
  const V0 = ['wOutputs', 'wPrevouts', 'wSequence'], T = ['tAmounts', 'tOutputs', 'tPrevouts', 'tScriptpubkeys', 'tSequences'];
  const h160 = (hex) => bytesToHex(hash160(hexToBytes(hex))), script = '21' + pub + 'ac', multi = '5121' + pub + '51ae';
  const p2wsh = (s) => '0020' + bytesToHex(sha256(hexToBytes(s)));
  const run = (name, want, spk, { scriptSig = '', witness = [], unifiedSighash = false } = {}) => {
    const tx = { version: 2, inputs: [{ prevout: { txid: '11'.repeat(32), vout: 0 }, scriptSig, sequence: 1 }], outputs: [{ value: 1, scriptPubKey: '51' }], witness: [witness], lockTime: 0 };
    const prevout = { value: 5, scriptPubKey: spk }, cache = {};
    it.verifyInput(tx, 0, prevout, [prevout], null, { unifiedSighash, cache }); // the signatures are made up: only the hash matters
    assert.deepEqual(Object.keys(cache).sort(), want, name);
  };
  for (const [type, want, unifiedSighash] of [['01', V0, false], ['21', T, true]]) {
    const o = (x) => ({ ...x, unifiedSighash }), name = unifiedSighash ? 'unified ' : '';
    run(name + 'P2WPKH', want, '0014' + h160(pub), o({ witness: [der + type, pub] }));
    run(name + 'P2SH-P2WPKH', want, 'a914' + h160('0014' + h160(pub)) + '87', o({ scriptSig: '160014' + h160(pub), witness: [der + type, pub] }));
    run(name + 'P2WSH', want, p2wsh(script), o({ witness: [der + type, script] }));
    run(name + 'P2WSH multisig', want, p2wsh(multi), o({ witness: ['', der + type, multi] }));
    run(name + 'taproot key path', T, '5120' + pub.slice(2), o({ witness: ['22'.repeat(64) + type] }));
  }
  run('unified P2PKH', T, '76a914' + h160(pub) + '88ac', { scriptSig: '09' + der + '21' + '21' + pub, unifiedSighash: true });
  const { txHex, inputIndex, prevouts } = (await load('test/vectors/taproot-spends.json')).spends.scriptpath, cache = {}; // a real tapscript spend
  assert.equal(it.verifyInput(k.codec.decode('Transaction', txHex), inputIndex, prevouts[inputIndex], prevouts, null, { cache }).ok, true);
  assert.ok(cache.tPrevouts && cache.tAmounts, 'tapscript');
});

test('block validation shares one cache between the inputs of a transaction, and none between transactions', () => {
  const a = fresh(), b = fresh(), seen = [];
  const blockIt = k.blocks.interpreter, { verifyInput } = blockIt; // the block engine has its own interpreter
  blockIt.verifyInput = (tx, i, prevout, all, flags, { cache }) => { seen.push([tx, cache]); return { ok: true }; };
  try {
    const resolvedInputs = [a, b].flatMap(({ tx, prevouts }) => prevouts.map((prevout, inIndex) => ({ tx, inIndex, prevout })));
    k.blocks.contextChecks['btc:rule-blockctx-scripts']({ block: { header: k.codec.decode('BlockHeader', '00'.repeat(80)) }, height: 900000, spending: { resolvedInputs, valueUnresolved: 0 } });
  } finally { blockIt.verifyInput = verifyInput; }
  assert.equal(seen.length, 18);
  assert.ok(seen.every(([, c]) => c && typeof c === 'object'));
  for (const x of seen) for (const y of seen) assert.equal(x[1] === y[1], x[0] === y[0]);
});
