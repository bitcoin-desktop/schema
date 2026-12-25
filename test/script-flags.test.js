// Which script rules a block is checked under: by height, as Core's GetBlockScriptFlags, and that
// block validation really applies them.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createKernel } from '../codec/kernel.js';

const load = async (p) => JSON.parse(await readFile(new URL('../' + p, import.meta.url), 'utf8'));
const schemas = { core: await load('schema/core.jsonld'), proof: await load('schema/proof.jsonld'), script: await load('schema/script.jsonld'),
  chain: await load('schema/chain.jsonld'), validate: await load('schema/validate.jsonld') };
const main = createKernel({ ...schemas, network: 'btc:mainnet' }), reg = createKernel({ ...schemas, network: 'btc:regtest' });
const list = (k, height, hash) => [...k.blocks.scriptFlags(height, hash)].sort().join(' ');

test('mainnet flags switch on at their activation heights', () => {
  const base = 'P2SH TAPROOT WITNESS';
  assert.equal(list(main, 363724), base);
  assert.equal(list(main, 363725), 'DERSIG ' + base);
  assert.equal(list(main, 388380), 'DERSIG ' + base);
  assert.equal(list(main, 388381), 'CHECKLOCKTIMEVERIFY DERSIG ' + base);
  assert.equal(list(main, 419327), 'CHECKLOCKTIMEVERIFY DERSIG ' + base);
  assert.equal(list(main, 419328), 'CHECKLOCKTIMEVERIFY CHECKSEQUENCEVERIFY DERSIG ' + base);
  assert.equal(list(main, 481823), 'CHECKLOCKTIMEVERIFY CHECKSEQUENCEVERIFY DERSIG ' + base);
  assert.equal(list(main, 481824), 'CHECKLOCKTIMEVERIFY CHECKSEQUENCEVERIFY DERSIG NULLDUMMY ' + base);
});
test('the two mainnet exception blocks, and all rules when the height is not known', () => {
  assert.equal(list(main, 170060, '00000000000002dc756eebf4f49723ed8d30cc28a5f108eb94b1ba88ac4f9c22'), '');
  assert.equal(list(main, 692261, '0000000000000000000f14c35b2d841e986ab5441de8c585d5ffe55ea1e395ad'),
    'CHECKLOCKTIMEVERIFY CHECKSEQUENCEVERIFY DERSIG NULLDUMMY P2SH WITNESS');
  assert.equal(list(main, null), list(main, 900000));
});

// a block whose one spend is `scriptSig` against `scriptPubKey`; the scripts rule's verdict at `height`
const G = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
function scripts(k, height, scriptPubKey, scriptSig, sequence = 0xffffffff) {
  const txid = 'aa'.repeat(32), out = { value: 1000, scriptPubKey: '51' };
  const block = { header: { version: 4, prevBlockHash: '00'.repeat(32), merkleRoot: '00'.repeat(32), time: 0, bits: 0x207fffff, nonce: 0 }, transactions: [
    { version: 2, inputs: [{ prevout: { txid: '00'.repeat(32), vout: 0xffffffff }, scriptSig: '5151', sequence: 0xffffffff }], outputs: [out], lockTime: 0 },
    { version: 2, inputs: [{ prevout: { txid, vout: 0 }, scriptSig, sequence }], outputs: [out], lockTime: 0 }] };
  const utxo = new Map([[`${txid}:0`, { outpoint: { txid, vout: 0 }, height: 1, coinbase: false, output: { value: 1000, scriptPubKey } }]]);
  return k.blocks.validateBlockContext(block, { height, utxo, mtp: 0 }).results.find((r) => r.rule === 'btc:rule-blockctx-scripts').ok;
}

// Bitcoin Core refuses blocks with the first and third of these spends, and accepts the second and fourth.
test('NULLDUMMY: the item CHECKMULTISIG drops must be empty', () => {
  assert.equal(scripts(reg, 200, '0000ae', '51'), false);
  assert.equal(scripts(reg, 200, '0000ae', '00'), true);
  assert.equal(scripts(main, 481823, '0000ae', '51'), true); // not a rule yet
  assert.equal(scripts(main, 481824, '0000ae', '51'), false);
});
test('DERSIG: a signature that is not DER fails the script, even when it need not verify', () => {
  assert.equal(scripts(reg, 200, `21${G}ac91`, '020101'), false);
  assert.equal(scripts(reg, 200, `21${G}ac91`, '00'), true);
  assert.equal(scripts(main, 363724, `21${G}ac91`, '020101'), true);
  assert.equal(scripts(main, 363725, `21${G}ac91`, '020101'), false);
});
test('CHECKLOCKTIMEVERIFY and CHECKSEQUENCEVERIFY are no-ops before they activate', () => {
  for (const [op, height] of [['b1', 388381], ['b2', 419328]]) { // <500> op, by an input that does not meet it
    assert.equal(scripts(main, height - 1, `02f401${op}`, ''), true, op);
    assert.equal(scripts(main, height, `02f401${op}`, ''), false, op);
  }
});
test('policy rules are not consensus: a failing non-empty signature is judged by the script alone', () => {
  const sig = '3006020101020101' + '01'; // valid DER, does not verify: NULLFAIL is policy
  assert.equal(scripts(reg, 200, `21${G}ac91`, '09' + sig), true);
});

test('testnet3: its heights and its exception block', () => {
  const test3 = createKernel({ ...schemas, network: 'btc:testnet' });
  for (const [height, flag] of [[330776, 'DERSIG'], [581885, 'CHECKLOCKTIMEVERIFY'], [770112, 'CHECKSEQUENCEVERIFY'], [834624, 'NULLDUMMY']]) {
    assert.equal(test3.blocks.scriptFlags(height - 1).has(flag), false, flag);
    assert.equal(test3.blocks.scriptFlags(height).has(flag), true, flag);
  }
  assert.equal(list(test3, 514, '00000000dd30457c001f4095d208cc1296b0eed002427aa599874af7a432b105'), '');
});
test('block validation looks its own block up among the exceptions', () => {
  const p2sh = ['a914' + '00'.repeat(20) + '87', '51']; // the redeem script does not hash to the program
  const swap = (scriptFlagExceptions) => createKernel({ ...schemas, network: 'btc:regtest', chain: { ...schemas.chain, '@graph': schemas.chain['@graph'].map((n) => (n['@id'] === 'btc:regtest' ? { ...n, scriptFlagExceptions } : n)) } });
  const taproot = ['5120' + G.slice(2), '']; // no witness: only valid where taproot is off
  const hash = reg.codec.blockHash({ version: 4, prevBlockHash: '00'.repeat(32), merkleRoot: '00'.repeat(32), time: 0, bits: 0x207fffff, nonce: 0 });
  assert.equal(scripts(reg, 200, ...taproot), false);
  assert.equal(scripts(swap({ [hash]: ['P2SH', 'WITNESS'] }), 200, ...taproot), true);
  assert.equal(scripts(swap({ ['ff'.repeat(32)]: ['P2SH', 'WITNESS'] }), 200, ...taproot), false);
  assert.equal(scripts(reg, 200, ...p2sh), false);
});
