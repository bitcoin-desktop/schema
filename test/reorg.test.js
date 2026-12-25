// Reorg walk-back (issue #38): a node whose tip was orphaned finds the
// fork point, demands more work, and reorganizes — or refuses loudly and
// stays untouched. Branches are MINED here, for real, on regtest (trivial
// PoW, ~2 tries per header), so every header on every branch passes the
// full ruleset — the same approach as the mining milestone's tests.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { Codec } from '../codec/codec.js';
import { HeaderEngine } from '../codec/headers.js';
import { LightNode, MemoryStorage } from '../codec/node.js';

const dep = (p) => readFile(new URL('../' + p, import.meta.url), 'utf8').then(JSON.parse);
const codec = new Codec(await dep('schema/core.jsonld'), await dep('schema/proof.jsonld'));
const chainSchema = await dep('schema/chain.jsonld');
const validateSchema = await dep('schema/validate.jsonld');
const engine = HeaderEngine.fromSchemas(codec, chainSchema, validateSchema, 'btc:regtest');
const regtest = chainSchema['@graph'].find((n) => n['@id'] === 'btc:regtest');

// regtest genesis, derived from our own params exactly as test/mine.test.js does
const mainGenesis = codec.decode('Block', (await dep('test/vectors/genesis-block.json')).hex);
const genesisHeader = { ...mainGenesis.header, time: 1296688602, bits: 0x207fffff, nonce: 2 };
const GENESIS_HEX = codec.encodeHex('BlockHeader', genesisHeader);
assert.equal(codec.blockHash(genesisHeader), regtest.genesisHash);

const TARGET = BigInt('0x' + regtest.powLimit);

function mineOn(prevHex, { merkle = 'aa'.repeat(32), dt = 600 } = {}) {
  const prev = codec.decode('BlockHeader', prevHex);
  const header = {
    version: 4, // BIP 34/66/65 are buried from the start on regtest
    prevBlockHash: codec.blockHash(prev),
    merkleRoot: merkle,
    time: prev.time + dt,
    bits: 0x207fffff,
    nonce: 0,
  };
  for (let nonce = 0; nonce <= 0xffffffff; nonce++) {
    header.nonce = nonce;
    if (BigInt('0x' + codec.blockHash(header)) <= TARGET) {
      return codec.encodeHex('BlockHeader', header);
    }
  }
  throw new Error('unminable');
}

// a freshly mined chain of `length` headers on top of `base`
function mineChain(base, length, opts = {}) {
  const out = [];
  let prev = base;
  for (let i = 0; i < length; i++) { prev = mineOn(prev, opts); out.push(prev); }
  return out;
}

class VectorSource {
  constructor(headers, claimTip = headers.length - 1) {
    this.headers = headers; this.claimTip = claimTip; this.base = 'vector://';
  }
  async tipHeight() { return this.claimTip; }
  async headersRange(start, count) { return this.headers.slice(start, start + count); }
}

const freshNode = (sources, opts = {}) => new LightNode({
  codec, headerEngine: engine, storage: new MemoryStorage(),
  sources, batchSize: 10,
  checkpoint: { height: 0, rawHeader: GENESIS_HEX, hash: regtest.genesisHash }, ...opts,
});

// canonical chain A: genesis + 24 mined headers (heights 1-24), shared by tests
const A = [GENESIS_HEX, ...mineChain(GENESIS_HEX, 24)];

test('reorg: an orphaned tip walks back to the fork and follows the heavier branch', async () => {
  // branch B orphans the last two: b23/b24 mined on the real 22
  const B = [...A.slice(0, 23), ...mineChain(A[22], 2, { merkle: 'bb'.repeat(32) })];
  const node = freshNode([new VectorSource(B)]);
  await node.init();
  await node.sync();
  assert.equal(node.meta.tipHeight, 24);
  assert.equal(node.meta.tipHash, codec.blockHash(codec.decode('BlockHeader', B[24])), 'on the orphan branch');

  // the canonical chain pulls ahead: a25 mined on the real 24 (3 > 2 above the fork)
  const a25 = mineOn(A[24]);
  node.sources = [new VectorSource([...A, a25])];
  await node.sync();

  assert.equal(node.meta.tipHeight, 25, 'reorganized and extended');
  assert.equal(node.meta.tipHash, codec.blockHash(codec.decode('BlockHeader', a25)));
  assert.equal(codec.encodeHex('BlockHeader', await node.headerAt(23)), A[23], 'orphan replaced by canonical');

  // chainWork is exact: recompute the whole branch independently
  let work = 0n;
  for (let h = 0; h <= 25; h++) work += engine.work(await node.headerAt(h));
  assert.equal(work.toString(16), node.meta.chainWork);
});

// On constant-difficulty regtest any valid taller branch is also heavier,
// so the more-work bar cannot be tripped by construction here — it guards
// the variable-difficulty networks (retarget boundaries, testnet min-diff).
// What IS constructible: a source that lies about its tip.
test('refused: a source claiming a tip it cannot serve leaves the node untouched', async () => {
  const B = [...A.slice(0, 23), ...mineChain(A[22], 2, { merkle: 'bb'.repeat(32) })];
  const node = freshNode([new VectorSource(B)]);
  await node.init();
  await node.sync();
  const before = { ...node.meta };

  // claims tip 26, serves nothing above 23
  node.sources = [new VectorSource(A.slice(0, 24), 26)];
  await assert.rejects(() => node.sync(), /refusing/);
  assert.deepEqual(node.meta, before, 'node untouched after refusal');
});

test('reorg refused: disagreement beyond reorgDepth', async () => {
  // branch B orphans the last three; the node only allows walking back 2
  const B = [...A.slice(0, 22), ...mineChain(A[21], 3, { merkle: 'bb'.repeat(32) })];
  const node = freshNode([new VectorSource(B)], { reorgDepth: 2 });
  await node.init();
  await node.sync(); // tip 24 on the 3-orphan branch
  const before = { ...node.meta };

  const a25 = mineOn(A[24]);
  node.sources = [new VectorSource([...A, a25])]; // fork is 3 back, depth allows 2
  await assert.rejects(() => node.sync(), /beyond reorg depth/);
  assert.deepEqual(node.meta, before, 'node untouched');
});

// ---- the same through syncP2p (issue #59), where the source is asked for
// the headers after a hash instead of a height ----

const hashOf = (hex) => codec.blockHash(codec.decode('BlockHeader', hex));

// Answers like a Bitcoin Core peer: the headers after the first hash it has on
// its chain, or from the start of the chain if it has none of them. `single`:
// a source that ignores the locator and sends only the first hash. `quiet`:
// one that also answers [] for a hash it doesn't have.
class PeerSource {
  constructor(headers, { single = false, quiet = false, max = 2000 } = {}) {
    Object.assign(this, { headers, single: single || quiet, quiet, max, base: 'peer://', asked: 0, usesLocator: !single && !quiet });
  }
  async headersAfter(hash, locator) {
    this.asked++;
    const hashes = this.headers.map(hashOf);
    const at = (this.single ? [hash] : locator).map((h) => hashes.indexOf(h)).find((i) => i >= 0) ?? (this.quiet ? Infinity : 0);
    return this.headers.slice(at + 1, at + 1 + this.max);
  }
}
const branch = (fork, length) => [...A.slice(0, fork + 1), ...mineChain(A[fork], length, { merkle: 'bb'.repeat(32) })];
const onChain = async (node, headers) => {
  assert.equal(node.meta.tipHeight, headers.length - 1);
  assert.equal(node.meta.tipHash, hashOf(headers.at(-1)));
  let work = 0n;
  for (let h = 0; h < headers.length; h++) {
    assert.equal(codec.encodeHex('BlockHeader', await node.headerAt(h)), headers[h], `height ${h}`);
    work += engine.work(await node.headerAt(h));
  }
  assert.equal(node.meta.chainWork, work.toString(16));
};
const synced = async (headers, opts) => {
  const node = freshNode([], opts);
  await node.init();
  await node.syncP2p(new PeerSource(headers));
  await onChain(node, headers);
  return node;
};

for (const [kind, how] of Object.entries({
  'a source that sends the locator': {},
  'a source that sends one hash': { single: true },
  'a source that sends one hash and has no answer for an unknown one': { quiet: true },
})) {
  test(`syncP2p, ${kind}: follows a heavier branch, however deep within reorgDepth`, async () => {
    for (const fork of [23, 22, 14, 13, 5, 0]) {
      const B = branch(fork, 24 - fork + 1);
      const node = await synced(A), source = new PeerSource(B, how);
      await node.syncP2p(source);
      await onChain(node, B);
      assert.ok(source.asked <= (how.single || how.quiet ? 14 : 1), `asked ${source.asked} times`);
      const resumed = new LightNode({ codec, headerEngine: engine, storage: node.storage, sources: [], checkpoint: node.checkpoint });
      await resumed.init();
      await onChain(resumed, B);
    }
  });

  test(`syncP2p, ${kind}: stays on a branch with as much work, until the other gets ahead`, async () => {
    const B = branch(22, 2), node = await synced(A);
    await node.syncP2p(new PeerSource(B, how));
    await onChain(node, A);
    await node.syncP2p(new PeerSource(B.slice(0, 24), how)); // and on one that is behind
    await onChain(node, A);
    await node.syncP2p(new PeerSource(A.slice(0, 20), how));
    await onChain(node, A);
    const more = [...B, mineOn(B.at(-1))];
    await node.syncP2p(new PeerSource(more, how));
    await onChain(node, more);
  });

  test(`syncP2p, ${kind}: a branch that arrives in small batches`, async () => {
    const B = branch(18, 9), node = await synced(A);
    await node.syncP2p(new PeerSource(B, { ...how, max: 2 })); // 3 more batches to get past our 6
    assert.equal(node.meta.tipHeight, 26);
    await node.syncP2p(new PeerSource(B, { ...how, max: 2 }));
    await onChain(node, B);
  });

  test(`syncP2p, ${kind}: refuses a branch from beyond reorgDepth or before the checkpoint`, async () => {
    const node = await synced(A, { reorgDepth: 3 });
    // a source without an answer for unknown hashes can't be told from one with nothing newer
    const refused = (run, error) => (how.quiet ? run() : assert.rejects(run, error));
    await refused(() => node.syncP2p(new PeerSource(branch(20, 8), how)), /rejected: bad-prevblk.*beyond reorg depth 3/);
    await onChain(node, A);
    const B = branch(21, 4);
    await node.syncP2p(new PeerSource(B, how));
    await onChain(node, B);

    const late = freshNode([], { checkpoint: { height: 20, rawHeader: A[20], hash: hashOf(A[20]), contextHeaders: A.slice(10, 20) } });
    await late.init();
    await late.syncP2p(new PeerSource(A));
    const before = { ...late.meta };
    await refused(() => late.syncP2p(new PeerSource(branch(19, 9), how)), /beyond reorg depth/);
    assert.deepEqual(late.meta, before);
  });

  test(`syncP2p, ${kind}: refuses a longer branch that breaks a rule`, async () => {
    const B = branch(20, 3);
    B.push(mineOn(B.at(-1), { dt: -7200 })); // time-too-old
    B.push(...mineChain(B.at(-1), 3));
    const node = await synced(A);
    await assert.rejects(() => node.syncP2p(new PeerSource(B, how)), /header 24 rejected: time-too-old/);
    await onChain(node, A);
  });
}

test('syncP2p: calls that overlap do not add headers twice', async () => {
  const B = branch(22, 5), node = await synced(A);
  await Promise.all([1, 2, 3].map(() => node.syncP2p(new PeerSource(B))));
  await onChain(node, B);
  const failing = node.syncP2p({ base: 'down://', headersAfter: async () => { throw new Error('down'); } });
  const next = node.syncP2p(new PeerSource([...B, mineOn(B.at(-1))]));
  await assert.rejects(failing, /down/);
  assert.equal((await next).tipHeight, 28, 'a failed call does not block the next');
});

test('sync also refuses a reorg from before the checkpoint', async () => {
  const node = freshNode([new VectorSource(A)], { checkpoint: { height: 20, rawHeader: A[20], hash: hashOf(A[20]), contextHeaders: A.slice(10, 20) } });
  await node.init();
  await node.sync();
  const before = { ...node.meta };
  node.sources = [new VectorSource(branch(19, 9))];
  await assert.rejects(() => node.sync(), /beyond reorg depth/);
  assert.deepEqual(node.meta, before);
});

test('a stored chain can still reorganize when the schema ships a later checkpoint', async () => {
  const anchor = { height: 5, rawHeader: A[5], hash: hashOf(A[5]), contextHeaders: A.slice(2, 5) };
  const later = { height: 40, rawHeader: A[24], hash: hashOf(A[24]), contextHeaders: A.slice(21, 24) };
  for (const old of [false, true]) { // `old`: stored before the anchor height was
    for (const how of ['sync', 'syncP2p']) {
      const B = branch(20, 9), node = freshNode([], { checkpoint: anchor });
      await node.init();
      await node.syncP2p(new PeerSource(A));
      if (old) { const { anchorHeight, ...meta } = node.meta; await node.storage.set('meta', meta); }
      const reopened = freshNode([new VectorSource(B)], { storage: node.storage, checkpoint: later });
      await reopened.init();
      await (how === 'sync' ? reopened.sync() : reopened.syncP2p(new PeerSource(B)));
      assert.equal(reopened.meta.tipHash, hashOf(B.at(-1)), `${how}, old ${old}`);
      // but not from before the anchor
      const C = branch(4, 30), before = { ...reopened.meta };
      reopened.sources = [new VectorSource(C)];
      await assert.rejects(() => (how === 'sync' ? reopened.sync() : reopened.syncP2p(new PeerSource(C))), /beyond reorg depth/);
      assert.deepEqual(reopened.meta, before);
    }
  }
});

test('syncP2p: a source that never answers does not block the next one', async () => {
  const node = await synced(A, { sourceTimeout: 50 }), more = [...A, mineOn(A[24])];
  const stuck = node.syncP2p({ base: 'silent://', headersAfter: () => new Promise(() => {}) });
  const next = node.syncP2p(new PeerSource(more));
  await assert.rejects(stuck, /silent:.*no answer within 50 ms/);
  await next;
  await onChain(node, more);
});

test('syncP2p: when storage fails during a switch, the next sync recovers', async () => {
  const B = branch(20, 9);
  for (let failAt = 1; failAt <= 11; failAt++) { // meta at the fork, 9 headers, meta at the new tip
    const node = await synced(A), { storage } = node, set = storage.set.bind(storage);
    let writes = 0;
    storage.set = async (k, v) => { if (++writes === failAt) throw new Error('disk full'); return set(k, v); };
    await assert.rejects(() => node.syncP2p(new PeerSource(B)), /disk full/);
    storage.set = set;
    for (const n of [node, freshNode([], { storage })]) { // carrying on, and after a restart
      if (n !== node) await n.init();
      const { tipHeight, tipHash } = await storage.get('meta');
      assert.deepEqual([n.meta.tipHeight, n.meta.tipHash], [tipHeight, tipHash], `write ${failAt}`);
      assert.equal(hashOf(await storage.get(`h:${tipHeight}`)), tipHash);
      await n.syncP2p(new PeerSource(B));
      await onChain(n, B);
    }
  }
});

// ---- branches with changing difficulty: regtest with a 20-block period,
// retargeting and minimum-difficulty blocks ----

const varSchema = structuredClone(chainSchema);
Object.assign(varSchema['@graph'].find((n) => n['@id'] === 'btc:regtest'),
  { powNoRetargeting: false, allowMinDifficultyBlocks: true, targetTimespan: 20 * 600, targetSpacing: 600, difficultyAdjustmentInterval: 20 });
const varCodec = new Codec(await dep('schema/core.jsonld'), await dep('schema/proof.jsonld')); // one codec per network
const varEngine = HeaderEngine.fromSchemas(varCodec, varSchema, validateSchema, 'btc:regtest');
function extend(chain, length, { dt = 300, bits = null, merkle = 'aa'.repeat(32) } = {}) {
  const out = chain.map((hex) => varCodec.decode('BlockHeader', hex));
  for (let i = 0; i < length; i++) {
    const prev = out.at(-1), header = { version: 4, prevBlockHash: varCodec.blockHash(prev), merkleRoot: merkle, time: prev.time + dt, nonce: 0 };
    header.bits = bits ?? varEngine.expectedBits(prev, out.length - 1, out[out.length - 20], { header, chainAt: (h) => out[h] });
    const target = varCodec.expandCompact(header.bits);
    while (BigInt('0x' + varCodec.blockHash(header)) > target) header.nonce++;
    out.push(header);
  }
  return out.map((h) => varCodec.encodeHex('BlockHeader', h));
}
const varNode = async (headers, storage = new MemoryStorage()) => {
  const node = new LightNode({ codec: varCodec, headerEngine: varEngine, storage, sources: [], checkpoint: { height: 0, rawHeader: GENESIS_HEX, hash: regtest.genesisHash } });
  await node.init();
  if (headers) await node.syncP2p(new PeerSource(headers));
  return node;
};
assert.equal(varEngine.interval, 20);
const V = extend([GENESIS_HEX], 38); // heights 0-38, the second period harder than the first

test('syncP2p: a shorter branch with more work wins, and the old headers above it are gone', async () => {
  const easy = extend(V.slice(0, 31), 4, { dt: 1300 }), hard = extend(V.slice(0, 31), 3, { merkle: 'cc'.repeat(32) });
  const work = (c) => c.slice(31).reduce((w, hex) => w + varEngine.work(varCodec.decode('BlockHeader', hex)), 0n);
  assert.ok(work(hard) > work(easy) && hard.length < easy.length);
  const node = await varNode(easy);
  assert.equal(node.meta.tipHeight, 34);
  await node.syncP2p(new PeerSource(hard));
  assert.equal(node.meta.tipHeight, 33);
  assert.equal(node.meta.tipHash, hashOf(hard.at(-1)));
  assert.equal(await node.headerAt(34), null);
  node.spv = {};
  node.sources = [{ merkleProof: async () => ({ proofHex: '', blockHeight: 34 }) }];
  assert.equal((await node.verifyTx('ab'.repeat(32))).ok, null, 'nothing is confirmed above our tip');

  await node.syncP2p(new PeerSource(easy)); // longer, but lighter
  assert.equal(node.meta.tipHash, hashOf(hard.at(-1)));
});

test('syncP2p: a branch across a difficulty change is checked in full after a restart', async () => {
  const ours = extend(V, 3), good = extend(V, 6, { merkle: 'cc'.repeat(32) }); // forks at 38, period starts at 40
  const right = varCodec.decode('BlockHeader', good[40]).bits;
  const wrong = varEngine.compactFromTarget(varCodec.expandCompact(right) / 2n); // harder, so heavier
  const bad = extend(extend(V, 1, { merkle: 'cc'.repeat(32) }), 5, { bits: wrong });
  const { storage } = await varNode(ours);
  const node = await varNode(null, storage); // only loads the period from 40 on, not 20-39
  await assert.rejects(() => node.syncP2p(new PeerSource(bad)), /header 40 rejected: bad-diffbits/);
  assert.equal(node.meta.tipHash, hashOf(ours.at(-1)));
  await node.syncP2p(new PeerSource(good));
  assert.equal(node.meta.tipHash, hashOf(good.at(-1)));
});
