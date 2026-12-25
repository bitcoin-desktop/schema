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
// a source that ignores the locator and sends only the first hash.
class PeerSource {
  constructor(headers, { single = false, max = 2000 } = {}) {
    Object.assign(this, { headers, single, max, base: 'peer://', asked: 0 });
  }
  async headersAfter(hash, locator) {
    this.asked++;
    const hashes = this.headers.map(hashOf);
    const at = (this.single ? [hash] : locator).map((h) => hashes.indexOf(h)).find((i) => i >= 0) ?? 0;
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

for (const single of [false, true]) {
  const kind = single ? 'a source that sends one hash' : 'a source that sends the locator';

  test(`syncP2p, ${kind}: follows a heavier branch, however deep within reorgDepth`, async () => {
    for (const fork of [23, 22, 14, 13, 5, 0]) {
      const B = branch(fork, 24 - fork + 1);
      const node = await synced(A), source = new PeerSource(B, { single });
      await node.syncP2p(source);
      await onChain(node, B);
      assert.ok(source.asked <= (single ? 14 : 1), `asked ${source.asked} times`);
      const resumed = new LightNode({ codec, headerEngine: engine, storage: node.storage, sources: [], checkpoint: node.checkpoint });
      await resumed.init();
      await onChain(resumed, B);
    }
  });

  test(`syncP2p, ${kind}: stays on a branch with as much work, until the other gets ahead`, async () => {
    const B = branch(22, 2), node = await synced(A);
    await node.syncP2p(new PeerSource(B, { single }));
    await onChain(node, A);
    await node.syncP2p(new PeerSource(B.slice(0, 24), { single })); // and on one that is behind
    await onChain(node, A);
    await node.syncP2p(new PeerSource(A.slice(0, 20), { single }));
    await onChain(node, A);
    const more = [...B, mineOn(B.at(-1))];
    await node.syncP2p(new PeerSource(more, { single }));
    await onChain(node, more);
  });

  test(`syncP2p, ${kind}: a branch that arrives in small batches`, async () => {
    const B = branch(18, 9), node = await synced(A);
    await node.syncP2p(new PeerSource(B, { single, max: 2 })); // 3 more batches to get past our 6
    assert.equal(node.meta.tipHeight, 26);
    await node.syncP2p(new PeerSource(B, { single, max: 2 }));
    await onChain(node, B);
  });

  test(`syncP2p, ${kind}: refuses a branch from beyond reorgDepth or before the checkpoint`, async () => {
    const node = await synced(A, { reorgDepth: 3 });
    await assert.rejects(() => node.syncP2p(new PeerSource(branch(20, 8), { single })), /rejected: bad-prevblk.*beyond reorg depth 3/);
    await onChain(node, A);
    const B = branch(21, 4);
    await node.syncP2p(new PeerSource(B, { single }));
    await onChain(node, B);

    const late = freshNode([], { checkpoint: { height: 20, rawHeader: A[20], hash: hashOf(A[20]), contextHeaders: A.slice(10, 20) } });
    await late.init();
    await late.syncP2p(new PeerSource(A));
    const before = { ...late.meta };
    await assert.rejects(() => late.syncP2p(new PeerSource(branch(19, 9), { single })), /beyond reorg depth/);
    assert.deepEqual(late.meta, before);
  });

  test(`syncP2p, ${kind}: refuses a longer branch that breaks a rule`, async () => {
    const B = branch(20, 3);
    B.push(mineOn(B.at(-1), { dt: -7200 })); // time-too-old
    B.push(...mineChain(B.at(-1), 3));
    const node = await synced(A);
    await assert.rejects(() => node.syncP2p(new PeerSource(B, { single })), /header 24 rejected: time-too-old/);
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
