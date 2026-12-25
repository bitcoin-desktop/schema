// LightNode: a persistent, verifying light client. Syncs the header chain
// forward from a schema-defined checkpoint, validating every header through
// the schema ruleset (including testnet min-difficulty walk-backs and BIP 94
// retargets), cross-checks multiple sources, and verifies transaction
// inclusion against its OWN validated chain rather than a server's word.
//
// In Elementary Bitcoin §20.6 terms this is a Class-H verifier with
// on-demand Class-T proofs — the chassis the bridge and mesh bolt onto.

import { HeaderEngine } from './headers.js';
import { SpvEngine } from './spv.js';

export class MemoryStorage {
  constructor() { this.m = new Map(); }
  async get(k) { return this.m.get(k) ?? null; }
  async set(k, v) { this.m.set(k, v); }
  close() {} // interface symmetry with IdbStorage
}

// Minimal promise wrapper over IndexedDB (browser persistence).
export class IdbStorage {
  constructor(dbName = 'bitcoin-schema-node') { this.dbName = dbName; }
  // Release the cached connection so deleteDatabase is not blocked by us;
  // the next operation reopens cleanly. Safe to call repeatedly.
  close() { this._db?.close?.(); this._db = null; }
  async #db() {
    if (this._db) return this._db;
    this._db = await new Promise((resolve, reject) => {
      const req = indexedDB.open(this.dbName, 1);
      req.onupgradeneeded = () => req.result.createObjectStore('kv');
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
    return this._db;
  }
  async get(k) {
    const db = await this.#db();
    return new Promise((resolve, reject) => {
      const req = db.transaction('kv').objectStore('kv').get(k);
      req.onsuccess = () => resolve(req.result ?? null);
      req.onerror = () => reject(req.error);
    });
  }
  async set(k, v) {
    const db = await this.#db();
    return new Promise((resolve, reject) => {
      const tx = db.transaction('kv', 'readwrite');
      tx.objectStore('kv').put(v, k);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }
}

// An esplora HTTP source. Headers are reconstructed from block JSON
// (10 per request) and verified against their own hashes — the source
// cannot lie about a header without changing its id.
export class EsploraSource {
  constructor(base, codec, fetchFn = globalThis.fetch) {
    this.base = base;
    this.codec = codec;
    // browsers require fetch to be invoked with the global as `this`
    this.fetch = fetchFn.bind(globalThis);
  }
  async #text(p) {
    const r = await this.fetch(this.base + p);
    if (!r.ok) throw new Error(`${this.base}${p}: HTTP ${r.status}`);
    return r.text();
  }
  async tipHeight() { return parseInt(await this.#text('/blocks/tip/height'), 10); }
  async tipHash() { return this.#text('/blocks/tip/hash'); }

  headerFromBlockJson(b) {
    const hex = this.codec.encodeHex('BlockHeader', {
      version: b.version,
      prevBlockHash: b.previousblockhash ?? '0'.repeat(64),
      merkleRoot: b.merkle_root,
      time: b.timestamp,
      bits: b.bits,
      nonce: b.nonce,
    });
    if (this.codec.blockHash(this.codec.decode('BlockHeader', hex)) !== b.id) {
      throw new Error(`source served inconsistent block JSON at height ${b.height}`);
    }
    return hex;
  }

  // Ascending 80-byte header hexes for [start, start+count).
  // /blocks/:h returns 10 blocks descending from height h.
  async headersRange(start, count) {
    const out = new Array(count);
    let topWanted = start + count - 1;
    while (topWanted >= start) {
      const batch = JSON.parse(await this.#text(`/blocks/${topWanted}`));
      for (const b of batch) {
        if (b.height >= start && b.height <= start + count - 1) {
          out[b.height - start] = this.headerFromBlockJson(b);
        }
      }
      topWanted -= batch.length;
      if (!batch.length) throw new Error('empty block batch');
    }
    return out;
  }

  async merkleProof(txid) {
    const [proofHex, status] = await Promise.all([
      this.#text(`/tx/${txid}/merkleblock-proof`),
      this.#text(`/tx/${txid}/status`).then(JSON.parse),
    ]);
    return { proofHex, blockHeight: status.block_height ?? null };
  }
}

export class LightNode {
  constructor({ codec, headerEngine, spvEngine = null, storage, sources, checkpoint, batchSize = 200, reorgDepth = 100, sourceTimeout = 60000 }) {
    this.codec = codec;
    this.engine = headerEngine;
    this.spv = spvEngine;
    this.storage = storage;
    this.sources = sources;
    this.checkpoint = checkpoint; // {height, hash, rawHeader}
    this.batchSize = batchSize;
    this.reorgDepth = reorgDepth; // max walk-back: deeper disagreement = refuse loudly
    this.sourceTimeout = sourceTimeout; // ms syncP2p waits for one answer
    this.cache = new Map(); // height -> decoded header (current epoch + tail)
    this.divergence = null;
  }

  static fromSchemas(codec, chainSchema, validateSchema, network, { storage, sources, batchSize, reorgDepth, sourceTimeout } = {}) {
    const engine = HeaderEngine.fromSchemas(codec, chainSchema, validateSchema, network);
    const spv = SpvEngine.fromSchemas(codec, validateSchema);
    const checkpoint = chainSchema['@graph'].find(
      (n) => n['@type'] === 'btc:Checkpoint' && n.network === network);
    if (!checkpoint) throw new Error(`no checkpoint for ${network}`);
    return new LightNode({
      codec, headerEngine: engine, spvEngine: spv,
      storage: storage ?? new MemoryStorage(), sources: sources ?? [],
      checkpoint, batchSize, reorgDepth, sourceTimeout,
    });
  }

  async init() {
    let meta = await this.storage.get('meta');
    if (!meta) {
      const header = this.codec.decode('BlockHeader', this.checkpoint.rawHeader);
      const hash = this.codec.blockHash(header);
      if (this.checkpoint.hash && hash !== this.checkpoint.hash) {
        throw new Error('checkpoint header does not match its hash');
      }
      meta = {
        startHeight: this.checkpoint.height,
        anchorHeight: this.checkpoint.height, // chainWork counts from here; a newer schema may ship a later checkpoint
        tipHeight: this.checkpoint.height,
        tipHash: hash,
        chainWork: this.engine.work(header).toString(16), // work since checkpoint
      };
      const context = this.checkpoint.contextHeaders ?? [];
      meta.startHeight = this.checkpoint.height - context.length;
      for (const [i, hex] of context.entries()) {
        await this.storage.set(`h:${meta.startHeight + i}`, hex);
      }
      await this.storage.set(`h:${this.checkpoint.height}`, this.checkpoint.rawHeader);
      await this.storage.set('meta', meta);
    }
    this.meta = meta;
    await this.#warmCache();
    return meta;
  }

  // Our header at a height, or null above our tip: after a reorg to a shorter,
  // heavier branch the storage may still hold old headers there.
  async headerAt(height) {
    if (height > this.meta.tipHeight) return null;
    if (this.cache.has(height)) return this.cache.get(height);
    const hex = await this.storage.get(`h:${height}`);
    if (!hex) return null;
    const h = this.codec.decode('BlockHeader', hex);
    this.cache.set(height, h);
    return h;
  }

  // Preload everything the difficulty rule may walk back to: the current
  // epoch from its boundary, plus an 11-header MTP tail.
  async #warmCache() {
    const epochStart = Math.floor(this.meta.tipHeight / this.engine.interval) * this.engine.interval;
    const from = Math.max(this.meta.startHeight, Math.min(epochStart, this.meta.tipHeight - 11));
    for (let h = from; h <= this.meta.tipHeight; h++) await this.headerAt(h);
  }

  status() {
    return {
      ...this.meta,
      headersStored: this.meta.tipHeight - this.meta.startHeight + 1,
      checkpoint: this.checkpoint.height,
      divergence: this.divergence,
    };
  }

  // Validate and append a contiguous ascending batch starting at tip+1.
  async #appendBatch(headerHexes, startHeight) {
    const headers = headerHexes.map((hex) => this.codec.decode('BlockHeader', hex));
    const prevContext = [];
    for (let h = Math.max(this.meta.startHeight, startHeight - 11); h < startHeight; h++) {
      prevContext.push(await this.headerAt(h));
    }
    const rows = this.engine.validateChain(headers, {
      startHeight, prevContext,
      now: Math.floor(Date.now() / 1000),
      chainAt: (h) => this.cache.get(h) ?? null,
    });
    for (const row of rows) {
      if (!row.ok) {
        const bad = row.results.filter((r) => r.ok === false).map((r) => r.error).join(',');
        throw new Error(`header ${row.height} rejected: ${bad}`);
      }
    }
    let work = BigInt('0x' + this.meta.chainWork);
    for (const [i, header] of headers.entries()) {
      const height = startHeight + i;
      await this.storage.set(`h:${height}`, headerHexes[i]);
      this.cache.set(height, header);
      work += this.engine.work(header);
    }
    await this.#saveMeta({
      tipHeight: startHeight + headers.length - 1,
      tipHash: rows.at(-1).hash,
      chainWork: work.toString(16),
    });
    // bound the cache: keep the current epoch + tail
    const keep = Math.floor(this.meta.tipHeight / this.engine.interval) * this.engine.interval - 11;
    for (const h of this.cache.keys()) if (h < Math.min(keep, this.meta.tipHeight - 2048)) this.cache.delete(h);
  }

  // Sync forward to the sources' tip. onProgress(synced, target) is optional.
  async sync({ maxBatches = Infinity, onProgress = null } = {}) {
    const primary = this.sources[0];
    if (!primary) throw new Error('no sources configured');
    const target = await primary.tipHeight();
    let batches = 0;
    while (this.meta.tipHeight < target && batches < maxBatches) {
      const start = this.meta.tipHeight + 1;
      const count = Math.min(this.batchSize, target - this.meta.tipHeight);
      const hexes = await primary.headersRange(start, count);
      if (!hexes.length) {
        throw new Error(`${primary.base}: no headers at ${start} (claimed tip ${target}) — refusing`);
      }
      // a batch that does not connect to our tip means the source is on a
      // different branch — our tip was reorged away (routine on testnet4)
      if (this.codec.decode('BlockHeader', hexes[0]).prevBlockHash !== this.meta.tipHash) {
        await this.#reorg(primary, target);
      } else {
        await this.#appendBatch(hexes, start);
      }
      batches++;
      onProgress?.(this.meta.tipHeight, target);
    }
    await this.#crossCheck();
    return this.status();
  }

  // Recover from an orphaned tip: find the fork point within reorgDepth,
  // demand the source's branch carry MORE accumulated work than ours above
  // the fork, validate it fully, and only then rewind and re-append. A
  // weaker, missing, or invalid branch throws and leaves the node untouched.
  async #reorg(source, target) {
    // 1. fork point: highest height where we and the source agree
    let fork = null;
    const floor = this.#reorgFloor();
    for (let h = this.meta.tipHeight; h >= floor; h--) {
      const theirs = (await source.headersRange(h, 1))[0];
      if (theirs && theirs === await this.storage.get(`h:${h}`)) { fork = h; break; }
    }
    if (fork === null) {
      throw new Error(`${source.base}: disagrees beyond reorg depth ${this.reorgDepth} — refusing`);
    }

    // 2. the bar: our accumulated work above the fork
    const oldWork = await this.#workAbove(fork);

    // 3. fetch the candidate branch until it clears the bar (more-work rule)
    const candidate = [];
    let newWork = 0n;
    let at = fork + 1;
    while (newWork <= oldWork) {
      if (at > target) throw new Error(`${source.base}: branch never exceeds our work — refusing reorg`);
      const hexes = await source.headersRange(at, Math.min(this.batchSize, target - at + 1));
      if (!hexes.length) throw new Error(`${source.base}: no headers at ${at} during reorg — refusing`);
      for (const hex of hexes) {
        candidate.push(hex);
        newWork += this.engine.work(this.codec.decode('BlockHeader', hex));
      }
      at += hexes.length;
    }

    // 4. validate the whole candidate BEFORE touching our chain
    await this.#validateBranch(candidate, fork);

    // 5. rewind to the fork and append the heavier branch
    await this.#switchTo(candidate, fork, oldWork);
  }

  async #workAbove(fork) {
    let work = 0n;
    for (let h = fork + 1; h <= this.meta.tipHeight; h++) work += this.engine.work(await this.headerAt(h));
    return work;
  }

  // Saved first: if that fails, what we use still matches what is stored.
  async #saveMeta(changes) {
    const meta = { ...this.meta, ...changes };
    await this.storage.set('meta', meta);
    this.meta = meta;
  }

  // The lowest height a reorg may fork from: reorgDepth back, and never before
  // the checkpoint this chain was started from, which is trusted and where
  // chainWork starts. (Stores from before anchorHeight: startHeight is as many
  // headers earlier as the checkpoint has context.)
  #reorgFloor() {
    const { tipHeight, startHeight, anchorHeight = startHeight + (this.checkpoint.contextHeaders?.length ?? 0) } = this.meta;
    return Math.min(tipHeight, Math.max(anchorHeight, tipHeight - this.reorgDepth));
  }

  // Check a branch on top of our header at `fork`; throws, changing nothing,
  // if any header breaks a rule.
  async #validateBranch(candidate, fork) {
    // the difficulty rule may look back to the start of the fork's period
    const from = Math.floor(fork / this.engine.interval) * this.engine.interval;
    for (let h = Math.max(this.meta.startHeight, from); h <= fork; h++) await this.headerAt(h);
    const headers = candidate.map((hex) => this.codec.decode('BlockHeader', hex));
    const prevContext = [];
    for (let h = Math.max(this.meta.startHeight, fork - 10); h <= fork; h++) {
      prevContext.push(await this.headerAt(h));
    }
    const rows = this.engine.validateChain(headers, {
      startHeight: fork + 1, prevContext,
      now: Math.floor(Date.now() / 1000),
      chainAt: (h) => this.cache.get(h) ?? null,
    });
    for (const row of rows) {
      if (!row.ok) {
        const bad = row.results.filter((r) => r.ok === false).map((r) => r.error).join(',');
        throw new Error(`reorg branch header ${row.height} rejected: ${bad} — refusing`);
      }
    }
  }

  // Rewind to `fork` and append a validated, heavier branch through the
  // normal path. `oldWork`: ours above the fork. If storage fails halfway we
  // are left at the fork, and the next sync goes on from there.
  async #switchTo(candidate, fork, oldWork) {
    const work = BigInt('0x' + this.meta.chainWork) - oldWork;
    const { tipHeight } = this.meta;
    await this.#saveMeta({
      tipHeight: fork,
      tipHash: this.codec.blockHash(await this.headerAt(fork)),
      chainWork: work.toString(16),
    });
    for (let h = fork + 1; h <= tipHeight; h++) this.cache.delete(h);
    await this.#appendBatch(candidate, fork + 1);
  }

  // Compare our tip against every other source; record divergence rather
  // than trusting anyone silently.
  async #crossCheck() {
    this.divergence = null;
    for (const source of this.sources.slice(1)) {
      try {
        const theirHeight = await source.tipHeight();
        const h = Math.min(theirHeight, this.meta.tipHeight);
        const theirs = (await source.headersRange(h, 1))[0];
        const ours = await this.storage.get(`h:${h}`);
        if (ours && theirs !== ours) {
          this.divergence = { height: h, source: source.base };
        }
      } catch { /* unreachable source is not divergence */ }
    }
  }

  // P2P-style sync through a BridgeSource: locator-based batches of up to
  // 2,000 headers per message — full IBD becomes practical in a browser.
  // A source answers headersAfter(hash, locator) with the headers after
  // `hash`, or after the first hash of `locator` it knows (newest first,
  // starting with `hash`), or [] if there are none. If it sets `usesLocator`,
  // [] is taken to mean nothing newer. One that looks only at `hash` works
  // too: it's asked again from further back.
  // Calls run one at a time: a poll and an announcement may overlap.
  syncP2p(source, opts = {}) {
    const run = (this.syncing ?? Promise.resolve()).then(() => this.#syncP2p(source, opts));
    this.syncing = run.catch(() => {});
    return run;
  }

  // One request to a source. It may not hold up later calls for ever.
  #ask(source, hash, locator) {
    let timer;
    const late = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(`${source.base}: no answer within ${this.sourceTimeout} ms`)), this.sourceTimeout);
    });
    return Promise.race([source.headersAfter(hash, locator), late]).finally(() => clearTimeout(timer));
  }

  async #syncP2p(source, { onProgress = null, maxBatches = Infinity } = {}) {
    for (let batches = 0; batches < maxBatches; batches++) {
      const count = await this.#nextBatch(source);
      if (!count) break;
      onProgress?.(this.meta.tipHeight, null);
      if (count < 2000) break;
    }
    return this.status();
  }

  // Our hashes from the tip back to the reorg floor: the last 10, then
  // ever wider apart (Core's LocatorEntries).
  async #locator() {
    const out = [], floor = this.#reorgFloor();
    for (let h = this.meta.tipHeight, step = 1; ; h = Math.max(floor, h - step)) {
      out.push(this.codec.blockHash(await this.headerAt(h)));
      if (h === floor) return out;
      if (out.length > 10) step *= 2;
    }
  }

  // Fetch and append one batch, following a reorg if the source's branch has
  // more work than ours. Returns the size of the last batch received, or 0 if
  // we stay where we are: nothing newer, or a branch that isn't heavier
  // (routine when two blocks are found at once; first seen wins, as in Core).
  async #nextBatch(source) {
    const locator = await this.#locator();
    const floor = this.#reorgFloor();
    let foreign = false; // the source has headers, but none that connect to ours
    for (let i = 0; i < locator.length; i++) {
      let hexes = await this.#ask(source, locator[i], locator.slice(i));
      if (!hexes.length) {
        if (source.usesLocator) return 0;
        continue; // nothing newer, or it doesn't know this hash: an older one tells
      }
      let count = hexes.length;
      const { prevBlockHash } = this.codec.decode('BlockHeader', hexes[0]);
      let fork = this.meta.tipHeight;
      while (fork >= floor && this.codec.blockHash(await this.headerAt(fork)) !== prevBlockHash) fork--;
      // doesn't connect: our tip was reorged away and the source only looked
      // at the first hash, so ask again from further back
      if (fork < floor) { foreign = true; continue; }

      // leave out what we already have; if that's the whole batch, go on from there
      for (;;) {
        while (hexes.length && fork < this.meta.tipHeight && hexes[0] === await this.storage.get(`h:${fork + 1}`)) { hexes = hexes.slice(1); fork++; }
        if (hexes.length) break;
        const hash = this.codec.blockHash(await this.headerAt(fork));
        hexes = await this.#ask(source, hash, [hash]);
        if (!hexes.length || this.codec.decode('BlockHeader', hexes[0]).prevBlockHash !== hash) return 0;
        count = hexes.length;
      }
      if (fork === this.meta.tipHeight) {
        await this.#appendBatch(hexes, fork + 1);
        return count;
      }
      return this.#followBranch(source, hexes, fork);
    }
    if (!foreign) return 0;
    throw new Error(`header ${this.meta.tipHeight + 1} rejected: bad-prevblk — ${source.base} disagrees beyond reorg depth ${this.reorgDepth}`);
  }

  // The source's branch leaves ours at `fork`: switch to it once it has
  // shown more work than ours. Every header is validated before more are
  // fetched, and before our chain is touched.
  async #followBranch(source, candidate, fork) {
    const oldWork = await this.#workAbove(fork);
    let last = candidate.length;
    for (;;) {
      await this.#validateBranch(candidate, fork);
      const newWork = candidate.reduce((w, hex) => w + this.engine.work(this.codec.decode('BlockHeader', hex)), 0n);
      if (newWork > oldWork) {
        await this.#switchTo(candidate, fork, oldWork);
        return last;
      }
      const tip = this.codec.blockHash(this.codec.decode('BlockHeader', candidate.at(-1)));
      const more = await this.#ask(source, tip, [tip]);
      if (!more.length || this.codec.decode('BlockHeader', more[0]).prevBlockHash !== tip) return 0;
      candidate = [...candidate, ...more];
      last = more.length;
    }
  }

  // Verify a transaction's inclusion against OUR chain: the proof's header
  // must equal the header we validated at that height.
  async verifyTx(txid, sourceIdx = 0) {
    if (!this.spv) throw new Error('no spv engine');
    const { proofHex, blockHeight } = await this.sources[sourceIdx].merkleProof(txid);
    if (blockHeight == null) return { ok: false, error: 'unconfirmed' };
    const stored = await this.headerAt(blockHeight);
    if (blockHeight > this.meta.tipHeight) return { ok: null, reason: `height ${blockHeight} is above our tip ${this.meta.tipHeight}` };
    if (!stored) return { ok: null, reason: `height ${blockHeight} predates checkpoint ${this.checkpoint.height}` };
    const mb = this.codec.decode('MerkleBlock', proofHex);
    if (this.codec.blockHash(mb.header) !== this.codec.blockHash(stored)) {
      return { ok: false, error: 'proof header does not match our validated chain' };
    }
    const verdict = this.spv.verify(mb, { txid });
    return {
      ok: verdict.ok, results: verdict.results,
      height: blockHeight,
      confirmations: this.meta.tipHeight - blockHeight + 1,
    };
  }
}

// A bridge-backed source: speaks the schema's own wire messages over a
// WebSocket to a bridge daemon (bridge/bridge.js), which relays them to a
// real Bitcoin peer. Works in browsers and Node (global WebSocket).
export class BridgeSource {
  constructor(url, codec, p2pEngine) {
    this.url = url;
    this.codec = codec;
    this.engine = p2pEngine;
    this.base = url;
    this.usesLocator = true;
  }

  async #ensure() {
    if (this.ws?.readyState === 1) return;
    this.ws = new WebSocket(this.url);
    this.ws.binaryType = 'arraybuffer';
    await new Promise((resolve, reject) => {
      this.ws.onopen = resolve;
      this.ws.onerror = () => reject(new Error(`bridge unreachable: ${this.url}`));
    });
    this.ws.onmessage = (ev) => {
      const msg = this.engine.decodeMessage(new Uint8Array(ev.data));
      const i = this.waiters.findIndex((w) => w.commands.has(msg.command));
      if (i >= 0) this.waiters.splice(i, 1)[0].resolve(msg);
    };
    this.waiters = [];
  }

  #waitFor(commands, timeoutMs = 30000) {
    return new Promise((resolve, reject) => {
      const waiter = { commands: new Set(commands), resolve };
      this.waiters.push(waiter);
      setTimeout(() => {
        const i = this.waiters.indexOf(waiter);
        if (i >= 0) { this.waiters.splice(i, 1); reject(new Error('bridge timeout')); }
      }, timeoutMs);
    });
  }

  // Up to 2,000 headers following the first hash of `locator` the peer has on
  // its chain, as 80-byte hexes.
  async headersAfter(tipHash, locator = [tipHash]) {
    await this.#ensure();
    this.ws.send(this.engine.encodeMessage('getheaders', {
      version: 70016, blockLocator: locator, hashStop: '0'.repeat(64),
    }));
    const reply = await this.#waitFor(['headers']);
    if (!reply.decoded) return [];
    return reply.payload.entries.map((e) => this.codec.encodeHex('BlockHeader', e.header));
  }

  close() { this.ws?.close(); }
}
