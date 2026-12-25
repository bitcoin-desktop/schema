// Schema-driven block engine: the `transaction`, `block`, and `block-context`
// phases from schema/validate.jsonld, plus UTXO window evolution — a pruned
// node in miniature.
//
// Outcomes follow the established convention: true (pass), false (fail with
// the rule's errorCode), null (skipped — context unavailable or, for rules
// with an activationParam, height below the deployment's activation).
// Skipping is the honest pruned-node tradeoff: an input spending a coin
// created before the window can only be checked if its transaction is
// supplied via `external`.
//
// Out of scope, deliberately: witness/signature script execution.

import { dsha256, bytesToHex, hexToBytes } from './hash.js';
import { ScriptEngine, isUnspendable, MAX_SCRIPT_SIZE } from './script.js';
import { ScriptInterpreter, numEncode, witnessProgram } from './interpreter.js';

const NULL_TXID = '0'.repeat(64);
const keyOf = (prevout) => `${prevout.txid}:${prevout.vout}`;

export const isCoinbase = (tx) =>
  tx.inputs.length === 1
  && tx.inputs[0].prevout.txid === NULL_TXID
  && tx.inputs[0].prevout.vout === 0xffffffff;

// BIP 34: the exact bytes a coinbase scriptSig must start with, Core's `CScript() << height`:
// OP_1..OP_16 for heights 1-16, otherwise a push of the shortest script number.
export function bip34Push(height) {
  if (height >= 1 && height <= 16) return (0x50 + height).toString(16);
  const n = numEncode(height);
  return bytesToHex(Uint8Array.of(n.length, ...n));
}

export class BlockEngine {
  constructor(codec, params, ruleSets, scriptEngine = null, interpreter = null) {
    this.codec = codec;
    this.params = params;
    this.ruleSets = ruleSets; // {transaction, block, blockContext}
    this.scriptEngine = scriptEngine; // needed by the sigop rule
    this.interpreter = interpreter;   // needed by the scripts rule
    this.maxScriptSize = interpreter?.limits?.maxScriptSize ?? MAX_SCRIPT_SIZE; // which outputs are coins (isUnspendable)

    const sumOut = (tx) => tx.outputs.reduce((s, o) => s + o.value, 0);

    this.txChecks = {
      'btc:rule-tx-inputs-nonempty': ({ tx }) => tx.inputs.length > 0,
      'btc:rule-tx-outputs-nonempty': ({ tx }) => tx.outputs.length > 0,
      'btc:rule-tx-size': ({ tx }) => this.codec.txWeight(tx) <= params.maxBlockWeight,
      'btc:rule-tx-output-values': ({ tx }) =>
        tx.outputs.every((o) => o.value >= 0 && o.value <= params.maxMoney)
        && sumOut(tx) <= params.maxMoney,
      'btc:rule-tx-inputs-unique': ({ tx }) =>
        new Set(tx.inputs.map((i) => keyOf(i.prevout))).size === tx.inputs.length,
      'btc:rule-tx-prevouts': ({ tx, coinbase }) => coinbase
        ? isCoinbase(tx)
        : tx.inputs.every((i) => i.prevout.txid !== NULL_TXID),
      'btc:rule-tx-coinbase-script': ({ tx, coinbase }) => {
        if (!coinbase) return null;
        const len = tx.inputs[0].scriptSig.length / 2;
        return len >= 2 && len <= 100;
      },
    };

    this.blockChecks = {
      'btc:rule-block-coinbase-first': ({ block }) =>
        block.transactions.length > 0 && isCoinbase(block.transactions[0]),
      'btc:rule-block-coinbase-single': ({ block }) =>
        block.transactions.slice(1).every((tx) => !isCoinbase(tx)),
      'btc:rule-block-merkle-root': ({ block, txids }) =>
        this.codec.merkleRoot(txids) === block.header.merkleRoot,
      'btc:rule-block-tx-duplicates': ({ txids }) => new Set(txids).size === txids.length,
      'btc:rule-block-weight': ({ block }) => this.blockWeight(block) <= params.maxBlockWeight,
      'btc:rule-block-sigops': ({ block }) => {
        if (!this.scriptEngine) return null;
        return 4 * this.blockLegacySigOps(block) <= params.maxBlockSigopsCost;
      },
      'btc:rule-block-transactions': ({ block }) =>
        block.transactions.every((tx, i) => this.validateTransaction(tx, i === 0).ok),
    };

    this.contextChecks = {
      'btc:rule-blockctx-bip34-height': ({ block, height }) =>
        block.transactions[0].inputs[0].scriptSig.startsWith(bip34Push(height)),
      // definite violations (double spend, nonexistent vout) fail even in a
      // pruned window; out-of-window coins whose unspent-ness can't be
      // verified make the rule skip — that is the pruning tradeoff
      'btc:rule-blockctx-inputs-available': ({ spending }) =>
        spending.missing.length > 0 ? false
          : spending.valueUnresolved > 0 || spending.unverified > 0 ? null : true,
      'btc:rule-blockctx-fees': ({ spending }) =>
        spending.deficits.length > 0 ? false
          : spending.valueUnresolved > 0 ? null : true,
      // lockTime 0 and the all-final-sequences escape need no context; a
      // time-based lockTime needs median-time-past, which a caller may lack
      'btc:rule-blockctx-finality': ({ block, height, mtp }) => {
        let unknown = false;
        for (const tx of block.transactions) {
          if (tx.lockTime === 0) continue;
          if (tx.inputs.every((i) => i.sequence === 0xffffffff)) continue;
          if (tx.lockTime < 500000000) {
            if (tx.lockTime >= height) return false;
          } else if (mtp == null) unknown = true;
          else if (tx.lockTime >= mtp) return false;
        }
        return unknown ? null : true;
      },
      'btc:rule-blockctx-coinbase-maturity': ({ spending }) =>
        spending.premature.length > 0 ? false
          : spending.maturityUnknown > 0 ? null : true,
      // the full sigop cost, as Core's ConnectBlock: too much among the inputs we
      // can see is a definite failure; under the limit with some unseen skips
      'btc:rule-blockctx-sigops': ({ block, height, spending }) => {
        if (!this.scriptEngine) return null;
        const flags = this.scriptFlags(height, this.codec.blockHash(block.header));
        const cost = spending.resolvedInputs.reduce((s, { tx, inIndex, prevout }) =>
          s + this.spentSigOpCost(prevout.scriptPubKey, tx.inputs[inIndex].scriptSig, tx.witness?.[inIndex], flags),
        4 * this.blockLegacySigOps(block));
        return cost > params.maxBlockSigopsCost ? false : spending.valueUnresolved > 0 ? null : true;
      },
      // BIP68/112 relative lock-time: definite violations fail; height-based
      // locks on out-of-window coins and all time-based locks skip honestly
      'btc:rule-blockctx-sequence-locks': ({ spending }) =>
        spending.seqlockViolations.length > 0 ? false
          : spending.seqlockUnknown > 0 ? null : true,
      // real script + signature verification of every resolvable input;
      // pruned-away prevouts and taproot inputs skip honestly
      'btc:rule-blockctx-scripts': ({ block, spending, height }) => {
        if (!this.interpreter) return null;
        const flags = this.scriptFlags(height, this.codec.blockHash(block.header));
        // Knots' unified opt-in sighash applies from the height the chain's
        // unifiedSighashParam names (the BLAKE2b fork height); before it, and
        // on chains without the parameter, an opted-in signature reads legacy.
        const usp = this.params.unifiedSighashParam;
        const unifiedSighash = !!usp && height != null && height >= this.params[usp];
        let unsupported = 0;
        const byTx = new Map();
        for (const ri of spending.resolvedInputs) {
          if (!byTx.has(ri.tx)) byTx.set(ri.tx, new Map());
          byTx.get(ri.tx).set(ri.inIndex, ri.prevout);
        }
        for (const [tx, resolved] of byTx) {
          // taproot sighash commits to every input's prevout, so the full
          // array is only available when the whole tx resolved
          const allPrevouts = resolved.size === tx.inputs.length
            ? tx.inputs.map((_, i) => resolved.get(i)) : null;
          const cache = {}; // the hashes all inputs of this tx share
          for (const [inIndex, prevout] of resolved) {
            const v = this.interpreter.verifyInput(tx, inIndex, prevout, allPrevouts, flags, { unifiedSighash, cache });
            if (v.ok === false) return false;
            if (v.ok === null) unsupported++;
          }
        }
        return (spending.valueUnresolved > 0 || unsupported > 0) ? null : true;
      },
      'btc:rule-blockctx-coinbase-amount': ({ block, height, spending }) =>
        spending.valueUnresolved > 0 ? null
          : block.transactions[0].outputs.reduce((s, o) => s + o.value, 0)
            <= this.subsidy(height) + spending.fees,
      // Core's CheckWitnessMalleation. The block hash doesn't cover witness data, so
      // without a commitment (or before segwit) there may be none at all.
      'btc:rule-blockctx-witness-commitment': ({ block, height }) => {
        const active = height == null || height >= (params.segwitHeight ?? 0);
        const commitment = active ? this.witnessCommitment(block.transactions[0]) : null;
        if (!commitment) return block.transactions.some((tx) => tx.witness?.some((s) => s.length > 0)) ? false : null;
        const items = block.transactions[0].witness?.[0] ?? []; // the reserved value: one item of 32 bytes
        return items.length === 1 && items[0].length === 64 && commitment === this.witnessCommitmentHash(block);
      },
    };
  }

  static fromSchemas(codec, chainSchema, validateSchema, scriptSchema = null, network = 'btc:mainnet') {
    const params = chainSchema['@graph'].find((n) => n['@id'] === network);
    if (!params) throw new Error(`unknown network: ${network}`);
    codec.setChainParams?.(params); // variants + PoW hash follow the chain
    const set = (phase) => validateSchema['@graph'].find((n) => n['@type'] === 'RuleSet' && n.phase === phase);
    const scriptEngine = scriptSchema
      ? ScriptEngine.fromSchemas(scriptSchema, chainSchema, network)
      : null;
    const limits = scriptSchema?.['@graph'].find((n) => n['@id'] === 'btc:scriptLimits');
    const interpreter = scriptEngine
      ? new ScriptInterpreter(codec, scriptEngine, limits)
      : null;
    return new BlockEngine(codec, params, {
      transaction: set('transaction'),
      block: set('block'),
      blockContext: set('block-context'),
    }, scriptEngine, interpreter);
  }

  // Legacy signature-operation count (Bitcoin Core's GetSigOpCount with
  // fAccurate=false): CHECKSIG(VERIFY) counts 1, CHECKMULTISIG(VERIFY) 20.
  legacySigOps(scriptHex) { return this.#countSigOps(scriptHex, false); }

  blockLegacySigOps(block) {
    return block.transactions.reduce((s, tx) =>
      s + tx.inputs.reduce((a, i) => a + this.legacySigOps(i.scriptSig), 0)
        + tx.outputs.reduce((a, o) => a + this.legacySigOps(o.scriptPubKey), 0), 0);
  }

  // `accurate`: a CHECKMULTISIG straight after OP_1..OP_16 counts that many keys instead of 20.
  #countSigOps(scriptHex, accurate) {
    let n = 0, last = null;
    for (const op of this.scriptEngine.parse(scriptHex)) {
      if (op.name === 'OP_CHECKSIG' || op.name === 'OP_CHECKSIGVERIFY') n += 1;
      else if (op.name === 'OP_CHECKMULTISIG' || op.name === 'OP_CHECKMULTISIGVERIFY') {
        n += accurate && last >= 0x51 && last <= 0x60 ? last - 0x50 : 20;
      }
      last = op.code;
    }
    return n;
  }

  // What spending `scriptPubKey` adds to the block's sigop cost, on top of the legacy count: a P2SH
  // redeem script's sigops times 4, and a v0 witness program's times 1 (Core's GetP2SHSigOpCount and
  // CountWitnessSigOps). Taproot adds nothing: tapscript has its own budget.
  spentSigOpCost(scriptPubKey, scriptSig, witness = [], flags = new Set(['P2SH', 'WITNESS'])) {
    let program = witnessProgram(scriptPubKey), cost = 0;
    if (flags.has('P2SH') && /^a914[0-9a-f]{40}87$/.test(scriptPubKey)) {
      const pushes = this.scriptEngine.parse(scriptSig);
      if (pushes.some((op) => op.error || op.code > 0x60)) return 0;
      const redeem = pushes.at(-1)?.data ?? ''; // OP_0 and OP_1..OP_16 leave no script to count
      cost = 4 * this.#countSigOps(redeem, true);
      program = witnessProgram(redeem);
    }
    if (!flags.has('WITNESS') || program?.version !== 0) return cost;
    if (program.program.length === 40) return cost + 1; // P2WPKH
    if (program.program.length === 64 && witness.length) return cost + this.#countSigOps(witness.at(-1), true); // P2WSH
    return cost;
  }

  // ---- consensus arithmetic ----

  subsidy(height) {
    const halvings = Math.floor(height / this.params.halvingInterval);
    return halvings >= 64 ? 0 : Math.floor(this.params.initialSubsidy / 2 ** halvings);
  }

  blockWeight(block) {
    const total = this.codec.encode('Block', block).length;
    const legacy = block.transactions.reduce(
      (s, tx) => s + this.codec.encode('Transaction', tx, { legacy: true }).length,
      this.codec.encode('BlockHeader', block.header).length + this.#varintSize(block.transactions.length));
    return 3 * legacy + total;
  }

  // The script flags a block is checked under, as Core's GetBlockScriptFlags: P2SH, WITNESS and TAPROOT
  // always (bar the listed exceptions), the others from their activation heights. Policy-only flags
  // (LOW_S, NULLFAIL, …) are not consensus and never appear. Without a height every rule is on.
  scriptFlags(height, hash) {
    const flags = new Set(this.params.scriptFlagExceptions?.[hash] ?? ['P2SH', 'WITNESS', 'TAPROOT']);
    const from = (activation, flag) => { if (height == null || height >= (activation ?? 0)) flags.add(flag); };
    from(this.params.bip66Height, 'DERSIG');
    from(this.params.bip65Height, 'CHECKLOCKTIMEVERIFY');
    from(this.params.csvHeight, 'CHECKSEQUENCEVERIFY');
    from(this.params.segwitHeight, 'NULLDUMMY'); // BIP147 came with segwit
    return flags;
  }

  #varintSize(n) { return n < 0xfd ? 1 : n <= 0xffff ? 3 : n <= 0xffffffff ? 5 : 9; }

  // The witness commitment carried in a coinbase output: the last output
  // whose scriptPubKey starts OP_RETURN 0x24 0xaa21a9ed; returns the 32-byte
  // commitment hex, or null.
  witnessCommitment(coinbaseTx) {
    for (let i = coinbaseTx.outputs.length - 1; i >= 0; i--) {
      const spk = coinbaseTx.outputs[i].scriptPubKey;
      if (spk.startsWith('6a24aa21a9ed') && spk.length >= 12 + 64) {
        return spk.slice(12, 12 + 64);
      }
    }
    return null;
  }

  // dsha256(witness merkle root || witness reserved value). The coinbase
  // wtxid is defined as all zeros; the reserved value comes from the
  // coinbase's own witness stack (usually 32 zero bytes).
  witnessCommitmentHash(block) {
    const wtxids = block.transactions.map((tx, i) =>
      i === 0 ? NULL_TXID : this.codec.wtxid(tx));
    const root = hexToBytes(this.codec.merkleRoot(wtxids)).reverse();
    const reserved = hexToBytes(block.transactions[0].witness?.[0]?.[0] ?? '00'.repeat(32));
    const cat = new Uint8Array(64);
    cat.set(root); cat.set(reserved, 32);
    return bytesToHex(dsha256(cat));
  }

  // ---- ruleset execution ----

  // Overlay rules bind their checks here, by phase: {transaction, block, blockContext}.
  registerChecks({ transaction = {}, block = {}, blockContext = {} } = {}) {
    Object.assign(this.txChecks, transaction);
    Object.assign(this.blockChecks, block);
    Object.assign(this.contextChecks, blockContext);
  }

  #run(ruleSet, checks, ctx) {
    const results = ruleSet.rules.map((rule) => {
      let outcome;
      const check = checks[rule['@id']];
      if (!check) throw new Error(`no check registered for ${rule['@id']}`);
      if (rule.activationParam && ctx.height != null
          && ctx.height < this.params[rule.activationParam]) {
        outcome = null; // not yet activated at this height
      } else {
        outcome = check(ctx);
      }
      return {
        rule: rule['@id'],
        label: rule.label,
        ok: outcome,
        error: outcome === false ? rule.errorCode : null,
      };
    });
    return { ok: results.every((r) => r.ok !== false), results };
  }

  validateTransaction(tx, coinbase = false) {
    return this.#run(this.ruleSets.transaction, this.txChecks, { tx, coinbase });
  }

  validateBlockStructure(block) {
    const txids = block.transactions.map((tx) => this.codec.txid(tx));
    return this.#run(this.ruleSets.block, this.blockChecks, { block, txids });
  }

  // Walk the block's transactions in order, resolving each input against
  // (1) coins created earlier in the window or block — availability proven,
  // (2) externally supplied prevout transactions — value known, unspent-ness
  //     unverifiable in a pruned window ("unverified"),
  // (3) nothing — "valueUnresolved".
  // Definite violations land in `missing` (double spend within the window
  // or block, or a vout that does not exist on a known transaction).
  // Does not mutate utxo.
  #resolveSpending(block, utxo, external, height) {
    const spentHere = new Set();
    const createdHere = new Map();
    let fees = 0, valueUnresolved = 0, unverified = 0, maturityUnknown = 0, seqlockUnknown = 0;
    const missing = [], deficits = [], premature = [], resolvedInputs = [], seqlockViolations = [];
    // BIP68 nSequence fields
    const SEQ_DISABLE = 0x80000000, SEQ_TYPE = 0x00400000, SEQ_MASK = 0x0000ffff;

    block.transactions.forEach((tx, i) => {
      const txid = this.codec.txid(tx);
      if (i > 0) {
        let inSum = 0, valuesOk = true;
        tx.inputs.forEach((inp, inIndex) => {
          const key = keyOf(inp.prevout);
          if (spentHere.has(key)) {
            missing.push(key); valuesOk = false;
          } else {
            let coinHeight = null;
            const coin = createdHere.get(key) ?? utxo.get(key);
            if (coin) {
              inSum += coin.output.value;
              resolvedInputs.push({ tx, inIndex, prevout: coin.output });
              coinHeight = coin.height;
              if (coin.coinbase && height - coin.height < this.params.coinbaseMaturity) {
                premature.push(key);
              }
            } else {
              const ext = external.get(inp.prevout.txid);
              const out = ext?.outputs[inp.prevout.vout];
              if (out) {
                inSum += out.value; unverified++;
                resolvedInputs.push({ tx, inIndex, prevout: out });
                // out-of-window coin: creation height (and coinbase-ness) unknown
                if (isCoinbase(ext)) maturityUnknown++;
              } else if (ext) { missing.push(key); valuesOk = false; }
              else { valueUnresolved++; valuesOk = false; }
            }
            // BIP68 relative lock-time: only for v2 txs with the disable flag clear
            if ((tx.version >>> 0) >= 2 && (inp.sequence & SEQ_DISABLE) === 0) {
              const value = inp.sequence & SEQ_MASK;
              if (value > 0) {
                if (inp.sequence & SEQ_TYPE) seqlockUnknown++;   // time-based: no per-coin MTP in this context
                else if (coinHeight == null) seqlockUnknown++;   // height-based but coin height unknown
                else if (height < coinHeight + value) seqlockViolations.push(key);
              }
            }
          }
          spentHere.add(key);
        });
        const outSum = tx.outputs.reduce((s, o) => s + o.value, 0);
        if (valuesOk) {
          if (inSum < outSum) deficits.push(txid);
          else fees += inSum - outSum;
        }
      }
      tx.outputs.forEach((output, vout) => {
        if (!isUnspendable(output.scriptPubKey, this.maxScriptSize)) {
          createdHere.set(`${txid}:${vout}`, { output, coinbase: i === 0, height });
        }
      });
    });
    return { fees, missing, deficits, premature, valueUnresolved, unverified, maturityUnknown,
      seqlockViolations, seqlockUnknown, resolvedInputs };
  }

  validateBlockContext(block, { height, utxo = new Map(), external = new Map(), mtp = null }) {
    const spending = this.#resolveSpending(block, utxo, external, height);
    const verdict = this.#run(this.ruleSets.blockContext, this.contextChecks,
      { block, height, spending, mtp });
    return { ...verdict, spending };
  }

  // Apply a fully-validated block to the UTXO window map (mutates).
  // Returns {created, spent} counts.
  applyBlock(utxo, block, height) {
    let created = 0, spent = 0;
    block.transactions.forEach((tx, i) => {
      if (i > 0) {
        for (const inp of tx.inputs) {
          if (utxo.delete(keyOf(inp.prevout))) spent++;
        }
      }
      const txid = this.codec.txid(tx);
      tx.outputs.forEach((output, vout) => {
        if (!isUnspendable(output.scriptPubKey, this.maxScriptSize)) { // unspendable (OP_RETURN, or over MAX_SCRIPT_SIZE): not a coin, as in Core
          utxo.set(`${txid}:${vout}`, {
            outpoint: { txid, vout }, output, height, coinbase: i === 0,
          });
          created++;
        }
      });
    });
    return { created, spent };
  }
}
