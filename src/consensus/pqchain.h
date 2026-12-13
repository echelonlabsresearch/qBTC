// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_PQCHAIN_H
#define BITCOIN_CONSENSUS_PQCHAIN_H

#include <uint256.h>

#include <optional>
#include <span>
#include <vector>

class CCoinsViewCache;
class COutPoint;
class CScript;
class CScriptWitness;
class CTransaction;
class CTxIn;
class CTxOut;
class TxValidationState;

/**
 * Consensus rules for migrating coins from ECDSA/Schnorr outputs to
 * post-quantum outputs, following the two phases of BIP 361.
 *
 * Phase A: no new coins may be locked by a quantum-vulnerable script. Every
 * new output is either provably unspendable or one of the two post-quantum
 * output types: a 32-byte witness program of version 3 or 4. Undefined
 * witness versions and program sizes are not allowed, because nothing
 * restricts who may spend them.
 *
 * Phase B: ECDSA and Schnorr signature checks fail, which freezes coins that
 * were not migrated. One way out remains for coins whose public key or script
 * was never published, the rescue: the owner first confirms a commitment to
 * the spend, waits, and then makes the spend. Someone who learns the key from
 * the spend itself cannot produce a commitment that is old enough.
 */

/** Whether a new output with this script is allowed in phase A. */
bool IsPQPhaseAOutput(const CScript& script_pubkey);

/** Phase A check for all outputs of a transaction. */
bool CheckPQPhaseAOutputs(const CTransaction& tx, TxValidationState& state);

/**
 * A rescue commitment output is a witness v4 output whose script starts with
 * a 32-byte push followed by OP_DROP. The 32 bytes are the commitment; the
 * rest of the script says who may spend the output, typically
 * `<key hash> OP_CHECKSIG` for the committer's own post-quantum key.
 *
 * @param[in] txin   An input.
 * @param[in] spent  The output that input spends.
 * @returns the commitment, if the input spends a rescue commitment output.
 */
std::optional<uint256> GetRescueCommitment(const CTxIn& txin, const CTxOut& spent);

/** The commitment value read from the start of a post-quantum script, if it has one. */
std::optional<uint256> GetRescueCommitment(const CScript& pq_script);

/**
 * The commitment that rescues one input.
 *
 * @param[in] secret   What the input reveals and nobody but the owner knew:
 *                     the public key of a P2PKH or P2WPKH output, the redeem
 *                     script of a P2SH output, the witness script of a P2WSH
 *                     output.
 * @param[in] prevout  The coin being rescued.
 * @param[in] outputs  The outputs of the spending transaction. Committing to
 *                     them means the coin can only go where the owner decided
 *                     before anything was revealed.
 */
uint256 ComputeRescueCommitment(std::span<const unsigned char> secret, const COutPoint& prevout, const std::vector<CTxOut>& outputs);

/** The secret of ComputeRescueCommitment as an input reveals it: its last
 *  witness item, or without a witness the last push of its scriptSig. */
std::optional<std::vector<unsigned char>> GetRescueSecret(const CTxIn& txin);

/** Whether an output type can be rescued at all. Outputs that carry their
 *  public key in the open (P2PK, bare multisig, P2TR) cannot. */
bool IsRescuableOutput(const CScript& script_pubkey);

/**
 * For each input, whether a rescue commitment spent by the same transaction
 * covers it. Such inputs may still be authorized by ECDSA in phase B.
 *
 * The result only depends on the transaction and the outputs it spends.
 * Whether the commitment is old enough is checked by
 * CheckRescueCommitmentMaturity.
 */
std::vector<bool> GetRescuedInputs(const CTransaction& tx, const std::vector<CTxOut>& spent_outputs);

/**
 * A rescue commitment output cannot be spent until `delay` blocks after the
 * one that created it.
 *
 * @param[in] spend_height  Height of the block the transaction is (or would be) in.
 */
bool CheckRescueCommitmentMaturity(const CTransaction& tx, TxValidationState& state, const CCoinsViewCache& inputs, int spend_height, int delay);

/** Largest factor by which post-quantum witness data may be discounted. */
static constexpr int MAX_PQ_WITNESS_DISCOUNT{8};

/**
 * Set the factor by which this chain discounts the witness data of inputs
 * that spend post-quantum outputs (1: no discount). Like the sighash fork id
 * it is process-wide, because sizes of blocks and network messages follow
 * from it where no chain parameters are at hand.
 */
void SetPQWitnessDiscount(int discount);
int GetPQWitnessDiscount();

/** Largest serialized block on this chain: the limit grows with the discount. */
unsigned int MaxBlockSerializedSize();

/**
 * Number of witness bytes of one input that the discount applies to, given
 * the output script it spends. Decided by the shape of the witness alone,
 * without running a script, so that nodes that skip script checks agree.
 *
 *  - Witness version 3: the signature and the public key.
 *  - Witness version 4: items the size of a public key with a signature, at
 *    most one per signature-checking opcode in the script.
 *
 * An annex and the script itself are not discounted.
 */
int64_t GetPQDiscountableWitnessSize(const CScript& spent_script, const CScriptWitness& witness);

/**
 * How much lighter than GetTransactionWeight() a transaction is under the
 * discount: its discountable bytes d count as ceil(d / discount) weight units
 * instead of d.
 */
int64_t GetPQWitnessWeightReduction(const CTransaction& tx, const CCoinsViewCache& inputs, int discount);

#endif // BITCOIN_CONSENSUS_PQCHAIN_H
