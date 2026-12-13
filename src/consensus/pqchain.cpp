// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <serialize.h>
#include <consensus/consensus.h>
#include <span>
#include <cassert>
#include <atomic>
#include <consensus/pqchain.h>

#include <coins.h>
#include <consensus/validation.h>
#include <hash.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <tinyformat.h>

#include <algorithm>

static const HashWriter HASHER_PQRESCUE{TaggedHash("PQRescue")};

bool IsPQPhaseAOutput(const CScript& script_pubkey)
{
    if (script_pubkey.IsUnspendable()) return true;
    int version;
    std::vector<unsigned char> program;
    // Exactly the two defined output types. Other witness versions, and other
    // program sizes of these versions, have no spending rules: anyone could
    // spend them.
    if (!script_pubkey.IsWitnessProgram(version, program)) return false;
    return (version == 3 && program.size() == WITNESS_V3_PROGRAM_SIZE) ||
           (version == 4 && program.size() == WITNESS_V4_PROGRAM_SIZE);
}

bool CheckPQPhaseAOutputs(const CTransaction& tx, TxValidationState& state)
{
    for (size_t i = 0; i < tx.vout.size(); ++i) {
        if (!IsPQPhaseAOutput(tx.vout[i].scriptPubKey)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-quantum-vulnerable-output",
                                 strprintf("output %u is not a post-quantum output", i));
        }
    }
    return true;
}

std::optional<uint256> GetRescueCommitment(const CScript& pq_script)
{
    // <32 bytes> OP_DROP ...
    if (pq_script.size() < 34 || pq_script[0] != 32 || pq_script[33] != OP_DROP) return std::nullopt;
    return uint256{std::span<const unsigned char>{pq_script.data() + 1, 32}};
}

std::optional<uint256> GetRescueCommitment(const CTxIn& txin, const CTxOut& spent)
{
    int version;
    std::vector<unsigned char> program;
    if (!spent.scriptPubKey.IsWitnessProgram(version, program) || version != 4 || program.size() != WITNESS_V4_PROGRAM_SIZE) return std::nullopt;
    if (txin.scriptWitness.empty()) return std::nullopt;
    const auto script_bytes{txin.scriptWitness.back()};
    return GetRescueCommitment(CScript{script_bytes.begin(), script_bytes.end()});
}

uint256 ComputeRescueCommitment(std::span<const unsigned char> secret, const COutPoint& prevout, const std::vector<CTxOut>& outputs)
{
    HashWriter outputs_hasher{};
    outputs_hasher << outputs;
    return (HashWriter{HASHER_PQRESCUE} << secret << prevout << outputs_hasher.GetSHA256()).GetSHA256();
}

std::optional<std::vector<unsigned char>> GetRescueSecret(const CTxIn& txin)
{
    if (!txin.scriptWitness.empty()) {
        const auto secret{txin.scriptWitness.back()};
        return std::vector<unsigned char>{secret.begin(), secret.end()};
    }
    std::optional<std::vector<unsigned char>> last;
    opcodetype opcode;
    std::vector<unsigned char> data;
    for (CScript::const_iterator pc{txin.scriptSig.begin()}; pc < txin.scriptSig.end();) {
        if (!txin.scriptSig.GetOp(pc, opcode, data) || opcode > OP_PUSHDATA4) return std::nullopt;
        last = data;
    }
    return last;
}

bool IsRescuableOutput(const CScript& script_pubkey)
{
    if (script_pubkey.IsPayToScriptHash()) return true;
    // P2PKH
    if (script_pubkey.size() == 25 && script_pubkey[0] == OP_DUP && script_pubkey[1] == OP_HASH160 && script_pubkey[2] == 20 &&
        script_pubkey[23] == OP_EQUALVERIFY && script_pubkey[24] == OP_CHECKSIG) return true;
    // P2WPKH and P2WSH
    int version;
    std::vector<unsigned char> program;
    return script_pubkey.IsWitnessProgram(version, program) && version == 0 &&
           (program.size() == WITNESS_V0_KEYHASH_SIZE || program.size() == WITNESS_V0_SCRIPTHASH_SIZE);
}

std::vector<bool> GetRescuedInputs(const CTransaction& tx, const std::vector<CTxOut>& spent_outputs)
{
    assert(spent_outputs.size() == tx.vin.size());
    std::vector<bool> rescued(tx.vin.size(), false);

    std::vector<uint256> commitments;
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        if (const auto commitment{GetRescueCommitment(tx.vin[i], spent_outputs[i])}) commitments.push_back(*commitment);
    }
    if (commitments.empty()) return rescued;

    for (size_t i = 0; i < tx.vin.size(); ++i) {
        if (!IsRescuableOutput(spent_outputs[i].scriptPubKey)) continue;
        const auto secret{GetRescueSecret(tx.vin[i])};
        if (!secret) continue;
        const uint256 expected{ComputeRescueCommitment(*secret, tx.vin[i].prevout, tx.vout)};
        rescued[i] = std::find(commitments.begin(), commitments.end(), expected) != commitments.end();
    }
    return rescued;
}

bool CheckRescueCommitmentMaturity(const CTransaction& tx, TxValidationState& state, const CCoinsViewCache& inputs, int spend_height, int delay)
{
    for (const CTxIn& txin : tx.vin) {
        const Coin& coin{inputs.AccessCoin(txin.prevout)};
        assert(!coin.IsSpent());
        if (!GetRescueCommitment(txin, coin.out)) continue;
        // An unconfirmed coin carries a height far above any spend height.
        if (int64_t{coin.nHeight} + delay > spend_height) {
            return state.Invalid(TxValidationResult::TX_PREMATURE_SPEND, "bad-txns-premature-spend-of-rescue-commitment",
                                 strprintf("tried to spend rescue commitment at depth %d, need %d", spend_height - int64_t{coin.nHeight}, delay));
        }
    }
    return true;
}

static std::atomic<int> g_pq_witness_discount{1};

void SetPQWitnessDiscount(int discount)
{
    assert(discount >= 1 && discount <= MAX_PQ_WITNESS_DISCOUNT);
    g_pq_witness_discount = discount;
}

int GetPQWitnessDiscount() { return g_pq_witness_discount; }

unsigned int MaxBlockSerializedSize() { return MAX_BLOCK_SERIALIZED_SIZE * GetPQWitnessDiscount(); }

int64_t GetPQDiscountableWitnessSize(const CScript& spent_script, const CScriptWitness& witness)
{
    int version;
    std::vector<unsigned char> program;
    if (!spent_script.IsWitnessProgram(version, program) || program.size() != WITNESS_V3_PROGRAM_SIZE) return 0;
    if (version != 3 && version != 4) return 0;

    // The items are views into the witness, which outlives them.
    std::vector<std::span<const unsigned char>> items{witness.begin(), witness.end()};
    std::span<const std::span<const unsigned char>> stack{items};
    // As in script verification: only a version 3 witness can carry an annex,
    // and only as a third item.
    if (version == 3 && stack.size() == 3 && !stack.back().empty() && stack.back()[0] == ANNEX_TAG) {
        stack = stack.first(stack.size() - 1);
    }
    const auto item_size{[](std::span<const unsigned char> item) {
        return int64_t(GetSizeOfCompactSize(item.size()) + item.size());
    }};

    if (version == 3) {
        if (stack.size() != 2) return 0;
        return item_size(stack[0]) + item_size(stack[1]);
    }

    if (stack.empty()) return 0;
    const CScript script{stack.back().begin(), stack.back().end()};
    stack = stack.first(stack.size() - 1);
    // Count the opcodes that can consume a signature. A script that does not
    // parse gets no discount.
    int64_t slots{0};
    opcodetype opcode;
    for (CScript::const_iterator pc{script.begin()}; pc < script.end();) {
        if (!script.GetOp(pc, opcode)) return 0;
        if (opcode == OP_CHECKSIG || opcode == OP_CHECKSIGVERIFY || opcode == OP_CHECKSIGADD) ++slots;
    }
    int64_t size{0};
    for (const auto& item : stack) {
        if (slots == 0) break;
        if (!pqsig::AlgoFromPubKeyPlusSigSize(item.size())) continue;
        size += item_size(item);
        --slots;
    }
    return size;
}

int64_t GetPQWitnessWeightReduction(const CTransaction& tx, const CCoinsViewCache& inputs, int discount)
{
    if (discount <= 1 || tx.IsCoinBase()) return 0;
    int64_t discountable{0};
    for (const CTxIn& txin : tx.vin) {
        if (txin.scriptWitness.empty()) continue;
        const Coin& coin{inputs.AccessCoin(txin.prevout)};
        if (coin.IsSpent()) continue;
        discountable += GetPQDiscountableWitnessSize(coin.out.scriptPubKey, txin.scriptWitness);
    }
    return discountable - (discountable + discount - 1) / discount;
}
