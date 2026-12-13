// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <primitives/block.h>

#include <crypto/common.h>
#include <hash.h>
#include <script/script.h>
#include <tinyformat.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <memory>
#include <sstream>

static std::atomic<bool> g_auxpow_headers{false};

void SetAuxpowHeaders(bool enabled) { g_auxpow_headers.store(enabled); }
bool AuxpowHeadersEnabled() { return g_auxpow_headers.load(std::memory_order_relaxed); }

uint256 CPureBlockHeader::GetHash() const
{
    return (HashWriter{} << *this).GetHash();
}

/** Marks the merged-mining commitment in the parent coinbase's scriptSig. */
static constexpr std::array<unsigned char, 4> MERGED_MINING_HEADER{0xfa, 0xbe, 'm', 'm'};

uint256 CAuxPow::MerkleBranchRoot(uint256 hash, const std::vector<uint256>& branch, int32_t index)
{
    for (const uint256& sibling : branch) {
        hash = (index & 1) ? Hash(sibling, hash) : Hash(hash, sibling);
        index >>= 1;
    }
    return hash;
}

int32_t CAuxPow::ExpectedIndex(uint32_t nonce, int32_t chain_id, unsigned merkle_height)
{
    // Unsigned overflow is intended; only the low bits are used.
    uint32_t rand{nonce};
    rand = rand * 1103515245 + 12345;
    rand += static_cast<uint32_t>(chain_id);
    rand = rand * 1103515245 + 12345;
    return static_cast<int32_t>(rand % (uint32_t{1} << merkle_height));
}

bool CAuxPow::Check(const uint256& block_hash, int32_t chain_id, std::string& reason) const
{
    // A block of this chain must not serve as the parent of another block of
    // this chain, or one proof of work would count twice.
    if (parent_block.GetChainId() == chain_id) {
        reason = "auxpow-parent-has-our-chain-id";
        return false;
    }
    if (chain_merkle_branch.size() > 30 || merkle_branch.size() > MAX_AUXPOW_MERKLE_BRANCH) {
        reason = "auxpow-merkle-branch-too-long";
        return false;
    }
    if (chain_index < 0 || (static_cast<uint32_t>(chain_index) >> chain_merkle_branch.size()) != 0) {
        reason = "auxpow-bad-chain-index";
        return false;
    }
    if (!coinbase_tx || coinbase_tx->vin.empty()) {
        reason = "auxpow-coinbase-missing";
        return false;
    }
    if (::GetSerializeSize(TX_NO_WITNESS(coinbase_tx)) > MAX_AUXPOW_COINBASE_SIZE) {
        reason = "auxpow-coinbase-too-large";
        return false;
    }

    // The coinbase is the first transaction of the parent block.
    if (MerkleBranchRoot(coinbase_tx->GetHash().ToUint256(), merkle_branch, 0) != parent_block.hashMerkleRoot) {
        reason = "auxpow-bad-parent-merkle-root";
        return false;
    }

    // The root of the merged-mining tree, in the byte order it has in the coinbase.
    const uint256 root{MerkleBranchRoot(block_hash, chain_merkle_branch, chain_index)};
    std::vector<unsigned char> root_bytes{root.begin(), root.end()};
    std::reverse(root_bytes.begin(), root_bytes.end());

    const CScript& script{coinbase_tx->vin[0].scriptSig};
    const auto head{std::search(script.begin(), script.end(), MERGED_MINING_HEADER.begin(), MERGED_MINING_HEADER.end())};
    if (head == script.end()) {
        reason = "auxpow-missing-merged-mining-header";
        return false;
    }
    // Exactly one commitment, so that one parent block proves one block here.
    if (std::search(head + 1, script.end(), MERGED_MINING_HEADER.begin(), MERGED_MINING_HEADER.end()) != script.end()) {
        reason = "auxpow-multiple-merged-mining-headers";
        return false;
    }
    auto pc{head + MERGED_MINING_HEADER.size()};
    if (static_cast<size_t>(script.end() - pc) < root_bytes.size() + 8 || !std::equal(root_bytes.begin(), root_bytes.end(), pc)) {
        reason = "auxpow-missing-chain-merkle-root";
        return false;
    }
    pc += root_bytes.size();

    // Tree size and nonce follow the root. Together with the chain id they
    // fix the slot this chain must occupy.
    const uint32_t tree_size{ReadLE32(&pc[0])};
    const uint32_t nonce{ReadLE32(&pc[4])};
    const unsigned merkle_height{static_cast<unsigned>(chain_merkle_branch.size())};
    if (tree_size != (uint32_t{1} << merkle_height)) {
        reason = "auxpow-bad-merkle-tree-size";
        return false;
    }
    if (chain_index != ExpectedIndex(nonce, chain_id, merkle_height)) {
        reason = "auxpow-wrong-chain-index";
        return false;
    }
    return true;
}

std::string CBlock::ToString() const
{
    std::stringstream s;
    s << strprintf("CBlock(hash=%s, ver=0x%08x, hashPrevBlock=%s, hashMerkleRoot=%s, nTime=%u, nBits=%08x, nNonce=%u, vtx=%u)\n",
        GetHash().ToString(),
        nVersion,
        hashPrevBlock.ToString(),
        hashMerkleRoot.ToString(),
        nTime, nBits, nNonce,
        vtx.size());
    for (const auto& tx : vtx) {
        s << "  " << tx->ToString() << "\n";
    }
    return s.str();
}
