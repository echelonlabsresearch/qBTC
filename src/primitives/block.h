// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PRIMITIVES_BLOCK_H
#define BITCOIN_PRIMITIVES_BLOCK_H

#include <primitives/transaction.h>
#include <serialize.h>
#include <uint256.h>
#include <util/time.h>

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

/** Bit of the block version that says the header carries an auxiliary proof of work. */
static constexpr int32_t VERSION_AUXPOW{1 << 8};
/** The chain id of a merge-mined chain sits in the block version from this bit up. */
static constexpr int32_t VERSION_CHAIN_START{1 << 16};
/** Chain ids at or above this value could collide with the version of a
 *  parent-chain block that signals with BIP 9 style top bits. */
static constexpr int32_t MAX_AUXPOW_CHAIN_ID{0x1fff};

/**
 * Whether the selected chain is merge-mined. On such a chain a header whose
 * version has VERSION_AUXPOW set is followed by a CAuxPow on the wire and on
 * disk. On any other chain the bit has no meaning and headers are 80 bytes.
 *
 * Like the sighash fork id this is a constant of the selected chain: it is
 * set once, when chain parameters are selected.
 */
void SetAuxpowHeaders(bool enabled);
bool AuxpowHeadersEnabled();

/** The 80 bytes that are hashed to give a block its identity. */
class CPureBlockHeader
{
public:
    // header
    int32_t nVersion;
    uint256 hashPrevBlock;
    uint256 hashMerkleRoot;
    uint32_t nTime;
    uint32_t nBits;
    uint32_t nNonce;

    CPureBlockHeader()
    {
        SetNull();
    }

    SERIALIZE_METHODS(CPureBlockHeader, obj) { READWRITE(obj.nVersion, obj.hashPrevBlock, obj.hashMerkleRoot, obj.nTime, obj.nBits, obj.nNonce); }

    void SetNull()
    {
        nVersion = 0;
        hashPrevBlock.SetNull();
        hashMerkleRoot.SetNull();
        nTime = 0;
        nBits = 0;
        nNonce = 0;
    }

    bool IsNull() const
    {
        return (nBits == 0);
    }

    uint256 GetHash() const;

    NodeSeconds Time() const
    {
        return NodeSeconds{std::chrono::seconds{nTime}};
    }

    int64_t GetBlockTime() const
    {
        return (int64_t)nTime;
    }

    /** Whether the version says an auxiliary proof of work follows the header. */
    bool IsAuxpow() const { return (nVersion & VERSION_AUXPOW) != 0; }

    /** The merged-mining chain id encoded in the version. */
    int32_t GetChainId() const { return nVersion >> 16; }
};

/**
 * Auxiliary proof of work: evidence that a block of another chain (the parent
 * chain, in practice Bitcoin) committed to this chain's block in its coinbase
 * and has a hash below this chain's target. Miners of the parent chain can
 * thereby secure this chain with the hashes they compute anyway.
 *
 * The serialization is the one used by existing merged-mining software.
 */
class CAuxPow
{
public:
    /** The parent block's coinbase transaction. Its first input's scriptSig
     *  contains the merged-mining commitment. */
    CTransactionRef coinbase_tx{MakeTransactionRef(CMutableTransaction{})};
    /** Merkle branch connecting the coinbase to the parent block's merkle root. */
    std::vector<uint256> merkle_branch;
    /** Merkle branch connecting this chain's block hash to the root committed
     *  in the coinbase, for miners that merge-mine several chains at once. */
    std::vector<uint256> chain_merkle_branch;
    /** Position of this chain's block in that tree. */
    int32_t chain_index{0};
    /** Header of the parent block, the one whose hash is the proof of work. */
    CPureBlockHeader parent_block;

    SERIALIZE_METHODS(CAuxPow, obj)
    {
        // Two fields are kept for format compatibility only: the block hash
        // of the coinbase (never used) and its index, which is always zero.
        uint256 unused_block_hash;
        int32_t coinbase_index{0};
        READWRITE(TX_NO_WITNESS(obj.coinbase_tx), unused_block_hash, obj.merkle_branch, coinbase_index);
        READWRITE(obj.chain_merkle_branch, obj.chain_index, obj.parent_block);
    }

    /**
     * Check that this proof commits to `block_hash` for the chain `chain_id`.
     * This does not check the amount of work; that is the parent block's
     * hash against the target.
     *
     * @param[out] reason  Set to a short description when the check fails.
     */
    bool Check(const uint256& block_hash, int32_t chain_id, std::string& reason) const;

    /** The slot a chain must use in a merged-mining tree of the given height.
     *  It is fixed by the nonce and the chain id, so that one parent block
     *  cannot commit to two blocks of the same chain. */
    static int32_t ExpectedIndex(uint32_t nonce, int32_t chain_id, unsigned merkle_height);

    /** Root of a merkle branch for a leaf at the given index. */
    static uint256 MerkleBranchRoot(uint256 hash, const std::vector<uint256>& branch, int32_t index);
};

/** Block version on a merge-mined chain, without the auxiliary proof flag. */
inline int32_t AuxpowChainVersion(int32_t chain_id) { return chain_id * VERSION_CHAIN_START | 4; }

/** Largest coinbase transaction accepted in an auxiliary proof of work, in
 *  bytes. It bounds the size of a header, which is stored and relayed for
 *  every block. */
static constexpr size_t MAX_AUXPOW_COINBASE_SIZE{100'000};
/** Longest merkle branches accepted in an auxiliary proof of work. */
static constexpr size_t MAX_AUXPOW_MERKLE_BRANCH{32};

/** Nodes collect new transactions into a block, hash them into a hash tree,
 * and scan through nonce values to make the block's hash satisfy proof-of-work
 * requirements.  When they solve the proof-of-work, they broadcast the block
 * to everyone and the block is added to the block chain.  The first transaction
 * in the block is a special one that creates a new coin owned by the creator
 * of the block.
 *
 * On a merge-mined chain the proof of work may instead be an auxiliary one,
 * carried after the 80 header bytes. It is not part of the block hash.
 */
class CBlockHeader : public CPureBlockHeader
{
public:
    //! Auxiliary proof of work, present exactly when the version says so.
    std::shared_ptr<const CAuxPow> auxpow;

    CBlockHeader()
    {
        SetNull();
    }

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << AsBase<CPureBlockHeader>(*this);
        if (AuxpowHeadersEnabled() && IsAuxpow()) {
            // A header that claims an auxiliary proof must have one to serialize.
            static const CAuxPow empty{};
            s << (auxpow ? *auxpow : empty);
        }
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> AsBase<CPureBlockHeader>(*this);
        if (AuxpowHeadersEnabled() && IsAuxpow()) {
            auto proof{std::make_shared<CAuxPow>()};
            s >> *proof;
            auxpow = std::move(proof);
        } else {
            auxpow.reset();
        }
    }

    void SetNull()
    {
        CPureBlockHeader::SetNull();
        auxpow.reset();
    }
};


class CBlock : public CBlockHeader
{
public:
    // network and disk
    std::vector<CTransactionRef> vtx;

    // Memory-only flags for caching expensive checks
    mutable bool fChecked;                            // CheckBlock()
    mutable bool m_checked_witness_commitment{false}; // CheckWitnessMalleation()
    mutable bool m_checked_merkle_root{false};        // CheckMerkleRoot()

    CBlock()
    {
        SetNull();
    }

    CBlock(const CBlockHeader &header)
    {
        SetNull();
        *(static_cast<CBlockHeader*>(this)) = header;
    }

    SERIALIZE_METHODS(CBlock, obj)
    {
        READWRITE(AsBase<CBlockHeader>(obj), obj.vtx);
    }

    void SetNull()
    {
        CBlockHeader::SetNull();
        vtx.clear();
        fChecked = false;
        m_checked_witness_commitment = false;
        m_checked_merkle_root = false;
    }

    std::string ToString() const;
};

/** Describes a place in the block chain to another node such that if the
 * other node doesn't have the same branch, it can find a recent common trunk.
 * The further back it is, the further before the fork it may be.
 */
struct CBlockLocator
{
    /** Historically CBlockLocator's version field has been written to network
     * streams as the negotiated protocol version and to disk streams as the
     * client version, but the value has never been used.
     *
     * Hard-code to the highest protocol version ever written to a network stream.
     * SerParams can be used if the field requires any meaning in the future,
     **/
    static constexpr int DUMMY_VERSION = 70016;

    std::vector<uint256> vHave;

    CBlockLocator() = default;

    explicit CBlockLocator(std::vector<uint256>&& have) : vHave(std::move(have)) {}

    SERIALIZE_METHODS(CBlockLocator, obj)
    {
        int nVersion = DUMMY_VERSION;
        READWRITE(nVersion);
        READWRITE(obj.vHave);
    }

    void SetNull()
    {
        vHave.clear();
    }

    bool IsNull() const
    {
        return vHave.empty();
    }
};

#endif // BITCOIN_PRIMITIVES_BLOCK_H
