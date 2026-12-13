// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pow.h>

#include <arith_uint256.h>
#include <chain.h>
#include <primitives/block.h>
#include <uint256.h>
#include <util/check.h>

#include <algorithm>
#include <string>

unsigned int GetNextWorkRequired(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params& params)
{
    assert(pindexLast != nullptr);
    unsigned int nProofOfWorkLimit = UintToArith256(params.powLimit).GetCompact();

    // Blocks above the anchor use the per-block ASERT adjustment.
    if (params.AsertAnchorHeight >= 0 && pindexLast->nHeight >= params.AsertAnchorHeight) {
        const CBlockIndex* anchor{pindexLast->GetAncestor(params.AsertAnchorHeight)};
        assert(anchor);
        arith_uint256 anchor_target;
        anchor_target.SetCompact(anchor->nBits);
        // The schedule starts at the anchor's parent. A genesis anchor has
        // none, so it is taken to have been found exactly on schedule.
        const int64_t anchor_parent_time{anchor->pprev ? anchor->pprev->GetBlockTime() : anchor->GetBlockTime() - params.nPowTargetSpacing};
        return CalculateASERT(anchor_target, params.nPowTargetSpacing,
                              pindexLast->GetBlockTime() - anchor_parent_time,
                              pindexLast->nHeight - anchor->nHeight,
                              UintToArith256(params.powLimit), params.nAsertHalfLife).GetCompact();
    }

    // Only change once per difficulty adjustment interval
    if ((pindexLast->nHeight+1) % params.DifficultyAdjustmentInterval() != 0)
    {
        if (params.fPowAllowMinDifficultyBlocks)
        {
            // Special difficulty rule for testnet:
            // If the new block's timestamp is more than 2* 10 minutes
            // then it MUST be a min-difficulty block.
            if (pblock->GetBlockTime() > pindexLast->GetBlockTime() + params.nPowTargetSpacing*2)
                return nProofOfWorkLimit;
            else
            {
                // Return the last non-special-min-difficulty-rules-block
                const CBlockIndex* pindex = pindexLast;
                while (pindex->pprev && pindex->nHeight % params.DifficultyAdjustmentInterval() != 0 && pindex->nBits == nProofOfWorkLimit)
                    pindex = pindex->pprev;
                return pindex->nBits;
            }
        }
        return pindexLast->nBits;
    }

    // Go back by what we want to be 14 days worth of blocks
    int nHeightFirst = pindexLast->nHeight - (params.DifficultyAdjustmentInterval()-1);
    assert(nHeightFirst >= 0);
    const CBlockIndex* pindexFirst = pindexLast->GetAncestor(nHeightFirst);
    assert(pindexFirst);

    return CalculateNextWorkRequired(pindexLast, pindexFirst->GetBlockTime(), params);
}

unsigned int CalculateNextWorkRequired(const CBlockIndex* pindexLast, int64_t nFirstBlockTime, const Consensus::Params& params)
{
    if (params.fPowNoRetargeting)
        return pindexLast->nBits;

    // Limit adjustment step
    int64_t nActualTimespan = pindexLast->GetBlockTime() - nFirstBlockTime;
    if (nActualTimespan < params.nPowTargetTimespan/4)
        nActualTimespan = params.nPowTargetTimespan/4;
    if (nActualTimespan > params.nPowTargetTimespan*4)
        nActualTimespan = params.nPowTargetTimespan*4;

    // Retarget
    const arith_uint256 bnPowLimit = UintToArith256(params.powLimit);
    arith_uint256 bnNew;

    // Special difficulty rule for Testnet4
    if (params.enforce_BIP94) {
        // Here we use the first block of the difficulty period. This way
        // the real difficulty is always preserved in the first block as
        // it is not allowed to use the min-difficulty exception.
        int nHeightFirst = pindexLast->nHeight - (params.DifficultyAdjustmentInterval()-1);
        const CBlockIndex* pindexFirst = pindexLast->GetAncestor(nHeightFirst);
        bnNew.SetCompact(pindexFirst->nBits);
    } else {
        bnNew.SetCompact(pindexLast->nBits);
    }

    bnNew *= nActualTimespan;
    bnNew /= params.nPowTargetTimespan;

    if (bnNew > bnPowLimit)
        bnNew = bnPowLimit;

    return bnNew.GetCompact();
}

arith_uint256 CalculateASERT(const arith_uint256& ref_target, int64_t spacing, int64_t time_diff, int64_t height_diff, const arith_uint256& pow_limit, int64_t half_life)
{
    assert(ref_target > 0 && ref_target <= pow_limit);
    assert(height_diff >= 0);
    assert(half_life > 0);

    // How far the latest block is behind (positive) or ahead of (negative) schedule.
    const int64_t drift{std::clamp<int64_t>(time_diff - spacing * (height_diff + 1), -(int64_t{1} << 46), int64_t{1} << 46)};
    // The exponent of two, in 16.16 fixed point.
    const int64_t exponent{(drift * 65536) / half_life};
    int64_t shifts{exponent >> 16};
    const uint64_t frac{static_cast<uint16_t>(exponent)};
    assert(exponent == shifts * 65536 + static_cast<int64_t>(frac));

    // 65536 * 2^(frac/65536), by a cubic approximation that is exact in integers.
    const uint32_t factor{static_cast<uint32_t>(65536 + ((195766423245049ULL * frac +
                                                          971821376ULL * frac * frac +
                                                          5127ULL * frac * frac * frac +
                                                          (uint64_t{1} << 47)) >> 48))};

    // next = ref_target * factor * 2^(shifts - 16). The factor needs 17 bits
    // of headroom; a target too large for that gives up its low bits first.
    arith_uint256 next;
    shifts -= 16;
    if (ref_target.bits() > 256 - 17) {
        next = (ref_target >> 17) * factor;
        shifts += 17;
    } else {
        next = ref_target * factor;
    }

    if (shifts <= 0) {
        next = shifts <= -256 ? arith_uint256{0} : next >> static_cast<unsigned int>(-shifts);
    } else if (shifts >= 256 || next.bits() + shifts > 256) {
        next = pow_limit;
    } else {
        next <<= static_cast<unsigned int>(shifts);
    }

    if (next == 0) return arith_uint256{1};
    if (next > pow_limit) return pow_limit;
    return next;
}

// Check that on difficulty adjustments, the new difficulty does not increase
// or decrease beyond the permitted limits.
bool PermittedDifficultyTransition(const Consensus::Params& params, int64_t height, uint32_t old_nbits, uint32_t new_nbits)
{
    if (params.fPowAllowMinDifficultyBlocks) return true;
    // ASERT changes the target with every block, by an amount that depends on timestamps.
    if (params.AsertAnchorHeight >= 0 && height > params.AsertAnchorHeight) return true;

    if (height % params.DifficultyAdjustmentInterval() == 0) {
        int64_t smallest_timespan = params.nPowTargetTimespan/4;
        int64_t largest_timespan = params.nPowTargetTimespan*4;

        const arith_uint256 pow_limit = UintToArith256(params.powLimit);
        arith_uint256 observed_new_target;
        observed_new_target.SetCompact(new_nbits);

        // Calculate the largest difficulty value possible:
        arith_uint256 largest_difficulty_target;
        largest_difficulty_target.SetCompact(old_nbits);
        largest_difficulty_target *= largest_timespan;
        largest_difficulty_target /= params.nPowTargetTimespan;

        if (largest_difficulty_target > pow_limit) {
            largest_difficulty_target = pow_limit;
        }

        // Round and then compare this new calculated value to what is
        // observed.
        arith_uint256 maximum_new_target;
        maximum_new_target.SetCompact(largest_difficulty_target.GetCompact());
        if (maximum_new_target < observed_new_target) return false;

        // Calculate the smallest difficulty value possible:
        arith_uint256 smallest_difficulty_target;
        smallest_difficulty_target.SetCompact(old_nbits);
        smallest_difficulty_target *= smallest_timespan;
        smallest_difficulty_target /= params.nPowTargetTimespan;

        if (smallest_difficulty_target > pow_limit) {
            smallest_difficulty_target = pow_limit;
        }

        // Round and then compare this new calculated value to what is
        // observed.
        arith_uint256 minimum_new_target;
        minimum_new_target.SetCompact(smallest_difficulty_target.GetCompact());
        if (minimum_new_target > observed_new_target) return false;
    } else if (old_nbits != new_nbits) {
        return false;
    }
    return true;
}

// Bypasses the actual proof of work check during fuzz testing with a simplified validation checking whether
// the most significant bit of the last byte of the hash is set.
bool CheckProofOfWork(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    if (EnableFuzzDeterminism()) return (hash.data()[31] & 0x80) == 0;
    return CheckProofOfWorkImpl(hash, nBits, params);
}

bool CheckHeaderProofOfWork(const CBlockHeader& header, const Consensus::Params& params)
{
    if (!AuxpowHeadersEnabled() || !header.IsAuxpow()) {
        // A proof that the version does not announce would be neither hashed nor serialized.
        if (header.auxpow) return false;
        return CheckProofOfWork(header.GetHash(), header.nBits, params);
    }
    if (!header.auxpow) return false;
    if (header.GetChainId() != params.nAuxpowChainId) return false;
    std::string reason;
    if (!header.auxpow->Check(header.GetHash(), params.nAuxpowChainId, reason)) return false;
    // The work was done on the parent block.
    return CheckProofOfWork(header.auxpow->parent_block.GetHash(), header.nBits, params);
}

std::optional<arith_uint256> DeriveTarget(unsigned int nBits, const uint256 pow_limit)
{
    bool fNegative;
    bool fOverflow;
    arith_uint256 bnTarget;

    bnTarget.SetCompact(nBits, &fNegative, &fOverflow);

    // Check range
    if (fNegative || bnTarget == 0 || fOverflow || bnTarget > UintToArith256(pow_limit))
        return {};

    return bnTarget;
}

bool CheckProofOfWorkImpl(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    auto bnTarget{DeriveTarget(nBits, params.powLimit)};
    if (!bnTarget) return false;

    // Check proof of work matches claimed amount
    if (UintToArith256(hash) > bnTarget)
        return false;

    return true;
}
