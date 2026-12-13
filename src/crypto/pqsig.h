// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_PQSIG_H
#define BITCOIN_CRYPTO_PQSIG_H

#include <cstddef>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

/** The post-quantum signature algorithms of the chain.
 *
 * An output commits to the hash of a public key and not to an algorithm. The
 * algorithm follows from the size of the public key that is revealed when the
 * output is spent, so every algorithm must have a public key size of its own.
 */
namespace pqsig {

enum class Algo {
    MLDSA65,         //!< ML-DSA-65 (FIPS 204), lattice based
    SLHDSA_SHA2_128S //!< SLH-DSA-SHA2-128s (FIPS 205), hash based
};

inline constexpr Algo ALL_ALGOS[]{Algo::MLDSA65, Algo::SLHDSA_SHA2_128S};

struct Sizes {
    size_t pubkey;
    size_t seckey;
    size_t sig;
};

constexpr Sizes GetSizes(Algo algo)
{
    switch (algo) {
    case Algo::MLDSA65: return {1952, 4032, 3309};
    case Algo::SLHDSA_SHA2_128S: return {32, 64, 7856};
    }
    return {0, 0, 0};
}

/** The largest public key followed by its signature, over all algorithms. */
inline constexpr size_t MAX_PUBKEY_PLUS_SIG_SIZE{32 + 7856};
static_assert(GetSizes(Algo::MLDSA65).pubkey + GetSizes(Algo::MLDSA65).sig <= MAX_PUBKEY_PLUS_SIG_SIZE);
static_assert(GetSizes(Algo::SLHDSA_SHA2_128S).pubkey + GetSizes(Algo::SLHDSA_SHA2_128S).sig == MAX_PUBKEY_PLUS_SIG_SIZE);
static_assert(GetSizes(Algo::MLDSA65).pubkey != GetSizes(Algo::SLHDSA_SHA2_128S).pubkey);

/** The algorithm a public key of this size belongs to. */
constexpr std::optional<Algo> AlgoFromPubKeySize(size_t size)
{
    for (const Algo algo : ALL_ALGOS) {
        if (GetSizes(algo).pubkey == size) return algo;
    }
    return std::nullopt;
}

/** The algorithm of a witness item that is a public key followed by its
 *  signature, with or without a trailing hash type byte. The sums differ
 *  between the algorithms by more than one, so this is unambiguous. */
constexpr std::optional<Algo> AlgoFromPubKeyPlusSigSize(size_t size)
{
    for (const Algo algo : ALL_ALGOS) {
        const size_t base{GetSizes(algo).pubkey + GetSizes(algo).sig};
        if (size == base || size == base + 1) return algo;
    }
    return std::nullopt;
}

std::string_view Name(Algo algo);
std::optional<Algo> AlgoFromName(std::string_view name);

bool KeyGen(Algo algo, std::vector<unsigned char>& pubkey, std::vector<unsigned char>& seckey);

/** The size of the seed a key pair is generated from: xi of FIPS 204 for ML-DSA-65 (32
 *  bytes); SK.seed, SK.prf and PK.seed of FIPS 205, in that order, for SLH-DSA-SHA2-128s
 *  (3 x 16 bytes). */
constexpr size_t SeedSize(Algo algo) { return algo == Algo::MLDSA65 ? 32 : 48; }
/** Generate the key pair of a seed: ML-DSA.KeyGen_internal of FIPS 204 or
 *  slh_keygen_internal of FIPS 205. The same seed always gives the same key pair. */
bool KeyGenFromSeed(Algo algo, std::span<const unsigned char> seed, std::vector<unsigned char>& pubkey, std::vector<unsigned char>& seckey);

/** Sign with the algorithm the public key belongs to. */
bool Sign(std::span<const unsigned char> pubkey, std::span<const unsigned char> seckey,
          std::span<const unsigned char> msg, std::vector<unsigned char>& sig);

/** Verify with the algorithm the public key belongs to. Fails for a public
 *  key or a signature of any other size. */
bool Verify(std::span<const unsigned char> pubkey, std::span<const unsigned char> msg,
            std::span<const unsigned char> sig);

} // namespace pqsig

#endif // BITCOIN_CRYPTO_PQSIG_H
