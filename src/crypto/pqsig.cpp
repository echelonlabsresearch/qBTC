// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/pqsig.h>

#include <crypto/mldsa.h>

#include <oqs/oqs.h>
#include <oqs/sig_slh_dsa.h>

#include <cstdlib>
#include <cstring>
#include <mutex>

namespace pqsig {

static_assert(GetSizes(Algo::MLDSA65).pubkey == mldsa::PUBKEY_SIZE);
static_assert(GetSizes(Algo::MLDSA65).seckey == mldsa::SECKEY_SIZE);
static_assert(GetSizes(Algo::MLDSA65).sig == mldsa::SIG_SIZE);
static_assert(GetSizes(Algo::SLHDSA_SHA2_128S).pubkey == OQS_SIG_slh_dsa_pure_sha2_128s_length_public_key);
static_assert(GetSizes(Algo::SLHDSA_SHA2_128S).seckey == OQS_SIG_slh_dsa_pure_sha2_128s_length_secret_key);
static_assert(GetSizes(Algo::SLHDSA_SHA2_128S).sig == OQS_SIG_slh_dsa_pure_sha2_128s_length_signature);

std::string_view Name(Algo algo)
{
    switch (algo) {
    case Algo::MLDSA65: return "ml-dsa-65";
    case Algo::SLHDSA_SHA2_128S: return "slh-dsa-sha2-128s";
    }
    return "";
}

std::optional<Algo> AlgoFromName(std::string_view name)
{
    for (const Algo algo : ALL_ALGOS) {
        if (Name(algo) == name) return algo;
    }
    return std::nullopt;
}

namespace {
/**
 * liboqs takes the randomness of key generation and signing from one process-wide
 * source, and has no key generation from a seed. To generate from a seed the source
 * is switched to the seed for the length of one call. This mutex is held by everything
 * here that makes liboqs draw randomness, so that nothing else can draw from a seed.
 */
std::mutex g_oqs_rand_mutex;
const unsigned char* g_seed_pos{nullptr};
size_t g_seed_left{0};
bool g_seed_overdrawn{false};

void SeedBytes(uint8_t* out, size_t size)
{
    if (size > g_seed_left) {
        g_seed_overdrawn = true;
        std::memset(out, 0, size);
        return;
    }
    std::memcpy(out, g_seed_pos, size);
    g_seed_pos += size;
    g_seed_left -= size;
}

bool KeyGenLocked(Algo algo, std::vector<unsigned char>& pubkey, std::vector<unsigned char>& seckey)
{
    switch (algo) {
    case Algo::MLDSA65:
        return mldsa::KeyGen(pubkey, seckey);
    case Algo::SLHDSA_SHA2_128S:
        pubkey.resize(GetSizes(algo).pubkey);
        seckey.resize(GetSizes(algo).seckey);
        if (OQS_SIG_slh_dsa_pure_sha2_128s_keypair(pubkey.data(), seckey.data()) != OQS_SUCCESS) {
            pubkey.clear();
            seckey.clear();
            return false;
        }
        return true;
    }
    return false;
}
} // namespace

bool KeyGen(Algo algo, std::vector<unsigned char>& pubkey, std::vector<unsigned char>& seckey)
{
    std::lock_guard lock{g_oqs_rand_mutex};
    return KeyGenLocked(algo, pubkey, seckey);
}

bool KeyGenFromSeed(Algo algo, std::span<const unsigned char> seed, std::vector<unsigned char>& pubkey, std::vector<unsigned char>& seckey)
{
    pubkey.clear();
    seckey.clear();
    if (seed.size() != SeedSize(algo)) return false;

    std::lock_guard lock{g_oqs_rand_mutex};
    g_seed_pos = seed.data();
    g_seed_left = seed.size();
    g_seed_overdrawn = false;
    OQS_randombytes_custom_algorithm(&SeedBytes);
    bool ok{KeyGenLocked(algo, pubkey, seckey)};
    const bool restored{OQS_randombytes_switch_algorithm(OQS_RAND_alg_system) == OQS_SUCCESS};
    // The seed must have been used exactly: anything else means the library does not
    // generate keys the way this function assumes.
    ok = ok && restored && !g_seed_overdrawn && g_seed_left == 0;
    g_seed_pos = nullptr;
    g_seed_left = 0;
    if (!restored) std::abort(); // never continue with a predictable randomness source
    if (!ok) {
        pubkey.clear();
        seckey.clear();
    }
    return ok;
}

bool Sign(std::span<const unsigned char> pubkey, std::span<const unsigned char> seckey,
          std::span<const unsigned char> msg, std::vector<unsigned char>& sig)
{
    const auto algo{AlgoFromPubKeySize(pubkey.size())};
    if (!algo || seckey.size() != GetSizes(*algo).seckey) return false;
    std::lock_guard lock{g_oqs_rand_mutex};
    switch (*algo) {
    case Algo::MLDSA65:
        return mldsa::Sign(seckey, msg, sig);
    case Algo::SLHDSA_SHA2_128S: {
        sig.resize(GetSizes(*algo).sig);
        size_t sig_len{sig.size()};
        if (OQS_SIG_slh_dsa_pure_sha2_128s_sign(sig.data(), &sig_len, msg.data(), msg.size(), seckey.data()) != OQS_SUCCESS ||
            sig_len != sig.size()) {
            sig.clear();
            return false;
        }
        return true;
    }
    }
    return false;
}

bool Verify(std::span<const unsigned char> pubkey, std::span<const unsigned char> msg,
            std::span<const unsigned char> sig)
{
    const auto algo{AlgoFromPubKeySize(pubkey.size())};
    if (!algo || sig.size() != GetSizes(*algo).sig) return false;
    switch (*algo) {
    case Algo::MLDSA65:
        return mldsa::Verify(pubkey, msg, sig);
    case Algo::SLHDSA_SHA2_128S:
        return OQS_SIG_slh_dsa_pure_sha2_128s_verify(msg.data(), msg.size(), sig.data(), sig.size(), pubkey.data()) == OQS_SUCCESS;
    }
    return false;
}

} // namespace pqsig
