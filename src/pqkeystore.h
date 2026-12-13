// Copyright (c) 2025-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQKEYSTORE_H
#define BITCOIN_PQKEYSTORE_H

#include <crypto/mldsa.h>
#include <crypto/pqsig.h>
#include <crypto/sha256.h>
#include <support/allocators/secure.h>
#include <sync.h>
#include <uint256.h>

#include <optional>
#include <string>
#include <cstdint>
#include <map>
#include <vector>

class PQKeyStore
{
public:
    using SecureBytes = std::vector<unsigned char, secure_allocator<unsigned char>>;

    struct PQKeyPair {
        std::vector<unsigned char> pubkey;
        SecureBytes seckey;
    };

    uint256 GenerateNewKey(pqsig::Algo algo = pqsig::Algo::MLDSA65);

    //! Fails if the key is unknown or its secret part is not available.
    bool GetKey(const uint256& pubkey_hash, PQKeyPair& keypair) const;

    bool GetPubKey(const uint256& pubkey_hash, std::vector<unsigned char>& pubkey) const;

    bool HaveKey(const uint256& pubkey_hash) const;

    bool ImportKey(const uint256& pubkey_hash, PQKeyPair kp);

    //! Make a public key known without its secret key, as for a key of a
    //! locked wallet. Keeps a secret key that is already present.
    bool ImportPubKey(const uint256& pubkey_hash, std::vector<unsigned char> pubkey);

    //! Wipe a key's secret part, keeping the public key.
    void ForgetSecret(const uint256& pubkey_hash);

private:
    mutable Mutex cs_pqkeys;
    std::map<uint256, PQKeyPair> m_keys GUARDED_BY(cs_pqkeys);
};

PQKeyStore& GetPQKeyStore();

struct CExtKey;

/**
 * Deterministic post-quantum keys.
 *
 * A key is generated from entropy that is derived from a BIP 32 key as BIP 85
 * specifies: the private key k at a hardened path below m/83696968' gives
 * HMAC-SHA512(key="bip-entropy-from-k", msg=k), of which the first
 * pqsig::SeedSize(algo) bytes are the seed of the key pair. The path is
 *
 *     m/83696968'/application'/coin_type'/account'/change'/index'
 *
 * with application 204 for ML-DSA-65 and 205 for SLH-DSA-SHA2-128s (the numbers
 * of their FIPS standards), and coin type, account, change and index as in BIP 44.
 * Every level is hardened: these algorithms have no public derivation.
 */
inline constexpr uint32_t PQ_BIP85_ROOT{83696968};
constexpr uint32_t PQHDApplication(pqsig::Algo algo) { return algo == pqsig::Algo::MLDSA65 ? 204 : 205; }
std::optional<pqsig::Algo> PQAlgoFromHDApplication(uint32_t application);
//! The path as text, e.g. m/83696968h/204h/0h/0h/0h/5h
std::string PQHDKeyPath(pqsig::Algo algo, uint32_t coin_type, uint32_t account, bool internal, uint32_t index);
//! The key pair at that path below a master key. Nothing if a derivation step fails.
std::optional<PQKeyStore::PQKeyPair> DerivePQKey(const CExtKey& master, pqsig::Algo algo, uint32_t coin_type, uint32_t account, bool internal, uint32_t index);

#endif // BITCOIN_PQKEYSTORE_H
