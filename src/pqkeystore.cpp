// Copyright (c) 2025-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqkeystore.h>

#include <span.h>
#include <tinyformat.h>
#include <support/allocators/secure.h>
#include <key.h>
#include <crypto/hmac_sha512.h>
#include <crypto/mldsa.h>
#include <crypto/sha256.h>
#include <support/cleanse.h>
#include <sync.h>
#include <uint256.h>

uint256 PQKeyStore::GenerateNewKey(pqsig::Algo algo)
{
    std::vector<unsigned char> pubkey_tmp;
    std::vector<unsigned char> seckey_tmp;
    if (!pqsig::KeyGen(algo, pubkey_tmp, seckey_tmp)) {
        throw std::runtime_error("Post-quantum key generation failed");
    }

    PQKeyPair kp;
    kp.pubkey = std::move(pubkey_tmp);
    kp.seckey.assign(seckey_tmp.begin(), seckey_tmp.end());
    memory_cleanse(seckey_tmp.data(), seckey_tmp.size());

    uint256 pubkey_hash;
    CSHA256().Write(kp.pubkey.data(), kp.pubkey.size()).Finalize(pubkey_hash.begin());

    LOCK(cs_pqkeys);
    m_keys[pubkey_hash] = std::move(kp);
    return pubkey_hash;
}

bool PQKeyStore::GetKey(const uint256& pubkey_hash, PQKeyPair& keypair) const
{
    LOCK(cs_pqkeys);
    auto it = m_keys.find(pubkey_hash);
    if (it == m_keys.end() || it->second.seckey.empty()) return false;
    keypair = it->second;
    return true;
}

bool PQKeyStore::GetPubKey(const uint256& pubkey_hash, std::vector<unsigned char>& pubkey) const
{
    LOCK(cs_pqkeys);
    auto it = m_keys.find(pubkey_hash);
    if (it == m_keys.end()) return false;
    pubkey = it->second.pubkey;
    return true;
}

bool PQKeyStore::HaveKey(const uint256& pubkey_hash) const
{
    LOCK(cs_pqkeys);
    return m_keys.count(pubkey_hash) > 0;
}

bool PQKeyStore::ImportKey(const uint256& pubkey_hash, PQKeyPair kp)
{
    const auto algo{pqsig::AlgoFromPubKeySize(kp.pubkey.size())};
    if (!algo) return false;
    if (kp.seckey.size() != pqsig::GetSizes(*algo).seckey) return false;

    uint256 computed;
    CSHA256().Write(kp.pubkey.data(), kp.pubkey.size()).Finalize(computed.begin());
    if (computed != pubkey_hash) return false;

    LOCK(cs_pqkeys);
    m_keys[pubkey_hash] = std::move(kp);
    return true;
}

bool PQKeyStore::ImportPubKey(const uint256& pubkey_hash, std::vector<unsigned char> pubkey)
{
    if (!pqsig::AlgoFromPubKeySize(pubkey.size())) return false;
    uint256 computed;
    CSHA256().Write(pubkey.data(), pubkey.size()).Finalize(computed.begin());
    if (computed != pubkey_hash) return false;

    LOCK(cs_pqkeys);
    m_keys.try_emplace(pubkey_hash, PQKeyPair{std::move(pubkey), {}});
    return true;
}

void PQKeyStore::ForgetSecret(const uint256& pubkey_hash)
{
    LOCK(cs_pqkeys);
    const auto it{m_keys.find(pubkey_hash)};
    if (it == m_keys.end()) return;
    // The secure allocator wipes the memory it releases.
    SecureBytes{}.swap(it->second.seckey);
}

PQKeyStore& GetPQKeyStore()
{
    static PQKeyStore instance;
    return instance;
}

std::optional<pqsig::Algo> PQAlgoFromHDApplication(uint32_t application)
{
    for (const pqsig::Algo algo : pqsig::ALL_ALGOS) {
        if (PQHDApplication(algo) == application) return algo;
    }
    return std::nullopt;
}

std::string PQHDKeyPath(pqsig::Algo algo, uint32_t coin_type, uint32_t account, bool internal, uint32_t index)
{
    return strprintf("m/%uh/%uh/%uh/%uh/%uh/%uh", PQ_BIP85_ROOT, PQHDApplication(algo), coin_type, account, internal ? 1 : 0, index);
}

std::optional<PQKeyStore::PQKeyPair> DerivePQKey(const CExtKey& master, pqsig::Algo algo, uint32_t coin_type, uint32_t account, bool internal, uint32_t index)
{
    static constexpr uint32_t HARDENED{0x80000000};
    if ((coin_type | account | index) & HARDENED) return std::nullopt;

    CExtKey key{master};
    for (const uint32_t step : {PQ_BIP85_ROOT, PQHDApplication(algo), coin_type, account, uint32_t{internal}, index}) {
        CExtKey child;
        if (!key.Derive(child, step | HARDENED)) return std::nullopt;
        key = child;
    }

    // BIP 85: entropy = HMAC-SHA512(key="bip-entropy-from-k", msg=k)
    static const std::string HMAC_KEY{"bip-entropy-from-k"};
    std::vector<unsigned char, secure_allocator<unsigned char>> entropy(CHMAC_SHA512::OUTPUT_SIZE);
    CHMAC_SHA512{reinterpret_cast<const unsigned char*>(HMAC_KEY.data()), HMAC_KEY.size()}
        .Write(UCharCast(key.key.begin()), key.key.size())
        .Finalize(entropy.data());

    std::vector<unsigned char> seckey;
    PQKeyStore::PQKeyPair keypair;
    const bool ok{pqsig::KeyGenFromSeed(algo, std::span{entropy}.first(pqsig::SeedSize(algo)), keypair.pubkey, seckey)};
    keypair.seckey.assign(seckey.begin(), seckey.end());
    memory_cleanse(seckey.data(), seckey.size());
    if (!ok) return std::nullopt;
    return keypair;
}
