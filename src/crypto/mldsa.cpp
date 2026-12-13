// Copyright (c) 2025-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/mldsa.h>

#include <oqs/oqs.h>
#include <oqs/sig_ml_dsa.h>

#include <span>
#include <vector>

namespace mldsa {

bool KeyGen(std::vector<unsigned char>& pubkey,
            std::vector<unsigned char>& seckey)
{
    pubkey.resize(PUBKEY_SIZE);
    seckey.resize(SECKEY_SIZE);

    OQS_STATUS rc = OQS_SIG_ml_dsa_65_keypair(pubkey.data(), seckey.data());
    if (rc != OQS_SUCCESS) {
        pubkey.clear();
        seckey.clear();
        return false;
    }
    return true;
}

bool Sign(std::span<const unsigned char> seckey,
          std::span<const unsigned char> msg,
          std::vector<unsigned char>& sig)
{
    if (seckey.size() != SECKEY_SIZE) return false;

    sig.resize(SIG_SIZE);
    size_t sig_len = SIG_SIZE;

    OQS_STATUS rc = OQS_SIG_ml_dsa_65_sign(
        sig.data(), &sig_len,
        msg.data(), msg.size(),
        seckey.data());

    if (rc != OQS_SUCCESS || sig_len != SIG_SIZE) {
        sig.clear();
        return false;
    }
    return true;
}

bool Verify(std::span<const unsigned char> pubkey,
            std::span<const unsigned char> msg,
            std::span<const unsigned char> sig)
{
    if (pubkey.size() != PUBKEY_SIZE) return false;
    if (sig.size() != SIG_SIZE) return false;

    OQS_STATUS rc = OQS_SIG_ml_dsa_65_verify(
        msg.data(), msg.size(),
        sig.data(), sig.size(),
        pubkey.data());

    return rc == OQS_SUCCESS;
}

} // namespace mldsa
