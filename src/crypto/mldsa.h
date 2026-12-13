// Copyright (c) 2025-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_MLDSA_H
#define BITCOIN_CRYPTO_MLDSA_H

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace mldsa {

static constexpr size_t PUBKEY_SIZE = 1952;
static constexpr size_t SECKEY_SIZE = 4032;
static constexpr size_t SIG_SIZE = 3309;
static constexpr size_t SEED_SIZE = 32;

bool KeyGen(std::vector<unsigned char>& pubkey,
            std::vector<unsigned char>& seckey);

bool Sign(std::span<const unsigned char> seckey,
          std::span<const unsigned char> msg,
          std::vector<unsigned char>& sig);

bool Verify(std::span<const unsigned char> pubkey,
            std::span<const unsigned char> msg,
            std::span<const unsigned char> sig);

} // namespace mldsa

#endif // BITCOIN_CRYPTO_MLDSA_H
