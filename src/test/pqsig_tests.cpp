// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/hmac_sha512.h>
#include <crypto/pqsig.h>
#include <key.h>
#include <pqkeystore.h>
#include <util/strencodings.h>
#include <crypto/sha256.h>
#include <psbt.h>
#include <script/script.h>
#include <script/sign.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <string>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(pqsig_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(algorithm_selection)
{
    using namespace pqsig;
    BOOST_CHECK(AlgoFromPubKeySize(1952) == Algo::MLDSA65);
    BOOST_CHECK(AlgoFromPubKeySize(32) == Algo::SLHDSA_SHA2_128S);
    for (const size_t size : {0, 31, 33, 48, 64, 1951, 1953, 2592}) {
        BOOST_CHECK(!AlgoFromPubKeySize(size));
    }

    // A public key followed by its signature, with or without a hash type byte.
    BOOST_CHECK(AlgoFromPubKeyPlusSigSize(1952 + 3309) == Algo::MLDSA65);
    BOOST_CHECK(AlgoFromPubKeyPlusSigSize(1952 + 3309 + 1) == Algo::MLDSA65);
    BOOST_CHECK(AlgoFromPubKeyPlusSigSize(32 + 7856) == Algo::SLHDSA_SHA2_128S);
    BOOST_CHECK(AlgoFromPubKeyPlusSigSize(32 + 7856 + 1) == Algo::SLHDSA_SHA2_128S);
    for (const size_t size : {0, 1952 + 3309 - 1, 1952 + 3309 + 2, 32 + 7856 - 1, 32 + 7856 + 2, 32 + 3309, 1952 + 7856}) {
        BOOST_CHECK(!AlgoFromPubKeyPlusSigSize(size));
    }

    for (const Algo algo : ALL_ALGOS) {
        BOOST_CHECK(AlgoFromName(Name(algo)) == algo);
    }
    BOOST_CHECK(!AlgoFromName("ML-DSA-65"));
    BOOST_CHECK(!AlgoFromName(""));
}

BOOST_AUTO_TEST_CASE(sign_and_verify)
{
    using namespace pqsig;
    const uint256 msg{m_rng.rand256()};
    const uint256 other_msg{m_rng.rand256()};

    std::vector<std::vector<unsigned char>> pubkeys, sigs;
    for (const Algo algo : ALL_ALGOS) {
        std::vector<unsigned char> pubkey, seckey, sig;
        BOOST_REQUIRE(KeyGen(algo, pubkey, seckey));
        BOOST_CHECK_EQUAL(pubkey.size(), GetSizes(algo).pubkey);
        BOOST_CHECK_EQUAL(seckey.size(), GetSizes(algo).seckey);
        BOOST_REQUIRE(Sign(pubkey, seckey, msg, sig));
        BOOST_CHECK_EQUAL(sig.size(), GetSizes(algo).sig);
        BOOST_CHECK(Verify(pubkey, msg, sig));

        // Another message, a damaged signature, a damaged key.
        BOOST_CHECK(!Verify(pubkey, other_msg, sig));
        auto bad_sig{sig};
        bad_sig[bad_sig.size() / 2] ^= 1;
        BOOST_CHECK(!Verify(pubkey, msg, bad_sig));
        auto bad_pubkey{pubkey};
        bad_pubkey[0] ^= 1;
        BOOST_CHECK(!Verify(bad_pubkey, msg, sig));

        // Signatures of any other size are not valid, a hash type byte included:
        // that byte is removed by the caller.
        auto long_sig{sig};
        long_sig.push_back(1);
        BOOST_CHECK(!Verify(pubkey, msg, long_sig));
        BOOST_CHECK(!Verify(pubkey, msg, std::span{sig}.first(sig.size() - 1)));
        BOOST_CHECK(!Verify(pubkey, msg, {}));

        // A secret key of the wrong size does not sign.
        std::vector<unsigned char> none;
        BOOST_CHECK(!Sign(pubkey, std::span{seckey}.first(seckey.size() - 1), msg, none));
        BOOST_CHECK(none.empty());

        pubkeys.push_back(pubkey);
        sigs.push_back(sig);
    }

    // A signature of one algorithm never verifies under a key of the other.
    BOOST_CHECK(!Verify(pubkeys[0], msg, sigs[1]));
    BOOST_CHECK(!Verify(pubkeys[1], msg, sigs[0]));
    // A key of a size that belongs to no algorithm verifies nothing.
    BOOST_CHECK(!Verify(std::span{pubkeys[0]}.first(48), msg, sigs[1]));
}

BOOST_AUTO_TEST_CASE(keys_from_seed)
{
    using namespace pqsig;
    const uint256 msg{m_rng.rand256()};
    for (const Algo algo : ALL_ALGOS) {
        std::vector<unsigned char> seed(SeedSize(algo));
        for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<unsigned char>(i + 1);

        std::vector<unsigned char> pubkey, seckey, pubkey2, seckey2;
        BOOST_REQUIRE(KeyGenFromSeed(algo, seed, pubkey, seckey));
        BOOST_REQUIRE(KeyGenFromSeed(algo, seed, pubkey2, seckey2));
        BOOST_CHECK(pubkey == pubkey2);
        BOOST_CHECK(seckey == seckey2);
        BOOST_CHECK_EQUAL(pubkey.size(), GetSizes(algo).pubkey);
        BOOST_CHECK_EQUAL(seckey.size(), GetSizes(algo).seckey);

        // The key pair works, and randomness is back afterwards: fresh keys differ.
        std::vector<unsigned char> sig, random_pubkey, random_seckey, random_pubkey2;
        BOOST_REQUIRE(Sign(pubkey, seckey, msg, sig));
        BOOST_CHECK(Verify(pubkey, msg, sig));
        BOOST_REQUIRE(KeyGen(algo, random_pubkey, random_seckey));
        BOOST_REQUIRE(KeyGen(algo, random_pubkey2, random_seckey));
        BOOST_CHECK(random_pubkey != pubkey);
        BOOST_CHECK(random_pubkey != random_pubkey2);

        // Another seed, another key. A seed of the wrong size, no key.
        seed[0] ^= 1;
        BOOST_REQUIRE(KeyGenFromSeed(algo, seed, pubkey2, seckey2));
        BOOST_CHECK(pubkey != pubkey2);
        seed.push_back(0);
        BOOST_CHECK(!KeyGenFromSeed(algo, seed, pubkey2, seckey2));
        BOOST_CHECK(pubkey2.empty() && seckey2.empty());
        seed.resize(seed.size() - 2);
        BOOST_CHECK(!KeyGenFromSeed(algo, seed, pubkey2, seckey2));
    }

    // FIPS 204: the public key of ML-DSA-65 starts with rho, the first 32 bytes of
    // SHAKE256(xi || 6 || 5). For xi = 01 02 .. 20 that is b0ead780af27b7f9..
    {
        std::vector<unsigned char> seed(32), pubkey, seckey;
        for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<unsigned char>(i + 1);
        BOOST_REQUIRE(KeyGenFromSeed(Algo::MLDSA65, seed, pubkey, seckey));
        BOOST_CHECK_EQUAL(HexStr(std::span{pubkey}.first(8)), "b0ead780af27b7f9");
    }
    // FIPS 205: the secret key is SK.seed || SK.prf || PK.seed || PK.root and the
    // public key is PK.seed || PK.root.
    {
        std::vector<unsigned char> seed(48), pubkey, seckey;
        for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<unsigned char>(i + 1);
        BOOST_REQUIRE(KeyGenFromSeed(Algo::SLHDSA_SHA2_128S, seed, pubkey, seckey));
        BOOST_CHECK(std::ranges::equal(std::span{seckey}.first(48), seed));
        BOOST_CHECK(std::ranges::equal(std::span{pubkey}.first(16), std::span{seed}.last(16)));
        BOOST_CHECK(std::ranges::equal(std::span{seckey}.last(16), std::span{pubkey}.last(16)));
    }
}

BOOST_AUTO_TEST_CASE(hd_derivation)
{
    // BIP 32 test vector 1
    const auto seed{ParseHex("000102030405060708090a0b0c0d0e0f")};
    CExtKey master;
    master.SetSeed(MakeByteSpan(seed));

    BOOST_CHECK_EQUAL(PQHDKeyPath(pqsig::Algo::MLDSA65, 0, 0, false, 5), "m/83696968h/204h/0h/0h/0h/5h");
    BOOST_CHECK_EQUAL(PQHDKeyPath(pqsig::Algo::SLHDSA_SHA2_128S, 1, 2, true, 7), "m/83696968h/205h/1h/2h/1h/7h");
    for (const pqsig::Algo algo : pqsig::ALL_ALGOS) {
        BOOST_CHECK(PQAlgoFromHDApplication(PQHDApplication(algo)) == algo);
    }
    BOOST_CHECK(!PQAlgoFromHDApplication(0));

    for (const pqsig::Algo algo : pqsig::ALL_ALGOS) {
        const auto key{DerivePQKey(master, algo, 0, 0, false, 0)};
        BOOST_REQUIRE(key);
        BOOST_CHECK_EQUAL(key->pubkey.size(), pqsig::GetSizes(algo).pubkey);
        BOOST_CHECK(DerivePQKey(master, algo, 0, 0, false, 0)->pubkey == key->pubkey);
        // Every element of the path matters.
        BOOST_CHECK(DerivePQKey(master, algo, 1, 0, false, 0)->pubkey != key->pubkey);
        BOOST_CHECK(DerivePQKey(master, algo, 0, 1, false, 0)->pubkey != key->pubkey);
        BOOST_CHECK(DerivePQKey(master, algo, 0, 0, true, 0)->pubkey != key->pubkey);
        BOOST_CHECK(DerivePQKey(master, algo, 0, 0, false, 1)->pubkey != key->pubkey);
        // Indexes are below 2^31: the hardened bit is added by the derivation.
        BOOST_CHECK(!DerivePQKey(master, algo, 0, 0, false, 0x80000000));

        // The same as doing the steps by hand: BIP 32 hardened children, then BIP 85 entropy.
        CExtKey step{master};
        for (const uint32_t index : {PQ_BIP85_ROOT, PQHDApplication(algo), 0U, 0U, 0U, 0U}) {
            CExtKey child;
            BOOST_REQUIRE(step.Derive(child, index | 0x80000000));
            step = child;
        }
        const std::string hmac_key{"bip-entropy-from-k"};
        unsigned char entropy[64];
        CHMAC_SHA512{reinterpret_cast<const unsigned char*>(hmac_key.data()), hmac_key.size()}.Write(UCharCast(step.key.begin()), 32).Finalize(entropy);
        std::vector<unsigned char> pubkey, seckey;
        BOOST_REQUIRE(pqsig::KeyGenFromSeed(algo, std::span{entropy}.first(pqsig::SeedSize(algo)), pubkey, seckey));
        BOOST_CHECK(pubkey == key->pubkey);
    }

    // BIP 85, test case 1: the entropy of the key at m/83696968'/0'/0'
    {
        const auto k{ParseHex("cca20ccb0e9a90feb0912870c3323b24874b0ca3d8018c4b96d0b97c0e82ded0")};
        const std::string hmac_key{"bip-entropy-from-k"};
        unsigned char entropy[64];
        CHMAC_SHA512{reinterpret_cast<const unsigned char*>(hmac_key.data()), hmac_key.size()}.Write(k.data(), k.size()).Finalize(entropy);
        BOOST_CHECK_EQUAL(HexStr(entropy), "efecfbccffea313214232d29e71563d941229afb4338c21f9517c41aaa0d16f00b83d2a09ef747e7a64e8e2bd5a14869e693da66ce94ac2da570ab7ee48618f7");
    }
}

BOOST_AUTO_TEST_CASE(psbt_fields)
{
    using namespace pqsig;
    std::vector<unsigned char> pubkey, seckey;
    BOOST_REQUIRE(KeyGen(Algo::SLHDSA_SHA2_128S, pubkey, seckey));
    uint256 hash;
    CSHA256().Write(pubkey.data(), pubkey.size()).Finalize(hash.begin());
    const std::vector<unsigned char> sig(GetSizes(Algo::SLHDSA_SHA2_128S).sig, 7);

    PSBTInput input{/*psbt_version=*/2, Txid{}, /*prev_out=*/0};
    AddPSBTPQField(input, PSBT_IN_PQ_PUBKEY, hash, pubkey);
    AddPSBTPQField(input, PSBT_IN_PQ_SIG, hash, sig);
    // An entry that is already there is kept.
    AddPSBTPQField(input, PSBT_IN_PQ_SIG, hash, std::vector<unsigned char>(sig.size(), 8));
    BOOST_CHECK_EQUAL(input.m_proprietary.size(), 2U);
    BOOST_CHECK(GetPSBTPQField(input, PSBT_IN_PQ_PUBKEY) == (PQFieldMap{{hash, pubkey}}));
    BOOST_CHECK(GetPSBTPQField(input, PSBT_IN_PQ_SIG) == (PQFieldMap{{hash, sig}}));

    // A public key that does not hash to its key data, or of no known size, is ignored.
    const uint256 other_hash{m_rng.rand256()};
    AddPSBTPQField(input, PSBT_IN_PQ_PUBKEY, other_hash, pubkey);
    uint256 short_hash;
    const std::vector<unsigned char> short_key(31, 1);
    CSHA256().Write(short_key.data(), short_key.size()).Finalize(short_hash.begin());
    AddPSBTPQField(input, PSBT_IN_PQ_PUBKEY, short_hash, short_key);
    BOOST_CHECK_EQUAL(input.m_proprietary.size(), 4U);
    BOOST_CHECK_EQUAL(GetPSBTPQField(input, PSBT_IN_PQ_PUBKEY).size(), 1U);

    // The fields survive serialization, and reach the signer.
    DataStream stream;
    stream << input;
    const PSBTInput decoded{deserialize, stream, /*psbt_version=*/2};
    BOOST_CHECK(GetPSBTPQField(decoded, PSBT_IN_PQ_SIG) == (PQFieldMap{{hash, sig}}));
    SignatureData sigdata;
    decoded.FillSignatureData(sigdata);
    BOOST_CHECK(sigdata.pq_pubkeys == (PQFieldMap{{hash, pubkey}}));
    BOOST_CHECK(sigdata.pq_sigs == (PQFieldMap{{hash, sig}}));

    CScript v3, v4, v5, v3_short;
    v3 << OP_3 << ToByteVector(hash);
    v4 << OP_4 << ToByteVector(hash);
    v5 << OP_5 << ToByteVector(hash);
    v3_short << OP_3 << std::vector<unsigned char>(20, 1);
    BOOST_CHECK(IsPQOutputScript(v3));
    BOOST_CHECK(IsPQOutputScript(v4));
    BOOST_CHECK(!IsPQOutputScript(v5));
    BOOST_CHECK(!IsPQOutputScript(v3_short));
}

BOOST_AUTO_TEST_SUITE_END()
