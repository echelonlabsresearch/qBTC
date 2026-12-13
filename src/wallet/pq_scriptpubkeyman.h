// Copyright (c) 2025-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_PQ_SCRIPTPUBKEYMAN_H
#define BITCOIN_WALLET_PQ_SCRIPTPUBKEYMAN_H

#include <addresstype.h>
#include <key.h>
#include <pubkey.h>
#include <serialize.h>
#include <pqkeystore.h>
#include <script/sign.h>
#include <util/result.h>
#include <wallet/scriptpubkeyman.h>

#include <functional>
#include <optional>
#include <string>
#include <vector>
#include <limits>
#include <map>
#include <set>
#include <unordered_set>

namespace wallet {

//! How many keys beyond the last one seen in use are kept derived, per chain of
//! keys, so that a wallet restored from its master key finds its coins (the
//! address gap limit of BIP 44).
static constexpr uint32_t PQ_GAP_LIMIT{20};

//! A chain of derived post-quantum keys: the BIP 85 application number of its
//! algorithm, and whether it is the change chain.
using PQHDChainId = std::pair<uint16_t, uint8_t>;

struct PQHDChainState {
    //! The index of the next key to hand out.
    uint32_t next_index{0};
    //! Whether keys beyond next_index are kept derived.
    bool lookahead{false};

    SERIALIZE_METHODS(PQHDChainState, obj) { READWRITE(obj.next_index, obj.lookahead); }
};

struct PQHDChainInfo {
    pqsig::Algo algo;
    bool internal;
    uint32_t next_index;
    bool lookahead;
    uint32_t derived; //!< number of keys derived
    std::string path; //!< path of the next key
};

class PQScriptPubKeyMan : public ScriptPubKeyMan
{
public:
    //! Returns the BIP 32 key the keys are derived from: the one with the given
    //! id, or if none is given the wallet's only active HD key. Nothing if the
    //! wallet has no such key or is locked.
    using MasterKeyGetter = std::function<std::optional<CExtKey>(const std::optional<CKeyID>&)>;

private:
    MasterKeyGetter m_get_master;
    //! The key the wallet's post-quantum keys are derived from, once one has been derived.
    std::optional<CKeyID> m_hd_master_id GUARDED_BY(m_pq_cs);
    std::map<PQHDChainId, PQHDChainState> m_hd_chains GUARDED_BY(m_pq_cs);
    //! The derived keys: the hash of the public key at each index of each chain, and the reverse.
    std::map<std::pair<PQHDChainId, uint32_t>, uint256> m_hd_keys GUARDED_BY(m_pq_cs);
    std::map<uint256, std::pair<PQHDChainId, uint32_t>> m_hd_key_index GUARDED_BY(m_pq_cs);

    //! The master key, if derivation is possible now. Records which key it is on first use.
    std::optional<CExtKey> GetMaster(WalletBatch& batch) EXCLUSIVE_LOCKS_REQUIRED(!m_pq_cs);
    //! Whether the wallet's keys are derived but the master key cannot be read now.
    bool MasterMissing(const std::optional<CExtKey>& master) const EXCLUSIVE_LOCKS_REQUIRED(!m_pq_cs);
    //! Persist a key pair (encrypted if the wallet is) and register it.
    bool StoreKey(WalletBatch& batch, const uint256& pubkey_hash, const PQKeyStore::PQKeyPair& keypair) EXCLUSIVE_LOCKS_REQUIRED(m_pq_cs);
    //! The key at an index of a chain, derived and stored if it is not there yet.
    std::optional<uint256> EnsureHDKey(WalletBatch& batch, const CExtKey& master, const PQHDChainId& chain, uint32_t index, std::set<CScript>& new_scripts) EXCLUSIVE_LOCKS_REQUIRED(m_pq_cs);
    //! Derive the look-ahead keys of every chain that has look-ahead.
    void TopUpChains(WalletBatch& batch, const CExtKey& master, std::set<CScript>& new_scripts) EXCLUSIVE_LOCKS_REQUIRED(m_pq_cs);
    static uint32_t CoinType();

    mutable std::unordered_set<CScript, SaltedSipHasher> m_scripts;
    mutable Mutex m_pq_cs;
    //! Hashes of the post-quantum public keys that belong to this wallet.
    std::set<uint256> m_key_hashes GUARDED_BY(m_pq_cs);
    //! Secret keys of an encrypted wallet, encrypted with its master key.
    //! Their plaintext is in the process-wide key store only while the
    //! wallet is unlocked.
    std::map<uint256, std::vector<unsigned char>> m_crypted_seckeys GUARDED_BY(m_pq_cs);

    void AddKeyHash(const uint256& pubkey_hash) EXCLUSIVE_LOCKS_REQUIRED(m_pq_cs);

public:
    using ScriptPubKeyMan::ScriptPubKeyMan;

    void AddScript(const CScript& script);

    //! Create a key, store it in the wallet database (encrypted if the wallet
    //! is) and return the hash of its public key.
    //! The key is derived from the wallet's master key if it has one, and is random otherwise.
    util::Result<uint256> GenerateKey(pqsig::Algo algo = pqsig::Algo::MLDSA65, bool internal = false);

    void SetMasterKeyGetter(MasterKeyGetter getter) { m_get_master = std::move(getter); }
    //! Register derivation state read from the wallet database.
    void LoadHDMaster(const CKeyID& master_id);
    void LoadHDChain(const PQHDChainId& chain, const PQHDChainState& state);
    void LoadHDKey(const PQHDChainId& chain, uint32_t index, const uint256& pubkey_hash);
    //! Derive the look-ahead keys. Does nothing while the wallet is locked or has no master key.
    bool TopUp(unsigned int size = 0) override;
    //! A derived key was seen in a transaction: move its chain past it and top up.
    std::vector<WalletDestination> MarkUnusedAddresses(const CScript& script) override;
    //! Turn on look-ahead for an algorithm's keys and derive them. Needed once when
    //! restoring a wallet that used an algorithm whose look-ahead is not on by default.
    util::Result<void> EnableLookahead(pqsig::Algo algo);
    //! The derivation path of a key, if it was derived.
    std::optional<std::string> GetHDKeyPath(const uint256& pubkey_hash) const;
    std::optional<CKeyID> GetHDMasterId() const;
    std::vector<PQHDChainInfo> GetHDChains() const;
    //! Register keys read from the wallet database.
    bool LoadKey(const uint256& pubkey_hash, std::vector<unsigned char> pubkey, PQKeyStore::SecureBytes seckey);
    bool LoadCryptedKey(const uint256& pubkey_hash, std::vector<unsigned char> pubkey, std::vector<unsigned char> crypted_seckey);
    //! Drop the plaintext secret keys of an encrypted wallet from memory.
    void Lock();

    bool CheckDecryptionKey(const CKeyingMaterial& master_key) override;
    bool Encrypt(const CKeyingMaterial& master_key, WalletBatch* batch) override;

    bool IsMine(const CScript& script) const override;
    bool CanProvide(const CScript& script, SignatureData& sigdata) override;
    bool SignTransaction(CMutableTransaction& tx, const std::map<COutPoint, Coin>& coins, int sighash, std::map<int, bilingual_str>& input_errors) const override;
    ~PQScriptPubKeyMan() override;
    //! The hashes of the public keys of this wallet's post-quantum keys.
    std::set<uint256> GetKeyHashes() const;
    //! Adds this wallet's public keys and signatures to the post-quantum inputs
    //! of a PSBT: key-hash inputs it owns, and script inputs that name its keys.
    std::optional<common::PSBTError> FillPSBT(PartiallySignedTransaction& psbt, const PrecomputedTransactionData& txdata, const common::PSBTFillOptions& options, int* n_signed = nullptr) const override;
    bool CanGetAddresses(bool internal = false) const override { return true; }
    //! Key records carry no creation time. With no keys the manager does not
    //! constrain the wallet's birth time; with keys it is unknown, so the
    //! whole chain is in scope for rescans.
    int64_t GetTimeFirstKey() const override
    {
        LOCK(m_pq_cs);
        return m_key_hashes.empty() ? std::numeric_limits<int64_t>::max() : 0;
    }
    bool HavePrivateKeys() const override { return true; }
    unsigned int GetKeyPoolSize() const override { return 1000; }
    std::unordered_set<CScript, SaltedSipHasher> GetScriptPubKeys() const override;
    uint256 GetID() const override;
    std::unique_ptr<SigningProvider> GetSolvingProvider(const CScript& script) const override;
};

} // namespace wallet

#endif // BITCOIN_WALLET_PQ_SCRIPTPUBKEYMAN_H
