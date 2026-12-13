// Copyright (c) 2025-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/pq_scriptpubkeyman.h>

#include <addresstype.h>
#include <coins.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <util/strencodings.h>
#include <pqkeystore.h>
#include <script/interpreter.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <util/translation.h>
#include <util/result.h>
#include <crypto/mldsa.h>
#include <psbt.h>
#include <chainparams.h>
#include <key.h>
#include <support/cleanse.h>
#include <wallet/crypter.h>
#include <wallet/walletdb.h>

#include <algorithm>
#include <set>

namespace wallet {

void PQScriptPubKeyMan::AddScript(const CScript& script)
{
    LOCK(m_pq_cs);
    m_scripts.insert(script);
}

bool PQScriptPubKeyMan::IsMine(const CScript& script) const
{
    {
        LOCK(m_pq_cs);
        if (m_scripts.count(script) > 0) return true;
    }
    int witnessversion;
    std::vector<unsigned char> witnessprogram;
    if (script.IsWitnessProgram(witnessversion, witnessprogram) &&
        witnessversion == 3 && witnessprogram.size() == 32) {
        LOCK(m_pq_cs);
        return m_key_hashes.contains(uint256{witnessprogram});
    }
    return false;
}

void PQScriptPubKeyMan::AddKeyHash(const uint256& pubkey_hash)
{
    AssertLockHeld(m_pq_cs);
    m_key_hashes.insert(pubkey_hash);
    m_scripts.insert(GetScriptForDestination(WitnessV3PQKeyHash{pubkey_hash}));
}

bool PQScriptPubKeyMan::LoadKey(const uint256& pubkey_hash, std::vector<unsigned char> pubkey, PQKeyStore::SecureBytes seckey)
{
    if (!GetPQKeyStore().ImportKey(pubkey_hash, {std::move(pubkey), std::move(seckey)})) return false;
    LOCK(m_pq_cs);
    AddKeyHash(pubkey_hash);
    return true;
}

bool PQScriptPubKeyMan::LoadCryptedKey(const uint256& pubkey_hash, std::vector<unsigned char> pubkey, std::vector<unsigned char> crypted_seckey)
{
    if (!GetPQKeyStore().ImportPubKey(pubkey_hash, std::move(pubkey))) return false;
    LOCK(m_pq_cs);
    AddKeyHash(pubkey_hash);
    m_crypted_seckeys[pubkey_hash] = std::move(crypted_seckey);
    return true;
}

uint32_t PQScriptPubKeyMan::CoinType()
{
    // As for the wallet's other keys: 0 on the main network, 1 elsewhere.
    return Params().IsTestChain() ? 1 : 0;
}

std::optional<CExtKey> PQScriptPubKeyMan::GetMaster(WalletBatch& batch)
{
    if (!m_get_master) return std::nullopt;
    const auto master_id{WITH_LOCK(m_pq_cs, return m_hd_master_id)};
    // Not under m_pq_cs: this reads the wallet's other key managers.
    auto master{m_get_master(master_id)};
    if (master && !master_id) {
        const CKeyID id{master->Neuter().pubkey.GetID()};
        if (!batch.WritePQHDMaster(id)) return std::nullopt;
        WITH_LOCK(m_pq_cs, m_hd_master_id = id);
    }
    return master;
}

bool PQScriptPubKeyMan::MasterMissing(const std::optional<CExtKey>& master) const
{
    return !master && WITH_LOCK(m_pq_cs, return m_hd_master_id.has_value());
}

bool PQScriptPubKeyMan::StoreKey(WalletBatch& batch, const uint256& pubkey_hash, const PQKeyStore::PQKeyPair& keypair)
{
    PQKeyStore& store{GetPQKeyStore()};
    bool written{false};
    std::vector<unsigned char> crypted_seckey;
    if (m_storage.HasEncryptionKeys()) {
        written = m_storage.WithEncryptionKey([&](const CKeyingMaterial& master_key) {
            return EncryptSecret(master_key, keypair.seckey, pubkey_hash, crypted_seckey) &&
                   batch.WriteCryptedPQKey(pubkey_hash, keypair.pubkey, crypted_seckey);
        });
    } else {
        std::vector<unsigned char> seckey{keypair.seckey.begin(), keypair.seckey.end()};
        written = batch.WritePQKey(pubkey_hash, keypair.pubkey, seckey);
        memory_cleanse(seckey.data(), seckey.size());
    }
    // A key that is not on disk must not be handed out.
    if (!written) return false;
    if (!store.ImportKey(pubkey_hash, keypair)) return false;
    AddKeyHash(pubkey_hash);
    if (!crypted_seckey.empty()) m_crypted_seckeys[pubkey_hash] = std::move(crypted_seckey);
    return true;
}

std::optional<uint256> PQScriptPubKeyMan::EnsureHDKey(WalletBatch& batch, const CExtKey& master, const PQHDChainId& chain, uint32_t index, std::set<CScript>& new_scripts)
{
    if (const auto it{m_hd_keys.find({chain, index})}; it != m_hd_keys.end()) return it->second;

    const auto algo{PQAlgoFromHDApplication(chain.first)};
    if (!algo) return std::nullopt;
    const auto keypair{DerivePQKey(master, *algo, CoinType(), /*account=*/0, /*internal=*/chain.second != 0, index)};
    if (!keypair) return std::nullopt;
    uint256 pubkey_hash;
    CSHA256().Write(keypair->pubkey.data(), keypair->pubkey.size()).Finalize(pubkey_hash.begin());

    if (!StoreKey(batch, pubkey_hash, *keypair)) return std::nullopt;
    if (!batch.WritePQHDKey(chain, index, pubkey_hash)) return std::nullopt;
    m_hd_keys.emplace(std::make_pair(chain, index), pubkey_hash);
    m_hd_key_index.emplace(pubkey_hash, std::make_pair(chain, index));
    new_scripts.insert(GetScriptForDestination(WitnessV3PQKeyHash{pubkey_hash}));
    return pubkey_hash;
}

void PQScriptPubKeyMan::TopUpChains(WalletBatch& batch, const CExtKey& master, std::set<CScript>& new_scripts)
{
    // ML-DSA-65 keys, which the wallet makes on its own for receiving and for change,
    // always have look-ahead. Other chains get it once they are used or it is asked
    // for: generating an SLH-DSA key takes tens of milliseconds.
    for (const uint8_t internal : {0, 1}) {
        m_hd_chains[{PQHDApplication(pqsig::Algo::MLDSA65), internal}].lookahead = true;
    }
    for (const auto& [chain, state] : m_hd_chains) {
        if (!state.lookahead) continue;
        for (uint32_t index{0}; index < state.next_index + PQ_GAP_LIMIT; ++index) {
            if (!EnsureHDKey(batch, master, chain, index, new_scripts)) return;
        }
    }
}

util::Result<uint256> PQScriptPubKeyMan::GenerateKey(pqsig::Algo algo, bool internal)
{
    if (m_storage.HasEncryptionKeys() && m_storage.IsLocked()) {
        return util::Error{_("Error: Please enter the wallet passphrase with walletpassphrase first.")};
    }
    WalletBatch batch(m_storage.GetDatabase());
    const auto master{GetMaster(batch)};
    if (MasterMissing(master)) {
        return util::Error{_("Error: The master key this wallet's post-quantum keys are derived from is not available")};
    }

    if (!master) {
        // A wallet without an HD key: a random key, which only a backup of the wallet file preserves.
        PQKeyStore& store{GetPQKeyStore()};
        const uint256 pubkey_hash{store.GenerateNewKey(algo)};
        PQKeyStore::PQKeyPair keypair;
        if (!store.GetKey(pubkey_hash, keypair)) return util::Error{_("Error: Failed to generate a post-quantum key")};
        LOCK(m_pq_cs);
        if (!StoreKey(batch, pubkey_hash, keypair)) {
            store.ForgetSecret(pubkey_hash);
            return util::Error{_("Error: Failed to store the post-quantum key")};
        }
        return pubkey_hash;
    }

    std::set<CScript> new_scripts;
    std::optional<uint256> pubkey_hash;
    {
        LOCK(m_pq_cs);
        const PQHDChainId chain{PQHDApplication(algo), internal};
        PQHDChainState& state{m_hd_chains[chain]};
        pubkey_hash = EnsureHDKey(batch, *master, chain, state.next_index, new_scripts);
        if (!pubkey_hash) return util::Error{_("Error: Failed to derive or store the post-quantum key")};
        ++state.next_index;
        state.lookahead = true;
        if (!batch.WritePQHDChain(chain, state)) return util::Error{_("Error: Failed to store the post-quantum key")};
        TopUpChains(batch, *master, new_scripts);
    }
    m_storage.TopUpCallback(new_scripts, this);
    return *pubkey_hash;
}

bool PQScriptPubKeyMan::TopUp(unsigned int)
{
    if (m_storage.HasEncryptionKeys() && m_storage.IsLocked()) return true;
    WalletBatch batch(m_storage.GetDatabase());
    const auto master{GetMaster(batch)};
    if (!master) return true;
    std::set<CScript> new_scripts;
    WITH_LOCK(m_pq_cs, TopUpChains(batch, *master, new_scripts));
    if (!new_scripts.empty()) m_storage.TopUpCallback(new_scripts, this);
    return true;
}

std::vector<WalletDestination> PQScriptPubKeyMan::MarkUnusedAddresses(const CScript& script)
{
    int version;
    std::vector<unsigned char> program;
    if (!script.IsWitnessProgram(version, program) || version != 3 || program.size() != 32) return {};
    {
        LOCK(m_pq_cs);
        const auto it{m_hd_key_index.find(uint256{program})};
        if (it == m_hd_key_index.end()) return {};
        const auto& [chain, index]{it->second};
        PQHDChainState& state{m_hd_chains[chain]};
        if (index < state.next_index) return {};
        state.next_index = index + 1;
        state.lookahead = true;
        WalletBatch(m_storage.GetDatabase()).WritePQHDChain(chain, state);
    }
    // Keep the gap behind the key that was used. While the wallet is locked this
    // waits for the next unlock.
    TopUp();
    return {};
}

util::Result<void> PQScriptPubKeyMan::EnableLookahead(pqsig::Algo algo)
{
    if (m_storage.HasEncryptionKeys() && m_storage.IsLocked()) {
        return util::Error{_("Error: Please enter the wallet passphrase with walletpassphrase first.")};
    }
    WalletBatch batch(m_storage.GetDatabase());
    const auto master{GetMaster(batch)};
    if (!master) return util::Error{_("Error: This wallet has no master key to derive post-quantum keys from")};
    std::set<CScript> new_scripts;
    {
        LOCK(m_pq_cs);
        const PQHDChainId chain{PQHDApplication(algo), 0};
        PQHDChainState& state{m_hd_chains[chain]};
        state.lookahead = true;
        if (!batch.WritePQHDChain(chain, state)) return util::Error{_("Error: Failed to write to the wallet database")};
        TopUpChains(batch, *master, new_scripts);
    }
    m_storage.TopUpCallback(new_scripts, this);
    return {};
}

void PQScriptPubKeyMan::LoadHDMaster(const CKeyID& master_id)
{
    LOCK(m_pq_cs);
    m_hd_master_id = master_id;
}

void PQScriptPubKeyMan::LoadHDChain(const PQHDChainId& chain, const PQHDChainState& state)
{
    LOCK(m_pq_cs);
    m_hd_chains[chain] = state;
}

void PQScriptPubKeyMan::LoadHDKey(const PQHDChainId& chain, uint32_t index, const uint256& pubkey_hash)
{
    LOCK(m_pq_cs);
    m_hd_keys[{chain, index}] = pubkey_hash;
    m_hd_key_index[pubkey_hash] = {chain, index};
}

std::optional<std::string> PQScriptPubKeyMan::GetHDKeyPath(const uint256& pubkey_hash) const
{
    LOCK(m_pq_cs);
    const auto it{m_hd_key_index.find(pubkey_hash)};
    if (it == m_hd_key_index.end()) return std::nullopt;
    const auto& [chain, index]{it->second};
    const auto algo{PQAlgoFromHDApplication(chain.first)};
    if (!algo) return std::nullopt;
    return PQHDKeyPath(*algo, CoinType(), /*account=*/0, chain.second != 0, index);
}

std::optional<CKeyID> PQScriptPubKeyMan::GetHDMasterId() const
{
    LOCK(m_pq_cs);
    return m_hd_master_id;
}

std::vector<PQHDChainInfo> PQScriptPubKeyMan::GetHDChains() const
{
    LOCK(m_pq_cs);
    std::vector<PQHDChainInfo> result;
    for (const auto& [chain, state] : m_hd_chains) {
        const auto algo{PQAlgoFromHDApplication(chain.first)};
        if (!algo) continue;
        const uint32_t derived{static_cast<uint32_t>(std::ranges::count_if(m_hd_keys, [&](const auto& entry) { return entry.first.first == chain; }))};
        result.push_back({*algo, chain.second != 0, state.next_index, state.lookahead, derived, PQHDKeyPath(*algo, CoinType(), 0, chain.second != 0, state.next_index)});
    }
    return result;
}

bool PQScriptPubKeyMan::Encrypt(const CKeyingMaterial& master_key, WalletBatch* batch)
{
    LOCK(m_pq_cs);
    // Only called for a wallet that is not encrypted, so every secret key is in the
    // key store. An earlier attempt whose database transaction was rolled back may
    // have left entries here, encrypted with a master key that was discarded:
    // replace them rather than refuse.
    std::map<uint256, std::vector<unsigned char>> crypted_seckeys;
    for (const uint256& pubkey_hash : m_key_hashes) {
        PQKeyStore::PQKeyPair keypair;
        if (!GetPQKeyStore().GetKey(pubkey_hash, keypair)) return false;
        std::vector<unsigned char> crypted_seckey;
        if (!EncryptSecret(master_key, keypair.seckey, pubkey_hash, crypted_seckey)) return false;
        if (!batch->WriteCryptedPQKey(pubkey_hash, keypair.pubkey, crypted_seckey)) return false;
        crypted_seckeys[pubkey_hash] = std::move(crypted_seckey);
    }
    m_crypted_seckeys = std::move(crypted_seckeys);
    return true;
}

bool PQScriptPubKeyMan::CheckDecryptionKey(const CKeyingMaterial& master_key)
{
    LOCK(m_pq_cs);
    // Decrypt everything before making any of it available.
    std::vector<std::pair<uint256, PQKeyStore::PQKeyPair>> keys;
    for (const auto& [pubkey_hash, crypted_seckey] : m_crypted_seckeys) {
        PQKeyStore::PQKeyPair keypair;
        if (!GetPQKeyStore().GetPubKey(pubkey_hash, keypair.pubkey)) return false;
        if (!DecryptSecret(master_key, crypted_seckey, pubkey_hash, keypair.seckey)) return false;
        const auto algo{pqsig::AlgoFromPubKeySize(keypair.pubkey.size())};
        if (!algo || keypair.seckey.size() != pqsig::GetSizes(*algo).seckey) return false;
        keys.emplace_back(pubkey_hash, std::move(keypair));
    }
    for (auto& [pubkey_hash, keypair] : keys) {
        if (!GetPQKeyStore().ImportKey(pubkey_hash, std::move(keypair))) return false;
    }
    return true;
}

void PQScriptPubKeyMan::Lock()
{
    LOCK(m_pq_cs);
    for (const auto& [pubkey_hash, _] : m_crypted_seckeys) {
        GetPQKeyStore().ForgetSecret(pubkey_hash);
    }
}

bool PQScriptPubKeyMan::CanProvide(const CScript& script, SignatureData& sigdata)
{
    return IsMine(script);
}

uint256 PQScriptPubKeyMan::GetID() const
{
    return uint256(std::string("b3d9cea20132e1eac2b198d032d4d058da61204ad3ed196355f790429a1ded79"));
}

std::unordered_set<CScript, SaltedSipHasher> PQScriptPubKeyMan::GetScriptPubKeys() const
{
    LOCK(m_pq_cs);
    return m_scripts;
}

std::unique_ptr<SigningProvider> PQScriptPubKeyMan::GetSolvingProvider(const CScript& script) const
{
    if (IsMine(script)) {
        return std::make_unique<FlatSigningProvider>();
    }
    return nullptr;
}

std::set<uint256> PQScriptPubKeyMan::GetKeyHashes() const
{
    LOCK(m_pq_cs);
    return m_key_hashes;
}

PQScriptPubKeyMan::~PQScriptPubKeyMan()
{
    // The node's key store outlives the wallet: do not leave secret keys in it.
    LOCK(m_pq_cs);
    for (const uint256& pubkey_hash : m_key_hashes) GetPQKeyStore().ForgetSecret(pubkey_hash);
}

std::optional<common::PSBTError> PQScriptPubKeyMan::FillPSBT(PartiallySignedTransaction& psbt, const PrecomputedTransactionData& txdata, const common::PSBTFillOptions& options, int* n_signed) const
{
    if (n_signed) *n_signed = 0;
    const PQKeySigningProvider provider{GetKeyHashes(), options.sign};

    for (unsigned int i = 0; i < psbt.inputs.size(); ++i) {
        PSBTInput& input{psbt.inputs.at(i)};
        if (PSBTInputSigned(input)) continue;

        CTxOut utxo;
        if (!input.GetUTXO(utxo) || !IsPQOutputScript(utxo.scriptPubKey)) continue;

        // A key-hash output of another wallet, or a script that names none of our keys.
        std::set<uint256> input_keys;
        std::vector<std::vector<unsigned char>> solutions;
        if (Solver(utxo.scriptPubKey, solutions) == TxoutType::WITNESS_V3_PQ) {
            input_keys.emplace(solutions[0]);
        } else if (const auto keys{ParsePQScriptKeys(input.witness_script)}) {
            input_keys.insert(keys->hashes.begin(), keys->hashes.end());
        }
        if (std::ranges::none_of(input_keys, [&](const uint256& hash) { return provider.HavePQKey(hash); })) continue;

        const size_t sigs_before{GetPSBTPQField(input, PSBT_IN_PQ_SIG).size()};
        const auto sign_result{SignPSBTInput(provider, psbt, i, &txdata, options)};
        if (!sign_result.has_value() && sign_result.error() != common::PSBTError::INCOMPLETE) {
            return sign_result.error();
        }
        const bool signed_one{PSBTInputSigned(input) || GetPSBTPQField(input, PSBT_IN_PQ_SIG).size() > sigs_before};
        if (n_signed && (signed_one || !options.sign)) ++*n_signed;
    }
    return std::nullopt;
}

bool PQScriptPubKeyMan::SignTransaction(CMutableTransaction& tx, const std::map<COutPoint, Coin>& coins, int sighash, std::map<int, bilingual_str>& input_errors) const
{
    std::vector<CTxOut> spent_outputs;
    spent_outputs.resize(tx.vin.size());

    bool have_pq_inputs = false;
    for (unsigned int i = 0; i < tx.vin.size(); i++) {
        auto it = coins.find(tx.vin[i].prevout);
        if (it == coins.end()) continue;
        spent_outputs[i] = it->second.out;

        int witnessversion;
        std::vector<unsigned char> witnessprogram;
        if (it->second.out.scriptPubKey.IsWitnessProgram(witnessversion, witnessprogram) &&
            witnessversion == 3 && witnessprogram.size() == 32) {
            if (IsMine(it->second.out.scriptPubKey)) {
                have_pq_inputs = true;
            }
        }
    }

    if (!have_pq_inputs) return false;

    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>(spent_outputs), true);

    bool all_signed = true;
    for (unsigned int i = 0; i < tx.vin.size(); i++) {
        auto it = coins.find(tx.vin[i].prevout);
        if (it == coins.end()) {
            all_signed = false;
            continue;
        }

        const CScript& scriptPubKey = it->second.out.scriptPubKey;

        int witnessversion;
        std::vector<unsigned char> witnessprogram;
        if (!scriptPubKey.IsWitnessProgram(witnessversion, witnessprogram) ||
            witnessversion != 3 || witnessprogram.size() != 32) {
            if (tx.vin[i].scriptWitness.empty()) all_signed = false;
            continue;
        }

        if (!IsMine(scriptPubKey)) {
            all_signed = false;
            continue;
        }

        int hash_type = sighash ? sighash : SIGHASH_DEFAULT;
        MutableTransactionSignatureCreator creator(tx, i, it->second.out.nValue, &txdata, {.sighash_type = hash_type});
        const PQKeySigningProvider provider{GetKeyHashes(), /*sign=*/true};
        SignatureData sigdata;

        if (ProduceSignature(provider, creator, scriptPubKey, sigdata)) {
            tx.vin[i].scriptWitness = sigdata.scriptWitness;
        } else {
            all_signed = false;
            input_errors[i] = _("PQ signing failed");
        }
    }

    return all_signed;
}

} // namespace wallet
