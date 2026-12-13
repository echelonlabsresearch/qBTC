// Copyright (c) 2025-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <coins.h>
#include <common/system.h>
#include <consensus/pqchain.h>
#include <core_io.h>
#include <crypto/mldsa.h>
#include <crypto/sha256.h>
#include <key_io.h>
#include <interfaces/wallet.h>
#include <node/context.h>
#include <pqkeystore.h>
#include <primitives/transaction.h>
#include <psbt.h>
#include <rpc/rawtransaction_util.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <policy/policy.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <sync.h>
#include <uint256.h>
#include <univalue.h>
#include <logging.h>
#include <support/cleanse.h>
#include <util/strencodings.h>
#include <wallet/pq_scriptpubkeyman.h>
#include <wallet/rpc/util.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>

#include <map>
#include <set>
#include <vector>

using node::NodeContext;
using wallet::CWallet;
using wallet::GetWallets;
using wallet::WalletBatch;

namespace {
//! Keys made by getpqaddress on a node without a wallet. They exist in memory only.
GlobalMutex g_walletless_keys_mutex;
std::set<uint256> g_walletless_keys GUARDED_BY(g_walletless_keys_mutex);

/**
 * The wallet a post-quantum RPC acts for: the one named in the request, or the
 * only one loaded. Nothing if no wallet is loaded. With several loaded and none
 * named the request is refused.
 */
std::shared_ptr<wallet::CWallet> PQWalletForRequest(const JSONRPCRequest& request, const std::string& purpose)
{
    NodeContext& node = EnsureAnyNodeContext(request.context);
    if (!node.wallet_loader || !node.wallet_loader->context()) return nullptr;
    size_t count = 0;
    auto wallet = wallet::GetDefaultWallet(*node.wallet_loader->context(), count);
    const auto wallet_name{wallet::GetWalletNameFromJSONRPCRequest(request)};
    if (wallet_name) {
        wallet = wallet::GetWallet(*node.wallet_loader->context(), *wallet_name);
        if (!wallet) throw JSONRPCError(RPC_WALLET_NOT_FOUND, "Requested wallet does not exist or is not loaded");
    } else if (count > 1) {
        throw JSONRPCError(RPC_WALLET_NOT_SPECIFIED, strprintf("Multiple wallets are loaded. Please select which wallet %s by requesting the RPC through the /wallet/<walletname> URI path.", purpose));
    }
    return wallet;
}
} // namespace

static RPCMethod getpqaddress()
{
    return RPCMethod{"getpqaddress",
        "Generate a new post-quantum keypair and return the bc1r... address.\n"
        "The address does not show which algorithm the key uses; that is revealed when it is spent.\n"
        "The keypair is stored for signing. If a wallet is loaded, the address is\n"
        "registered so the wallet tracks the balance.\n",
        {
            {"algorithm", RPCArg::Type::STR, RPCArg::Default{"ml-dsa-65"}, "The signature algorithm of the key: \"ml-dsa-65\" (lattice based, 3309-byte signatures) or \"slh-dsa-sha2-128s\" (hash based, 7856-byte signatures, slow to sign)"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "address", "The new bc1r... bech32m address"},
                {RPCResult::Type::STR, "algorithm", "The signature algorithm of the key"},
                {RPCResult::Type::STR, "hdkeypath", /*optional=*/true, "The derivation path of the key below the wallet's master key. Absent if the key is random: then only a backup of the wallet file preserves it"},
                {RPCResult::Type::STR_HEX, "witness_program", "The 32-byte witness program (SHA256 of the public key)"},
                {RPCResult::Type::STR_HEX, "pubkey", "The public key (1952 bytes for ml-dsa-65, 32 bytes for slh-dsa-sha2-128s)"},
                {RPCResult::Type::STR, "scriptPubKey", "The output script (hex)"},
                {RPCResult::Type::STR, "warning", /*optional=*/true, "Set if the key could not be stored in a wallet"},
            },
        },
        RPCExamples{
            HelpExampleCli("getpqaddress", "")
        },
        [&](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
        {
            pqsig::Algo algo{pqsig::Algo::MLDSA65};
            if (!request.params[0].isNull()) {
                const auto parsed{pqsig::AlgoFromName(request.params[0].get_str())};
                if (!parsed) throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown algorithm. Use \"ml-dsa-65\" or \"slh-dsa-sha2-128s\".");
                algo = *parsed;
            }
            PQKeyStore& store = GetPQKeyStore();
            uint256 pubkey_hash;
            bool stored{false};
            std::optional<std::string> hdkeypath;
            if (const auto wallet{PQWalletForRequest(request, "is to own the key")}) {
                LOCK(wallet->cs_wallet);
                const auto dest{wallet->GetNewPQDestination(algo)};
                if (!dest) throw JSONRPCError(RPC_WALLET_ERROR, util::ErrorString(dest).original);
                pubkey_hash = uint256{std::get<WitnessV3PQKeyHash>(*dest)};
                hdkeypath = wallet->GetPQScriptPubKeyMan()->GetHDKeyPath(pubkey_hash);
                stored = true;
            }
            // Without a wallet the key exists only in this process's memory.
            if (!stored) {
                pubkey_hash = store.GenerateNewKey(algo);
                WITH_LOCK(g_walletless_keys_mutex, g_walletless_keys.insert(pubkey_hash));
            }

            std::vector<unsigned char> pubkey;
            store.GetPubKey(pubkey_hash, pubkey);

            WitnessV3PQKeyHash dest(pubkey_hash);
            CScript scriptPubKey = GetScriptForDestination(dest);

            UniValue result(UniValue::VOBJ);
            result.pushKV("address", EncodeDestination(dest));
            result.pushKV("algorithm", std::string{pqsig::Name(algo)});
            if (hdkeypath) result.pushKV("hdkeypath", *hdkeypath);
            result.pushKV("witness_program", pubkey_hash.GetHex());
            result.pushKV("pubkey", HexStr(pubkey));
            result.pushKV("scriptPubKey", HexStr(scriptPubKey));
            if (!stored) {
                result.pushKV("warning", "No wallet is loaded: the key is kept in memory only and is lost when the node stops. Do not send coins to this address.");
            } else if (!hdkeypath) {
                result.pushKV("warning", "This wallet has no single active HD key to derive from: the key is random and exists only in the wallet file. Back up the wallet file.");
            }
            return result;
        },
    };
}

namespace {
PQScriptKeys ParsePQScriptKeysOrThrow(const CScript& script)
{
    auto keys{ParsePQScriptKeys(script)};
    if (!keys) throw JSONRPCError(RPC_INVALID_PARAMETER, "witnessScript does not parse");
    return *keys;
}
} // namespace

static RPCMethod createpqmultisig()
{
    return RPCMethod{"createpqmultisig",
        "Create a k-of-n post-quantum multisig address (witness v4, pay to post-quantum script hash).\n"
        "The script names each post-quantum key by its 32-byte hash, i.e. the witness program of the\n"
        "signer's own post-quantum address, so signers only need to exchange addresses.\n",
        {
            {"nrequired", RPCArg::Type::NUM, RPCArg::Optional::NO, "The number of required signatures"},
            {"keys", RPCArg::Type::ARR, RPCArg::Optional::NO, "The signers, at most 16",
                {
                    {"key", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "A signer's post-quantum (witness v3) address"},
                },
            },
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "address", "The witness v4 address"},
                {RPCResult::Type::STR_HEX, "witnessScript", "The script to pass to signpqraw when spending"},
                {RPCResult::Type::STR_HEX, "scriptPubKey", "The output script"},
            },
        },
        RPCExamples{
            HelpExampleCli("createpqmultisig", "2 \"[\\\"bc1r...\\\",\\\"bc1r...\\\",\\\"bc1r...\\\"]\"")
        },
        [&](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
        {
            const int required{request.params[0].getInt<int>()};
            const UniValue& keys{request.params[1].get_array()};
            if (keys.size() < 1 || keys.size() > 16) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Between 1 and 16 keys are required");
            }
            if (required < 1 || required > static_cast<int>(keys.size())) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "nrequired must be between 1 and the number of keys");
            }
            CScript script;
            std::set<uint256> seen;
            for (size_t i = 0; i < keys.size(); ++i) {
                const std::string& key{keys[i].get_str()};
                const CTxDestination dest{DecodeDestination(key)};
                const auto* pq{std::get_if<WitnessV3PQKeyHash>(&dest)};
                if (!pq) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("Not a post-quantum address: %s", key));
                const uint256 hash{std::span<const unsigned char>{pq->begin(), pq->end()}};
                if (!seen.insert(hash).second) throw JSONRPCError(RPC_INVALID_PARAMETER, "Duplicate key");
                script << ToByteVector(hash) << (i == 0 ? OP_CHECKSIG : OP_CHECKSIGADD);
            }
            script << CScript::EncodeOP_N(required) << OP_NUMEQUAL;

            uint256 script_hash;
            CSHA256().Write(script.data(), script.size()).Finalize(script_hash.begin());
            const WitnessUnknown dest{4, std::vector<unsigned char>{script_hash.begin(), script_hash.end()}};

            UniValue result(UniValue::VOBJ);
            result.pushKV("address", EncodeDestination(dest));
            result.pushKV("witnessScript", HexStr(script));
            result.pushKV("scriptPubKey", HexStr(GetScriptForDestination(dest)));
            return result;
        },
    };
}

static RPCMethod signpqraw()
{
    return RPCMethod{"signpqraw",
        "Sign a raw transaction's post-quantum inputs with the post-quantum keys of one wallet: the one\n"
        "the request names, or the only one loaded. Keys of other wallets are not used.\n"
        "Prevout information must be provided for every input of the transaction.\n"
        "Witness v3 inputs (key hash) are signed directly. Witness v4 inputs (script hash) are signed\n"
        "when their witnessScript is given and its signature checks consume their inputs in script\n"
        "order, as in the scripts made by createpqmultisig. Signatures already present are kept, so\n"
        "the result can be passed on to the next signer.\n",
        {
            {"hexstring", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The hex-encoded raw transaction"},
            {"prevouts", RPCArg::Type::ARR, RPCArg::Optional::NO, "The previous outputs being spent",
                {
                    {"", RPCArg::Type::OBJ, RPCArg::Optional::OMITTED, "",
                        {
                            {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The transaction id"},
                            {"vout", RPCArg::Type::NUM, RPCArg::Optional::NO, "The output number"},
                            {"scriptPubKey", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The output script"},
                            {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "The output value"},
                            {"witnessScript", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "The script of a witness v4 (post-quantum script) output"},
                        },
                    },
                },
            },
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR_HEX, "hex", "The signed transaction hex"},
                {RPCResult::Type::BOOL, "complete", "Whether all inputs are signed"},
            },
        },
        RPCExamples{
            HelpExampleCli("signpqraw", "\"<hex>\" \"[{\\\"txid\\\":\\\"...\\\",\\\"vout\\\":0,\\\"scriptPubKey\\\":\\\"...\\\",\\\"amount\\\":1.0}]\"")
        },
        [&](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
        {
            CMutableTransaction mtx;
            if (!DecodeHexTx(mtx, request.params[0].get_str())) {
                throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX decode failed");
            }

            const UniValue& prevouts_arr = request.params[1].get_array();
            std::vector<CTxOut> spent_outputs(mtx.vin.size());
            std::map<unsigned int, CScript> witness_scripts;
            for (unsigned int i = 0; i < prevouts_arr.size(); i++) {
                const UniValue& prevout = prevouts_arr[i];
                auto txid = Txid::FromUint256(ParseHashO(prevout, "txid"));
                int vout = prevout["vout"].getInt<int>();

                for (unsigned int j = 0; j < mtx.vin.size(); j++) {
                    if (mtx.vin[j].prevout.hash == txid && mtx.vin[j].prevout.n == static_cast<uint32_t>(vout)) {
                        std::vector<unsigned char> scriptData = ParseHexO(prevout, "scriptPubKey");
                        spent_outputs[j].scriptPubKey = CScript(scriptData.begin(), scriptData.end());
                        spent_outputs[j].nValue = AmountFromValue(prevout["amount"]);
                        if (prevout.exists("witnessScript")) {
                            const std::vector<unsigned char> script_data{ParseHexO(prevout, "witnessScript")};
                            witness_scripts.emplace(j, CScript(script_data.begin(), script_data.end()));
                        }
                    }
                }
            }

            PrecomputedTransactionData txdata;
            txdata.Init(mtx, std::vector<CTxOut>(spent_outputs), true);

            PQKeyStore& store = GetPQKeyStore();
            bool all_signed = true;

            // The key store holds the keys of every wallet. Sign with those of one.
            std::set<uint256> own_keys;
            if (const auto wallet{PQWalletForRequest(request, "is to sign")}) {
                LOCK(wallet->cs_wallet);
                own_keys = wallet->GetPQScriptPubKeyMan()->GetKeyHashes();
            } else {
                own_keys = WITH_LOCK(g_walletless_keys_mutex, return g_walletless_keys);
            }
            const PQKeySigningProvider provider{std::move(own_keys), /*sign=*/true};

            for (unsigned int i = 0; i < mtx.vin.size(); i++) {
                int witnessversion;
                std::vector<unsigned char> witnessprogram;
                if (!spent_outputs[i].scriptPubKey.IsWitnessProgram(witnessversion, witnessprogram)) continue;
                if (witnessprogram.size() != 32) continue;

                MutableTransactionSignatureCreator creator(mtx, i, spent_outputs[i].nValue, &txdata, {.sighash_type = SIGHASH_DEFAULT});
                if (witnessversion == 3) {
                    if (!provider.CanSignPQKey(uint256(witnessprogram)) || !store.HaveKey(uint256(witnessprogram))) {
                        all_signed = false;
                        continue;
                    }
                    SignatureData sigdata;
                    if (ProduceSignature(provider, creator, spent_outputs[i].scriptPubKey, sigdata)) {
                        mtx.vin[i].scriptWitness = sigdata.scriptWitness;
                    } else {
                        all_signed = false;
                    }
                } else if (witnessversion == 4) {
                    const auto script_it{witness_scripts.find(i)};
                    if (script_it == witness_scripts.end()) {
                        all_signed = false;
                        continue;
                    }
                    const CScript& script{script_it->second};
                    uint256 script_hash;
                    CSHA256().Write(script.data(), script.size()).Finalize(script_hash.begin());
                    if (script_hash != uint256(witnessprogram)) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("witnessScript does not match the scriptPubKey of input %u", i));
                    }
                    const PQScriptKeys keys{ParsePQScriptKeysOrThrow(script)};
                    // The witness holds one item per key, in reverse script order, then the script.
                    auto stack{mtx.vin[i].scriptWitness.ToVectors()};
                    const std::vector<unsigned char> script_bytes{script.begin(), script.end()};
                    if (stack.size() != keys.hashes.size() + 1 || stack.back() != script_bytes) {
                        stack.assign(keys.hashes.size(), {});
                        stack.push_back(script_bytes);
                    }
                    size_t have{0};
                    for (size_t k = 0; k < keys.hashes.size(); ++k) {
                        auto& item{stack[keys.hashes.size() - 1 - k]};
                        if (!item.empty()) {
                            ++have;
                            continue;
                        }
                        if (have >= keys.required) continue;
                        std::vector<unsigned char> pubkey, sig;
                        if (!provider.CanSignPQKey(keys.hashes[k])) continue;
                        if (!store.GetPubKey(keys.hashes[k], pubkey)) continue;
                        if (!creator.CreatePQSig(provider, sig, keys.hashes[k], SigVersion::PQ_SCRIPT, &script_hash)) continue;
                        item = std::move(pubkey);
                        item.insert(item.end(), sig.begin(), sig.end());
                        ++have;
                    }
                    mtx.vin[i].scriptWitness = CScriptWitness{stack};
                } else {
                    continue;
                }

                ScriptError serror;
                if (!VerifyScript(mtx.vin[i].scriptSig, spent_outputs[i].scriptPubKey, &mtx.vin[i].scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS, creator.Checker(), &serror)) {
                    all_signed = false;
                }
            }

            UniValue result(UniValue::VOBJ);
            result.pushKV("hex", EncodeHexTx(CTransaction(mtx)));
            result.pushKV("complete", all_signed);
            return result;
        },
    };
}

static RPCMethod getpqhdinfo()
{
    return RPCMethod{"getpqhdinfo",
        "Show how the wallet's post-quantum keys are derived from its master key.\n"
        "A key is generated from BIP 85 entropy of the BIP 32 key at the hardened path\n"
        "m/83696968h/<application>h/<coin type>h/<account>h/<change>h/<index>h, with application 204 for\n"
        "ML-DSA-65 and 205 for SLH-DSA-SHA2-128s. A wallet restored from the same master key derives the same keys.\n",
        {},
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::BOOL, "derived", "Whether new keys are derived from a master key. If not, they are random"},
                {RPCResult::Type::STR_HEX, "master_fingerprint", /*optional=*/true, "The BIP 32 fingerprint of the master key"},
                {RPCResult::Type::NUM, "gap_limit", "How many keys beyond the last one in use are kept derived"},
                {RPCResult::Type::NUM, "random_keys", "The number of keys that are not derived and exist only in the wallet file"},
                {RPCResult::Type::ARR, "chains", "",
                    {
                        {RPCResult::Type::OBJ, "", "",
                            {
                                {RPCResult::Type::STR, "algorithm", "The signature algorithm"},
                                {RPCResult::Type::BOOL, "internal", "Whether these are change keys"},
                                {RPCResult::Type::NUM, "next_index", "The index of the next key to hand out"},
                                {RPCResult::Type::STR, "next_path", "Its derivation path"},
                                {RPCResult::Type::NUM, "derived_keys", "The number of keys of this chain in the wallet"},
                                {RPCResult::Type::BOOL, "lookahead", "Whether keys beyond next_index are kept derived, so that a restored wallet finds them"},
                            }},
                    }},
            }},
        RPCExamples{HelpExampleCli("getpqhdinfo", "")},
        [&](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
        {
            const auto wallet{PQWalletForRequest(request, "to describe")};
            if (!wallet) throw JSONRPCError(RPC_WALLET_NOT_FOUND, "No wallet is loaded");
            LOCK(wallet->cs_wallet);
            const auto* spkm{wallet->GetPQScriptPubKeyMan()};
            const auto master_id{spkm->GetHDMasterId()};

            UniValue result(UniValue::VOBJ);
            result.pushKV("derived", master_id.has_value());
            if (master_id) result.pushKV("master_fingerprint", HexStr(std::span{*master_id}.first(4)));
            result.pushKV("gap_limit", wallet::PQ_GAP_LIMIT);
            size_t derived_total{0};
            UniValue chains(UniValue::VARR);
            for (const auto& info : spkm->GetHDChains()) {
                UniValue chain(UniValue::VOBJ);
                chain.pushKV("algorithm", std::string{pqsig::Name(info.algo)});
                chain.pushKV("internal", info.internal);
                chain.pushKV("next_index", info.next_index);
                chain.pushKV("next_path", info.path);
                chain.pushKV("derived_keys", info.derived);
                chain.pushKV("lookahead", info.lookahead);
                chains.push_back(std::move(chain));
                derived_total += info.derived;
            }
            result.pushKV("random_keys", spkm->GetKeyHashes().size() - derived_total);
            result.pushKV("chains", std::move(chains));
            return result;
        },
    };
}

static RPCMethod pqkeypoolrefill()
{
    return RPCMethod{"pqkeypoolrefill",
        "Derive the look-ahead keys of a signature algorithm, and keep doing so as its keys are used.\n"
        "ML-DSA-65 keys always have look-ahead. For SLH-DSA-SHA2-128s it starts with the first address\n"
        "that is asked for, because generating these keys is slow. A wallet restored from its master key\n"
        "does not know that SLH-DSA addresses were used: run this once, then rescan (rescanblockchain).\n",
        {
            {"algorithm", RPCArg::Type::STR, RPCArg::Default{"slh-dsa-sha2-128s"}, "The signature algorithm"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "algorithm", "The signature algorithm"},
                {RPCResult::Type::NUM, "derived_keys", "The number of receiving keys of the algorithm now in the wallet"},
            }},
        RPCExamples{HelpExampleCli("pqkeypoolrefill", "")},
        [&](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
        {
            const auto algo{pqsig::AlgoFromName(request.params[0].isNull() ? "slh-dsa-sha2-128s" : request.params[0].get_str())};
            if (!algo) throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown algorithm. Use \"ml-dsa-65\" or \"slh-dsa-sha2-128s\".");
            const auto wallet{PQWalletForRequest(request, "to derive keys for")};
            if (!wallet) throw JSONRPCError(RPC_WALLET_NOT_FOUND, "No wallet is loaded");
            LOCK(wallet->cs_wallet);
            auto* spkm{wallet->GetPQScriptPubKeyMan()};
            if (const auto res{spkm->EnableLookahead(*algo)}; !res) throw JSONRPCError(RPC_WALLET_ERROR, util::ErrorString(res).original);

            UniValue result(UniValue::VOBJ);
            result.pushKV("algorithm", std::string{pqsig::Name(*algo)});
            for (const auto& info : spkm->GetHDChains()) {
                if (info.algo == *algo && !info.internal) result.pushKV("derived_keys", info.derived);
            }
            return result;
        },
    };
}

static RPCMethod pqupdatepsbt()
{
    return RPCMethod{"pqupdatepsbt",
        "Add the scripts of post-quantum script (witness v4) outputs to the inputs of a PSBT that spend them,\n"
        "so that the holders of the keys can sign with walletprocesspsbt.\n"
        "The inputs must already carry the output they spend: run utxoupdatepsbt first.\n",
        {
            {"psbt", RPCArg::Type::STR, RPCArg::Optional::NO, "A base64 string of a PSBT"},
            {"witnessscripts", RPCArg::Type::ARR, RPCArg::Optional::NO, "The scripts, as returned by createpqmultisig",
                {
                    {"witnessScript", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "A hex-encoded script"},
                }},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "psbt", "The base64-encoded PSBT"},
                {RPCResult::Type::NUM, "updated", "The number of inputs a script was added to"},
            }},
        RPCExamples{HelpExampleCli("pqupdatepsbt", "\"psbt\" '[\"witnessScript\"]'")},
        [&](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
        {
            auto psbt_res{DecodeBase64PSBT(request.params[0].get_str())};
            if (!psbt_res) throw JSONRPCError(RPC_DESERIALIZATION_ERROR, strprintf("TX decode failed %s", util::ErrorString(psbt_res).original));
            PartiallySignedTransaction psbt{*psbt_res};

            std::map<uint256, CScript> scripts;
            for (const UniValue& entry : request.params[1].get_array().getValues()) {
                const std::vector<unsigned char> bytes{ParseHexV(entry, "witnessScript")};
                const CScript script{bytes.begin(), bytes.end()};
                const auto keys{ParsePQScriptKeys(script)};
                if (!keys || keys->hashes.empty()) throw JSONRPCError(RPC_INVALID_PARAMETER, "witnessScript does not parse, or checks no signature");
                uint256 hash;
                CSHA256().Write(script.data(), script.size()).Finalize(hash.begin());
                scripts.emplace(hash, script);
            }

            int updated{0};
            for (PSBTInput& input : psbt.inputs) {
                if (PSBTInputSigned(input)) continue;
                CTxOut utxo;
                int version;
                std::vector<unsigned char> program;
                if (!input.GetUTXO(utxo) || !utxo.scriptPubKey.IsWitnessProgram(version, program) || version != 4 || program.size() != 32) continue;
                const auto it{scripts.find(uint256{program})};
                if (it == scripts.end()) continue;
                if (input.witness_script != it->second) {
                    input.witness_script = it->second;
                    ++updated;
                }
                // The signature hash commits to the output; the previous transaction is not needed.
                if (input.witness_utxo.IsNull()) input.witness_utxo = utxo;
            }

            DataStream stream{};
            stream << psbt;
            UniValue result(UniValue::VOBJ);
            result.pushKV("psbt", EncodeBase64(stream));
            result.pushKV("updated", updated);
            return result;
        },
    };
}

static RPCMethod createpqrescue()
{
    return RPCMethod{"createpqrescue",
        "Prepare the rescue of a coin that is locked by an ECDSA key after the legacy signature sunset.\n"
        "A rescue takes two transactions. First an output is paid to the address returned here; it\n"
        "commits to the coin, to something only its owner knows, and to where the coin will go. Once\n"
        "that output is buried deep enough, a second transaction spends it together with the coin,\n"
        "to exactly the outputs given here. Anyone can fund the commitment address, so an owner who\n"
        "holds no post-quantum coins yet can still pay for it out of the rescued coin.\n"
        "\nOnly coins whose public key or script has never appeared on any chain are protected by this.\n",
        {
            {"input", RPCArg::Type::OBJ, RPCArg::Optional::NO, "The coin to rescue",
                {
                    {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The transaction id"},
                    {"vout", RPCArg::Type::NUM, RPCArg::Optional::NO, "The output number"},
                },
            },
            {"secret", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "What spending the coin will reveal: the public key for P2PKH, P2WPKH and P2SH-P2WPKH, the redeem script for P2SH, the witness script for P2WSH and P2SH-P2WSH"},
            {"outputs", RPCArg::Type::ARR, RPCArg::Optional::NO, "The outputs of the rescue transaction, exactly as they will be passed to createrawtransaction",
                {
                    {"", RPCArg::Type::OBJ_USER_KEYS, RPCArg::Optional::OMITTED, "",
                        {
                            {"address", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "A key-value pair. The key is the address, the value is the amount in " + CURRENCY_UNIT},
                        },
                    },
                },
             RPCArgOptions{.skip_type_check = true}},
            {"owner", RPCArg::Type::STR, RPCArg::Optional::NO, "The post-quantum (witness v3) address whose key will spend the commitment output"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR_HEX, "commitment", "The 32-byte commitment"},
                {RPCResult::Type::STR, "address", "The commitment address to pay"},
                {RPCResult::Type::STR_HEX, "witnessScript", "The script to pass to signpqraw when spending the commitment output"},
                {RPCResult::Type::STR_HEX, "scriptPubKey", "The output script of the commitment address"},
            },
        },
        RPCExamples{
            HelpExampleCli("createpqrescue", "\"{\\\"txid\\\":\\\"...\\\",\\\"vout\\\":0}\" \"02...\" \"[{\\\"bc1r...\\\":0.5}]\" \"bc1r...\"")
        },
        [&](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
        {
            const UniValue& input{request.params[0].get_obj()};
            const COutPoint prevout{Txid::FromUint256(ParseHashO(input, "txid")), input["vout"].getInt<uint32_t>()};
            const std::vector<unsigned char> secret{ParseHexV(request.params[1], "secret")};
            if (secret.empty()) throw JSONRPCError(RPC_INVALID_PARAMETER, "secret must not be empty");

            CMutableTransaction outputs_tx;
            AddOutputs(outputs_tx, request.params[2]);
            if (outputs_tx.vout.empty()) throw JSONRPCError(RPC_INVALID_PARAMETER, "At least one output is required");

            const CTxDestination owner{DecodeDestination(request.params[3].get_str())};
            const auto* owner_key{std::get_if<WitnessV3PQKeyHash>(&owner)};
            if (!owner_key) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "owner is not a post-quantum address");

            const uint256 commitment{ComputeRescueCommitment(secret, prevout, outputs_tx.vout)};
            CScript script;
            script << ToByteVector(commitment) << OP_DROP << std::vector<unsigned char>{owner_key->begin(), owner_key->end()} << OP_CHECKSIG;
            CHECK_NONFATAL(GetRescueCommitment(script) == commitment);

            uint256 script_hash;
            CSHA256().Write(script.data(), script.size()).Finalize(script_hash.begin());
            const WitnessUnknown dest{4, std::vector<unsigned char>{script_hash.begin(), script_hash.end()}};

            UniValue result(UniValue::VOBJ);
            result.pushKV("commitment", HexStr(commitment));
            result.pushKV("address", EncodeDestination(dest));
            result.pushKV("witnessScript", HexStr(script));
            result.pushKV("scriptPubKey", HexStr(GetScriptForDestination(dest)));
            return result;
        },
    };
}

void RegisterPQRPCCommands(CRPCTable& t)
{
    static const CRPCCommand commands[]{
        {"pq", &getpqaddress},
        {"pq", &signpqraw},
        {"pq", &createpqmultisig},
        {"pq", &pqupdatepsbt},
        {"pq", &getpqhdinfo},
        {"pq", &pqkeypoolrefill},
        {"pq", &createpqrescue},
    };
    for (const auto& c : commands) {
        t.appendCommand(c.name, &c);
    }
}
