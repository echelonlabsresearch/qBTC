#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""PSBTs with post-quantum inputs.

Post-quantum public keys and signatures travel in proprietary per-input fields.
The wallet adds them for its own keys, PSBTs of separate signers combine, and
the finalizer builds the witness of key-hash (v3) and script (v4) spends.
"""
from base64 import b64decode, b64encode
from decimal import Decimal
from hashlib import sha256

from test_framework.messages import tx_from_hex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

SLH = "slh-dsa-sha2-128s"
MLDSA = "ml-dsa-65"
SLH_PUBKEY, SLH_SIG = 32, 7856
MLDSA_PUBKEY, MLDSA_SIG = 1952, 3309
FEE = Decimal("0.001")


def key_hash(info):
    """The SHA256 hash of the public key, as in the output script."""
    return sha256(bytes.fromhex(info["pubkey"])).hexdigest()


class PQChainPSBTTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def fund(self, address, amount):
        """Pay to an address from node 0 and return the outpoint and amount."""
        node = self.nodes[0]
        script = node.validateaddress(address)["scriptPubKey"]
        txid = self.wallet0.sendtoaddress(address, amount)
        block = self.generate(node, 1)[0]
        decoded = node.getrawtransaction(txid, True, block)
        out = next(o for o in decoded["vout"] if o["scriptPubKey"]["hex"] == script)
        return {"txid": txid, "vout": out["n"]}, out["value"]

    def witness_sizes(self, tx_hex, index=0):
        return [len(item) for item in tx_from_hex(tx_hex).wit.vtxinwit[index].scriptWitness.stack]

    def send(self, tx_hex):
        """Broadcast, confirm, and check that the other node accepts the block."""
        node = self.nodes[0]
        txid = node.sendrawtransaction(tx_hex)
        block = self.generate(node, 1)[0]
        assert txid in node.getblock(block)["tx"]
        assert_equal(self.nodes[1].getbestblockhash(), block)

    def run_test(self):
        node, other = self.nodes
        self.wallet0 = node.get_wallet_rpc(self.default_wallet_name)
        wallet0 = self.wallet0
        node.createwallet("second")
        second = node.get_wallet_rpc("second")
        self.generatetoaddress(node, 110, wallet0.getnewaddress())

        for algo, pubkey_size, sig_size in [(MLDSA, MLDSA_PUBKEY, MLDSA_SIG), (SLH, SLH_PUBKEY, SLH_SIG)]:
            self.log.info(f"A key-hash input of an {algo} key: update, sign, finalize as separate steps")
            info = wallet0.getpqaddress(algo)
            outpoint, amount = self.fund(info["address"], 3)
            psbt = node.createpsbt([outpoint], [{wallet0.getnewaddress(): amount - FEE}])

            # Updater: the output and the public key, no signature.
            updated = wallet0.walletprocesspsbt(psbt=psbt, sign=False, finalize=False)
            assert_equal(updated["complete"], False)
            decoded = node.decodepsbt(updated["psbt"])["inputs"][0]
            assert_equal(decoded["pq_pubkeys"], {key_hash(info): algo})
            assert "pq_signatures" not in decoded
            assert_equal(decoded["witness_utxo"]["scriptPubKey"]["hex"], info["scriptPubKey"])

            # Signer: adds the signature, leaves the witness to the finalizer.
            signed = wallet0.walletprocesspsbt(psbt=updated["psbt"], finalize=False)
            assert_equal(signed["complete"], False)
            decoded = node.decodepsbt(signed["psbt"])["inputs"][0]
            assert_equal(decoded["pq_signatures"], [key_hash(info)])
            assert "final_scriptwitness" not in decoded
            # decodepsbt prints the whole key of a proprietary field; the key data is its end.
            fields = {(p["subtype"], p["key"][-64:]): p["value"] for p in decoded["proprietary"]}
            assert_equal(bytes.fromhex(decoded["proprietary"][0]["identifier"]), b"pqchain")
            # The key data of both fields is the SHA256 hash of the public key.
            assert_equal(fields[(0, key_hash(info))], info["pubkey"])
            assert_equal(len(fields[(1, key_hash(info))]), 2 * sig_size)

            # Signing again changes nothing; the analysis sees a finalizer as the next role.
            assert_equal(wallet0.walletprocesspsbt(psbt=signed["psbt"], finalize=False)["psbt"], signed["psbt"])
            assert_equal(node.analyzepsbt(signed["psbt"])["inputs"][0]["next"], "finalizer")

            # Finalizer: a node without the key builds the witness; the fields are dropped.
            final = other.finalizepsbt(signed["psbt"], False)
            assert_equal(final["complete"], True)
            decoded = node.decodepsbt(final["psbt"])["inputs"][0]
            assert_equal([len(i) // 2 for i in decoded["final_scriptwitness"]], [sig_size, pubkey_size])
            assert "pq_signatures" not in decoded and "pq_pubkeys" not in decoded and "proprietary" not in decoded
            final = other.finalizepsbt(signed["psbt"])
            assert_equal(self.witness_sizes(final["hex"]), [sig_size, pubkey_size])
            self.send(final["hex"])

        self.log.info("One call signs and finalizes")
        info = wallet0.getpqaddress()
        outpoint, amount = self.fund(info["address"], 3)
        psbt = node.createpsbt([outpoint], [{wallet0.getnewaddress(): amount - FEE}])
        done = wallet0.walletprocesspsbt(psbt)
        assert_equal(done["complete"], True)
        assert_equal(self.witness_sizes(done["hex"]), [MLDSA_SIG, MLDSA_PUBKEY])

        self.log.info("Another wallet of the same node neither signs nor reveals the key")
        with_utxo = node.utxoupdatepsbt(psbt)
        assert_equal(node.decodepsbt(with_utxo)["inputs"][0]["witness_utxo"]["scriptPubKey"]["hex"], info["scriptPubKey"])
        foreign = second.walletprocesspsbt(with_utxo)
        assert_equal(foreign["complete"], False)
        decoded = node.decodepsbt(foreign["psbt"])["inputs"][0]
        assert "pq_signatures" not in decoded and "pq_pubkeys" not in decoded and "final_scriptwitness" not in decoded
        # Nor does the node itself, or a node without the key.
        assert_equal(node.finalizepsbt(with_utxo)["complete"], False)
        assert_equal(other.walletprocesspsbt(with_utxo)["complete"], False)
        self.send(done["hex"])

        self.log.info("A signature that is not for this transaction does not finalize")
        info = wallet0.getpqaddress()
        outpoint, amount = self.fund(info["address"], 3)
        psbt_a = node.createpsbt([outpoint], [{wallet0.getnewaddress(): amount - FEE}])
        psbt_b = node.createpsbt([outpoint], [{wallet0.getnewaddress(): amount - 2 * FEE}])
        signed_a = wallet0.walletprocesspsbt(psbt=psbt_a, finalize=False)["psbt"]
        signed_b = wallet0.walletprocesspsbt(psbt=psbt_b, finalize=False)["psbt"]
        # Move the signature made for A into B.
        sig_a = next(p for p in node.decodepsbt(signed_a)["inputs"][0]["proprietary"] if p["subtype"] == 1)
        sig_b = next(p for p in node.decodepsbt(signed_b)["inputs"][0]["proprietary"] if p["subtype"] == 1)
        assert sig_a["value"] != sig_b["value"]
        forged = b64encode(b64decode(signed_b).replace(bytes.fromhex(sig_b["value"]), bytes.fromhex(sig_a["value"]))).decode()
        assert forged != signed_b
        assert_equal(node.finalizepsbt(forged)["complete"], False)
        assert_equal(node.finalizepsbt(signed_b)["complete"], True)

        self.log.info("2-of-3 script with keys of three wallets and both algorithms")
        key_a = wallet0.getpqaddress(MLDSA)
        key_b = other.getpqaddress(SLH)
        key_c = second.getpqaddress(MLDSA)
        multisig = node.createpqmultisig(2, [key_a["address"], key_b["address"], key_c["address"]])
        script_len = len(multisig["witnessScript"]) // 2
        dest = wallet0.getnewaddress()

        def multisig_psbt():
            outpoint, amount = self.fund(multisig["address"], 4)
            psbt = node.createpsbt([outpoint], [{dest: amount - FEE}])
            # Without the output and the script nobody can sign.
            assert_equal(node.pqupdatepsbt(psbt, [multisig["witnessScript"]])["updated"], 0)
            psbt = node.utxoupdatepsbt(psbt)
            unsigned = node.decodepsbt(wallet0.walletprocesspsbt(psbt)["psbt"])["inputs"][0]
            assert "pq_signatures" not in unsigned and "pq_pubkeys" not in unsigned
            wrong = node.createpqmultisig(1, [key_a["address"]])["witnessScript"]
            assert_equal(node.pqupdatepsbt(psbt, [wrong])["updated"], 0)
            result = node.pqupdatepsbt(psbt, [wrong, multisig["witnessScript"]])
            assert_equal(result["updated"], 1)
            assert_equal(node.decodepsbt(result["psbt"])["inputs"][0]["witness_script"]["hex"], multisig["witnessScript"])
            return result["psbt"]

        assert_raises_rpc_error(-8, "witnessScript does not parse, or checks no signature", node.pqupdatepsbt, node.createpsbt([], []), ["51"])

        # In parallel: A and B each sign the same PSBT, and the results are combined.
        psbt = multisig_psbt()
        by_a = wallet0.walletprocesspsbt(psbt)
        assert_equal(by_a["complete"], False)
        decoded = node.decodepsbt(by_a["psbt"])["inputs"][0]
        assert_equal(decoded["pq_pubkeys"], {key_hash(key_a): MLDSA})
        assert_equal(decoded["pq_signatures"], [key_hash(key_a)])
        assert_equal(node.finalizepsbt(by_a["psbt"])["complete"], False)
        by_b = other.walletprocesspsbt(psbt)
        assert_equal(by_b["complete"], False)
        assert_equal(node.decodepsbt(by_b["psbt"])["inputs"][0]["pq_signatures"], [key_hash(key_b)])
        combined = node.combinepsbt([by_b["psbt"], by_a["psbt"]])
        decoded = node.decodepsbt(combined)["inputs"][0]
        assert_equal(decoded["pq_pubkeys"], {key_hash(key_a): MLDSA, key_hash(key_b): SLH})
        assert_equal(sorted(decoded["pq_signatures"]), sorted([key_hash(key_a), key_hash(key_b)]))
        final = node.finalizepsbt(combined)
        assert_equal(final["complete"], True)
        # One item per key in reverse script order (C, B, A), then the script.
        assert_equal(self.witness_sizes(final["hex"]), [0, SLH_PUBKEY + SLH_SIG, MLDSA_PUBKEY + MLDSA_SIG, script_len])
        self.send(final["hex"])

        # In turn: C signs, then B completes it. A never takes part.
        psbt = multisig_psbt()
        by_c = second.walletprocesspsbt(psbt)
        assert_equal(by_c["complete"], False)
        by_cb = other.walletprocesspsbt(by_c["psbt"])
        assert_equal(by_cb["complete"], True)
        assert_equal(self.witness_sizes(by_cb["hex"]), [MLDSA_PUBKEY + MLDSA_SIG, SLH_PUBKEY + SLH_SIG, 0, script_len])
        self.send(by_cb["hex"])

        # All three sign: the witness uses the first two in script order.
        psbt = multisig_psbt()
        for wallet in [second, other, wallet0]:
            psbt = wallet.walletprocesspsbt(psbt=psbt, finalize=False)["psbt"]
        assert_equal(len(node.decodepsbt(psbt)["inputs"][0]["pq_signatures"]), 3)
        final = node.finalizepsbt(psbt)
        assert_equal(final["complete"], True)
        assert_equal(self.witness_sizes(final["hex"]), [0, SLH_PUBKEY + SLH_SIG, MLDSA_PUBKEY + MLDSA_SIG, script_len])
        self.send(final["hex"])

        self.log.info("An invalid signature in the PSBT does not stand in the way of valid ones")
        psbt = multisig_psbt()
        by_a = wallet0.walletprocesspsbt(psbt=psbt, finalize=False)["psbt"]
        sig_a = next(p for p in node.decodepsbt(by_a)["inputs"][0]["proprietary"] if p["subtype"] == 1)["value"]
        bad_sig = sig_a[:-2] + ("00" if sig_a[-2:] != "00" else "01")
        bad_a = b64encode(b64decode(by_a).replace(bytes.fromhex(sig_a), bytes.fromhex(bad_sig))).decode()
        assert_equal(node.decodepsbt(bad_a)["inputs"][0]["pq_signatures"], [key_hash(key_a)])
        # The finalizer does not use it, and drops it.
        result = node.finalizepsbt(bad_a)
        assert_equal(result["complete"], False)
        assert "pq_signatures" not in node.decodepsbt(result["psbt"])["inputs"][0]
        # So does the next signer. With B's signature there is one valid signature of two.
        bad_ab = other.walletprocesspsbt(psbt=bad_a, finalize=False)["psbt"]
        decoded = node.decodepsbt(bad_ab)["inputs"][0]
        assert_equal(decoded["pq_signatures"], [key_hash(key_b)])
        assert_equal(decoded["pq_pubkeys"], {key_hash(key_a): MLDSA, key_hash(key_b): SLH})
        assert_equal(node.finalizepsbt(bad_ab)["complete"], False)
        # A PSBT that still carries the invalid signature next to two valid ones finalizes with those two.
        by_bc = second.walletprocesspsbt(psbt=other.walletprocesspsbt(psbt=psbt, finalize=False)["psbt"], finalize=False)["psbt"]
        final = node.finalizepsbt(node.combinepsbt([bad_a, by_bc]))
        assert_equal(final["complete"], True)
        assert_equal(self.witness_sizes(final["hex"]), [MLDSA_PUBKEY + MLDSA_SIG, SLH_PUBKEY + SLH_SIG, 0, script_len])
        # A can also simply sign again, which replaces the invalid signature.
        resigned = wallet0.walletprocesspsbt(bad_ab)
        assert_equal(resigned["complete"], True)
        assert_equal(self.witness_sizes(resigned["hex"]), [0, SLH_PUBKEY + SLH_SIG, MLDSA_PUBKEY + MLDSA_SIG, script_len])
        self.send(final["hex"])

        self.log.info("Raw transaction signing uses only the keys of the wallet that is asked")
        info = wallet0.getpqaddress()
        outpoint, amount = self.fund(info["address"], 3)
        raw = node.createrawtransaction([outpoint], [{dest: amount - FEE}])
        prevout = dict(outpoint, scriptPubKey=info["scriptPubKey"], amount=amount)
        for signed in [second.signpqraw(raw, [prevout]), second.signrawtransactionwithwallet(raw, [prevout]), node.signrawtransactionwithkey(raw, [], [prevout])]:
            assert_equal(signed["complete"], False)
            assert_equal(signed["hex"], raw)
        # Several wallets are loaded: the node does not pick one.
        assert_raises_rpc_error(-19, "Multiple wallets are loaded", node.signpqraw, raw, [prevout])
        signed = wallet0.signpqraw(raw, [prevout])
        assert_equal(signed["complete"], True)
        assert_equal(wallet0.signrawtransactionwithwallet(raw, [prevout])["complete"], True)
        self.send(signed["hex"])
        # In a script, a wallet signs for its own key and for no other.
        outpoint, amount = self.fund(multisig["address"], 2)
        raw = node.createrawtransaction([outpoint], [{dest: amount - FEE}])
        prevout = dict(outpoint, scriptPubKey=node.validateaddress(multisig["address"])["scriptPubKey"], amount=amount, witnessScript=multisig["witnessScript"])
        by_c = second.signpqraw(raw, [prevout])
        assert_equal(by_c["complete"], False)
        assert_equal(self.witness_sizes(by_c["hex"]), [MLDSA_PUBKEY + MLDSA_SIG, 0, 0, script_len])
        by_ca = wallet0.signpqraw(by_c["hex"], [prevout])
        assert_equal(by_ca["complete"], True)
        assert_equal(self.witness_sizes(by_ca["hex"]), [MLDSA_PUBKEY + MLDSA_SIG, 0, MLDSA_PUBKEY + MLDSA_SIG, script_len])
        self.send(by_ca["hex"])

        self.log.info("An unloaded wallet's keys no longer sign; they do again once it is loaded")
        outpoint, amount = self.fund(multisig["address"], 2)
        raw = node.createrawtransaction([outpoint], [{dest: amount - FEE}])
        prevout = dict(prevout, **outpoint, amount=amount)
        node.unloadwallet("second")
        for wallet in [wallet0, node]:
            # One wallet is left, so the node endpoint means that wallet. Only A's key signs.
            signed = wallet.signpqraw(raw, [prevout])
            assert_equal(signed["complete"], False)
            assert_equal(self.witness_sizes(signed["hex"]), [0, 0, MLDSA_PUBKEY + MLDSA_SIG, script_len])
        node.loadwallet("second")
        signed = second.signpqraw(signed["hex"], [prevout])
        assert_equal(signed["complete"], True)
        self.send(signed["hex"])

        self.log.info("One transaction with ECDSA, Schnorr and post-quantum inputs")
        inputs, total = [], Decimal(0)
        pq_info = wallet0.getpqaddress(SLH)
        for address in [wallet0.getnewaddress(address_type="bech32"), wallet0.getnewaddress(address_type="bech32m"), wallet0.getnewaddress(address_type="legacy"), pq_info["address"]]:
            outpoint, amount = self.fund(address, 1)
            # These are the wallet's own coins: keep it from spending them in the next funding.
            wallet0.lockunspent(False, [outpoint])
            inputs.append(outpoint)
            total += amount
        outpoint, amount = self.fund(multisig["address"], 1)
        inputs.append(outpoint)
        total += amount
        psbt = node.createpsbt(inputs, [{dest: total - FEE}])
        psbt = node.pqupdatepsbt(node.utxoupdatepsbt(psbt), [multisig["witnessScript"]])["psbt"]
        mine = wallet0.walletprocesspsbt(psbt)
        assert_equal(mine["complete"], False)
        decoded = node.decodepsbt(mine["psbt"])["inputs"]
        assert all("final_scriptwitness" in i or "final_scriptSig" in i for i in decoded[:4]), decoded
        assert_equal(decoded[4]["pq_signatures"], [key_hash(key_a)])
        done = second.walletprocesspsbt(mine["psbt"])
        assert_equal(done["complete"], True)
        assert_equal(self.witness_sizes(done["hex"], 3), [SLH_SIG, SLH_PUBKEY])
        self.send(done["hex"])

        self.log.info("An encrypted wallet signs once it is unlocked")
        node.createwallet(wallet_name="locked", passphrase="pass")
        locked = node.get_wallet_rpc("locked")
        locked.walletpassphrase("pass", 60)
        info = locked.getpqaddress()
        locked.walletlock()
        outpoint, amount = self.fund(info["address"], 2)
        psbt = node.utxoupdatepsbt(node.createpsbt([outpoint], [{dest: amount - FEE}]))
        # Locked: signing is refused; as an updater the wallet still adds the public key.
        assert_raises_rpc_error(-13, "Please enter the wallet passphrase", locked.walletprocesspsbt, psbt)
        partial = locked.walletprocesspsbt(psbt=psbt, sign=False)
        assert_equal(partial["complete"], False)
        decoded = node.decodepsbt(partial["psbt"])["inputs"][0]
        assert_equal(decoded["pq_pubkeys"], {key_hash(info): MLDSA})
        assert "pq_signatures" not in decoded
        locked.walletpassphrase("pass", 60)
        done = locked.walletprocesspsbt(partial["psbt"])
        assert_equal(done["complete"], True)
        self.send(done["hex"])


if __name__ == '__main__':
    PQChainPSBTTest(__file__).main()
