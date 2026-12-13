#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""SLH-DSA-SHA2-128s as a second signature algorithm of post-quantum outputs.

An output commits to the hash of a public key, not to an algorithm. The size
of the public key revealed in a spend selects the algorithm: 1952 bytes for
ML-DSA-65, 32 bytes for SLH-DSA-SHA2-128s. Both work in key-hash outputs
(witness v3) and in scripts (witness v4), where one script can mix them.
"""
from decimal import Decimal

from test_framework.messages import tx_from_hex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

SLH = "slh-dsa-sha2-128s"
MLDSA = "ml-dsa-65"
SLH_PUBKEY, SLH_SIG = 32, 7856
MLDSA_PUBKEY, MLDSA_SIG = 1952, 3309
DISCOUNT = 4


def item_size(length):
    return (1 if length < 253 else 3) + length


class PQChainSlhDsaTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        # Node 0 validates at full weight, node 1's chain would discount: they
        # are not connected for the discount check, which runs on node 1 alone.
        self.extra_args = [[], []]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def fund(self, node, info, amount, miner=None):
        """Pay to a post-quantum address and return the prevout description signpqraw takes."""
        txid = node.sendtoaddress(info["address"], amount)
        self.generate(miner or node, 1)
        decoded = node.gettransaction(txid=txid, verbose=True)["decoded"]
        out = next(o for o in decoded["vout"] if o["scriptPubKey"]["hex"] == info["scriptPubKey"])
        return {"txid": txid, "vout": out["n"], "scriptPubKey": info["scriptPubKey"], "amount": out["value"]}

    def spend(self, node, prevout, dest, fee=Decimal("0.001")):
        raw = node.createrawtransaction([{"txid": prevout["txid"], "vout": prevout["vout"]}], [{dest: prevout["amount"] - fee}])
        return node.signpqraw(raw, [prevout])

    def run_test(self):
        node, other = self.nodes
        mldsa_info = node.getpqaddress()
        self.generatetoaddress(node, 110, node.getnewaddress())

        self.log.info("getpqaddress makes a key of the algorithm asked for")
        assert_equal(mldsa_info["algorithm"], MLDSA)
        assert_equal(node.getpqaddress(MLDSA)["algorithm"], MLDSA)
        slh_info = node.getpqaddress(SLH)
        assert_equal(slh_info["algorithm"], SLH)
        assert_equal(len(slh_info["pubkey"]), 2 * SLH_PUBKEY)
        assert_equal(len(mldsa_info["pubkey"]), 2 * MLDSA_PUBKEY)
        # The same kind of address and output for both: the algorithm is not visible before the spend.
        assert slh_info["address"].startswith("bcrt1r")
        assert_equal(len(slh_info["scriptPubKey"]), len(mldsa_info["scriptPubKey"]))
        assert slh_info["scriptPubKey"].startswith("5320")
        assert_equal(node.getaddressinfo(slh_info["address"])["ismine"], True)
        assert_raises_rpc_error(-8, "Unknown algorithm", node.getpqaddress, "falcon-512")

        self.log.info("A key-hash output of an SLH-DSA key is spent with an SLH-DSA signature")
        prevout = self.fund(node, slh_info, 5)
        dest = node.getnewaddress()
        signed = self.spend(node, prevout, dest)
        assert_equal(signed["complete"], True)
        witness = node.decoderawtransaction(signed["hex"])["vin"][0]["txinwitness"]
        assert_equal([len(i) // 2 for i in witness], [SLH_SIG, SLH_PUBKEY])
        assert_equal(witness[1], slh_info["pubkey"])

        self.log.info("Signatures that do not belong to the key are rejected")
        tx = tx_from_hex(signed["hex"])
        good_sig = tx.wit.vtxinwit[0].scriptWitness.stack[0]
        # A flipped bit.
        tx.wit.vtxinwit[0].scriptWitness.stack[0] = good_sig[:100] + bytes([good_sig[100] ^ 1]) + good_sig[101:]
        assert_raises_rpc_error(-26, "Invalid post-quantum signature", node.sendrawtransaction, tx.serialize().hex())
        # A signature of the other algorithm's size: the public key's size decides which size is expected.
        tx.wit.vtxinwit[0].scriptWitness.stack[0] = good_sig[:MLDSA_SIG]
        assert_raises_rpc_error(-26, "", node.sendrawtransaction, tx.serialize().hex())
        # An ML-DSA key and signature for an output that commits to the SLH-DSA key.
        mldsa_prevout = self.fund(node, mldsa_info, 1)
        mldsa_signed = self.spend(node, mldsa_prevout, dest)
        assert_equal(mldsa_signed["complete"], True)
        mldsa_witness = tx_from_hex(mldsa_signed["hex"]).wit.vtxinwit[0].scriptWitness.stack
        assert_equal([len(i) for i in mldsa_witness], [MLDSA_SIG, MLDSA_PUBKEY])
        tx.wit.vtxinwit[0].scriptWitness.stack = mldsa_witness
        assert_raises_rpc_error(-26, "", node.sendrawtransaction, tx.serialize().hex())
        # An SLH-DSA public key with a trailing hash type byte of SIGHASH_DEFAULT is not a second encoding.
        tx.wit.vtxinwit[0].scriptWitness.stack = [good_sig + b"\x00", bytes.fromhex(slh_info["pubkey"])]
        assert_raises_rpc_error(-26, "", node.sendrawtransaction, tx.serialize().hex())

        self.log.info("Both spends confirm, and a second node accepts the block")
        slh_txid = node.sendrawtransaction(signed["hex"])
        mldsa_txid = node.sendrawtransaction(mldsa_signed["hex"])
        block = node.getblock(self.generate(node, 1)[0])
        assert slh_txid in block["tx"] and mldsa_txid in block["tx"]
        assert_equal(other.getbestblockhash(), block["hash"])

        self.log.info("The wallet spends SLH-DSA coins itself and prices their size")
        node.createwallet("slh")
        slh_wallet = node.get_wallet_rpc("slh")
        default = node.get_wallet_rpc(self.default_wallet_name)
        wallet_key = slh_wallet.getpqaddress(SLH)
        default.sendtoaddress(wallet_key["address"], 3)
        self.generate(node, 1)
        assert_equal(slh_wallet.getbalance(), 3)
        pay_txid = slh_wallet.sendtoaddress(address=default.getnewaddress(), amount=1, fee_rate=10)
        entry = node.getmempoolentry(pay_txid)
        pay = node.getrawtransaction(pay_txid, 1)
        assert_equal([len(i) // 2 for i in pay["vin"][0]["txinwitness"]], [SLH_SIG, SLH_PUBKEY])
        rate = entry["fees"]["base"] * 100_000_000 / entry["vsize"]
        assert 10 <= rate < Decimal("10.2"), rate
        self.generate(node, 1)
        assert_equal(slh_wallet.gettransaction(pay_txid)["confirmations"], 1)

        self.log.info("The key survives a restart")
        prevout = self.fund(default, slh_wallet.getpqaddress(SLH), 2, miner=node)
        self.restart_node(0)
        self.connect_nodes(0, 1)
        node.loadwallet("slh")
        default = node.get_wallet_rpc(self.default_wallet_name)
        slh_wallet = node.get_wallet_rpc("slh")
        # The key belongs to the "slh" wallet: that wallet signs, the other does not.
        assert_equal(self.spend(default, prevout, default.getnewaddress())["complete"], False)
        signed = self.spend(slh_wallet, prevout, default.getnewaddress())
        assert_equal(signed["complete"], True)
        node.sendrawtransaction(signed["hex"])
        self.generate(node, 1)
        node.unloadwallet("slh")

        self.log.info("One script can ask for both algorithms: a 2-of-2 of an ML-DSA and an SLH-DSA key")
        key_a, key_b = node.getpqaddress(MLDSA), node.getpqaddress(SLH)
        multisig = node.createpqmultisig(2, [key_a["address"], key_b["address"]])
        prevout = self.fund(node, {"address": multisig["address"], "scriptPubKey": node.validateaddress(multisig["address"])["scriptPubKey"]}, 4)
        prevout["witnessScript"] = multisig["witnessScript"]
        signed = self.spend(node, prevout, node.getnewaddress())
        assert_equal(signed["complete"], True)
        stack = [len(i) // 2 for i in node.decoderawtransaction(signed["hex"])["vin"][0]["txinwitness"]]
        # One item per key, in reverse script order, then the script.
        assert_equal(stack[:2], [SLH_PUBKEY + SLH_SIG, MLDSA_PUBKEY + MLDSA_SIG])
        # Swapping the two signature items makes each one fail the hash of the key it is checked against.
        tx = tx_from_hex(signed["hex"])
        items = tx.wit.vtxinwit[0].scriptWitness.stack
        tx.wit.vtxinwit[0].scriptWitness.stack = [items[1], items[0], items[2]]
        assert_raises_rpc_error(-26, "", node.sendrawtransaction, tx.serialize().hex())
        multisig_txid = node.sendrawtransaction(signed["hex"])
        block = node.getblock(self.generate(node, 1)[0])
        assert multisig_txid in block["tx"]
        assert_equal(other.getbestblockhash(), block["hash"])

        self.log.info("Where the chain discounts post-quantum witness data, SLH-DSA signatures get the same discount")
        self.disconnect_nodes(0, 1)
        self.restart_node(1, extra_args=[f"-pqparam=witnessdiscount:{DISCOUNT}"])
        slh_key = other.getpqaddress(SLH)
        self.generatetoaddress(other, 101, other.getnewaddress(), sync_fun=self.no_op)
        fund_txid = other.sendtoaddress(slh_key["address"], 2)
        self.generate(other, 1, sync_fun=self.no_op)
        decoded = other.gettransaction(txid=fund_txid, verbose=True)["decoded"]
        out = next(o for o in decoded["vout"] if o["scriptPubKey"]["hex"] == slh_key["scriptPubKey"])
        prevout = {"txid": fund_txid, "vout": out["n"], "scriptPubKey": slh_key["scriptPubKey"], "amount": out["value"]}
        signed = self.spend(other, prevout, other.getnewaddress())
        assert_equal(signed["complete"], True)
        txid = other.sendrawtransaction(signed["hex"])
        discountable = item_size(SLH_SIG) + item_size(SLH_PUBKEY)
        reduction = discountable - (discountable + DISCOUNT - 1) // DISCOUNT
        assert_equal(other.getmempoolentry(txid)["weight"], other.decoderawtransaction(signed["hex"])["weight"] - reduction)
        block = other.getblock(self.generate(other, 1, sync_fun=self.no_op)[0])
        assert txid in block["tx"]


if __name__ == '__main__':
    PQChainSlhDsaTest(__file__).main()
