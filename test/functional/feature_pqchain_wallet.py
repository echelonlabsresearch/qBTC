#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Wallet handling of ML-DSA keys: persistence, encryption, locking, ownership."""
import os

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class PQChainWalletTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-deprecatedrpc=encryptwallet"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def wallet_file(self, name):
        return os.path.join(self.nodes[0].wallets_path, name, "wallet.dat")

    def run_test(self):
        node = self.nodes[0]
        name = self.default_wallet_name
        main = node.get_wallet_rpc(name)

        self.log.info("Coins on post-quantum keys survive a restart")
        address = node.getpqaddress()["address"]
        self.generatetoaddress(node, 110, address)
        balance = main.getbalance()
        assert_equal(balance, 500)
        self.restart_node(0)
        if name not in node.listwallets():
            node.loadwallet(name)
        main = node.get_wallet_rpc(name)
        assert_equal(main.getbalance(), balance)

        self.log.info("Another wallet in the same node does not see them")
        node.createwallet("other")
        other = node.get_wallet_rpc("other")
        assert_equal(other.getbalance(), 0)
        assert_equal(other.listunspent(), [])
        assert_equal(other.getaddressinfo(address)["ismine"], False)
        assert_equal(main.getaddressinfo(address)["ismine"], True)
        # With several wallets loaded the node-level call does not guess an owner.
        assert_raises_rpc_error(-19, "Multiple wallets are loaded", node.getpqaddress)
        other_address = other.getpqaddress()["address"]
        assert_equal(other.getaddressinfo(other_address)["ismine"], True)
        assert_equal(main.getaddressinfo(other_address)["ismine"], False)
        node.unloadwallet("other")

        self.log.info("Encrypting the wallet encrypts the ML-DSA keys")
        with open(self.wallet_file(name), "rb") as f:
            assert b"\x05pqkey" in f.read()
        main.encryptwallet("correct horse")
        assert_equal(main.getbalance(), balance)
        with open(self.wallet_file(name), "rb") as f:
            data = f.read()
        assert b"\x06pqckey" in data
        assert b"\x05pqkey" not in data

        self.log.info("A locked wallet neither signs nor makes keys")
        target = main.getnewaddress(address_type="bech32")
        assert_raises_rpc_error(-13, "Please enter the wallet passphrase", main.sendtoaddress, target, 1)
        assert_raises_rpc_error(-4, "Please enter the wallet passphrase", node.getpqaddress)
        utxo = main.listunspent()[0]
        raw = node.createrawtransaction([{"txid": utxo["txid"], "vout": utxo["vout"]}], [{target: utxo["amount"] - 1}])
        prevouts = [{"txid": utxo["txid"], "vout": utxo["vout"], "scriptPubKey": utxo["scriptPubKey"], "amount": utxo["amount"]}]
        assert_equal(node.signpqraw(raw, prevouts)["complete"], False)

        self.log.info("Unlocked, it does both; locked again, it stops")
        assert_raises_rpc_error(-14, "passphrase entered was incorrect", main.walletpassphrase, "wrong", 10)
        main.walletpassphrase("correct horse", 600)
        assert_equal(node.signpqraw(raw, prevouts)["complete"], True)
        new_address = node.getpqaddress()["address"]
        txid = main.sendtoaddress(new_address, 7)
        self.generatetoaddress(node, 1, address)
        assert_equal(main.gettransaction(txid)["confirmations"], 1)
        main.walletlock()
        assert_equal(node.signpqraw(raw, prevouts)["complete"], False)
        assert_raises_rpc_error(-13, "Please enter the wallet passphrase", main.sendtoaddress, target, 1)

        self.log.info("After a restart the wallet is locked, knows its coins, and unlocks")
        balance = main.getbalance()
        self.restart_node(0)
        if name not in node.listwallets():
            node.loadwallet(name)
        main = node.get_wallet_rpc(name)
        assert_equal(main.getbalance(), balance)
        assert_equal(main.getaddressinfo(new_address)["ismine"], True)
        assert_equal(node.signpqraw(raw, prevouts)["complete"], False)
        main.walletpassphrase("correct horse", 600)
        # The key made while the wallet was encrypted signs too.
        coin = next(u for u in main.listunspent() if u["address"] == new_address)
        raw2 = node.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}], [{target: 6}])
        signed = node.signpqraw(raw2, [{"txid": coin["txid"], "vout": coin["vout"], "scriptPubKey": coin["scriptPubKey"], "amount": coin["amount"]}])
        assert_equal(signed["complete"], True)
        node.sendrawtransaction(signed["hex"], 0)

        self.log.info("Changing the passphrase keeps the keys usable")
        main.walletpassphrasechange("correct horse", "battery staple")
        main.walletlock()
        assert_raises_rpc_error(-14, "passphrase entered was incorrect", main.walletpassphrase, "correct horse", 10)
        main.walletpassphrase("battery staple", 600)
        main.sendtoaddress(node.getpqaddress()["address"], 3)
        self.generatetoaddress(node, 1, address)

        self.log.info("A wallet created with a passphrase never stores an ML-DSA key in the clear")
        # Encrypting an existing wallet is deprecated; this is the route that stays.
        node.createwallet(wallet_name="born_encrypted", passphrase="first light")
        born = node.get_wallet_rpc("born_encrypted")
        assert_raises_rpc_error(-4, "Please enter the wallet passphrase", born.getpqaddress)
        born.walletpassphrase("first light", 600)
        # An SLH-DSA key here; the ML-DSA keys above went through the same steps.
        born_info = born.getpqaddress("slh-dsa-sha2-128s")
        assert "warning" not in born_info
        born_address = born_info["address"]
        assert_equal(born.getaddressinfo(born_address)["ismine"], True)
        assert_equal(main.getaddressinfo(born_address)["ismine"], False)
        main.sendtoaddress(born_address, 5)
        self.generatetoaddress(node, 1, address)
        assert_equal(born.getbalance(), 5)
        coin = born.listunspent()[0]
        raw3 = node.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}], [{target: 4}])
        prevouts3 = [{"txid": coin["txid"], "vout": coin["vout"], "scriptPubKey": coin["scriptPubKey"], "amount": coin["amount"]}]
        born.walletlock()
        assert_equal(born.signpqraw(raw3, prevouts3)["complete"], False)
        # Another wallet cannot sign for the key, locked or not; and the node does not pick a wallet.
        assert_equal(main.signpqraw(raw3, prevouts3)["complete"], False)
        assert_raises_rpc_error(-19, "Multiple wallets are loaded", node.signpqraw, raw3, prevouts3)
        node.unloadwallet("born_encrypted")
        with open(self.wallet_file("born_encrypted"), "rb") as f:
            data = f.read()
        assert b"\x06pqckey" in data
        assert b"\x05pqkey" not in data
        node.loadwallet("born_encrypted")
        born = node.get_wallet_rpc("born_encrypted")
        assert_equal(born.getbalance(), 5)
        assert_equal(born.signpqraw(raw3, prevouts3)["complete"], False)
        born.walletpassphrase("first light", 600)
        born_txid = born.sendtoaddress(born.getpqaddress()["address"], 2)
        self.generatetoaddress(node, 1, address)
        assert_equal(born.gettransaction(born_txid)["confirmations"], 1)
        node.unloadwallet("born_encrypted")

        self.log.info("Without a wallet the node says that the key is not stored")
        node.unloadwallet(name)
        assert "warning" in node.getpqaddress()


if __name__ == '__main__':
    PQChainWalletTest(__file__).main()
