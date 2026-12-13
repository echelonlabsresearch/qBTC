#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Replay protection between a fork-id chain and a chain with Bitcoin's sighash.

Node 0 runs Bitcoin's signature rules, node 1 commits every signature to a
fork id. Both start from the same blocks, so they hold the same coins under
the same keys, which is the situation after a UTXO-snapshot launch. A spend
signed for one chain must be invalid on the other, for every address type.
"""
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_raises_rpc_error

ADDRESS_TYPES = ["legacy", "p2sh-segwit", "bech32", "bech32m"]


class PQChainReplayTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [[], ["-pqparam=forkid:77"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        # The nodes are deliberately not connected: they are different chains.
        self.setup_nodes()

    def run_test(self):
        btc, fork = self.nodes

        self.log.info("Build a shared history: the same blocks on both nodes")
        addrs = {t: btc.getnewaddress(address_type=t) for t in ADDRESS_TYPES}
        descs = btc.listdescriptors(True)["descriptors"]
        fork.createwallet("claim")
        claim = fork.get_wallet_rpc("claim")
        res = claim.importdescriptors([{"desc": d["desc"], "timestamp": 0, "active": d.get("active", False),
                                        "internal": d.get("internal", False), "range": d.get("range", [0, 20])}
                                       for d in descs if "range" in d])
        assert all(r["success"] for r in res), res

        # Coinbase outputs carry no signatures, so these blocks are valid on both chains.
        for t in ADDRESS_TYPES:
            self.generatetoaddress(btc, 1, addrs[t], sync_fun=self.no_op)
        pq = btc.getpqaddress()
        pq_block = self.generatetoaddress(btc, 1, pq["address"], sync_fun=self.no_op)[0]
        self.generatetoaddress(btc, 100, btc.getnewaddress(), sync_fun=self.no_op)
        for h in range(1, btc.getblockcount() + 1):
            fork.submitblock(btc.getblock(btc.getblockhash(h), 0))
        assert_equal(fork.getbestblockhash(), btc.getbestblockhash())
        # The four matured coinbases paid to the imported descriptors.
        assert_equal(claim.getbalance(), 200)

        dest = btc.getnewaddress(address_type="bech32")
        for t in ADDRESS_TYPES:
            self.log.info(f"Spend a {t} coin on each chain")
            utxo = next(u for u in btc.listunspent() if u["address"] == addrs[t])
            inputs = [{"txid": utxo["txid"], "vout": utxo["vout"]}]
            raw = btc.createrawtransaction(inputs, {dest: utxo["amount"] - Decimal("0.001")})

            btc_tx = btc.signrawtransactionwithwallet(raw)
            fork_tx = claim.signrawtransactionwithwallet(raw)
            assert btc_tx["complete"] and fork_tx["complete"]
            assert btc_tx["hex"] != fork_tx["hex"]

            # Each chain accepts its own signature...
            assert btc.testmempoolaccept([btc_tx["hex"]])[0]["allowed"]
            assert fork.testmempoolaccept([fork_tx["hex"]])[0]["allowed"]
            # ...and rejects the other chain's.
            for node, foreign in ((btc, fork_tx["hex"]), (fork, btc_tx["hex"])):
                res = node.testmempoolaccept([foreign])[0]
                assert not res["allowed"], res
                assert "script-verify-flag-failed" in res["reject-reason"], res

            # The foreign signature is also invalid by consensus, not just policy.
            fork_txid = fork.sendrawtransaction(fork_tx["hex"])
            btc_txid = btc.sendrawtransaction(btc_tx["hex"])
            if t in ("bech32", "bech32m"):
                # Same transaction, different witness: the txid is shared, the signature is not.
                assert_equal(fork_txid, btc_txid)

        self.log.info("An ML-DSA signature made for one chain is invalid on the other")
        cb = btc.getblock(pq_block, 2)["tx"][0]
        prevout = {"txid": cb["txid"], "vout": 0, "scriptPubKey": pq["scriptPubKey"], "amount": cb["vout"][0]["value"]}
        raw = btc.createrawtransaction([{"txid": cb["txid"], "vout": 0}], {dest: cb["vout"][0]["value"] - Decimal("0.01")})
        pq_tx = btc.signpqraw(raw, [prevout])
        assert pq_tx["complete"]
        assert btc.testmempoolaccept([pq_tx["hex"]])[0]["allowed"]
        res = fork.testmempoolaccept([pq_tx["hex"]])[0]
        assert not res["allowed"] and "Invalid post-quantum signature" in res["reject-reason"], res

        self.log.info("Blocks carrying the other chain's signatures are rejected")
        # Build each chain's next block without connecting it, and offer it to the other chain.
        btc_hex = self.generateblock(btc, output=dest, transactions=btc.getrawmempool(), submit=False, sync_fun=self.no_op)["hex"]
        fork_hex = self.generateblock(fork, output=dest, transactions=fork.getrawmempool(), submit=False, sync_fun=self.no_op)["hex"]
        assert fork.submitblock(btc_hex).startswith("block-script-verify-flag-failed")
        assert btc.submitblock(fork_hex).startswith("block-script-verify-flag-failed")
        # Each chain connects its own.
        assert_equal(btc.submitblock(btc_hex), None)
        assert_equal(fork.submitblock(fork_hex), None)
        assert btc.getbestblockhash() != fork.getbestblockhash()
        assert_equal(len(fork.getblock(fork.getbestblockhash())["tx"]), 1 + len(ADDRESS_TYPES))
        assert_equal(fork.getrawmempool(), [])

        self.log.info("The wallet on the fork chain signs with the fork id by default")
        txid = claim.sendtoaddress(claim.getnewaddress(), 1)
        assert txid in fork.getrawmempool()
        assert_raises_rpc_error(-26, "script-verify-flag-failed", btc.sendrawtransaction, claim.gettransaction(txid)["hex"])


        self.log.info("A fork id of zero is refused: it would not separate ECDSA signatures over SegWit inputs")
        self.stop_node(1)
        for bad in ["0", str(1 << 23)]:
            fork.assert_start_raises_init_error([f"-pqparam=forkid:{bad}"], "forkid must be between 1 and 8388607", match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(1, ["-pqparam=forkid:77"])


if __name__ == '__main__':
    PQChainReplayTest(__file__).main()
