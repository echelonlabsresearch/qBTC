#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A chain that starts from another chain's balances.

Node 0 plays the parent chain. Its UTXO set at some block is dumped with
dumptxoutset; the new chain's parameters commit to that set's hash. Nodes of
the new chain load the file once, and whoever holds keys of the parent chain
can spend the same outputs on the new chain.
"""
import os
import shutil

from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_raises_rpc_error

FORK_ID = 21
ADDRESS_TYPES = ["legacy", "p2sh-segwit", "bech32", "bech32m"]


class PQChainSnapshotTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.rpc_timeout = 120

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.add_nodes(self.num_nodes)
        self.start_node(0)
        self.import_deterministic_coinbase_privkeys()

    def import_deterministic_coinbase_privkeys(self):
        self.init_wallet(node=0)

    def run_test(self):
        parent, node, peer = self.nodes

        self.log.info("The parent chain: coins of every address type, some of them spent")
        self.generatetoaddress(parent, 105, parent.getnewaddress(), sync_fun=self.no_op)
        addresses = {t: parent.getnewaddress(address_type=t) for t in ADDRESS_TYPES}
        for i, address in enumerate(addresses.values()):
            parent.sendtoaddress(address, 3 + i)
            parent.sendtoaddress(address, 1)
        # Block rewards to a legacy address: not yet spendable on the parent chain.
        self.generatetoaddress(parent, 2, parent.getnewaddress(address_type="legacy"), sync_fun=self.no_op)
        parent_height = parent.getblockcount()
        dump = parent.dumptxoutset("utxos.dat", "latest")
        assert_equal(dump["base_height"], parent_height)
        parent_set = parent.gettxoutsetinfo()
        assert_equal(parent_set["hash_serialized_3"], dump["txoutset_hash"])
        snapshot_file = dump["path"]
        descriptors = [d["desc"] for d in parent.listdescriptors(True)["descriptors"]]
        # Everything the parent wallet's keys control at the snapshot block, immature rewards included.
        parent_unspent = {(u["txid"], u["vout"], u["amount"]) for u in parent.scantxoutset("start", descriptors)["unspents"]}

        chain_args = [
            f"-pqsnapshot={dump['txoutset_hash']}:{dump['base_hash']}",
            f"-pqparam=forkid:{FORK_ID}",
            f"-pqparam=heightoffset:{parent_height}",
        ]
        with_file = chain_args + [f"-pqsnapshotfile={snapshot_file}"]

        self.log.info("A node of the new chain cannot start without the balances, or with others")
        node.assert_start_raises_init_error(chain_args, "Pass the UTXO snapshot of that block", match=ErrorMatch.PARTIAL_REGEX)
        node.assert_start_raises_init_error(chain_args + ["-pqsnapshotfile=" + os.path.join(self.options.tmpdir, "none.dat")], "cannot open", match=ErrorMatch.PARTIAL_REGEX)
        with open(snapshot_file, "rb") as f:
            data = bytearray(f.read())
        for name, change in [("amount", lambda d: d.__setitem__(len(d) - 30, d[len(d) - 30] ^ 1)),
                             ("truncated", lambda d: d.__delitem__(slice(len(d) - 10, len(d)))),
                             ("extended", lambda d: d.extend(b"\x00"))]:
            bad = bytearray(data)
            change(bad)
            bad_file = os.path.join(self.options.tmpdir, f"bad_{name}.dat")
            with open(bad_file, "wb") as f:
                f.write(bad)
            node.assert_start_raises_init_error(chain_args + [f"-pqsnapshotfile={bad_file}"], "Loading the starting balances failed", match=ErrorMatch.PARTIAL_REGEX)
        # A later state of the parent chain is not this chain's start either.
        self.generate(parent, 1, sync_fun=self.no_op)
        later = parent.dumptxoutset("later.dat", "latest")
        node.assert_start_raises_init_error(chain_args + [f"-pqsnapshotfile={later['path']}"], "but this chain starts from block", match=ErrorMatch.PARTIAL_REGEX)

        self.log.info("With the right file the chain starts at height 0 holding the parent chain's balances")
        self.start_node(1, extra_args=with_file)
        assert_equal(node.getblockcount(), 0)
        node_set = node.gettxoutsetinfo("none")
        assert_equal(node_set["txouts"], parent_set["txouts"])
        assert_equal(node_set["total_amount"], parent_set["total_amount"])

        self.log.info("The file is needed once: restarts work without it")
        self.restart_node(1, extra_args=chain_args)
        assert_equal(node.gettxoutsetinfo("none")["txouts"], parent_set["txouts"])

        self.log.info("Block rewards continue the parent chain's schedule")
        node.createwallet("w")
        pq_address = node.getpqaddress()["address"]
        self.generatetoaddress(node, 1, pq_address, sync_fun=self.no_op)
        assert_equal(node.getblockstats(1)["subsidy"], 50 * 100_000_000)
        halving_height = 150 - parent_height
        self.generatetoaddress(node, halving_height - 1, pq_address, sync_fun=self.no_op)
        assert_equal(node.getblockstats(halving_height - 1)["subsidy"], 50 * 100_000_000)
        assert_equal(node.getblockstats(halving_height)["subsidy"], 25 * 100_000_000)

        self.log.info("Holders of parent-chain keys claim their coins, whatever the address type")
        scan = node.scantxoutset("start", descriptors)
        # Exactly what the parent wallet could spend at the snapshot block.
        assert {(u["txid"], u["vout"], u["amount"]) for u in scan["unspents"]} == parent_unspent
        assert len(parent_unspent) > 100
        assert_equal({node.decodescript(u["scriptPubKey"])["type"] for u in scan["unspents"]} >= {"pubkeyhash", "scripthash", "witness_v0_keyhash", "witness_v1_taproot"}, True)

        self.log.info("A legacy coin is signed through a PSBT, although its transaction does not exist on this chain")
        # The largest one, so that what is left after the fee of 1 is not dust.
        legacy = max((u for u in scan["unspents"] if node.decodescript(u["scriptPubKey"])["type"] == "pubkeyhash"), key=lambda u: u["amount"])
        assert legacy["amount"] > 2
        psbt = node.utxoupdatepsbt(node.createpsbt([{"txid": legacy["txid"], "vout": legacy["vout"]}], [{pq_address: legacy["amount"] - 1}]))
        assert_equal(node.decodepsbt(psbt)["inputs"][0]["witness_utxo"]["amount"], legacy["amount"])
        node.createwallet("claimer")
        claimer = node.get_wallet_rpc("claimer")
        imported = claimer.importdescriptors([{"desc": d["desc"], "timestamp": "now", "range": d["range"]} for d in parent.listdescriptors(True)["descriptors"] if "range" in d])
        assert all(r["success"] for r in imported)
        processed = claimer.walletprocesspsbt(psbt)
        assert_equal(processed["complete"], True)
        final = node.finalizepsbt(processed["psbt"])
        assert_equal(final["complete"], True)
        result = node.testmempoolaccept([final["hex"]], 0)[0]
        assert result["allowed"], result
        node.unloadwallet("claimer")

        claim = node.claimcoins(descriptors, pq_address, 2)
        assert_equal(claim["complete"], True)
        assert_equal(claim["inputs"], len(scan["unspents"]))
        assert_equal(claim["remaining"], 0)
        assert_equal(claim["amount"] + claim["fee"], scan["total_amount"])
        vsize = node.decoderawtransaction(claim["hex"])["vsize"]
        assert abs(int(claim["fee"] * 100_000_000) - 2 * vsize) <= 2 * len(scan["unspents"]), (claim["fee"], vsize)

        self.log.info("The claim is worthless on the parent chain, and parent-chain transactions are worthless here")
        assert_equal(parent.testmempoolaccept([claim["hex"]])[0]["allowed"], False)
        parent_tx = parent.gettransaction(parent.sendtoaddress(parent.getnewaddress(), 1))["hex"]
        result = node.testmempoolaccept([parent_tx])[0]
        assert_equal(result["allowed"], False)

        balance_before = node.getbalance()
        txid = node.sendrawtransaction(claim["hex"], 0)
        assert_equal(txid, claim["txid"])
        block = self.generatetoaddress(node, 1, node.getnewaddress(), sync_fun=self.no_op)[0]
        assert txid in node.getblock(block)["tx"]
        assert_equal(node.getbalance() - balance_before >= claim["amount"], True)
        assert_equal(node.claimcoins(descriptors, pq_address)["inputs"], 0)
        # The claimed coins now sit in a post-quantum output and can be spent on.
        node.sendtoaddress(node.getpqaddress()["address"], claim["amount"] / 2)
        self.generatetoaddress(node, 1, node.getnewaddress(), sync_fun=self.no_op)

        self.log.info("claimcoins rejects descriptors without private keys")
        public = [d["desc"] for d in parent.listdescriptors()["descriptors"]]
        assert_raises_rpc_error(-8, "no private keys", node.claimcoins, public, pq_address)

        self.log.info("Height lock times keep their parent-chain meaning")
        utxo = node.listunspent()[0]
        locked_until = parent_height + node.getblockcount() + 3
        raw = node.createrawtransaction([{"txid": utxo["txid"], "vout": utxo["vout"], "sequence": 0xfffffffe}],
                                        [{node.getpqaddress()["address"]: utxo["amount"] - 1}], locked_until)
        signed = node.signrawtransactionwithwallet(raw)
        if not signed["complete"]:
            signed = node.signpqraw(raw, [{"txid": utxo["txid"], "vout": utxo["vout"], "scriptPubKey": utxo["scriptPubKey"], "amount": utxo["amount"]}])
        assert_equal(signed["complete"], True)
        assert_raises_rpc_error(-26, "non-final", node.sendrawtransaction, signed["hex"], 0)
        self.generatetoaddress(node, 2, node.getnewaddress(), sync_fun=self.no_op)
        assert_raises_rpc_error(-26, "non-final", node.sendrawtransaction, signed["hex"], 0)
        self.generatetoaddress(node, 1, node.getnewaddress(), sync_fun=self.no_op)
        node.sendrawtransaction(signed["hex"], 0)
        self.generatetoaddress(node, 1, node.getnewaddress(), sync_fun=self.no_op)

        self.log.info("A second node loads the same balances and syncs the chain")
        peer_file = os.path.join(self.options.tmpdir, "copy.dat")
        shutil.copy(snapshot_file, peer_file)
        self.start_node(2, extra_args=chain_args + [f"-pqsnapshotfile={peer_file}"])
        self.connect_nodes(1, 2)
        self.sync_blocks([node, peer])
        assert_equal(peer.gettxoutsetinfo()["hash_serialized_3"], node.gettxoutsetinfo()["hash_serialized_3"])

        self.log.info("Rebuilding the chainstate needs the file again and gives the same result")
        tip, set_hash = node.getbestblockhash(), node.gettxoutsetinfo()["hash_serialized_3"]
        self.stop_node(1)
        node.assert_start_raises_init_error(chain_args + ["-reindex-chainstate"], "Pass the UTXO snapshot of that block", match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(1, extra_args=with_file + ["-reindex-chainstate"])
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(node.gettxoutsetinfo()["hash_serialized_3"], set_hash)
        self.restart_node(1, extra_args=with_file + ["-reindex"])
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(node.gettxoutsetinfo()["hash_serialized_3"], set_hash)

        self.log.info("A datadir of another chain is refused")
        self.stop_node(2)
        peer.assert_start_raises_init_error(["-pqsnapshot=" + "11" * 32 + ":" + dump["base_hash"], f"-pqparam=forkid:{FORK_ID}"], "different starting balances", match=ErrorMatch.PARTIAL_REGEX)


if __name__ == '__main__':
    PQChainSnapshotTest(__file__).main()
