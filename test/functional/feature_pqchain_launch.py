#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""All rules of the post-quantum chain together, as a launch would configure them.

The chain starts from another chain's balances, is merge-mined from its first
block with per-block difficulty adjustment, accepts only post-quantum outputs,
and later stops accepting ECDSA and Schnorr signatures.
"""
from feature_pqchain_auxpow import build_auxpow
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

FORK_ID = 9
CHAIN_ID = 1234
PHASE_B = 12


class PQChainLaunchTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.rpc_timeout = 120

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.add_nodes(self.num_nodes)
        self.start_node(0)
        self.init_wallet(node=0)

    def mine(self, node, address, count=1):
        """Merge-mine blocks."""
        for i in range(count):
            aux = node.createauxblock(address)
            assert_equal(node.submitauxblock(aux["hash"], build_auxpow(aux["hash"], aux["bits"], chain_id=CHAIN_ID, merkle_height=2, nonce=i, salt=node.getblockcount())), True)
            assert_equal(node.getbestblockhash(), aux["hash"])
        return aux["hash"]

    def run_test(self):
        parent, node, peer = self.nodes

        self.log.info("The parent chain")
        segwit_address = parent.getnewaddress(address_type="bech32")
        legacy_address = parent.getnewaddress(address_type="legacy")
        self.generatetoaddress(parent, 101, segwit_address, sync_fun=self.no_op)
        self.generatetoaddress(parent, 3, legacy_address, sync_fun=self.no_op)
        parent_height = parent.getblockcount()
        dump = parent.dumptxoutset("utxos.dat", "latest")
        descriptors = {d["desc"].split("(")[0]: d["desc"] for d in parent.listdescriptors(True)["descriptors"] if not d.get("internal")}

        chain_args = [
            f"-pqsnapshot={dump['txoutset_hash']}:{dump['base_hash']}",
            f"-pqsnapshotfile={dump['path']}",
            f"-pqparam=forkid:{FORK_ID}",
            f"-pqparam=heightoffset:{parent_height}",
            "-pqparam=auxpow:1",
            f"-pqparam=auxpowchainid:{CHAIN_ID}",
            "-pqparam=asert:1",
            "-pqparam=phasea:1",
            f"-pqparam=phaseb:{PHASE_B}",
            "-pqparam=rescuedelay:2",
        ]
        self.start_node(1, extra_args=chain_args)
        node.createwallet("w")
        pq_address = node.getpqaddress()["address"]
        assert node.getnewaddress().startswith("bcrt1r"), "the wallet hands out post-quantum addresses from the start"

        self.log.info("Merge-mined from the first block")
        self.mine(node, pq_address, 3)
        assert_equal(node.getblockheader(node.getbestblockhash())["version"], CHAIN_ID << 16 | 0x104)
        # Rewards may only go to post-quantum outputs.
        assert_raises_rpc_error(-1, "bad-txns-quantum-vulnerable-output", self.generatetoaddress, node, 1, segwit_address, sync_fun=self.no_op)

        self.log.info("Claiming: only into post-quantum outputs")
        to_legacy = node.claimcoins([descriptors["pkh"]], legacy_address)
        assert_equal(to_legacy["complete"], True)
        assert_equal(to_legacy["inputs"], 3)
        result = node.testmempoolaccept([to_legacy["hex"]])[0]
        assert_equal(result["allowed"], False)
        assert_equal(result["reject-reason"], "bad-txns-quantum-vulnerable-output")
        claim = node.claimcoins([descriptors["pkh"]], pq_address)
        node.sendrawtransaction(claim["hex"], 0)
        block = self.mine(node, pq_address)
        assert claim["txid"] in node.getblock(block)["tx"]
        assert node.getbalance() >= claim["amount"]

        self.log.info("Spending post-quantum coins, change included")
        txid = node.sendtoaddress(node.getpqaddress()["address"], 20)
        block = self.mine(node, pq_address)
        assert txid in node.getblock(block)["tx"]
        assert all(out["scriptPubKey"]["hex"].startswith("5320") for out in node.getrawtransaction(txid, True, block)["vout"])

        self.log.info("After the sunset, ECDSA and Schnorr signatures no longer move coins")
        late = node.claimcoins([descriptors["wpkh"]], pq_address)
        assert_equal(late["complete"], True)
        assert_equal(node.testmempoolaccept([late["hex"]])[0]["allowed"], True)
        self.mine(node, pq_address, PHASE_B - 1 - node.getblockcount())
        result = node.testmempoolaccept([late["hex"]])[0]
        assert_equal(result["allowed"], False)
        assert "no longer accepted" in result["reject-reason"], result
        # Post-quantum coins keep working.
        txid = node.sendtoaddress(node.getpqaddress()["address"], 5)
        block = self.mine(node, pq_address, 2)
        assert_equal(node.gettransaction(txid)["confirmations"], 2)
        assert node.getblockcount() > PHASE_B

        self.log.info("A new node validates the whole history")
        self.start_node(2, extra_args=chain_args)
        self.connect_nodes(1, 2)
        self.sync_blocks([node, peer])
        assert_equal(peer.gettxoutsetinfo()["hash_serialized_3"], node.gettxoutsetinfo()["hash_serialized_3"])
        self.restart_node(1, extra_args=chain_args + ["-reindex"])
        assert_equal(node.getbestblockhash(), peer.getbestblockhash())


if __name__ == '__main__':
    PQChainLaunchTest(__file__).main()
