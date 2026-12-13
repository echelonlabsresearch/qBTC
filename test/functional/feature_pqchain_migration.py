#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Migration from ECDSA/Schnorr outputs to post-quantum outputs (BIP 361).

Phase A (height 210 here): new outputs must be post-quantum or OP_RETURN.
Phase B (height 260 here): ECDSA and Schnorr signatures stop being accepted,
except for coins rescued through a commitment that is at least 10 blocks old.
"""
from decimal import Decimal

from test_framework.messages import COIN, tx_from_hex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

PHASE_A = 210
PHASE_B = 260
RESCUE_DELAY = 10
FEE = Decimal("0.001")
SUNSET = "ECDSA and Schnorr signatures are no longer accepted"
LEGACY_TYPES = ["legacy", "p2sh-segwit", "bech32", "bech32m"]


class PQChainMigrationTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        args = ["-pqparam=forkid:77", f"-pqparam=phasea:{PHASE_A}", f"-pqparam=phaseb:{PHASE_B}", f"-pqparam=rescuedelay:{RESCUE_DELAY}"]
        self.extra_args = [args, args]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, n=1):
        return self.generatetoaddress(self.nodes[0], n, self.miner)

    def mine_to_height(self, height):
        self.mine(height - self.nodes[0].getblockcount())

    def coin(self, address, amount=1):
        """Pay `address` and return the prevout description of the new coin."""
        node = self.nodes[0]
        txid = node.sendtoaddress(address, amount)
        tx = node.getrawtransaction(txid, True)
        out = next(o for o in tx["vout"] if o["scriptPubKey"].get("address") == address)
        return {"txid": txid, "vout": out["n"], "scriptPubKey": out["scriptPubKey"]["hex"], "amount": out["value"], "address": address}

    def reject_reason(self, tx_hex):
        res = self.nodes[0].testmempoolaccept([tx_hex])[0]
        assert not res["allowed"], res
        return res["reject-reason"]

    def spend_to_pq(self, coins, outputs=None):
        """An unsigned transaction spending `coins` to a post-quantum address."""
        node = self.nodes[0]
        if outputs is None:
            outputs = [{self.pq_dest: sum(c["amount"] for c in coins) - FEE}]
        return node.createrawtransaction([{"txid": c["txid"], "vout": c["vout"]} for c in coins], outputs)

    def run_test(self):
        node = self.nodes[0]
        self.miner = node.getpqaddress()["address"]
        self.pq_dest = node.getpqaddress()["address"]

        self.log.info("Before phase A every output type is allowed")
        self.generatetoaddress(node, 201, node.getnewaddress())
        legacy = {t: [self.coin(node.getnewaddress(address_type=t)) for _ in range(3)] for t in LEGACY_TYPES}
        pq_coin = self.coin(self.pq_dest, 5)
        assert node.getnewaddress().startswith("bcrt1q")
        self.mine_to_height(PHASE_A - 1)

        self.log.info("Phase A: no new quantum-vulnerable outputs")
        # The wallet hands out post-quantum addresses now, whatever type is asked for.
        for t in LEGACY_TYPES:
            assert node.getnewaddress(address_type=t).startswith("bcrt1r")
        assert node.getrawchangeaddress().startswith("bcrt1r")
        # Paying an old address type is invalid, in the mempool and in a block.
        for t in LEGACY_TYPES:
            raw = node.createrawtransaction([{"txid": pq_coin["txid"], "vout": pq_coin["vout"]}], {legacy[t][0]["address"]: 4})
            signed = node.signpqraw(raw, [pq_coin])
            assert signed["complete"]
            assert_equal(self.reject_reason(signed["hex"]), "bad-txns-quantum-vulnerable-output")
        assert_raises_rpc_error(-25, "bad-txns-quantum-vulnerable-output", self.generateblock, node, self.miner, [signed["hex"]], sync_fun=self.no_op)
        assert_raises_rpc_error(-1, "bad-txns-quantum-vulnerable-output", self.generatetoaddress, node, 1, legacy["bech32"][0]["address"], sync_fun=self.no_op)
        assert_equal(node.getblockcount(), PHASE_A - 1)

        # So is paying a witness program that has no spending rules: an undefined
        # version, or a defined version with an undefined program size.
        raw = node.createrawtransaction([{"txid": pq_coin["txid"], "vout": pq_coin["vout"]}], {self.pq_dest: 4})
        for version, size in [(3, 20), (3, 33), (4, 20), (5, 32), (16, 32), (16, 10)]:
            tx = tx_from_hex(raw)
            tx.vout[0].scriptPubKey = bytes([0x50 + version, size]) + bytes(size)
            signed = node.signpqraw(tx.serialize().hex(), [pq_coin])
            assert signed["complete"]
            assert_equal(self.reject_reason(signed["hex"]), "bad-txns-quantum-vulnerable-output")
            assert_raises_rpc_error(-25, "bad-txns-quantum-vulnerable-output", self.generateblock, node, self.miner, [signed["hex"]], sync_fun=self.no_op)
        assert_equal(node.getblockcount(), PHASE_A - 1)

        # Legacy coins can still move, to post-quantum outputs. The wallet's change is post-quantum too.
        txid = node.sendtoaddress(self.pq_dest, 3)
        tx = node.getrawtransaction(txid, True)
        assert_equal(len(tx["vout"]), 2)
        assert all(o["scriptPubKey"]["type"] == "witness_v3_pq" for o in tx["vout"])
        # OP_RETURN and post-quantum script outputs are fine as well.
        ms = node.createpqmultisig(1, [self.pq_dest])
        raw = node.createrawtransaction([{"txid": pq_coin["txid"], "vout": pq_coin["vout"]}], [{"data": "00ff"}, {ms["address"]: Decimal("4.999")}])
        node.sendrawtransaction(node.signpqraw(raw, [pq_coin])["hex"])
        self.mine()
        assert_equal(node.getblockcount(), PHASE_A)
        assert_equal(node.getrawmempool(), [])
        self.sync_blocks()

        self.log.info("Legacy coins of every type migrate during phase A")
        for t in LEGACY_TYPES:
            signed = node.signrawtransactionwithwallet(self.spend_to_pq([legacy[t][0]]))
            assert signed["complete"]
            node.sendrawtransaction(signed["hex"])
        self.mine()
        assert_equal(node.getrawmempool(), [])

        self.log.info("Phase B: ECDSA and Schnorr signatures are rejected")
        self.mine_to_height(PHASE_B - 2)
        # One block early the spend is still fine...
        early = node.signrawtransactionwithwallet(self.spend_to_pq([legacy["bech32"][1]]))["hex"]
        assert node.testmempoolaccept([early])[0]["allowed"]
        self.mine()
        # ...but not once the next block is a phase B block.
        frozen = {}
        for t in LEGACY_TYPES:
            frozen[t] = node.signrawtransactionwithwallet(self.spend_to_pq([legacy[t][1]]))["hex"]
            assert SUNSET in self.reject_reason(frozen[t])
        assert_raises_rpc_error(-25, SUNSET, self.generateblock, node, self.miner, [frozen["bech32"]], sync_fun=self.no_op)
        self.mine()
        assert_equal(node.getblockcount(), PHASE_B)

        self.log.info("Post-quantum coins are unaffected, and the wallet only selects those")
        txid = node.sendtoaddress(self.pq_dest, 1)
        tx = node.getrawtransaction(txid, True)
        spent = [node.gettransaction(i["txid"], verbose=True)["decoded"]["vout"][i["vout"]]["scriptPubKey"]["type"] for i in tx["vin"]]
        assert all(t == "witness_v3_pq" for t in spent), spent
        self.mine()

        self.log.info("Rescue: commit, wait, reveal")
        owner = node.getpqaddress()
        rescues = {}
        for t in ["legacy", "p2sh-segwit", "bech32"]:
            coin = legacy[t][1]
            info = node.getaddressinfo(coin["address"])
            pubkey = info["pubkey"] if "pubkey" in info else info["embedded"]["pubkey"]
            commit_value = Decimal("0.01")
            outputs = [{self.pq_dest: coin["amount"] + commit_value - FEE}]
            rescue = node.createpqrescue({"txid": coin["txid"], "vout": coin["vout"]}, pubkey, outputs, owner["address"])
            assert_equal(node.decodescript(rescue["scriptPubKey"])["type"], "witness_v4_pq_script")
            commit = self.coin(rescue["address"], commit_value)
            commit["witnessScript"] = rescue["witnessScript"]
            rescues[t] = (coin, commit, outputs)
        commit_height = node.getblockcount() + 1
        self.mine()

        def reveal(coin, commit, outputs):
            raw = self.spend_to_pq([coin, commit], outputs)
            half = node.signrawtransactionwithwallet(raw)["hex"]
            full = node.signpqraw(half, [coin, commit])
            assert full["complete"]
            return full["hex"]

        reveals = {t: reveal(*rescues[t]) for t in rescues}
        for t, tx_hex in reveals.items():
            assert_equal(self.reject_reason(tx_hex), "bad-txns-premature-spend-of-rescue-commitment")
        # A block cannot include it early either.
        assert_raises_rpc_error(-25, "bad-txns-premature-spend-of-rescue-commitment", self.generateblock, node, self.miner, [reveals["legacy"]], sync_fun=self.no_op)
        self.mine_to_height(commit_height + RESCUE_DELAY - 2)
        assert_equal(self.reject_reason(reveals["bech32"]), "bad-txns-premature-spend-of-rescue-commitment")
        self.mine()

        self.log.info("A matured commitment only covers the committed coin and outputs")
        coin, commit, outputs = rescues["bech32"]
        # Someone who learned the key from the reveal cannot redirect the coin...
        stolen = tx_from_hex(reveals["bech32"])
        stolen.vout[0].nValue -= COIN // 2
        assert SUNSET in self.reject_reason(stolen.serialize().hex())
        thief = [{node.getpqaddress()["address"]: coin["amount"] + commit["amount"] - FEE}]
        assert SUNSET in self.reject_reason(reveal(coin, commit, thief))
        # ...and the commitment does not unlock any other coin.
        other = legacy["bech32"][2]
        raw = self.spend_to_pq([other, commit], outputs)
        full = node.signpqraw(node.signrawtransactionwithwallet(raw)["hex"], [other, commit])
        assert SUNSET in self.reject_reason(full["hex"])
        # Taproot outputs show their key on chain, so there is nothing to commit to.
        p2tr = legacy["bech32m"][1]
        p2tr_outputs = [{self.pq_dest: p2tr["amount"] - FEE}]
        fake = node.createpqrescue({"txid": p2tr["txid"], "vout": p2tr["vout"]}, p2tr["scriptPubKey"][4:], p2tr_outputs, owner["address"])
        assert fake["address"] != rescues["bech32"][1]["address"]
        assert SUNSET in self.reject_reason(frozen["bech32m"])

        self.log.info("The rescues confirm")
        txids = [node.sendrawtransaction(tx_hex) for tx_hex in reveals.values()]
        block = self.mine()[0]
        assert_equal(set(txids) - set(node.getblock(block)["tx"]), set())
        self.sync_blocks()
        assert_equal(self.nodes[1].getbestblockhash(), block)

        self.log.info("A reorg below the commitment evicts the reveal from the mempool")
        owner2 = node.getpqaddress()
        coin = legacy["legacy"][2]
        pubkey = node.getaddressinfo(coin["address"])["pubkey"]
        outputs = [{self.pq_dest: coin["amount"]}]
        rescue = node.createpqrescue({"txid": coin["txid"], "vout": coin["vout"]}, pubkey, outputs, owner2["address"])
        commit = self.coin(rescue["address"], Decimal("0.01"))
        commit["witnessScript"] = rescue["witnessScript"]
        commit_block = self.mine()[0]
        self.mine(RESCUE_DELAY - 1)
        tx_hex = reveal(coin, commit, outputs)
        txid = node.sendrawtransaction(tx_hex)
        assert txid in node.getrawmempool()
        node.invalidateblock(commit_block)
        assert txid not in node.getrawmempool()
        node.reconsiderblock(commit_block)
        assert_equal(node.sendrawtransaction(tx_hex), txid)
        self.mine()
        self.sync_blocks()

        self.log.info("The rules hold after a restart and a full re-validation")
        self.restart_node(1, extra_args=self.extra_args[1] + ["-reindex-chainstate"])
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(self.nodes[1].getbestblockhash(), node.getbestblockhash())


if __name__ == '__main__':
    PQChainMigrationTest(__file__).main()
