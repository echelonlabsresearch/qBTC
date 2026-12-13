#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Weight discount for post-quantum witness data.

On a chain with discount D, the signature material of an input that spends a
post-quantum output weighs 1/D of its size. Mempool, fees, block templates and
the block weight limit all use the discounted weight; the limit on a block's
discounted weight stays 4,000,000.
"""
from decimal import Decimal

from test_framework.script import CScript, OP_CHECKSIG, OP_CHECKSIGADD, OP_CHECKSIGVERIFY
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

DISCOUNT = 4
MAX_BLOCK_WEIGHT = 4_000_000
SPENDS = 800
DATA_TXS = 5
DATA_SIZE = 95_000
PQ_SIG_ITEM_SIZES = (1952 + 3309, 1952 + 3309 + 1)


def item_size(item):
    return (1 if len(item) < 253 else 3) + len(item)


def weight_reduction(node, tx, discount):
    """Independent implementation of the rule, for a decoded unconfirmed transaction."""
    discountable = 0
    for vin in tx["vin"]:
        spk = bytes.fromhex(node.gettxout(vin["txid"], vin["vout"], False)["scriptPubKey"]["hex"])
        stack = [bytes.fromhex(i) for i in vin.get("txinwitness", [])]
        if len(spk) != 34 or spk[1] != 32 or spk[0] not in (0x53, 0x54):
            continue
        if spk[0] == 0x53 and len(stack) == 3 and stack[-1][:1] == b"\x50":
            stack.pop()
        if spk[0] == 0x53:
            if len(stack) == 2:
                discountable += item_size(stack[0]) + item_size(stack[1])
            continue
        if not stack:
            continue
        slots = sum(1 for op in CScript(stack[-1]) if op in (OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD))
        for item in stack[:-1]:
            if slots and len(item) in PQ_SIG_ITEM_SIZES:
                discountable += item_size(item)
                slots -= 1
    return discountable - (discountable + discount - 1) // discount


class PQChainDiscountTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 4
        self.setup_clean_chain = True
        self.rpc_timeout = 240
        common = ["-datacarriersize=100000", "-acceptnonstdtxn=0"]
        self.extra_args = [
            common + [f"-pqparam=witnessdiscount:{DISCOUNT}"],
            common + [f"-pqparam=witnessdiscount:{DISCOUNT}"],
            common + ["-pqparam=witnessdiscount:2"],
            common,
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def check_entry(self, node, txid, discount):
        """The mempool weighs the transaction as the rule says. Returns (raw weight, reduction)."""
        tx = node.getrawtransaction(txid, 1)
        reduction = weight_reduction(node, tx, discount)
        entry = node.getmempoolentry(txid)
        assert_equal(entry["weight"], tx["weight"] - reduction)
        assert_equal(entry["vsize"], (entry["weight"] + 3) // 4)
        return tx["weight"], reduction

    def spend(self, node, utxos, outputs):
        raw = node.createrawtransaction([{"txid": u["txid"], "vout": u["vout"]} for u in utxos], outputs)
        signed = node.signpqraw(raw, utxos)
        assert_equal(signed["complete"], True)
        return signed["hex"]

    def run_test(self):
        node, peer, half, plain = self.nodes
        address = node.getpqaddress()["address"]
        self.generatetoaddress(node, 125, address)
        node.sendtoaddress(plain.getpqaddress()["address"], 20)
        self.generatetoaddress(node, 1, address)

        self.log.info("A wallet payment from post-quantum coins: discounted in the mempool, and the fee follows")
        # Keep the wallet from paying with the taproot change of the payment above.
        node.lockunspent(False, [{"txid": u["txid"], "vout": u["vout"]} for u in node.listunspent() if not u["scriptPubKey"].startswith("5320")])
        txid = node.sendtoaddress(address=node.getpqaddress()["address"], amount=1, fee_rate=10)
        raw_weight, reduction = self.check_entry(node, txid, DISCOUNT)
        assert reduction > 3000, reduction
        entry = node.getmempoolentry(txid)
        rate = entry["fees"]["base"] * 100_000_000 / entry["vsize"]
        assert 10 <= rate < Decimal("10.2"), rate
        # Nodes of the same chain agree; so does a miner's view of the transaction.
        self.sync_mempools([node, peer])
        assert_equal(peer.getmempoolentry(txid)["weight"], entry["weight"])
        template = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal([t["weight"] for t in template["transactions"] if t["txid"] == txid], [entry["weight"]])
        assert_equal(template["weightlimit"], MAX_BLOCK_WEIGHT)
        assert_equal(template["sizelimit"], DISCOUNT * 4_000_000)

        self.log.info("Without the discount the same kind of payment weighs its full size and pays for it")
        plain_txid = plain.sendtoaddress(address=plain.getpqaddress()["address"], amount=1, fee_rate=10)
        plain_weight, none = self.check_entry(plain, plain_txid, 1)
        assert_equal(none, 0)
        plain_entry = plain.getmempoolentry(plain_txid)
        assert 10 <= plain_entry["fees"]["base"] * 100_000_000 / plain_entry["vsize"] < Decimal("10.2")
        assert plain_entry["fees"]["base"] > 3 * entry["fees"]["base"]
        self.generatetoaddress(node, 1, address)

        self.log.info("An input that does not spend a post-quantum output gets no discount")
        node.lockunspent(True)
        legacy_txid = node.sendtoaddress(node.getnewaddress(address_type="bech32"), 2)
        self.generatetoaddress(node, 1, address)
        coin = next(u for u in node.listunspent() if u["txid"] == legacy_txid and u["scriptPubKey"].startswith("0014"))
        raw = node.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}], [{address: Decimal("1.999")}])
        txid = node.sendrawtransaction(node.signrawtransactionwithwallet(raw)["hex"], 0)
        assert_equal(self.check_entry(node, txid, DISCOUNT)[1], 0)

        self.log.info("A 2-of-3 script spend: the two signatures are discounted, the script and the empty slot are not")
        signers = [node.getpqaddress()["address"] for _ in range(3)]
        multisig = node.createpqmultisig(2, signers)
        fund_txid = node.sendtoaddress(multisig["address"], 3)
        self.generatetoaddress(node, 1, address)
        fund = node.gettransaction(txid=fund_txid, verbose=True)["decoded"]
        vout = next(o for o in fund["vout"] if o["scriptPubKey"].get("address") == multisig["address"])
        prevout = {"txid": fund_txid, "vout": vout["n"], "scriptPubKey": vout["scriptPubKey"]["hex"], "amount": vout["value"],
                   "witnessScript": multisig["witnessScript"]}
        txid = node.sendrawtransaction(self.spend(node, [prevout], [{address: Decimal("2.999")}]))
        raw_weight, reduction = self.check_entry(node, txid, DISCOUNT)
        discountable = 2 * (3 + 5261)
        assert_equal(reduction, discountable - (discountable + DISCOUNT - 1) // DISCOUNT)
        self.generatetoaddress(node, 1, address)

        self.log.info("Many small post-quantum coins")
        addresses = [node.getpqaddress()["address"] for _ in range(SPENDS + DATA_TXS + 100)]
        fan_txid = node.sendmany("", {a: Decimal("0.1") for a in addresses})
        self.generatetoaddress(node, 1, address)
        fan = node.gettransaction(txid=fan_txid, verbose=True)["decoded"]
        utxos = [{"txid": fan_txid, "vout": o["n"], "scriptPubKey": o["scriptPubKey"]["hex"], "amount": o["value"]}
                 for o in fan["vout"] if o["scriptPubKey"].get("address") in set(addresses)]
        assert_equal(len(utxos), len(addresses))

        self.log.info("A transaction too heavy to relay at full weight is standard with the discount")
        big = self.spend(node, utxos[:100], [{address: Decimal("9.99")}])
        assert node.decoderawtransaction(big)["weight"] > 400_000
        assert_equal(node.testmempoolaccept([big])[0]["allowed"], True)
        result = plain.testmempoolaccept([big])[0]
        assert_equal(result["allowed"], False)
        assert_equal(result["reject-reason"], "tx-size")
        utxos = utxos[100:]

        self.log.info("Filling a block: more than 4,000,000 weight units of data, less than that in discounted weight")
        self.sync_blocks()
        self.disconnect_nodes(1, 2)
        self.disconnect_nodes(2, 3)
        spend_txids = [node.sendrawtransaction(self.spend(node, [utxo], [{address: Decimal("0.0999")}])) for utxo in utxos[:SPENDS]]
        for utxo in utxos[SPENDS:]:
            node.sendrawtransaction(self.spend(node, [utxo], [{"data": "00" * DATA_SIZE}, {address: Decimal("0.09")}]), 0)
        mempool = node.getrawmempool(True)
        assert_equal(len(mempool), SPENDS + DATA_TXS)
        discounted = sum(e["weight"] for e in mempool.values())
        full = discounted + SPENDS * weight_reduction(node, node.getrawtransaction(spend_txids[0], 1), DISCOUNT)
        assert discounted < MAX_BLOCK_WEIGHT - 100_000, discounted
        assert full > MAX_BLOCK_WEIGHT + 2_000_000, full
        template = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(len(template["transactions"]), SPENDS + DATA_TXS)
        assert_equal(sum(t["weight"] for t in template["transactions"]), discounted)

        block_hash = self.generatetoaddress(node, 1, address, sync_fun=self.no_op)[0]
        assert_equal(node.getrawmempool(), [])
        block = node.getblock(block_hash)
        assert_equal(block["nTx"], SPENDS + DATA_TXS + 1)
        assert block["weight"] > full, block["weight"]
        assert block["size"] > 4_500_000, block["size"]

        self.log.info("The block, larger than any Bitcoin block, reaches a peer of the same chain")
        self.sync_blocks([node, peer])
        assert_equal(peer.getbestblockhash(), block_hash)

        self.log.info("A chain with a smaller discount rejects it, as does one with none")
        block_hex = node.getblock(block_hash, 0)
        # With discount 2 the block passes the size bound and fails the exact count of its weight.
        half_weight = full - (full - discounted) * 2 // 3
        assert MAX_BLOCK_WEIGHT < half_weight and block["weight"] < 2 * MAX_BLOCK_WEIGHT
        assert_equal(half.submitblock(block_hex), "bad-blk-weight")
        assert_equal(plain.submitblock(block_hex), "bad-blk-weight")
        assert half.getbestblockhash() != block_hash

        self.log.info("The block is read back from disk when the index is rebuilt")
        self.restart_node(1, extra_args=self.extra_args[1] + ["-reindex"])
        assert_equal(peer.getbestblockhash(), block_hash)
        self.connect_nodes(0, 1)
        self.generatetoaddress(node, 1, address, sync_fun=lambda: self.sync_blocks([node, peer]))


if __name__ == '__main__':
    PQChainDiscountTest(__file__).main()
