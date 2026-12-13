#!/usr/bin/env python3
# Copyright (c) 2025-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.messages import (
    CTransaction, CTxIn, CTxOut, COutPoint, CScriptWitness,
    COIN, tx_from_hex,
)
from test_framework.script import CScript, OP_3
from decimal import Decimal
import struct
import time


class PostQuantumTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            ["-fallbackfee=0.0001"],
            ["-fallbackfee=0.0001"],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def helper_fund_pq(self, node, amount=1.0):
        pq_info = node.getpqaddress()
        pq_address = pq_info["address"]
        pq_spk = pq_info["scriptPubKey"]

        unspent = [u for u in node.listunspent() if u["spendable"] and float(u["amount"]) >= amount + 0.01]
        assert len(unspent) > 0, "No spendable UTXOs available for funding"
        funding_utxo = unspent[0]

        fee = Decimal("0.001")
        change_addr = node.getrawchangeaddress()
        change_amount = Decimal(str(funding_utxo["amount"])) - Decimal(str(amount)) - fee
        outputs = {pq_address: float(amount)}
        if change_amount > Decimal("0.0001"):
            outputs[change_addr] = float(change_amount)
        raw_fund = node.createrawtransaction(
            [{"txid": funding_utxo["txid"], "vout": funding_utxo["vout"]}],
            outputs
        )
        signed_fund = node.signrawtransactionwithwallet(raw_fund)
        txid = node.sendrawtransaction(signed_fund["hex"])
        self.generate(node, 1)

        raw_hex = node.gettransaction(txid)["hex"]
        decoded = node.decoderawtransaction(raw_hex)
        for vout in decoded["vout"]:
            if vout["scriptPubKey"]["hex"] == pq_spk:
                return pq_info, txid, vout["n"], vout["value"]
        raise AssertionError("PQ output not found in funding tx")

    def helper_create_raw_spend(self, node, txid, vout, value, dest=None):
        if dest is None:
            dest = node.getnewaddress()
        fee = Decimal("0.001")
        raw_tx = node.createrawtransaction(
            [{"txid": txid, "vout": vout}],
            {dest: float(value - fee)}
        )
        return raw_tx, dest

    def helper_sign_pq(self, node, raw_tx, txid, vout, spk, value):
        return node.signpqraw(raw_tx, [{
            "txid": txid,
            "vout": vout,
            "scriptPubKey": spk,
            "amount": float(value),
        }])

    def test_happy_path(self):
        self.log.info("Test 1: Happy path")
        node = self.nodes[0]

        pq_info = node.getpqaddress()
        pq_address = pq_info["address"]
        pq_spk = pq_info["scriptPubKey"]

        assert pq_address.startswith("bcrt1r"), f"Bad prefix: {pq_address[:7]}"
        assert_equal(len(pq_info["pubkey"]), 3904)

        txid = node.sendtoaddress(pq_address, 1.0)
        self.generate(node, 1)

        raw_hex = node.gettransaction(txid)["hex"]
        decoded = node.decoderawtransaction(raw_hex)
        pq_vout = None
        pq_value = None
        for vout in decoded["vout"]:
            if vout["scriptPubKey"]["hex"] == pq_spk:
                pq_vout = vout["n"]
                pq_value = vout["value"]
        assert pq_vout is not None

        raw_tx, _ = self.helper_create_raw_spend(node, txid, pq_vout, pq_value)
        signed = self.helper_sign_pq(node, raw_tx, txid, pq_vout, pq_spk, pq_value)
        assert signed["complete"], "Signing failed"

        spend_txid = node.sendrawtransaction(signed["hex"])
        block_hashes = self.generate(node, 1)
        block = node.getblock(block_hashes[0])
        assert spend_txid in block["tx"]
        self.log.info(f"  OK: funded {txid[:16]}..., spent {spend_txid[:16]}...")

    def test_persistence(self):
        self.log.info("Test 2: Key persistence across restart")
        node = self.nodes[0]

        pq_info, txid, vout, value = self.helper_fund_pq(node)
        pq_spk = pq_info["scriptPubKey"]

        self.restart_node(0)
        self.connect_nodes(0, 1)

        raw_tx, _ = self.helper_create_raw_spend(node, txid, vout, value)
        signed = self.helper_sign_pq(node, raw_tx, txid, vout, pq_spk, value)
        assert signed["complete"], "Signing failed after restart"

        spend_txid = node.sendrawtransaction(signed["hex"])
        block_hashes = self.generate(node, 1)
        block = node.getblock(block_hashes[0])
        assert spend_txid in block["tx"]
        self.log.info("  OK: key persisted, spent after restart")

    def test_wrong_pubkey_size(self):
        self.log.info("Test 3: Wrong pubkey size")
        node = self.nodes[0]

        pq_info, txid, vout, value = self.helper_fund_pq(node)

        raw_tx, _ = self.helper_create_raw_spend(node, txid, vout, value)
        signed = self.helper_sign_pq(node, raw_tx, txid, vout, pq_info["scriptPubKey"], value)
        assert signed["complete"]

        tx = tx_from_hex(signed["hex"])
        original_pubkey = tx.wit.vtxinwit[0].scriptWitness.stack[1]
        tx.wit.vtxinwit[0].scriptWitness.stack[1] = original_pubkey[:1951]
        corrupted_hex = tx.serialize().hex()

        assert_raises_rpc_error(-26, "", node.sendrawtransaction, corrupted_hex)
        self.log.info("  OK: wrong pubkey size rejected")

    def test_wrong_sig_size(self):
        self.log.info("Test 4: Wrong signature size")
        node = self.nodes[0]

        pq_info, txid, vout, value = self.helper_fund_pq(node)

        raw_tx, _ = self.helper_create_raw_spend(node, txid, vout, value)
        signed = self.helper_sign_pq(node, raw_tx, txid, vout, pq_info["scriptPubKey"], value)
        assert signed["complete"]

        tx = tx_from_hex(signed["hex"])
        original_sig = tx.wit.vtxinwit[0].scriptWitness.stack[0]
        tx.wit.vtxinwit[0].scriptWitness.stack[0] = original_sig[:3308]
        corrupted_hex = tx.serialize().hex()

        assert_raises_rpc_error(-26, "", node.sendrawtransaction, corrupted_hex)
        self.log.info("  OK: wrong signature size rejected")

    def test_pubkey_hash_mismatch(self):
        self.log.info("Test 5: Pubkey hash mismatch")
        node = self.nodes[0]

        pq_info1, txid, vout, value = self.helper_fund_pq(node)
        pq_info2 = node.getpqaddress()

        raw_tx, _ = self.helper_create_raw_spend(node, txid, vout, value)
        signed = self.helper_sign_pq(node, raw_tx, txid, vout, pq_info1["scriptPubKey"], value)
        assert signed["complete"]

        tx = tx_from_hex(signed["hex"])
        tx.wit.vtxinwit[0].scriptWitness.stack[1] = bytes.fromhex(pq_info2["pubkey"])
        corrupted_hex = tx.serialize().hex()

        assert_raises_rpc_error(-26, "", node.sendrawtransaction, corrupted_hex)
        self.log.info("  OK: pubkey hash mismatch rejected")

    def test_garbage_signature(self):
        self.log.info("Test 6: Garbage signature")
        node = self.nodes[0]

        pq_info, txid, vout, value = self.helper_fund_pq(node)

        raw_tx, _ = self.helper_create_raw_spend(node, txid, vout, value)
        signed = self.helper_sign_pq(node, raw_tx, txid, vout, pq_info["scriptPubKey"], value)
        assert signed["complete"]

        tx = tx_from_hex(signed["hex"])
        tx.wit.vtxinwit[0].scriptWitness.stack[0] = b'\x00' * 3309
        corrupted_hex = tx.serialize().hex()

        assert_raises_rpc_error(-26, "", node.sendrawtransaction, corrupted_hex)
        self.log.info("  OK: garbage signature rejected")

    def test_wrong_witness_count(self):
        self.log.info("Test 7: Wrong witness item count")
        node = self.nodes[0]

        pq_info, txid, vout, value = self.helper_fund_pq(node)

        raw_tx, _ = self.helper_create_raw_spend(node, txid, vout, value)
        signed = self.helper_sign_pq(node, raw_tx, txid, vout, pq_info["scriptPubKey"], value)
        assert signed["complete"]

        tx = tx_from_hex(signed["hex"])
        tx.wit.vtxinwit[0].scriptWitness.stack.append(b'\x42' * 32)
        corrupted_hex = tx.serialize().hex()

        assert_raises_rpc_error(-26, "", node.sendrawtransaction, corrupted_hex)

        tx = tx_from_hex(signed["hex"])
        tx.wit.vtxinwit[0].scriptWitness.stack = [tx.wit.vtxinwit[0].scriptWitness.stack[0]]
        corrupted_hex = tx.serialize().hex()

        assert_raises_rpc_error(-26, "", node.sendrawtransaction, corrupted_hex)
        self.log.info("  OK: wrong witness count rejected (both 1 and 3 items)")

    def test_cross_input(self):
        self.log.info("Test 8: Cross-input (PQ + P2WPKH)")
        node = self.nodes[0]

        pq_info, pq_txid, pq_vout, pq_value = self.helper_fund_pq(node)

        wpkh_addr = node.getnewaddress("", "bech32")
        wpkh_txid = node.sendtoaddress(wpkh_addr, 1.0)
        self.generate(node, 1)

        wpkh_utxos = node.listunspent(1, 9999999, [wpkh_addr])
        assert len(wpkh_utxos) > 0, "No P2WPKH UTXO found"
        wpkh_utxo = wpkh_utxos[0]

        dest = node.getnewaddress()
        total = pq_value + Decimal(str(wpkh_utxo["amount"]))
        fee = Decimal("0.002")
        raw_tx = node.createrawtransaction(
            [
                {"txid": pq_txid, "vout": pq_vout},
                {"txid": wpkh_utxo["txid"], "vout": wpkh_utxo["vout"]},
            ],
            {dest: float(total - fee)}
        )

        wallet_signed = node.signrawtransactionwithwallet(raw_tx)

        pq_signed = node.signpqraw(wallet_signed["hex"], [
            {
                "txid": pq_txid,
                "vout": pq_vout,
                "scriptPubKey": pq_info["scriptPubKey"],
                "amount": float(pq_value),
            },
            {
                "txid": wpkh_utxo["txid"],
                "vout": wpkh_utxo["vout"],
                "scriptPubKey": wpkh_utxo["scriptPubKey"],
                "amount": wpkh_utxo["amount"],
            },
        ])
        assert pq_signed["complete"], "Cross-input signing failed"

        spend_txid = node.sendrawtransaction(pq_signed["hex"])
        block_hashes = self.generate(node, 1)
        block = node.getblock(block_hashes[0])
        assert spend_txid in block["tx"]
        self.log.info(f"  OK: cross-input tx mined: {spend_txid[:16]}...")

    def test_multi_node(self):
        self.log.info("Test 9: Multi-node consensus")
        node0 = self.nodes[0]
        node1 = self.nodes[1]

        # The nodes are still connected from the earlier test.

        pq_info, txid, vout, value = self.helper_fund_pq(node0)
        self.sync_blocks()

        raw_tx, _ = self.helper_create_raw_spend(node0, txid, vout, value)
        signed = self.helper_sign_pq(node0, raw_tx, txid, vout, pq_info["scriptPubKey"], value)
        assert signed["complete"]

        spend_txid = node0.sendrawtransaction(signed["hex"])
        self.sync_mempools()

        assert spend_txid in node0.getrawmempool()
        assert spend_txid in node1.getrawmempool()

        block_hashes = self.generate(node0, 1)
        self.sync_blocks()

        block0 = node0.getblock(block_hashes[0])
        block1 = node1.getblock(block_hashes[0])
        assert spend_txid in block0["tx"]
        assert spend_txid in block1["tx"]
        assert_equal(node0.getbestblockhash(), node1.getbestblockhash())
        self.log.info("  OK: both nodes accepted the PQ block")

    def test_hashtype_malleability(self):
        self.log.info("Test 10: Hashtype malleability")
        node = self.nodes[0]

        pq_info, txid, vout, value = self.helper_fund_pq(node)
        raw_tx, _ = self.helper_create_raw_spend(node, txid, vout, value)
        signed = self.helper_sign_pq(node, raw_tx, txid, vout, pq_info["scriptPubKey"], value)
        assert signed["complete"]

        tx = tx_from_hex(signed["hex"])
        original_sig = tx.wit.vtxinwit[0].scriptWitness.stack[0]
        assert_equal(len(original_sig), 3309)

        tx.wit.vtxinwit[0].scriptWitness.stack[0] = original_sig + b'\x00'
        assert_raises_rpc_error(-26, "", node.sendrawtransaction, tx.serialize().hex())

        tx = tx_from_hex(signed["hex"])
        tx.wit.vtxinwit[0].scriptWitness.stack[0] = original_sig + b'\x04'
        assert_raises_rpc_error(-26, "", node.sendrawtransaction, tx.serialize().hex())

        tx = tx_from_hex(signed["hex"])
        tx.wit.vtxinwit[0].scriptWitness.stack[0] = original_sig + b'\x7f'
        assert_raises_rpc_error(-26, "", node.sendrawtransaction, tx.serialize().hex())

        self.log.info("  OK: explicit SIGHASH_DEFAULT and out-of-range hash_type rejected")

    def test_reorg(self):
        self.log.info("Test 11: Reorg of PQ-spending block")
        node0 = self.nodes[0]
        node1 = self.nodes[1]

        self.sync_blocks()
        pq_info, txid, vout, value = self.helper_fund_pq(node0)
        self.sync_blocks()
        self.disconnect_nodes(0, 1)

        raw_tx, _ = self.helper_create_raw_spend(node0, txid, vout, value)
        signed = self.helper_sign_pq(node0, raw_tx, txid, vout, pq_info["scriptPubKey"], value)
        assert signed["complete"]

        spend_txid = node0.sendrawtransaction(signed["hex"])
        block_hashes = self.generate(node0, 1, sync_fun=self.no_op)
        pq_block = block_hashes[0]
        assert spend_txid in node0.getblock(pq_block)["tx"]
        assert spend_txid not in node0.getrawmempool()

        node0.invalidateblock(pq_block)
        assert_equal(node0.getbestblockhash() != pq_block, True)
        assert spend_txid in node0.getrawmempool(), "PQ tx did not return to mempool after invalidate"

        node0.reconsiderblock(pq_block)
        assert_equal(node0.getbestblockhash(), pq_block)
        assert spend_txid not in node0.getrawmempool()

        self.connect_nodes(0, 1)
        self.sync_blocks()
        self.log.info("  OK: PQ tx survives invalidate/reconsider cycle")

    def test_cross_input_taproot(self):
        self.log.info("Test 12: Cross-input (PQ + P2TR)")
        node = self.nodes[0]

        pq_info, pq_txid, pq_vout, pq_value = self.helper_fund_pq(node)

        tr_addr = node.getnewaddress("", "bech32m")
        node.sendtoaddress(tr_addr, 1.0)
        self.generate(node, 1)

        tr_utxos = node.listunspent(1, 9999999, [tr_addr])
        assert len(tr_utxos) > 0, "No P2TR UTXO found"
        tr_utxo = tr_utxos[0]

        dest = node.getnewaddress()
        total = pq_value + Decimal(str(tr_utxo["amount"]))
        fee = Decimal("0.002")
        raw_tx = node.createrawtransaction(
            [
                {"txid": pq_txid, "vout": pq_vout},
                {"txid": tr_utxo["txid"], "vout": tr_utxo["vout"]},
            ],
            {dest: float(total - fee)}
        )

        wallet_signed = node.signrawtransactionwithwallet(raw_tx)
        pq_signed = node.signpqraw(wallet_signed["hex"], [
            {
                "txid": pq_txid,
                "vout": pq_vout,
                "scriptPubKey": pq_info["scriptPubKey"],
                "amount": float(pq_value),
            },
            {
                "txid": tr_utxo["txid"],
                "vout": tr_utxo["vout"],
                "scriptPubKey": tr_utxo["scriptPubKey"],
                "amount": tr_utxo["amount"],
            },
        ])
        assert pq_signed["complete"], "PQ + Taproot signing failed"

        spend_txid = node.sendrawtransaction(pq_signed["hex"])
        block_hashes = self.generate(node, 1)
        block = node.getblock(block_hashes[0])
        assert spend_txid in block["tx"]
        self.log.info(f"  OK: PQ+Taproot cross-input mined: {spend_txid[:16]}...")

    def test_pubkey_with_annex_tag(self):
        self.log.info("Test 13: A public key that begins with the annex tag (0x50) is spendable")
        node = self.nodes[0]
        # About one key in 256 begins with 0x50. With two witness items the
        # last one is the public key and must never be read as an annex.
        pq_info = None
        for _ in range(5000):
            candidate = node.getpqaddress()
            if candidate["pubkey"].startswith("50"):
                pq_info = candidate
                break
        assert pq_info is not None, "no public key beginning with 0x50 in 5000 keys"
        pq_spk = pq_info["scriptPubKey"]

        txid = node.sendtoaddress(pq_info["address"], 1.0)
        self.generate(node, 1)
        decoded = node.decoderawtransaction(node.gettransaction(txid)["hex"])
        out = next(o for o in decoded["vout"] if o["scriptPubKey"]["hex"] == pq_spk)

        raw_tx, _ = self.helper_create_raw_spend(node, txid, out["n"], out["value"])
        signed = self.helper_sign_pq(node, raw_tx, txid, out["n"], pq_spk, out["value"])
        assert signed["complete"], "Signing failed for a public key beginning with 0x50"
        witness = node.decoderawtransaction(signed["hex"])["vin"][0]["txinwitness"]
        assert_equal(len(witness), 2)
        assert witness[1].startswith("50")

        spend_txid = node.sendrawtransaction(signed["hex"])
        block = node.getblock(self.generate(node, 1)[0])
        assert spend_txid in block["tx"]
        self.sync_blocks()
        self.log.info(f"  OK: spent {spend_txid[:16]}...")

    def test_benchmarks(self):
        self.log.info("Test 13: Benchmarks")
        node = self.nodes[0]

        pq_info, txid, vout, value = self.helper_fund_pq(node)
        raw_tx, _ = self.helper_create_raw_spend(node, txid, vout, value)
        signed = self.helper_sign_pq(node, raw_tx, txid, vout, pq_info["scriptPubKey"], value)
        assert signed["complete"]
        tx_hex = signed["hex"]

        tx = tx_from_hex(tx_hex)
        sig_len = len(tx.wit.vtxinwit[0].scriptWitness.stack[0])
        pk_len = len(tx.wit.vtxinwit[0].scriptWitness.stack[1])
        witness_bytes = sig_len + pk_len
        assert sig_len in (3309, 3310), f"unexpected sig size {sig_len}"
        assert_equal(pk_len, 1952)

        decoded = node.decoderawtransaction(tx_hex)
        weight = decoded["weight"]
        vsize = decoded["vsize"]
        raw_size_hex = len(tx_hex) // 2
        self.log.info(f"  PQ 1-in/1-out: raw={raw_size_hex}B  witness(sig+pk)={witness_bytes}B  weight={weight}WU  vsize={vsize}vB")

        fee_1 = vsize * 1
        fee_10 = vsize * 10
        fee_50 = vsize * 50
        self.log.info(f"  Fee at 1/10/50 sat/vB: {fee_1}/{fee_10}/{fee_50} sats")

        max_std_weight = 400000
        max_pq_inputs = max_std_weight // (weight - 110)
        self.log.info(f"  Estimated max PQ inputs in a standard tx (400kWU cap): ~{max_pq_inputs}")

        N = 20
        self.log.info(f"  Preparing {N} PQ-spend transactions...")
        pq_txs = []
        for _ in range(N):
            info, tid, vo, val = self.helper_fund_pq(node)
            rt, _ = self.helper_create_raw_spend(node, tid, vo, val)
            s = self.helper_sign_pq(node, rt, tid, vo, info["scriptPubKey"], val)
            assert s["complete"]
            pq_txs.append(s["hex"])

        self.generate(node, 1)

        t0 = time.perf_counter()
        for h in pq_txs:
            node.sendrawtransaction(h)
        elapsed = time.perf_counter() - t0
        per_tx_ms = elapsed * 1000 / N
        self.log.info(f"  PQ mempool-accept: {N} txs in {elapsed*1000:.1f}ms  =>  {per_tx_ms:.2f} ms/tx")
        self.log.info(f"  (dominated by ML-DSA verify; compare Schnorr ~0.05 ms/tx)")

        mempool_before = set(node.getrawmempool())
        assert len(mempool_before) >= N

        t0 = time.perf_counter()
        block_hashes = self.generate(node, 1)
        block_elapsed = time.perf_counter() - t0
        block = node.getblock(block_hashes[0])
        pq_mined = len(block["tx"]) - 1
        self.log.info(f"  Block with {pq_mined} PQ spends: mine+validate={block_elapsed*1000:.1f}ms  weight={block['weight']}WU  ({block_elapsed*1000/max(1,pq_mined):.2f} ms/tx)")

        self.sync_blocks()
        self.log.info("  OK: benchmarks complete (regtest numbers are indicative, not absolute)")

    def run_test(self):
        node = self.nodes[0]

        self.log.info("Generate initial blocks")
        self.generate(node, 200)
        self.sync_blocks()

        self.test_happy_path()
        self.test_persistence()
        self.generate(node, 25)
        self.test_wrong_pubkey_size()
        self.generate(node, 1)
        self.test_wrong_sig_size()
        self.generate(node, 1)
        self.test_pubkey_hash_mismatch()
        self.generate(node, 1)
        self.test_garbage_signature()
        self.generate(node, 1)
        self.test_wrong_witness_count()
        self.generate(node, 25)
        self.test_cross_input()
        self.generate(node, 25)
        self.test_multi_node()
        self.generate(node, 25)
        self.test_hashtype_malleability()
        self.generate(node, 25)
        self.test_reorg()
        self.generate(node, 25)
        self.test_cross_input_taproot()
        self.generate(node, 50)
        self.test_pubkey_with_annex_tag()
        self.test_benchmarks()

        self.log.info("ALL TESTS PASSED")


if __name__ == "__main__":
    PostQuantumTest(__file__).main()
