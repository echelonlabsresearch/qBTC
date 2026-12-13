#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Post-quantum script spends (witness v4, pay to post-quantum script hash).

Covers k-of-n multisig with ML-DSA keys, partial signing by separate parties,
time locks, hash locks, and the rules that keep such scripts cheap to validate.
"""
from decimal import Decimal

from test_framework.messages import CTxInWitness, sha256, tx_from_hex
from test_framework.script import (
    CScript,
    OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKMULTISIG,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_DUP,
    OP_EQUALVERIFY,
    OP_SHA256,
)
from test_framework.segwit_addr import encode_segwit_address
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

FEE = Decimal("0.001")


class PQChainScriptTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-acceptnonstdtxn=1"], ["-acceptnonstdtxn=1"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def fund(self, address, amount=1):
        """Pay `address` from node 0's wallet and return the prevout to spend it."""
        node = self.nodes[0]
        txid = node.sendtoaddress(address, amount)
        tx = node.getrawtransaction(txid, True)
        self.generate(node, 1)
        out = next(o for o in tx["vout"] if o["scriptPubKey"].get("address") == address)
        return {"txid": txid, "vout": out["n"], "scriptPubKey": out["scriptPubKey"]["hex"], "amount": out["value"]}

    def spend(self, prevout, locktime=0, sequence=0xfffffffd):
        raw = self.nodes[0].createrawtransaction(
            [{"txid": prevout["txid"], "vout": prevout["vout"], "sequence": sequence}],
            {self.dest: prevout["amount"] - FEE}, locktime)
        return raw

    def script_address(self, script):
        return encode_segwit_address("bcrt", 4, sha256(bytes(script)))

    def assert_rejected(self, tx, reason):
        res = self.nodes[0].testmempoolaccept([tx.serialize().hex() if not isinstance(tx, str) else tx])[0]
        assert not res["allowed"], res
        assert reason in res["reject-reason"], res

    def run_test(self):
        node, other = self.nodes
        self.generate(node, 110)
        self.dest = node.getpqaddress()["address"]

        self.log.info("2-of-3 multisig, all keys on one node")
        signers = [node.getpqaddress() for _ in range(3)]
        key_hashes = [bytes.fromhex(s["scriptPubKey"])[2:] for s in signers]
        ms = node.createpqmultisig(2, [s["address"] for s in signers])
        assert_equal(node.validateaddress(ms["address"])["witness_version"], 4)
        assert_equal(node.decodescript(ms["scriptPubKey"])["type"], "witness_v4_pq_script")
        prevout = self.fund(ms["address"])
        prevout["witnessScript"] = ms["witnessScript"]
        signed = node.signpqraw(self.spend(prevout), [prevout])
        assert signed["complete"]
        tx = tx_from_hex(signed["hex"])
        stack = tx.wit.vtxinwit[0].scriptWitness.stack
        # One slot per key in reverse script order, then the script. Two signatures suffice.
        assert_equal([len(i) for i in stack], [0, 5261, 5261, len(bytes.fromhex(ms["witnessScript"]))])
        assert_equal(stack[2][:1952], bytes.fromhex(signers[0]["pubkey"]))
        assert_equal(len(bytes.fromhex(ms["witnessScript"])), 3 * 34 + 2)
        assert node.testmempoolaccept([signed["hex"]])[0]["allowed"]

        self.log.info("Too few or misplaced signatures are rejected")
        one_sig = tx_from_hex(signed["hex"])
        one_sig.wit.vtxinwit[0].scriptWitness.stack[1] = b""
        self.assert_rejected(one_sig, "Script evaluated without error but finished with a false/empty top stack element")
        swapped = tx_from_hex(signed["hex"])
        s = swapped.wit.vtxinwit[0].scriptWitness.stack
        s[1], s[2] = s[2], s[1]
        self.assert_rejected(swapped, "Post-quantum public key does not match")
        bad_sig = tx_from_hex(signed["hex"])
        item = bytearray(bad_sig.wit.vtxinwit[0].scriptWitness.stack[1])
        item[-1] ^= 1
        bad_sig.wit.vtxinwit[0].scriptWitness.stack[1] = bytes(item)
        self.assert_rejected(bad_sig, "Invalid post-quantum signature")
        # A signature for the multisig cannot be moved to a different output amount or destination.
        moved = tx_from_hex(signed["hex"])
        moved.vout[0].nValue -= 1
        self.assert_rejected(moved, "Invalid post-quantum signature")

        txid = node.sendrawtransaction(signed["hex"])
        assert txid in node.getblock(self.generate(node, 1)[0])["tx"]

        self.log.info("2-of-2 multisig with the keys on different nodes")
        a, b = node.getpqaddress(), other.getpqaddress()
        ms = node.createpqmultisig(2, [a["address"], b["address"]])
        assert_equal(ms, other.createpqmultisig(2, [a["address"], b["address"]]))
        prevout = self.fund(ms["address"])
        prevout["witnessScript"] = ms["witnessScript"]
        half = node.signpqraw(self.spend(prevout), [prevout])
        assert not half["complete"]
        self.assert_rejected(half["hex"], "finished with a false/empty top stack element")
        full = other.signpqraw(half["hex"], [prevout])
        assert full["complete"]
        # The second signer kept the first signature.
        assert_equal(tx_from_hex(full["hex"]).wit.vtxinwit[0].scriptWitness.stack[1],
                     tx_from_hex(half["hex"]).wit.vtxinwit[0].scriptWitness.stack[1])
        txid = other.sendrawtransaction(full["hex"])
        self.sync_mempools()
        assert txid in other.getblock(self.generate(node, 1)[0])["tx"]

        self.log.info("Time lock: <height> CLTV DROP <key> CHECKSIG")
        lock_height = node.getblockcount() + 10
        script = CScript([lock_height, OP_CHECKLOCKTIMEVERIFY, OP_DROP, key_hashes[0], OP_CHECKSIG])
        prevout = self.fund(self.script_address(script))
        prevout["witnessScript"] = bytes(script).hex()
        early = node.signpqraw(self.spend(prevout, locktime=0), [prevout])
        assert not early["complete"]
        self.assert_rejected(early["hex"], "Locktime requirement not satisfied")
        timed = node.signpqraw(self.spend(prevout, locktime=lock_height), [prevout])
        assert timed["complete"]
        self.assert_rejected(timed["hex"], "non-final")
        self.generate(node, lock_height - node.getblockcount())
        node.sendrawtransaction(timed["hex"])

        self.log.info("Hash lock: SHA256 <hash> EQUALVERIFY <key> CHECKSIG")
        preimage = b"post-quantum htlc"
        script = CScript([OP_SHA256, sha256(preimage), OP_EQUALVERIFY, key_hashes[1], OP_CHECKSIG])
        prevout = self.fund(self.script_address(script))
        prevout["witnessScript"] = bytes(script).hex()
        signed = node.signpqraw(self.spend(prevout), [prevout])
        assert not signed["complete"]  # the preimage is not the signer's to supply
        tx = tx_from_hex(signed["hex"])
        sig, script_item = tx.wit.vtxinwit[0].scriptWitness.stack
        tx.wit.vtxinwit[0].scriptWitness.stack = [sig, b"wrong", script_item]
        self.assert_rejected(tx, "Script failed an OP_EQUALVERIFY operation")
        tx.wit.vtxinwit[0].scriptWitness.stack = [sig, preimage, script_item]
        node.sendrawtransaction(tx.serialize().hex())

        self.log.info("A script cannot verify one signature over and over")
        repeats = 7
        script = CScript([OP_DUP, key_hashes[2], OP_CHECKSIGVERIFY] * repeats + [key_hashes[2], OP_CHECKSIG])
        prevout = self.fund(self.script_address(script))
        prevout["witnessScript"] = bytes(script).hex()
        signed = node.signpqraw(self.spend(prevout), [prevout])
        tx = tx_from_hex(signed["hex"])
        stack = tx.wit.vtxinwit[0].scriptWitness.stack
        assert_equal(len(stack), repeats + 2)
        tx.wit.vtxinwit[0].scriptWitness.stack = [stack[0], stack[-1]]
        self.assert_rejected(tx, "Too much signature validation relative to witness weight")
        # One 5261-byte signature item pays for five checks, not eight.
        # The same number of checks with a signature each is fine.
        script = CScript([key_hashes[2], OP_CHECKSIGVERIFY] * repeats + [key_hashes[2], OP_CHECKSIG])
        prevout = self.fund(self.script_address(script))
        prevout["witnessScript"] = bytes(script).hex()
        signed = node.signpqraw(self.spend(prevout), [prevout])
        assert signed["complete"]
        assert node.testmempoolaccept([signed["hex"]])[0]["allowed"]

        self.log.info("Legacy multisig opcodes and oversized items are rejected")
        script = CScript([1, key_hashes[0], 1, OP_CHECKMULTISIG])
        prevout = self.fund(self.script_address(script))
        tx = tx_from_hex(self.spend(prevout))
        tx.wit.vtxinwit.append(CTxInWitness())
        tx.wit.vtxinwit[0].scriptWitness.stack = [b"", b"", bytes(script)]
        self.assert_rejected(tx, "OP_CHECKMULTISIG(VERIFY) is not available in tapscript")
        script = CScript([OP_DROP, 1])
        prevout = self.fund(self.script_address(script))
        tx = tx_from_hex(self.spend(prevout))
        tx.wit.vtxinwit.append(CTxInWitness())
        # The largest item is an SLH-DSA-SHA2-128s public key with its signature and a hash type byte.
        tx.wit.vtxinwit[0].scriptWitness.stack = [b"\x00" * 7890, bytes(script)]
        self.assert_rejected(tx, "Push value size limit exceeded")
        tx.wit.vtxinwit[0].scriptWitness.stack = [b"\x00" * 7889, bytes(script)]
        assert node.testmempoolaccept([tx.serialize().hex()])[0]["allowed"]

        self.log.info("Everything above confirms and both nodes agree")
        self.generate(node, 1)
        assert_equal(node.getrawmempool(), [])
        assert_equal(node.getbestblockhash(), other.getbestblockhash())

        self.log.info("Bad arguments")
        assert_raises_rpc_error(-8, "nrequired must be between 1 and the number of keys", node.createpqmultisig, 3, [a["address"], b["address"]])
        assert_raises_rpc_error(-5, "Not a post-quantum address", node.createpqmultisig, 1, [node.getnewaddress()])
        assert_raises_rpc_error(-8, "Duplicate key", node.createpqmultisig, 1, [a["address"], a["address"]])


if __name__ == '__main__':
    PQChainScriptTest(__file__).main()
