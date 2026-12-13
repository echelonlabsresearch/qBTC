#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Merged mining: blocks whose proof of work is a parent-chain block.

A miner of the parent chain asks for a block with createauxblock, commits to
its hash in the parent block's coinbase, and hands the parent block in with
submitauxblock once its hash meets this chain's target.
"""
import struct

from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    hash256,
    ser_uint256_vector,
    uint256_from_compact,
)
from test_framework.script import CScript, OP_TRUE
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

AUXPOW_START = 110
CHAIN_ID = 77
VERSION_AUXPOW = 1 << 8
MM_HEADER = b"\xfa\xbemm"


def expected_index(nonce, chain_id, merkle_height):
    rand = nonce
    rand = (rand * 1103515245 + 12345) & 0xffffffff
    rand = (rand + chain_id) & 0xffffffff
    rand = (rand * 1103515245 + 12345) & 0xffffffff
    return rand % (1 << merkle_height)


def branch_root(leaf, branch, index):
    for sibling in branch:
        leaf = hash256(sibling + leaf) if index & 1 else hash256(leaf + sibling)
        index >>= 1
    return leaf


def build_auxpow(aux_hash_hex, bits_hex, *, chain_id=CHAIN_ID, merkle_height=0, nonce=0, parent_txs=0,
                 parent_version=0x20000000, meet_target=True, commitment_prefix=MM_HEADER, slot_chain_id=None, salt=0):
    """Serialize an auxiliary proof of work whose parent block commits to `aux_hash_hex`."""
    aux_hash = bytes.fromhex(aux_hash_hex)[::-1]
    # The merged-mining tree: this chain's block in its slot, other chains' blocks around it.
    index = expected_index(nonce, chain_id if slot_chain_id is None else slot_chain_id, merkle_height)
    chain_branch = [hash256(b"other chain %d %d" % (i, salt)) for i in range(merkle_height)]
    root = branch_root(aux_hash, chain_branch, index)

    script_sig = bytes([3, 1, 2, 3]) + commitment_prefix + root[::-1] + struct.pack("<II", 1 << merkle_height, nonce)
    coinbase = CTransaction()
    coinbase.vin = [CTxIn(COutPoint(0, 0xffffffff), script_sig)]
    coinbase.vout = [CTxOut(50 * 100_000_000, CScript([OP_TRUE]))]
    coinbase_txid = hash256(coinbase.serialize_without_witness())

    # The parent block: the coinbase is its first transaction.
    tx_branch = [hash256(b"parent tx %d %d" % (i, salt)) for i in range(parent_txs)]
    merkle_root = branch_root(coinbase_txid, tx_branch, 0)

    target = uint256_from_compact(int(bits_hex, 16))
    parent_nonce = 0
    while True:
        header = struct.pack("<i", parent_version) + hash256(b"parent prev %d" % salt) + merkle_root + struct.pack("<III", 1700000000, 0x1d00ffff, parent_nonce)
        if (int.from_bytes(hash256(header), "little") <= target) == meet_target:
            break
        parent_nonce += 1

    def ser_hashes(hashes):
        return ser_uint256_vector([int.from_bytes(h, "little") for h in hashes])

    return (coinbase.serialize_without_witness() + bytes(32) + ser_hashes(tx_branch) + struct.pack("<i", 0) +
            ser_hashes(chain_branch) + struct.pack("<i", index) + header).hex()


class PQChainAuxpowTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.extra_args = [[f"-pqparam=auxpow:{AUXPOW_START}", f"-pqparam=auxpowchainid:{CHAIN_ID}"]] * 3

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(0, 1)
        # Node 2 joins later and syncs from scratch.

    def run_test(self):
        node, peer, late = self.nodes
        address = node.getpqaddress()["address"]

        self.log.info("Before activation blocks are mined as usual and merged mining is unavailable")
        self.generatetoaddress(node, AUXPOW_START - 2, address, sync_fun=lambda: self.sync_blocks(self.nodes[:2]))
        assert_raises_rpc_error(-1, "Merged mining is not active for the next block", node.createauxblock, address)
        assert_equal(node.getblockheader(node.getbestblockhash())["version"] >> 16, 0x2000)
        self.generatetoaddress(node, 1, address, sync_fun=lambda: self.sync_blocks(self.nodes[:2]))

        self.log.info("From activation on every block names the chain in its version")
        block = self.generatetoaddress(node, 1, address, sync_fun=lambda: self.sync_blocks(self.nodes[:2]))[0]
        assert_equal(node.getblockcount(), AUXPOW_START)
        assert_equal(node.getblockheader(block)["version"], CHAIN_ID << 16 | 4)

        # A block that does not is invalid, so no block of this chain can pose as a parent-chain block.
        self.restart_node(0, extra_args=self.extra_args[0] + ["-blockversion=536870912"])
        assert_raises_rpc_error(-1, "bad-chain-id", self.generatetoaddress, node, 1, address, sync_fun=self.no_op)
        self.restart_node(0)
        self.connect_nodes(0, 1)

        self.log.info("A merge-mined block")
        aux = node.createauxblock(address)
        assert_equal(aux["chainid"], CHAIN_ID)
        assert_equal(aux["height"], AUXPOW_START + 1)
        assert_equal(aux["previousblockhash"], block)
        assert_equal(aux["bits"], "207fffff")
        assert_equal(int.from_bytes(bytes.fromhex(aux["_target"]), "little"), uint256_from_compact(0x207fffff))
        # Asking again gives the same block, so miners keep their work.
        assert_equal(node.createauxblock(address), aux)

        self.log.info("Proofs that do not hold are rejected, and leave the candidate usable")
        bad = {
            "high-hash": build_auxpow(aux["hash"], aux["bits"], meet_target=False),
            "auxpow-missing-chain-merkle-root": build_auxpow("11" * 32, aux["bits"]),
            "auxpow-missing-merged-mining-header": build_auxpow(aux["hash"], aux["bits"], commitment_prefix=b"\xfa\xbemn"),
            "auxpow-multiple-merged-mining-headers": build_auxpow(aux["hash"], aux["bits"], commitment_prefix=MM_HEADER + MM_HEADER),
            "auxpow-parent-has-our-chain-id": build_auxpow(aux["hash"], aux["bits"], parent_version=CHAIN_ID << 16 | 4),
            # In a tree with several chains, this chain's block must sit in the slot derived from its id.
            "auxpow-wrong-chain-index": build_auxpow(aux["hash"], aux["bits"], merkle_height=3, nonce=5, slot_chain_id=CHAIN_ID + 1),
        }
        assert expected_index(5, CHAIN_ID, 3) != expected_index(5, CHAIN_ID + 1, 3)
        for reason, proof in bad.items():
            assert_raises_rpc_error(-25, reason, node.submitauxblock, aux["hash"], proof)
        assert_raises_rpc_error(-22, "decode failed", node.submitauxblock, aux["hash"], bad["high-hash"] + "00")
        assert_raises_rpc_error(-8, "Block hash unknown", node.submitauxblock, "22" * 32, bad["high-hash"])
        assert_equal(node.getbestblockhash(), block)

        assert_equal(node.submitauxblock(aux["hash"], build_auxpow(aux["hash"], aux["bits"])), True)
        assert_equal(node.getbestblockhash(), aux["hash"])
        header = node.getblockheader(aux["hash"])
        assert_equal(header["version"], CHAIN_ID << 16 | VERSION_AUXPOW | 4)
        assert_equal(header["height"], AUXPOW_START + 1)
        # The block and its proof reach the peer over the network.
        self.sync_blocks(self.nodes[:2])
        assert_equal(peer.getbestblockhash(), aux["hash"])
        # The serialized header carries the proof; the block hash covers the first 80 bytes only.
        raw_header = bytes.fromhex(node.getblockheader(aux["hash"], False))
        assert len(raw_header) > 80
        assert_equal(hash256(raw_header[:80])[::-1].hex(), aux["hash"])
        assert_equal(peer.getblockheader(aux["hash"], False), raw_header.hex())

        self.log.info("The same parent block cannot prove a second block")
        proof = build_auxpow(aux["hash"], aux["bits"])
        aux2 = node.createauxblock(address)
        assert aux2["hash"] != aux["hash"]
        assert_raises_rpc_error(-25, "auxpow-missing-chain-merkle-root", node.submitauxblock, aux2["hash"], proof)

        self.log.info("Parent blocks with other transactions, and miners that merge-mine several chains")
        for i, (height, txs) in enumerate([(0, 3), (1, 0), (3, 5), (6, 11)]):
            aux = node.createauxblock(address)
            proof = build_auxpow(aux["hash"], aux["bits"], merkle_height=height, nonce=1000 + i, parent_txs=txs, salt=i)
            assert_equal(node.submitauxblock(aux["hash"], proof), True)
            assert_equal(node.getbestblockhash(), aux["hash"])
        self.sync_blocks(self.nodes[:2])

        self.log.info("Merge-mined and directly mined blocks mix freely, with transactions")
        txid = node.sendtoaddress(node.getpqaddress()["address"], 1)
        aux = node.createauxblock(address)
        assert_equal(node.submitauxblock(aux["hash"], build_auxpow(aux["hash"], aux["bits"], salt=50)), True)
        assert txid in node.getblock(aux["hash"])["tx"]
        self.generatetoaddress(node, 3, address, sync_fun=lambda: self.sync_blocks(self.nodes[:2]))
        for i in range(5):
            aux = peer.createauxblock(address)
            assert_equal(peer.submitauxblock(aux["hash"], build_auxpow(aux["hash"], aux["bits"], salt=60 + i)), True)
        self.sync_blocks(self.nodes[:2])
        tip = node.getbestblockhash()
        assert_equal(node.getblockcount(), AUXPOW_START + 14)

        self.log.info("A stale candidate cannot be submitted once the chain has moved on")
        assert_raises_rpc_error(-8, "Block hash unknown", node.submitauxblock, aux2["hash"], proof)

        self.log.info("A node restarts and still serves the proofs; a new node syncs the whole chain from it")
        self.restart_node(0)
        assert_equal(node.getbestblockhash(), tip)
        self.connect_nodes(2, 0)
        self.sync_blocks([node, late])
        assert_equal(late.getbestblockhash(), tip)
        assert_equal(late.getblockheader(tip, False), node.getblockheader(tip, False))

        self.log.info("The block files alone are enough to rebuild the index")
        self.restart_node(1, extra_args=self.extra_args[1] + ["-reindex"])
        assert_equal(peer.getbestblockhash(), tip)
        self.connect_nodes(1, 2)
        aux = peer.createauxblock(address)
        assert_equal(peer.submitauxblock(aux["hash"], build_auxpow(aux["hash"], aux["bits"], salt=99)), True)
        self.sync_blocks([peer, late])
        assert_equal(late.getbestblockhash(), aux["hash"])


if __name__ == '__main__':
    PQChainAuxpowTest(__file__).main()
