#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""ASERT per-block difficulty adjustment.

The target of every block above the anchor follows from the anchor's target
and from how far the chain is ahead of or behind its ten-minute schedule. The
node's result is compared with an independent integer implementation here.
"""
from test_framework.messages import uint256_from_compact
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

ANCHOR_HEIGHT = 10
HALF_LIFE = 3600
SPACING = 600
POW_LIMIT = 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff


def compact_from_target(target):
    """The nBits encoding of a target, as arith_uint256::GetCompact produces it."""
    size = (target.bit_length() + 7) // 8
    compact = target << (8 * (3 - size)) if size <= 3 else target >> (8 * (size - 3))
    if compact & 0x00800000:
        compact >>= 8
        size += 1
    return compact | size << 24


def asert(ref_target, time_diff, height_diff, half_life=HALF_LIFE):
    drift = time_diff - SPACING * (height_diff + 1)
    scaled = abs(drift * 65536) // half_life
    exponent = scaled if drift >= 0 else -scaled  # division truncates toward zero
    shifts = exponent >> 16
    frac = exponent & 0xffff
    factor = 65536 + ((195766423245049 * frac + 971821376 * frac ** 2 + 5127 * frac ** 3 + (1 << 47)) >> 48)
    shifts -= 16
    if ref_target.bit_length() > 256 - 17:
        target = (ref_target >> 17) * factor
        shifts += 17
    else:
        target = ref_target * factor
    if shifts <= 0:
        target >>= -shifts
    elif target.bit_length() + shifts > 256:
        target = POW_LIMIT
    else:
        target <<= shifts
    return max(1, min(target, POW_LIMIT))


class PQChainAsertTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            [f"-pqparam=asert:{ANCHOR_HEIGHT}", f"-pqparam=aserthalflife:{HALF_LIFE}"],
            [f"-pqparam=asert:{ANCHOR_HEIGHT}", f"-pqparam=aserthalflife:{2 * HALF_LIFE}"],
        ]

    def setup_network(self):
        # Node 1 uses a different half-life: a different consensus rule.
        self.setup_nodes()

    def mine_at(self, timestamp):
        node = self.nodes[0]
        node.setmocktime(timestamp)
        block = self.generate(node, 1, sync_fun=self.no_op)[0]
        header = node.getblockheader(block)
        assert_equal(header["time"], timestamp)
        return header

    def run_test(self):
        node, other = self.nodes
        now = 1_800_000_000

        self.log.info("Up to the anchor the target does not move")
        for height in range(1, ANCHOR_HEIGHT + 1):
            header = self.mine_at(now + height)
            assert_equal(header["bits"], "207fffff")
        anchor = header
        anchor_parent_time = node.getblockheader(anchor["previousblockhash"])["time"]
        anchor_target = uint256_from_compact(int(anchor["bits"], 16))

        def expected_bits(prev_header):
            target = asert(anchor_target, prev_header["time"] - anchor_parent_time, prev_header["height"] - ANCHOR_HEIGHT)
            return "%08x" % compact_from_target(target)

        self.log.info("Blocks arriving every second: the target falls block by block")
        prev, time, seen = anchor, anchor["time"], []
        for _ in range(40):
            time += 1
            header = self.mine_at(time)
            assert_equal(header["bits"], expected_bits(prev))
            seen.append(uint256_from_compact(int(header["bits"], 16)))
            prev = header
        assert all(a >= b for a, b in zip(seen, seen[1:])), "target must not rise while blocks come early"
        # 40 blocks, each 599 seconds early, is 6.66 half-lives: about a hundredfold.
        assert 90 < anchor_target / seen[-1] < 110, anchor_target / seen[-1]
        assert_equal(node.getblockheader(node.getbestblockhash())["difficulty"] > 50 * anchor["difficulty"], True)

        self.log.info("Exactly on schedule: the target stays where it is")
        for _ in range(5):
            time += SPACING
            header = self.mine_at(time)
            assert_equal(header["bits"], expected_bits(prev))
            prev = header
        assert_equal(header["bits"], node.getblockheader(header["previousblockhash"])["bits"])

        self.log.info("One block a half-life late doubles the target")
        before = uint256_from_compact(int(header["bits"], 16))
        time += SPACING + HALF_LIFE
        header = self.mine_at(time)
        assert_equal(header["bits"], expected_bits(prev))
        prev = header
        # The late block itself was mined at the old target; the next one sees the delay.
        assert_equal(uint256_from_compact(int(header["bits"], 16)), before)
        time += SPACING
        header = self.mine_at(time)
        assert_equal(header["bits"], expected_bits(prev))
        prev = header
        after = uint256_from_compact(int(header["bits"], 16))
        assert 1.99 < after / before < 2.01, after / before

        self.log.info("Blocks arriving slowly: the target rises again, up to the limit and no further")
        seen = []
        for _ in range(12):
            time += SPACING + 2 * HALF_LIFE
            header = self.mine_at(time)
            assert_equal(header["bits"], expected_bits(prev))
            seen.append(uint256_from_compact(int(header["bits"], 16)))
            prev = header
        assert all(a <= b for a, b in zip(seen, seen[1:]))
        assert_equal(header["bits"], "207fffff")

        self.log.info("A node with a different half-life rejects the chain at the first block that differs")
        tip = node.getblockcount()
        other.setmocktime(time)
        results = [other.submitblock(node.getblock(node.getblockhash(h), 0)) for h in range(1, tip + 1)]
        first_bad = next(i for i, r in enumerate(results) if r is not None) + 1
        assert_equal(results[first_bad - 1], "bad-diffbits")
        # The block right above the anchor already depends on the half-life.
        assert_equal(first_bad, ANCHOR_HEIGHT + 1)
        assert_equal(other.getblockcount(), first_bad - 1)

        self.log.info("The chain reloads and re-validates")
        self.restart_node(0, extra_args=self.extra_args[0] + ["-reindex", f"-mocktime={time + 10 * HALF_LIFE}"])
        assert_equal(node.getblockcount(), tip)


if __name__ == '__main__':
    PQChainAsertTest(__file__).main()
