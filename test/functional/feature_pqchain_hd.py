#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Post-quantum keys derived from the wallet's BIP 32 master key.

The seed of a key pair is BIP 85 entropy of the BIP 32 key at
m/83696968'/application'/coin_type'/account'/change'/index'. This test computes
the derivation independently, starting from a BIP 39 seed phrase, and checks the
wallet's keys against it; then restores a wallet from the phrase alone and
spends the coins of the first one.
"""
import hashlib
import hmac
from decimal import Decimal

from test_framework.address import byte_to_base58
from test_framework.key import ECKey
from test_framework.script import hash160
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

SLH = "slh-dsa-sha2-128s"
MLDSA = "ml-dsa-65"
GAP_LIMIT = 20
HARDENED = 0x80000000
SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
BIP85_ROOT = 83696968
APPLICATION = {MLDSA: 204, SLH: 205}
MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"


def bip39_seed(mnemonic, passphrase=""):
    return hashlib.pbkdf2_hmac("sha512", mnemonic.encode(), b"mnemonic" + passphrase.encode(), 2048)


def bip32_master(seed):
    """(private key, chain code) of a seed."""
    digest = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    return digest[:32], digest[32:]


def bip32_derive_hardened(key, chain_code, path):
    for index in path:
        digest = hmac.new(chain_code, b"\x00" + key + (index | HARDENED).to_bytes(4, "big"), hashlib.sha512).digest()
        key = ((int.from_bytes(digest[:32], "big") + int.from_bytes(key, "big")) % SECP256K1_ORDER).to_bytes(32, "big")
        chain_code = digest[32:]
    return key, chain_code


def bip85_entropy(key):
    return hmac.new(b"bip-entropy-from-k", key, hashlib.sha512).digest()


def extended_private_key(key, chain_code, version):
    """Serialization of a master key (depth 0)."""
    payload = version[1:] + b"\x00" + b"\x00" * 4 + b"\x00" * 4 + chain_code + b"\x00" + key
    return byte_to_base58(payload, version[0])


def pq_entropy(master, algo, internal, index, coin_type=1):
    key, _ = bip32_derive_hardened(*master, [BIP85_ROOT, APPLICATION[algo], coin_type, 0, int(internal), index])
    return bip85_entropy(key)


def pq_path(algo, internal, index, coin_type=1):
    return f"m/{BIP85_ROOT}h/{APPLICATION[algo]}h/{coin_type}h/0h/{int(internal)}h/{index}h"


def check_key(info, master, algo, index):
    """Check a key the wallet made against the standards it claims to follow."""
    assert_equal(info["algorithm"], algo)
    assert_equal(info["hdkeypath"], pq_path(algo, False, index))
    assert "warning" not in info
    entropy = pq_entropy(master, algo, False, index)
    pubkey = bytes.fromhex(info["pubkey"])
    if algo == MLDSA:
        # FIPS 204, ML-DSA.KeyGen_internal: (rho, rho', K) = H(xi || k || l, 128) with (k, l) = (6, 5),
        # and the public key starts with rho.
        assert_equal(pubkey[:32], hashlib.shake_256(entropy[:32] + bytes([6, 5])).digest(128)[:32])
    else:
        # FIPS 205: the seed is SK.seed || SK.prf || PK.seed, and the public key starts with PK.seed.
        assert_equal(pubkey[:16], entropy[32:48])


class PQChainHDTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def wallet_from_master(self, name, tprv, timestamp="now", passphrase=None):
        node = self.nodes[0]
        if passphrase:
            node.createwallet(wallet_name=name, blank=True, passphrase=passphrase)
        else:
            node.createwallet(wallet_name=name, blank=True)
        wallet = node.get_wallet_rpc(name)
        if passphrase:
            wallet.walletpassphrase(passphrase, 600)
        requests = []
        for internal in [False, True]:
            desc = f"wpkh({tprv}/84h/1h/0h/{int(internal)}/*)"
            desc += "#" + node.getdescriptorinfo(desc)["checksum"]
            requests.append({"desc": desc, "timestamp": timestamp, "active": True, "internal": internal})
        assert all(r["success"] for r in wallet.importdescriptors(requests))
        return wallet

    def chain_info(self, wallet, algo, internal=False):
        chains = [c for c in wallet.getpqhdinfo()["chains"] if c["algorithm"] == algo and c["internal"] == internal]
        assert len(chains) <= 1
        return chains[0] if chains else None

    def run_test(self):
        node = self.nodes[0]
        default = node.get_wallet_rpc(self.default_wallet_name)
        self.generatetoaddress(node, 110, default.getnewaddress())

        self.log.info("The test's own derivation matches the BIP 39, BIP 32 and BIP 85 test vectors")
        seed = bip39_seed(MNEMONIC)
        assert_equal(seed.hex(), "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4")
        master = bip32_master(seed)
        assert_equal(extended_private_key(*master, bytes.fromhex("0488ade4")),
                     "xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu")
        # BIP 85, test case 1: the entropy of the derived key k
        assert_equal(bip85_entropy(bytes.fromhex("cca20ccb0e9a90feb0912870c3323b24874b0ca3d8018c4b96d0b97c0e82ded0")).hex(),
                     "efecfbccffea313214232d29e71563d941229afb4338c21f9517c41aaa0d16f00b83d2a09ef747e7a64e8e2bd5a14869e693da66ce94ac2da570ab7ee48618f7")
        tprv = extended_private_key(*master, bytes.fromhex("04358394"))

        self.log.info("A wallet made from the seed phrase derives its post-quantum keys from it")
        first = self.wallet_from_master("first", tprv)
        info = first.getpqhdinfo()
        assert_equal(info["derived"], True)
        master_key = ECKey()
        master_key.set(master[0], compressed=True)
        assert_equal(info["master_fingerprint"], hash160(master_key.get_pubkey().get_bytes())[:4].hex())
        assert_equal(info["gap_limit"], GAP_LIMIT)
        assert_equal(info["random_keys"], 0)
        # ML-DSA keys have look-ahead from the start, for receiving and for change; SLH-DSA keys do not.
        for internal in [False, True]:
            chain = self.chain_info(first, MLDSA, internal)
            assert_equal([chain["next_index"], chain["derived_keys"], chain["lookahead"]], [0, GAP_LIMIT, True])
            assert_equal(chain["next_path"], pq_path(MLDSA, internal, 0))
        assert_equal(self.chain_info(first, SLH), None)

        mldsa_keys = [first.getpqaddress() for _ in range(3)]
        slh_keys = [first.getpqaddress(SLH) for _ in range(2)]
        for index, key in enumerate(mldsa_keys):
            check_key(key, master, MLDSA, index)
        for index, key in enumerate(slh_keys):
            check_key(key, master, SLH, index)
        assert_equal(len({k["address"] for k in mldsa_keys + slh_keys}), 5)
        chain = self.chain_info(first, MLDSA)
        assert_equal([chain["next_index"], chain["derived_keys"]], [3, 3 + GAP_LIMIT])
        chain = self.chain_info(first, SLH)
        assert_equal([chain["next_index"], chain["derived_keys"], chain["lookahead"]], [2, 2 + GAP_LIMIT, True])

        self.log.info("The derived keys receive and spend")
        default.sendtoaddress(mldsa_keys[0]["address"], 5)
        default.sendtoaddress(mldsa_keys[2]["address"], 3)
        default.sendtoaddress(slh_keys[1]["address"], 2)
        self.generate(node, 1)
        assert_equal(first.getbalance(), 10)
        # Keep the SLH-DSA coin out of this spend: the restore checks below count on it staying where it is.
        slh_coin = [{"txid": u["txid"], "vout": u["vout"]} for u in first.listunspent() if u["address"] == slh_keys[1]["address"]]
        assert_equal(len(slh_coin), 1)
        first.lockunspent(False, slh_coin)
        first.sendtoaddress(default.getnewaddress(), 1)
        first.lockunspent(True, slh_coin)
        self.generate(node, 1)
        balance = first.getbalance()
        assert Decimal("8.9") < balance < 9

        self.log.info("The state survives a reload, and the next key follows on")
        node.unloadwallet("first")
        node.loadwallet("first")
        chain = self.chain_info(first, MLDSA)
        assert_equal([chain["next_index"], chain["derived_keys"]], [3, 3 + GAP_LIMIT])
        check_key(first.getpqaddress(), master, MLDSA, 3)
        assert_equal(first.getbalance(), balance)
        node.unloadwallet("first")

        self.log.info("A second wallet from the same phrase finds the ML-DSA coins on its own")
        restored = self.wallet_from_master("restored", tprv, timestamp=0)
        utxos = restored.listunspent()
        ml_addresses = {k["address"] for k in mldsa_keys}
        assert len(utxos) >= 1 and all(u["address"] in ml_addresses or u["address"].startswith("bcrt1q") for u in utxos), utxos
        # The chain moved past the last key seen in a block (index 2), with the gap behind it.
        chain = self.chain_info(restored, MLDSA)
        assert_equal([chain["next_index"], chain["derived_keys"]], [3, 3 + GAP_LIMIT])
        assert balance - restored.getbalance() == 2  # all but the SLH-DSA coin

        self.log.info("SLH-DSA keys need their look-ahead turned on once, then a rescan")
        assert_equal(self.chain_info(restored, SLH), None)
        assert_equal(restored.pqkeypoolrefill(), {"algorithm": SLH, "derived_keys": GAP_LIMIT})
        restored.rescanblockchain()
        assert_equal(restored.getbalance(), balance)
        chain = self.chain_info(restored, SLH)
        assert_equal([chain["next_index"], chain["derived_keys"]], [2, 2 + GAP_LIMIT])
        assert_raises_rpc_error(-8, "Unknown algorithm", restored.pqkeypoolrefill, "falcon-512")

        self.log.info("The restored wallet continues where the first one was, and spends everything")
        check_key(restored.getpqaddress(), master, MLDSA, 3)
        check_key(restored.getpqaddress(SLH), master, SLH, 2)
        restored.sendall(recipients=[default.getnewaddress()])
        self.generate(node, 1)
        assert_equal(restored.getbalance(), 0)

        self.log.info("A coin beyond the gap limit is found once the keys before it are")
        later = [restored.getpqaddress() for _ in range(GAP_LIMIT + 5)]  # indexes 4 to 28
        far = later[-1]
        check_key(far, master, MLDSA, 28)
        default.sendtoaddress(far["address"], 1)
        self.generate(node, 1)
        node.unloadwallet("restored")
        again = self.wallet_from_master("again", tprv, timestamp=0)
        # Index 28 is past 3 + 20: not found by the first scan, which stops the look-ahead at 22.
        assert_equal(again.getbalance(), 0)
        assert_equal(self.chain_info(again, MLDSA)["next_index"], 3)
        for _ in range(6):
            again.getpqaddress()
        again.rescanblockchain()
        assert_equal(again.getbalance(), 1)
        assert_equal(self.chain_info(again, MLDSA)["next_index"], 29)
        node.unloadwallet("again")

        self.log.info("A different passphrase for the phrase gives different keys")
        other_master = bip32_master(bip39_seed(MNEMONIC, "TREZOR"))
        other = self.wallet_from_master("other", extended_private_key(*other_master, bytes.fromhex("04358394")))
        other_key = other.getpqaddress()
        check_key(other_key, other_master, MLDSA, 0)
        assert other_key["address"] != mldsa_keys[0]["address"]
        node.unloadwallet("other")

        self.log.info("An encrypted wallet derives while it is unlocked")
        locked = self.wallet_from_master("locked", tprv, passphrase="pass")
        # The import scanned the recent blocks and saw the keys up to index 2 in use.
        assert_equal(self.chain_info(locked, MLDSA)["next_index"], 3)
        check_key(locked.getpqaddress(), master, MLDSA, 3)
        locked.walletlock()
        assert_raises_rpc_error(-4, "Please enter the wallet passphrase", locked.getpqaddress)
        assert_raises_rpc_error(-4, "Please enter the wallet passphrase", locked.pqkeypoolrefill)
        # A payment to a look-ahead key (index 10) is seen while locked; the gap behind it
        # is restored at the next unlock.
        assert_equal(locked.getbalance(), 0)
        default.sendtoaddress(later[6]["address"], 1)
        self.generate(node, 1)
        assert_equal(locked.getbalance(), 1)
        chain = self.chain_info(locked, MLDSA)
        assert_equal([chain["next_index"], chain["derived_keys"]], [11, 4 + GAP_LIMIT])
        locked.walletpassphrase("pass", 600)
        assert_equal(self.chain_info(locked, MLDSA)["derived_keys"], 11 + GAP_LIMIT)
        locked.sendall(recipients=[default.getnewaddress()])
        self.generate(node, 1)
        assert_equal(locked.getbalance(), 0)
        node.unloadwallet("locked")

        self.log.info("The wallets this software creates derive too; a wallet without an HD key falls back to random keys")
        info = default.getpqaddress()
        assert_equal(info["hdkeypath"], pq_path(MLDSA, False, 0))
        assert_equal(default.getpqhdinfo()["derived"], True)
        node.createwallet(wallet_name="nohd", blank=True)
        nohd = node.get_wallet_rpc("nohd")
        info = nohd.getpqaddress()
        assert "hdkeypath" not in info
        assert "random" in info["warning"]
        hd = nohd.getpqhdinfo()
        assert_equal([hd["derived"], hd["random_keys"], hd["chains"]], [False, 1, []])
        default.sendtoaddress(info["address"], 1)
        self.generate(node, 1)
        assert_equal(nohd.getbalance(), 1)


if __name__ == '__main__':
    PQChainHDTest(__file__).main()
