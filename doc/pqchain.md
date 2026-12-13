# Post-quantum chain

This document describes the consensus rules and tools this tree adds on top of
Bitcoin Core for a chain that starts from Bitcoin's balances and moves them to
post-quantum signatures. The post-quantum key-hash output itself (witness
version 3) is specified in [bip-pq-witness-v3.mediawiki](bip-pq-witness-v3.mediawiki).

Every rule is a chain parameter in `Consensus::Params`. None is enabled on
mainnet, testnet or signet. On regtest they are set with `-pqparam=name:value`
and `-pqsnapshot=`, which is how the functional tests
(`test/functional/feature_pqchain_*.py`) exercise them.

## Starting balances

`Consensus::Params::genesis_snapshot` names a block of the parent chain and the
hash of its UTXO set (`hash_serialized_3`, as `dumptxoutset` and
`gettxoutsetinfo` report it, and as Bitcoin Core's own assumeutxo parameters
commit to it).

A node building its chainstate reads a snapshot file made by `dumptxoutset` on
the parent chain, given with `-pqsnapshotfile=<file>`:

* The file is hashed completely before anything is written. A file with a
  different base block, a different hash, a truncated end or trailing data is
  refused.
* The coins are written as outputs of height 0 that are not coinbase outputs.
  Their age on the parent chain is not carried over.
* The file is needed again only for `-reindex` and `-reindex-chainstate`.
* A data directory built from other starting balances is refused.

`nHeightOffset` is the parent block's height. It is added to the height
wherever the parent chain's height has a meaning that must continue: the block
subsidy schedule, and transaction lock times that are heights (so
`OP_CHECKLOCKTIMEVERIFY` outputs unlock when they would have). Block heights,
BIP 34 and relative lock times count from this chain's genesis block.

Known limitation: the coinstats index and `gettxoutsetinfo`'s block-derived
totals start counting at this chain's genesis block and do not include the
starting balances in their per-block accounting.

## Replay protection

`sighash_fork_id` (from 1 to 0x7fffff) makes signatures of this chain and of the
parent chain mutually invalid, in both directions, for every output type:

* ECDSA: the signature's hash type must have `SIGHASH_FORKID` (0x40) set. The
  BIP 143 digest is used for all inputs, legacy ones included, with
  `fork_id << 8` mixed into the serialized hash type.
* Schnorr, ML-DSA and SLH-DSA: the signature hash is wrapped in a tagged hash
  (`ForkSighash`) with the fork id.

Zero is refused. With it, an ECDSA signature over a SegWit input would sign the
digest the parent chain computes for hash type 0x41, which the parent's
consensus rules accept (only its relay policy does not). Outputs that can be
spent without any signature are not separated by this, as on any fork.

Because every signature now commits to the amount and script it spends, PSBTs
may carry `witness_utxo` for legacy inputs. That is required for coins from the
starting balances, whose transactions do not exist on this chain.

## Claiming coins

```
bitcoin-cli claimcoins '["wpkh(<WIF>)", {"desc": "pkh(<xprv>/44h/0h/0h/0/*)", "range": 1000}]' <address> [fee_rate]
```

scans the UTXO set for everything the descriptors control and returns one
signed transaction that moves it to the address. Nothing is broadcast and no
key is stored. At most 500 outputs are spent per call, largest first;
`remaining` says how many are left.

The same can be done step by step with `scantxoutset`, `createpsbt`,
`utxoupdatepsbt` and a signer.

## Post-quantum outputs

| Witness version | Program | Spend |
|---|---|---|
| 3 | SHA256 of a post-quantum public key | signature, public key |
| 4 | SHA256 of a script | script inputs, script |

### Signature algorithms

A key holder picks one of two algorithms per key:

| Algorithm | Standard | Rests on | Public key | Signature | NIST category |
|---|---|---|---|---|---|
| ML-DSA-65 | FIPS 204 | lattice problems | 1952 bytes | 3309 bytes | 3 |
| SLH-DSA-SHA2-128s | FIPS 205 | SHA-256 only | 32 bytes | 7856 bytes | 1 |

ML-DSA is smaller on chain and fast to sign. SLH-DSA makes no assumption
beyond the hash function Bitcoin already depends on, at the price of a
signature 2.4 times the size, a lower security category and slow signing
(on the order of a second per signature; verification is fast).

An output commits to the hash of the public key and to nothing else. The
algorithm is selected by the size of the public key revealed in the spend, so:

* addresses and outputs look the same for both algorithms, and the choice is
  not visible on chain until the coin is spent;
* a public key of any other size is invalid, and the signature must have the
  size of the key's algorithm (plus one byte when it carries a hash type);
* a signature made with one algorithm can never satisfy a key of the other.

There is no hybrid: one key is protected by one algorithm. To depend on both
holding, use a version 4 script that requires a signature from a key of each.

Version 4 scripts run under tapscript's rules (`OP_SUCCESS`, minimal `IF`,
`OP_CHECKSIGADD`, no `OP_CHECKMULTISIG`) with post-quantum signatures instead
of Schnorr: `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` and `OP_CHECKSIGADD` take a
32-byte public key hash from the script and one witness item
`public key || signature` (or an empty item for "no signature"). The size of
that item selects the algorithm: 5261 or 5262 bytes for ML-DSA-65, 7888 or
7889 bytes for SLH-DSA-SHA2-128s. The keys of one script may use different
algorithms. Each passing check costs 1000 units of the input's validation
weight budget. Witness items may be up to 7889 bytes.

RPCs: `getpqaddress [algorithm]` (`ml-dsa-65`, the default, or
`slh-dsa-sha2-128s`), `createpqmultisig`, `signpqraw` (which signs k-of-n
scripts one signer at a time, each key with its own algorithm), and
`pqupdatepsbt` (see [PSBT](#psbt)), `getpqhdinfo` and `pqkeypoolrefill`
(see [Keys from the master key](#keys-from-the-master-key)).

SHRINCS (Jonas Nick's hash-based scheme with a small stateful path and a
stateless fallback) is not accepted, despite small signatures (324 bytes in
the original proposal, 548 bytes in the working group's August 2026 draft)
and seed-phrase backup. Its stateful path must never sign twice with the same
counter value, or an observer can forge. The fallback protects a signer that
knows its state is lost, not one that wrongly believes it is current: a
desktop and a mobile wallet on one seed, a copied or restored wallet file, a
VM snapshot. A hardware signer must store the counter durably before each
signature. Its authors describe it as prototype cryptography that still needs
peer review and advise against production use. XMSS and LMS have the same
counter without a fallback. SLH-DSA keeps no state, at the price of a larger
signature. A further algorithm can be added later as another public key size.

Recent lattice cryptanalysis. In late November 2026 Anthropic published a
quantum algorithm for Module-LWE, the problem ML-DSA rests on. It does not
affect ML-DSA-65 today: its speedup appears as the ring degree grows, and
ML-DSA fixes the degree at 256; independent reviewers put its cost against the
smallest parameter sets far above 2^1000 quantum operations, more than attacks
already known. If that assessment changes, SLH-DSA is available now in the same
outputs and does not depend on lattices; ML-DSA could be retired by a sunset
height as ECDSA is (outputs whose keys were never revealed stay protected by
the hash); and a further algorithm can be added as another public key size.
The last two would be consensus changes and are not implemented.

### Weight discount

A version 3 spend carries about 5.3 kB of signature and public key with
ML-DSA-65 and about 7.9 kB with SLH-DSA-SHA2-128s. Without a discount it
weighs about 5.6 kWU (8.2 kWU) and a block holds about 700 (480) of them.

`pq_witness_discount` (1 to 8; 1 means none, `-pqparam=witnessdiscount:N` on
regtest) divides the weight of that signature material. The limit on a block's
weight stays 4,000,000.

* **What is discounted**, decided from the shape of the witness and the type of
  the output it spends, without running a script:
  * version 3 input: the signature and the public key;
  * version 4 input: witness items the size of a public key plus signature
    of either algorithm (5261, 5262, 7888 or 7889 bytes), at most one per `OP_CHECKSIG`, `OP_CHECKSIGVERIFY`
    or `OP_CHECKSIGADD` in the script.

  The script, other script inputs and an annex (which only a version 3
  witness can carry, as a third item) are not discounted. No other
  kind of input is.
* **How**: the discountable bytes `d` of a transaction weigh `ceil(d / N)`
  instead of `d`.
* **Where it applies**: the block weight limit (checked when a block is
  connected, since it depends on the outputs spent), mempool weight and fee
  rates, the standard transaction size limit, the miner and
  `getblocktemplate`, and the wallet's fee estimate.
* **Sizes that grow with it**: a block may be up to `N` × 4 MB serialized, and
  the largest network message grows to match.

With N = 4 a simple ML-DSA spend weighs about 1.7 kWU and about 2,350 fit in a
block; an SLH-DSA spend weighs about 2.3 kWU and about 1,700 fit. The largest
possible block is 16 MB either way.

Limits: a version 4 script can earn the discount for signature-sized items in
branches that are not executed, so the discount also lowers the price of
arbitrary data shaped that way; the block size bound above still holds.
`decoderawtransaction`, `getrawtransaction` and `getblock` report undiscounted
weight, because they do not look at spent outputs; `getmempoolentry` and
`getblocktemplate` report the weight that counts.

## Retiring ECDSA and Schnorr (BIP 361)

* **Phase A**, from `PQPhaseAHeight`: every new output must be unspendable
  (`OP_RETURN`) or a 32-byte witness program of version 3 or 4. Other witness
  versions and program sizes are refused: they have no spending rules, so
  anyone could spend them. The wallet then
  hands out post-quantum addresses and change whatever type is asked for.
* **Phase B**, from `PQPhaseBHeight`: ECDSA and Schnorr signature checks fail
  (`SCRIPT_VERIFY_LEGACY_SIG_SUNSET`).
* **Rescue** after phase B, for P2PKH, P2SH, P2WPKH and P2WSH outputs: publish
  a version 4 output whose script starts with `<C> OP_DROP`, where C commits to
  a secret, the outpoint and the outputs of the later spend. Once that output
  is `PQRescueDelay` blocks deep, a transaction that spends it together with
  the old output and reveals the secret (the public key or script behind the
  hash) may skip the signature check. `createpqrescue` builds both steps.

Limits of the rescue, by construction: it protects only outputs whose public
key or script has never appeared on either chain, and taproot outputs and bare
public keys cannot be rescued at all, because their keys are public already.
Whether and when phase B should activate is a policy decision for the chain,
not something the code decides.

## Proof of work

* **Merged mining** from `AuxpowStartHeight` with chain id `nAuxpowChainId`
  (1 to 8191), in the format Namecoin established: a block may carry, instead
  of its own proof of work, a parent-chain block whose coinbase commits to the
  block's hash. From the start height every block's version carries the chain
  id, and a parent block carrying the same id is refused, so blocks of this
  chain cannot serve as their own parents. `createauxblock <address>` and
  `submitauxblock <hash> <auxpow>` are the interface pools use.
* **ASERT** (aserti3-2d) from `AsertAnchorHeight` with half-life
  `nAsertHalfLife`: the target is recomputed for every block from the anchor's
  target and the chain's drift from a ten-minute schedule.

Headers of merge-mined blocks are large. A `headers` message is treated as
full at 2,000 headers or 2 MB of such headers. The memory bound of the
headers-presync logic was derived for 80-byte headers and has not been
re-derived; `headerssync-params.py` must be rerun with real header sizes
before a launch.

## Wallet

Post-quantum keys (of either algorithm) are stored per wallet. In an encrypted wallet their secret parts
are encrypted with the wallet's master key (`pqckey` records) and are held in
memory only while the wallet is unlocked. Create the wallet with a passphrase
(`createwallet ... passphrase`): then no post-quantum secret key is ever written
unencrypted. Encrypting an existing wallet (`encryptwallet`) also converts its
keys, but that call is deprecated and needs `-deprecatedrpc=encryptwallet`.

Addresses the wallet creates on its own (change, and every address once only
post-quantum outputs are allowed) use ML-DSA-65; an SLH-DSA key is made only
when asked for with `getpqaddress slh-dsa-sha2-128s`.

Not implemented: descriptors for post-quantum outputs.

### Keys from the master key

Post-quantum keys are derived from the wallet's BIP 32 master key, so a wallet
restored from that key (or from the BIP 39 seed phrase it came from) has the
same post-quantum keys. The derivation uses existing standards only:

1. **BIP 32** hardened derivation to the path
   `m/83696968'/application'/coin_type'/account'/change'/index'`.
   `83696968'` is the BIP 85 root. The application is `204'` for ML-DSA-65 and
   `205'` for SLH-DSA-SHA2-128s (the numbers of their FIPS standards). Coin type
   (`0'` on the main network, `1'` elsewhere), account (`0'`), change (`0'`
   receiving, `1'` change) and index are as in BIP 44. Every level is hardened,
   because these algorithms have no public derivation.
2. **BIP 85** entropy of the private key `k` at that path:
   `HMAC-SHA512(key="bip-entropy-from-k", msg=k)`.
3. The first bytes of the entropy are the seed of the key pair: 32 bytes as
   `xi` of FIPS 204 `ML-DSA.KeyGen_internal`, or 48 bytes as
   `SK.seed || SK.prf || PK.seed` of FIPS 205 `slh_keygen_internal`.

`getpqaddress` returns the path as `hdkeypath`; `getpqhdinfo` shows the master
key's fingerprint and the state of each chain of keys.

Restoring. The wallet keeps 20 keys beyond the last one seen in use derived
(the BIP 44 gap limit), and moves on as keys appear in transactions. For
ML-DSA-65, receiving and change, this is always on, so importing the master
key and rescanning finds those coins. Generating an SLH-DSA key takes about
40 ms, so its look-ahead starts with the first SLH-DSA address asked for; a
restored wallet must be told once, with `pqkeypoolrefill`, and then rescanned
(`rescanblockchain`).

Limits:

* Deriving needs the master private key: an encrypted wallet must be unlocked
  to make a new post-quantum address, including change once only post-quantum
  outputs are allowed. Payments to look-ahead keys are still seen while locked.
* There is no public derivation, hence no watch-only wallet that makes new
  post-quantum addresses.
* This software does not read seed phrases (Bitcoin Core never has). A phrase is
  turned into the master key as BIP 39 specifies, by other software, and the
  key is imported with `importdescriptors`.
* The application numbers 204 and 205 are this implementation's choice and are
  not registered in BIP 85. The coin type is Bitcoin's; a separate chain should
  register its own (SLIP 44).
* A wallet with no HD key, or with several active ones before the first
  post-quantum key is made, falls back to random keys, and `getpqaddress` warns.
  Keys made before this feature existed are random and stay valid; only a
  backup of the wallet file preserves random keys (`getpqhdinfo` counts them).
* liboqs has no key generation from a seed. The implementation feeds the seed
  through the library's randomness hook for the length of one call, under a
  lock that also covers signing. The unit tests check the result against the
  FIPS 204 and FIPS 205 key layouts.

### PSBT

Post-quantum inputs can be signed through PSBTs, alone or next to ECDSA and
Schnorr inputs in one transaction. Public keys and signatures are carried in
two proprietary per-input fields (BIP 174 type `0xFC`, identifier `pqchain`);
software that does not know them passes them on unchanged.

| Subtype | Key data | Value |
|---|---|---|
| `0x00` | SHA-256 of the public key | the public key (its size gives the algorithm) |
| `0x01` | SHA-256 of the public key | the signature, then a hash type byte if it is not the default |

The output being spent goes in the usual `witness_utxo` field and the script
of a witness v4 output in the usual `witness_script` field. As for taproot,
every input must carry the output it spends before anyone can sign, because
the signature hash commits to all of them.

| Role | Command | What it does for post-quantum inputs |
|---|---|---|
| Updater | `utxoupdatepsbt`, `pqupdatepsbt` | adds the spent outputs; adds the script of a v4 output (the wallet does not store these scripts, so `pqupdatepsbt "psbt" '["witnessScript"]'` supplies it) |
| Signer | `walletprocesspsbt` | adds the public key and signature of each key the wallet holds; with `sign=false` only the public keys |
| Combiner | `combinepsbt` | merges the fields of separate signers |
| Finalizer | `finalizepsbt` | builds the witness: `signature, public key` for v3; for v4 one item per key, using the first k signatures in script order |

`decodepsbt` lists the fields as `pq_pubkeys` and `pq_signatures`. Only the
wallet that owns a key adds it: other wallets of the same node, and the node
itself, add nothing. The same holds for `signpqraw` and
`signrawtransactionwithwallet`; with several wallets loaded `signpqraw` must be
called on a wallet (`-rpcwallet=`). A signature in a PSBT that is not valid
for the transaction is dropped by the next signer or finalizer, so it cannot
keep valid signatures of other keys from completing a k-of-n spend. A k-of-n spend between separate signers:

```
psbt=$(bitcoin-cli createpsbt '[{"txid":"…","vout":0}]' '[{"bcrt1r…":3.999}]')
psbt=$(bitcoin-cli utxoupdatepsbt "$psbt")
psbt=$(bitcoin-cli pqupdatepsbt "$psbt" '["<witnessScript>"]' | jq -r .psbt)
# each signer, in turn or in parallel followed by combinepsbt:
bitcoin-cli -rpcwallet=… walletprocesspsbt "$psbt"
bitcoin-cli finalizepsbt "$psbt"
```

The field numbers are this implementation's own and have no BIP. A signature
is 3.3 kB (ML-DSA-65) or 7.9 kB (SLH-DSA-SHA2-128s) before base64, so these
PSBTs are large. Hardware wallets still need firmware that implements the
algorithms, the signature hash and these fields.

## What a launch still needs

Chain parameters for a real network are deliberately absent: a network name
and address prefix, message start bytes and ports, seeds, the snapshot block
and its hash, the fork id, the chain id, and the activation heights. So are
things code cannot supply: an independent review of the consensus changes, a
vetted implementation of ML-DSA and SLH-DSA (the code calls liboqs for both), hardware-wallet support and miners.
