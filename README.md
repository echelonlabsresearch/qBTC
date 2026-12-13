qBTC: a post-quantum fork of Bitcoin
====================================

qBTC is a fork of Bitcoin Core that defines a separate proof-of-work chain on
which Bitcoin balances can be claimed and moved to post-quantum signatures.

**Status: experimental.** The code has been exercised on regtest only. No
network is defined, the consensus changes have had no independent review, and
the post-quantum signature library has not been audited for this use. Do not
use it with real funds.

Read the whitepaper: [doc/pq-whitepaper.pdf](doc/pq-whitepaper.pdf)
(source: [doc/pq-whitepaper.tex](doc/pq-whitepaper.tex)).

What it does
------------

* **Starting balances.** The chain starts from a commitment to Bitcoin's
  unspent output set at a chosen block. Outputs keep their scripts, so the keys
  that control them on Bitcoin control them here.
* **Replay protection.** A fork identifier in every signature hash makes
  signatures of the two chains mutually invalid.
* **Post-quantum outputs.** Two new output types: witness version 3 (key hash)
  and witness version 4 (script hash, with multisignature and timelocks). Each
  key uses ML-DSA-65 (FIPS 204) or SLH-DSA-SHA2-128s (FIPS 205), chosen by the
  key holder. One script can require both.
* **Retiring elliptic-curve signatures.** The two enforcement phases proposed
  in BIP 361, as heights in the chain parameters: from phase A new outputs must
  be post-quantum, from phase B ECDSA and Schnorr signatures stop being
  accepted. A commit-reveal rescue remains for outputs whose key or script was
  never published.
* **Proof of work.** Merged mining with Bitcoin (AuxPoW) and a per-block
  difficulty adjustment (ASERT).
* **Wallet.** Post-quantum keys derived from the wallet's BIP 32 master key
  through BIP 85, so a seed phrase restores them. PSBT support for
  post-quantum inputs.

Documentation
-------------

* [doc/pq-whitepaper.pdf](doc/pq-whitepaper.pdf): design, threat model,
  security considerations, limitations.
* [doc/pqchain.md](doc/pqchain.md): the rules and the commands in detail.
* [doc/bip-pq-witness-v3.mediawiki](doc/bip-pq-witness-v3.mediawiki): draft
  specification of the post-quantum output types.

Building
--------

Build as Bitcoin Core (see `doc/build-*.md`), with
[liboqs](https://openquantumsafe.org) installed and visible to `pkg-config`.
The code was developed against liboqs 0.15.0.

    cmake -B build
    cmake --build build -j

Testing
-------

    ctest --test-dir build
    build/test/functional/test_runner.py

The tests specific to this chain are `test/functional/feature_pq*.py` and
`src/test/pqsig_tests.cpp`. The results reported in the whitepaper are the
authors' own and have not been reproduced independently.

What a launch still needs
-------------------------

Name, address prefix, message start, ports, seeds, the snapshot block, the fork
identifier, the witness discount and all activation heights are unset. See
"Limitations and Open Work" in the whitepaper.

Relation to Bitcoin Core
------------------------

This repository is Bitcoin Core with the changes above on top. It is not
affiliated with or endorsed by the Bitcoin Core project. Everything not
described here is Bitcoin Core's work; see https://bitcoincore.org.

License
-------

Released under the terms of the MIT license, as Bitcoin Core is. See
[COPYING](COPYING).
