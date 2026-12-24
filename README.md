# chainlet

A small but complete proof-of-work blockchain in pure Python, written from first principles: no crypto libraries, no dependencies. It implements the parts that make Bitcoin-style money work and shows each of them failing safely when someone cheats.

```
python -m chainlet          # guided demo: mining, payments, a double spend, a forged signature, a network fork
python -m unittest discover -s tests -v
```

## What is inside

| Part | File | Details |
|---|---|---|
| Elliptic-curve signatures | `chainlet/ecdsa.py` | secp256k1 in Jacobian coordinates, RFC 6979 deterministic nonces, low-S normalisation, compressed point encoding |
| Hashes and addresses | `chainlet/crypto.py` | double SHA-256, 20-byte public-key hashes (SHA-256 truncated, since RIPEMD-160 is missing from many OpenSSL builds), Base58Check addresses with checksums, Merkle roots and inclusion proofs |
| Transactions | `chainlet/chain.py` | UTXO model: inputs spend earlier outputs, every input is signed over the whole transaction body, fees are inputs minus outputs |
| Blocks and consensus | `chainlet/chain.py` | proof of work against a 256-bit target, difficulty retargeting every 10 blocks, coinbase reward plus fees, most-cumulative-work fork choice, reorganisations, orphan blocks |
| Mempool | `chainlet/chain.py` | rejects conflicting spends before they reach a block, drops transactions that a new block confirms |
| Network simulation | `chainlet/network.py` | event-driven gossip between nodes with latency, shows forks forming and resolving |

## What gets rejected, and why

Every rule below has a test in `tests/test_chainlet.py`.

- **Forged payment**: changing an amount after signing breaks the ECDSA signature.
- **Stolen coins**: signing someone else's output with your own key fails the ownership check (the public key must hash to the output's address).
- **Double spend**: a second transaction spending the same output is refused by the mempool, and by block validation once the first is confirmed.
- **Overspend**: outputs may not add up to more than inputs.
- **Greedy miner**: a coinbase that claims more than reward plus fees invalidates the whole block.
- **Lazy miner**: a block whose hash is above the target is refused.
- **Tampered block**: editing a transaction inside a mined block changes the Merkle root.

## Forks and the longest chain

When two miners find a block at almost the same time, the network briefly splits. The demo shows it: the nodes report three different tips, then a fourth block lands on one branch and every node reorganises onto the chain with the most work, putting the abandoned block's transactions back into play.

```
t=111.0s node 1: mined block 2 000fa2d343
t=111.2s node 2: mined block 2 000f199463
t=122.0s node 1: mined block 3 000f967944
t=123.6s node 2: reorganised: abandoned block 2 000f199463 for the longer chain ending 000f967944
```

## Using it as a library

```python
from chainlet import Blockchain, Wallet, COIN

alice, bob = Wallet(seed=1), Wallet(seed=2)
chain = Blockchain()
chain.mine_block(alice.address)                     # 50-coin reward
chain.submit(chain.pay(alice, bob.address, 20 * COIN, fee=COIN))
chain.mine_block(bob.address)
print(chain.balance(bob.address) / COIN)            # 20 + 50 reward + 1 fee = 71.0
```

## Honest limits

This is a teaching-grade implementation. The difficulty is low so blocks mine in milliseconds, there is no scripting language (outputs pay to an address only), no peer discovery or real sockets, and the pure-Python curve arithmetic is far slower than libsecp256k1. Wallet seeds are for reproducible demos; never use these keys for real money.

## Built with AI

This project was built openly with AI.

- **Aoun** chose the project, set the goals (real cryptography written from scratch, every attack shown failing, tests for each rule) and directs the work.
- **Claude** (Anthropic's AI assistant) wrote the code, the tests and this README.
- Tests run on every push with GitHub Actions.

## License

MIT
