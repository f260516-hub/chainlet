"""A guided demo: wallets, mining, payments, an attempted double spend, and a network fork that resolves.

    python -m chainlet
"""
from . import COIN, Blockchain, Network, TxIn, ValidationError, Wallet


def show(chain, wallets):
    return ", ".join(f"{name} {chain.balance(w.address) / COIN:g}" for name, w in wallets.items())


def main():
    alice, bob, carol = Wallet(seed=1), Wallet(seed=2), Wallet(seed=3)
    wallets = {"Alice": alice, "Bob": bob, "Carol": carol}
    print("Wallets (addresses are Base58Check hashes of secp256k1 public keys):")
    for n, w in wallets.items():
        print(f"  {n:<6} {w.address}")
    chain = Blockchain()
    print("\nAlice mines 3 blocks (each pays a 50-coin reward)…")
    for _ in range(3):
        b = chain.mine_block(alice.address)
        print(f"  block {b.height}  {b.hash[:20]}…  nonce {b.nonce}")
    print("Balances:", show(chain, wallets))

    tx = chain.pay(alice, bob.address, 30 * COIN, fee=1 * COIN)
    chain.submit(tx)
    print(f"\nAlice signs a payment of 30 to Bob (fee 1): {tx.txid[:20]}…")
    try:
        evil = chain.pay(alice, carol.address, 30 * COIN)
        evil.inputs = [TxIn(i.txid, i.index) for i in tx.inputs[:1]]  # try to spend the same coin again
        evil.sign(alice)
        chain.submit(evil)
    except ValidationError as e:
        print(f"Alice then tries to spend the same coin on Carol: rejected ({e})")
    b = chain.mine_block(carol.address)
    print(f"Carol mines block {b.height} including the payment and earns the fee.")
    print("Balances:", show(chain, wallets))

    stolen = chain.pay(bob, carol.address, 10 * COIN)
    stolen.outputs[0].address = carol.address
    stolen.outputs[0].amount = 29 * COIN  # tamper after signing
    try:
        chain.submit(stolen)
    except ValidationError as e:
        print(f"\nSomeone edits a signed transaction from Bob to send more to Carol: rejected ({e})")

    print("\nNow four nodes on a simulated network. Two miners find blocks at almost the same moment…")
    net = Network(4, seed=7)
    net.mine(0, alice.address, at=1)
    net.settle()
    t = net.now
    net.mine(1, bob.address, at=t + 10)
    net.mine(2, carol.address, at=t + 10.2)
    net.advance(t + 11)
    tips = {n.tip[:10] for n in net.nodes}
    print(f"  the nodes disagree for a moment: {len(tips)} different tips")
    net.mine(1, bob.address, at=net.now + 10)
    net.settle()
    print(f"  one branch gets another block; every node switches to the chain with the most work: agree = {net.agree()}")
    for t, i, msg in net.log:
        print(f"    t={t:5.1f}s node {i}: {msg}")


if __name__ == "__main__":
    main()
