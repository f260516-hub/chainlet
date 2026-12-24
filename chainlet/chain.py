"""Transactions, blocks, proof of work, validation and fork choice for a small UTXO blockchain."""
import json
import random
import time
from dataclasses import dataclass, field

from . import ecdsa
from .crypto import address_from_pubkey, merkle_root, sha256d

COIN = 100_000_000          # amounts are integers in the smallest unit, like satoshis
BLOCK_REWARD = 50 * COIN
RETARGET_EVERY = 10         # blocks
TARGET_SPACING = 10         # seconds per block the difficulty aims for
MAX_TARGET = (1 << 244) - 1  # easiest allowed target: about 12 leading zero bits


class Wallet:
    def __init__(self, priv=None, seed=None):
        rng = random.Random(seed) if seed is not None else random.SystemRandom()
        self.priv = priv or rng.randrange(1, ecdsa.N)
        self.pub = ecdsa.public_key(self.priv)
        self.pub_bytes = ecdsa.encode_point(self.pub)
        self.address = address_from_pubkey(self.pub_bytes)


@dataclass
class TxIn:
    txid: str
    index: int
    signature: tuple = None
    pubkey: str = ""          # hex compressed public key


@dataclass
class TxOut:
    amount: int
    address: str


@dataclass
class Transaction:
    inputs: list
    outputs: list
    nonce: int = 0            # makes otherwise identical transactions (e.g. coinbases) distinct

    def body(self) -> bytes:
        """What gets hashed and signed: everything except the signatures themselves."""
        return json.dumps({"in": [[i.txid, i.index] for i in self.inputs], "out": [[o.amount, o.address] for o in self.outputs], "n": self.nonce},
                          separators=(",", ":")).encode()

    @property
    def txid(self) -> str:
        return sha256d(self.body()).hex()

    def is_coinbase(self):
        return len(self.inputs) == 1 and self.inputs[0].txid == "0" * 64

    def sign(self, wallet: Wallet):
        for i in self.inputs:
            i.signature = ecdsa.sign(wallet.priv, self.body())
            i.pubkey = wallet.pub_bytes.hex()
        return self


def coinbase(address, height, amount=BLOCK_REWARD):
    return Transaction([TxIn("0" * 64, height)], [TxOut(amount, address)], nonce=height)


@dataclass
class Block:
    prev: str
    height: int
    timestamp: float
    target: int
    txs: list
    nonce: int = 0
    merkle: str = ""

    def header(self) -> bytes:
        return f"{self.prev}|{self.height}|{self.timestamp:.3f}|{self.target:x}|{self.merkle}|{self.nonce}".encode()

    @property
    def hash(self) -> str:
        return sha256d(self.header()).hex()

    def compute_merkle(self):
        self.merkle = merkle_root([bytes.fromhex(t.txid) for t in self.txs]).hex()
        return self.merkle

    def work(self):
        return (1 << 256) // (self.target + 1)

    def mine(self, max_tries=10_000_000):
        self.compute_merkle()
        for n in range(max_tries):
            self.nonce = n
            if int(self.hash, 16) <= self.target:
                return True
        return False


class ValidationError(Exception):
    pass


class Blockchain:
    def __init__(self, genesis_address="1111111111111111111114oLvT2"):
        g = Block("0" * 64, 0, 1_700_000_000.0, MAX_TARGET, [coinbase(genesis_address, 0)])
        g.mine()
        self.blocks = {g.hash: g}
        self.total_work = {g.hash: g.work()}
        self.utxo_cache = {}
        self.genesis = g.hash
        self.tip = g.hash
        self.mempool = {}
        self.orphans = {}

    # chain navigation
    def chain(self, tip=None):
        out, h = [], tip or self.tip
        while h != "0" * 64:
            b = self.blocks[h]; out.append(b); h = b.prev
        return out[::-1]

    def height(self):
        return self.blocks[self.tip].height

    def utxos(self, tip=None):
        """Unspent outputs at a given tip: {(txid, index): TxOut}. Cached per block."""
        tip = tip or self.tip
        if tip in self.utxo_cache:
            return self.utxo_cache[tip]
        b = self.blocks[tip]
        u = dict(self.utxos(b.prev)) if b.prev in self.blocks else {}
        for tx in b.txs:
            if not tx.is_coinbase():
                for i in tx.inputs:
                    u.pop((i.txid, i.index), None)
            for k, o in enumerate(tx.outputs):
                u[(tx.txid, k)] = o
        self.utxo_cache[tip] = u
        return u

    def balance(self, address, tip=None):
        return sum(o.amount for o in self.utxos(tip).values() if o.address == address)

    def next_target(self, prev_hash):
        """Retarget every RETARGET_EVERY blocks so blocks arrive every TARGET_SPACING seconds (clamped to 4x)."""
        prev = self.blocks[prev_hash]
        if (prev.height + 1) % RETARGET_EVERY:
            return prev.target
        h, first = prev_hash, prev
        for _ in range(RETARGET_EVERY - 1):
            first = self.blocks[first.prev]
        actual = max(1, prev.timestamp - first.timestamp)
        expected = TARGET_SPACING * (RETARGET_EVERY - 1)
        ratio = min(4, max(0.25, actual / expected))
        return min(MAX_TARGET, int(prev.target * ratio))

    # validation
    def check_tx(self, tx, utxos, spent_in_block=None):
        """Returns the fee. Raises ValidationError on any problem."""
        if tx.is_coinbase():
            raise ValidationError("coinbase outside the first position")
        if not tx.inputs or not tx.outputs:
            raise ValidationError("transaction needs inputs and outputs")
        total_in, seen = 0, set()
        body = tx.body()
        for i in tx.inputs:
            key = (i.txid, i.index)
            if key in seen or (spent_in_block is not None and key in spent_in_block):
                raise ValidationError("double spend")
            seen.add(key)
            prev = utxos.get(key)
            if prev is None:
                raise ValidationError(f"input {i.txid[:12]}:{i.index} is missing or already spent")
            try:
                pub = ecdsa.decode_point(bytes.fromhex(i.pubkey))
            except (ValueError, IndexError):
                raise ValidationError("bad public key")
            if address_from_pubkey(bytes.fromhex(i.pubkey)) != prev.address:
                raise ValidationError("public key does not own that output")
            if not i.signature or not ecdsa.verify(pub, body, tuple(i.signature)):
                raise ValidationError("invalid signature")
            total_in += prev.amount
        total_out = 0
        for o in tx.outputs:
            if not isinstance(o.amount, int) or o.amount <= 0:
                raise ValidationError("output amounts must be positive integers")
            total_out += o.amount
        if total_out > total_in:
            raise ValidationError("spends more than its inputs")
        if spent_in_block is not None:
            spent_in_block |= seen
        return total_in - total_out

    def validate_block(self, b):
        if b.prev not in self.blocks:
            raise ValidationError("unknown parent")
        parent = self.blocks[b.prev]
        if b.height != parent.height + 1:
            raise ValidationError("wrong height")
        if b.target != self.next_target(b.prev):
            raise ValidationError("wrong difficulty target")
        if int(b.hash, 16) > b.target:
            raise ValidationError("insufficient proof of work")
        if b.timestamp <= parent.timestamp - 3600:
            raise ValidationError("bad timestamp")
        if b.merkle != merkle_root([bytes.fromhex(t.txid) for t in b.txs]).hex():
            raise ValidationError("merkle root does not match the transactions")
        if not b.txs or not b.txs[0].is_coinbase() or b.txs[0].inputs[0].index != b.height:
            raise ValidationError("first transaction must be this height's coinbase")
        utxos, spent, fees = self.utxos(b.prev), set(), 0
        for tx in b.txs[1:]:
            fees += self.check_tx(tx, utxos, spent)
        if sum(o.amount for o in b.txs[0].outputs) > BLOCK_REWARD + fees:
            raise ValidationError("coinbase claims more than reward plus fees")

    def add_block(self, b):
        """Add a block; switch to it if its chain has the most cumulative work. Returns 'tip', 'side' or 'orphan'."""
        if b.hash in self.blocks:
            return "known"
        if b.prev not in self.blocks:
            self.orphans[b.hash] = b
            return "orphan"
        self.validate_block(b)
        self.blocks[b.hash] = b
        self.total_work[b.hash] = self.total_work[b.prev] + b.work()
        result = "side"
        if self.total_work[b.hash] > self.total_work[self.tip]:
            self.tip = b.hash
            result = "tip"
            self._prune_mempool()
        # A parent arriving can unlock orphans waiting for it.
        for oh, ob in list(self.orphans.items()):
            if ob.prev == b.hash:
                del self.orphans[oh]
                try:
                    if self.add_block(ob) == "tip":
                        result = "tip"
                except ValidationError:
                    pass
        return result

    # mempool and mining
    def submit(self, tx):
        utxos = self.utxos()
        claimed = {(i.txid, i.index) for t in self.mempool.values() for i in t.inputs}
        if any((i.txid, i.index) in claimed for i in tx.inputs):
            raise ValidationError("conflicts with a pending transaction (double spend)")
        self.check_tx(tx, utxos)
        self.mempool[tx.txid] = tx
        return tx.txid

    def _prune_mempool(self):
        utxos = self.utxos()
        for txid, tx in list(self.mempool.items()):
            try:
                self.check_tx(tx, utxos)
            except ValidationError:
                del self.mempool[txid]

    def build_block(self, miner_address, timestamp=None, prev=None):
        prev = prev or self.tip
        parent = self.blocks[prev]
        utxos, spent, txs, fees = self.utxos(prev), set(), [], 0
        for tx in list(self.mempool.values()):
            try:
                fees += self.check_tx(tx, utxos, spent)
                txs.append(tx)
            except ValidationError:
                continue
        cb = coinbase(miner_address, parent.height + 1, BLOCK_REWARD + fees)
        return Block(prev, parent.height + 1, timestamp if timestamp is not None else parent.timestamp + TARGET_SPACING,
                     self.next_target(prev), [cb] + txs)

    def mine_block(self, miner_address, timestamp=None, prev=None):
        b = self.build_block(miner_address, timestamp, prev)
        b.mine()
        self.add_block(b)
        return b

    def pay(self, wallet, to_address, amount, fee=0):
        """Build and sign a payment from wallet, choosing coins and returning change."""
        coins = [(k, o) for k, o in self.utxos().items() if o.address == wallet.address]
        pending = {(i.txid, i.index) for t in self.mempool.values() for i in t.inputs}
        coins = [(k, o) for k, o in coins if k not in pending]
        chosen, total = [], 0
        for k, o in sorted(coins, key=lambda c: -c[1].amount):
            chosen.append(k); total += o.amount
            if total >= amount + fee:
                break
        if total < amount + fee:
            raise ValidationError(f"insufficient funds: have {total}, need {amount + fee}")
        outs = [TxOut(amount, to_address)]
        if total - amount - fee:
            outs.append(TxOut(total - amount - fee, wallet.address))
        return Transaction([TxIn(t, i) for t, i in chosen], outs).sign(wallet)
