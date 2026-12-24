import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from chainlet import COIN, BLOCK_REWARD, Blockchain, Network, Transaction, TxIn, TxOut, ValidationError, Wallet  # noqa: E402
from chainlet import ecdsa  # noqa: E402
from chainlet.crypto import address_from_pubkey, b58decode, b58encode, merkle_proof, merkle_root, sha256d, valid_address, verify_merkle_proof  # noqa: E402


class CryptoTests(unittest.TestCase):
    def test_known_secp256k1_points(self):
        # 1*G is the generator; 2*G is a published test vector.
        self.assertEqual(ecdsa.multiply(1), ecdsa.G)
        self.assertEqual(ecdsa.multiply(2)[0], 0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5)
        self.assertIsNone(ecdsa.multiply(ecdsa.N))  # n*G is the point at infinity
        self.assertEqual(ecdsa.add(ecdsa.multiply(3), ecdsa.multiply(4)), ecdsa.multiply(7))

    def test_point_encoding_round_trip(self):
        p = ecdsa.public_key(123456789)
        self.assertEqual(ecdsa.decode_point(ecdsa.encode_point(p)), p)
        self.assertEqual(ecdsa.decode_point(ecdsa.encode_point(p, compressed=False)), p)

    def test_sign_and_verify(self):
        w = Wallet(seed=5)
        sig = ecdsa.sign(w.priv, b"pay bob 5")
        self.assertTrue(ecdsa.verify(w.pub, b"pay bob 5", sig))
        self.assertFalse(ecdsa.verify(w.pub, b"pay bob 50", sig))
        self.assertFalse(ecdsa.verify(Wallet(seed=6).pub, b"pay bob 5", sig))
        self.assertEqual(sig, ecdsa.sign(w.priv, b"pay bob 5"))  # RFC 6979: deterministic
        self.assertLessEqual(sig[1], ecdsa.N // 2)               # low-S

    def test_base58_and_addresses(self):
        for b in [b"", b"\0\0abc", bytes(range(30))]:
            self.assertEqual(b58decode(b58encode(b)), b)
        w = Wallet(seed=1)
        self.assertTrue(w.address.startswith("1") and valid_address(w.address))
        bad = w.address[:-1] + ("A" if w.address[-1] != "A" else "B")
        self.assertFalse(valid_address(bad))  # checksum catches typos

    def test_merkle_proofs(self):
        leaves = [sha256d(bytes([i])) for i in range(7)]
        root = merkle_root(leaves)
        for i in range(7):
            self.assertTrue(verify_merkle_proof(leaves[i], merkle_proof(leaves, i), root))
        self.assertFalse(verify_merkle_proof(sha256d(b"x"), merkle_proof(leaves, 2), root))


class ChainTests(unittest.TestCase):
    def setUp(self):
        self.alice, self.bob, self.carol = Wallet(seed=1), Wallet(seed=2), Wallet(seed=3)
        self.chain = Blockchain()
        self.chain.mine_block(self.alice.address)

    def test_mining_rewards_and_payments(self):
        c = self.chain
        self.assertEqual(c.balance(self.alice.address), BLOCK_REWARD)
        c.submit(c.pay(self.alice, self.bob.address, 20 * COIN, fee=2 * COIN))
        c.mine_block(self.carol.address)
        self.assertEqual(c.balance(self.alice.address), 28 * COIN)
        self.assertEqual(c.balance(self.bob.address), 20 * COIN)
        self.assertEqual(c.balance(self.carol.address), BLOCK_REWARD + 2 * COIN)  # reward plus fee
        self.assertEqual(c.mempool, {})

    def test_proof_of_work_and_merkle_root_are_enforced(self):
        c = self.chain
        b = c.build_block(self.bob.address); b.mine()
        lazy = copy.deepcopy(b); lazy.nonce += 1
        while int(lazy.hash, 16) <= lazy.target:
            lazy.nonce += 1
        with self.assertRaises(ValidationError):
            c.add_block(lazy)
        tampered = copy.deepcopy(b); tampered.txs[0].outputs[0].amount = 1000 * COIN
        with self.assertRaisesRegex(ValidationError, "merkle|proof of work"):
            c.add_block(tampered)
        greedy = c.build_block(self.bob.address); greedy.txs[0].outputs[0].amount += 1; greedy.mine()
        with self.assertRaisesRegex(ValidationError, "coinbase claims"):
            c.add_block(greedy)
        self.assertEqual(c.add_block(b), "tip")

    def test_signatures_ownership_and_double_spends(self):
        c = self.chain
        tx = c.pay(self.alice, self.bob.address, 10 * COIN)
        forged = copy.deepcopy(tx); forged.outputs[0].amount = 40 * COIN
        with self.assertRaisesRegex(ValidationError, "invalid signature"):
            c.submit(forged)
        thief = copy.deepcopy(tx); thief.sign(self.carol)  # Carol signs a spend of Alice's coin
        with self.assertRaisesRegex(ValidationError, "does not own"):
            c.submit(thief)
        c.submit(tx)
        again = Transaction([TxIn(i.txid, i.index) for i in tx.inputs], [TxOut(5 * COIN, self.carol.address)]).sign(self.alice)
        with self.assertRaisesRegex(ValidationError, "double spend"):
            c.submit(again)
        overspend = Transaction([TxIn(i.txid, i.index) for i in tx.inputs], [TxOut(BLOCK_REWARD + 1, self.carol.address)]).sign(self.alice)
        with self.assertRaises(ValidationError):
            c.check_tx(overspend, c.utxos())
        c.mine_block(self.alice.address)
        with self.assertRaisesRegex(ValidationError, "missing or already spent"):
            c.submit(again)

    def test_fork_choice_follows_most_work_and_reorgs(self):
        c = self.chain
        base = c.tip
        c.submit(c.pay(self.alice, self.bob.address, 10 * COIN))
        a1 = c.mine_block(self.alice.address)
        self.assertEqual(c.balance(self.bob.address), 10 * COIN)
        # A competing branch from the same parent, without the payment, becomes longer.
        c.mempool.clear()
        b1 = c.build_block(self.carol.address, prev=base); b1.txs = b1.txs[:1]; b1.mine()
        self.assertEqual(c.add_block(b1), "side")
        b2 = c.build_block(self.carol.address, prev=b1.hash); b2.txs = b2.txs[:1]; b2.mine()
        self.assertEqual(c.add_block(b2), "tip")
        self.assertEqual(c.tip, b2.hash)
        self.assertEqual(c.balance(self.bob.address), 0)  # the payment is no longer in the main chain
        self.assertNotIn(a1.hash, {b.hash for b in c.chain()})

    def test_orphans_connect_when_their_parent_arrives(self):
        other = Blockchain()
        other.add_block(self.chain.blocks[self.chain.tip])
        b2 = self.chain.mine_block(self.bob.address)
        b3 = self.chain.mine_block(self.bob.address)
        self.assertEqual(other.add_block(b3), "orphan")
        self.assertEqual(other.add_block(b2), "tip")
        self.assertEqual(other.tip, b3.hash)

    def test_difficulty_adjusts_to_block_times(self):
        c = Blockchain()
        t = c.blocks[c.tip].timestamp
        for k in range(9):
            c.mine_block(self.alice.address, timestamp=t + (k + 1) * 2)  # blocks 5x too fast
        self.assertLess(c.next_target(c.tip), c.blocks[c.tip].target)  # harder


class NetworkTests(unittest.TestCase):
    def test_competing_blocks_resolve_to_one_chain(self):
        a, b = Wallet(seed=1), Wallet(seed=2)
        net = Network(4, seed=3)
        net.mine(0, a.address, at=1); net.settle()
        t = net.now
        net.mine(1, a.address, at=t + 5); net.mine(2, b.address, at=t + 5.1)
        net.advance(t + 5.2)
        self.assertFalse(net.agree())
        net.mine(2, b.address, at=net.now + 10); net.settle()
        self.assertTrue(net.agree())
        self.assertEqual(net.nodes[0].height(), 3)


if __name__ == "__main__":
    unittest.main()
