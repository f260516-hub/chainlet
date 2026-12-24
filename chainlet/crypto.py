"""Hashing, Merkle trees and Base58Check addresses."""
import hashlib

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def sha256d(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def b58encode(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + s


def b58decode(s: str) -> bytes:
    n = 0
    for ch in s:
        n = n * 58 + B58.index(ch)
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\0" * (len(s) - len(s.lstrip("1"))) + body


def address_from_pubkey(pub_bytes: bytes, version=0x00) -> str:
    """Hash of the public key with a version byte and a 4-byte checksum, Base58 encoded."""
    payload = bytes([version]) + hashlib.sha256(pub_bytes).digest()[:20]
    return b58encode(payload + sha256d(payload)[:4])


def valid_address(addr: str) -> bool:
    try:
        raw = b58decode(addr)
    except ValueError:
        return False
    return len(raw) == 25 and sha256d(raw[:-4])[:4] == raw[-4:]


def merkle_root(leaves):
    if not leaves:
        return b"\0" * 32
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])  # duplicate the last hash on odd levels, as Bitcoin does
        level = [sha256d(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def merkle_proof(leaves, index):
    """Sibling hashes from leaf to root, so a light client can check inclusion with log2(n) hashes."""
    proof, level, i = [], list(leaves), index
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        sib = i ^ 1
        proof.append((level[sib], "left" if sib < i else "right"))
        level = [sha256d(level[k] + level[k + 1]) for k in range(0, len(level), 2)]
        i //= 2
    return proof


def verify_merkle_proof(leaf, proof, root):
    h = leaf
    for sib, side in proof:
        h = sha256d(sib + h) if side == "left" else sha256d(h + sib)
    return h == root
