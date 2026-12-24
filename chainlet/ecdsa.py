"""ECDSA on secp256k1 (the curve Bitcoin uses), with RFC 6979 deterministic nonces. Pure Python."""
import hashlib
import hmac

# Curve y^2 = x^3 + 7 over the prime field F_p
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def inv(a, m):
    return pow(a, -1, m)


# Points in Jacobian coordinates (X, Y, Z) represent (X/Z^2, Y/Z^3), avoiding a modular inverse per addition.
def _to_jac(p):
    return (p[0], p[1], 1) if p else (0, 1, 0)


def _from_jac(p):
    X, Y, Z = p
    if Z == 0:
        return None
    zi = inv(Z, P)
    return (X * zi * zi % P, Y * zi * zi * zi % P)


def _jdouble(p):
    X, Y, Z = p
    if Y == 0 or Z == 0:
        return (0, 1, 0)
    S = 4 * X * Y * Y % P
    M = 3 * X * X % P  # a = 0 for secp256k1
    X2 = (M * M - 2 * S) % P
    return (X2, (M * (S - X2) - 8 * Y ** 4) % P, 2 * Y * Z % P)


def _jadd(p, q):
    if p[2] == 0:
        return q
    if q[2] == 0:
        return p
    U1, U2 = p[0] * q[2] ** 2 % P, q[0] * p[2] ** 2 % P
    S1, S2 = p[1] * q[2] ** 3 % P, q[1] * p[2] ** 3 % P
    if U1 == U2:
        return _jdouble(p) if S1 == S2 else (0, 1, 0)
    H, R = U2 - U1, S2 - S1
    H2, H3 = H * H % P, H * H * H % P
    X3 = (R * R - H3 - 2 * U1 * H2) % P
    return (X3, (R * (U1 * H2 - X3) - S1 * H3) % P, H * p[2] * q[2] % P)


def multiply(k, point=G):
    """Scalar multiplication by double-and-add."""
    k %= N
    result, addend = (0, 1, 0), _to_jac(point)
    while k:
        if k & 1:
            result = _jadd(result, addend)
        addend = _jdouble(addend)
        k >>= 1
    return _from_jac(result)


def add(p, q):
    return _from_jac(_jadd(_to_jac(p), _to_jac(q)))


def on_curve(p):
    return p is not None and (p[1] * p[1] - p[0] ** 3 - 7) % P == 0


def public_key(priv):
    if not 1 <= priv < N:
        raise ValueError("private key out of range")
    return multiply(priv)


def encode_point(p, compressed=True):
    if compressed:
        return bytes([2 + (p[1] & 1)]) + p[0].to_bytes(32, "big")
    return b"\x04" + p[0].to_bytes(32, "big") + p[1].to_bytes(32, "big")


def decode_point(b):
    if b[0] == 4:
        p = (int.from_bytes(b[1:33], "big"), int.from_bytes(b[33:65], "big"))
    else:
        x = int.from_bytes(b[1:33], "big")
        y = pow((x ** 3 + 7) % P, (P + 1) // 4, P)  # square root, valid because p = 3 mod 4
        if y & 1 != b[0] - 2:
            y = P - y
        p = (x, y)
    if not on_curve(p):
        raise ValueError("point is not on the curve")
    return p


def _rfc6979_nonce(priv, h):
    """Deterministic k from the private key and message hash (RFC 6979, HMAC-SHA256)."""
    x = priv.to_bytes(32, "big")
    h1 = (int.from_bytes(h, "big") % N).to_bytes(32, "big")
    V, K = b"\x01" * 32, b"\x00" * 32
    K = hmac.new(K, V + b"\x00" + x + h1, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b"\x01" + x + h1, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    while True:
        V = hmac.new(K, V, hashlib.sha256).digest()
        k = int.from_bytes(V, "big")
        if 1 <= k < N:
            return k
        K = hmac.new(K, V + b"\x00", hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()


def sign(priv, message: bytes):
    h = hashlib.sha256(message).digest()
    z = int.from_bytes(h, "big")
    k = _rfc6979_nonce(priv, h)
    r = multiply(k)[0] % N
    s = inv(k, N) * (z + r * priv) % N
    if s > N // 2:
        s = N - s  # low-S form, so each signature has one valid encoding (no malleability)
    return r, s


def verify(pub, message: bytes, sig):
    r, s = sig
    if not (1 <= r < N and 1 <= s < N) or not on_curve(pub):
        return False
    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = inv(s, N)
    point = add(multiply(z * w % N), multiply(r * w % N, pub))
    return point is not None and point[0] % N == r
