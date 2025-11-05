import hashlib
import random
import time

# --- Point class ---
class Point:
    def __init__(self, x, y):
        self.x = int(x)
        self.y = int(y)

    def __str__(self):
        return f"({self.x}, {self.y})"

    def __eq__(self, other):
        if isinstance(other, Point):
            return self.x == other.x and self.y == other.y
        return False

# --- Elliptic Curve class ---
class EllipticCurve:
    def __init__(self, a, b, p, G, n, h):
        self.a = a
        self.b = b
        self.p = p
        self.G = G  # Generator point
        self.n = n  # Order of G
        self.h = h  # Cofactor

    def point_add(self, P, Q):
        if P is None:
            return Q
        if Q is None:
            return P
        if P == Q:
            return self.point_double(P)
        if P.x == Q.x:
            return None  # Point at infinity
        m = ((Q.y - P.y) * pow(Q.x - P.x, -1, self.p)) % self.p
        x = (m**2 - P.x - Q.x) % self.p
        y = (m * (P.x - x) - P.y) % self.p
        return Point(x, y)

    def point_double(self, P):
        if P is None:
            return None
        m = ((3 * P.x**2 + self.a) * pow(2 * P.y, -1, self.p)) % self.p
        x = (m**2 - 2 * P.x) % self.p
        y = (m * (P.x - x) - P.y) % self.p
        return Point(x, y)

    def scalar_multiply(self, k, P):
        Q = None
        for i in bin(k)[2:]:
            Q = self.point_double(Q)
            if i == '1':
                Q = self.point_add(Q, P)
        return Q

    def is_on_curve(self, P):
        return (P.y**2 - P.x**3 - self.a * P.x - self.b) % self.p == 0

# --- ECDSA class ---
class ECDSA:
    def __init__(self, curve):
        self.curve = curve

    def generate_keypair(self):
        private_key = random.randint(1, self.curve.n - 1)
        public_key = self.curve.scalar_multiply(private_key, self.curve.G)
        return private_key, public_key

    def sign(self, message, private_key):
        z = int.from_bytes(hashlib.sha256(message.encode()).digest(), 'big')
        while True:
            k = random.randint(1, self.curve.n - 1)
            R = self.curve.scalar_multiply(k, self.curve.G)
            r = R.x % self.curve.n
            if r == 0:
                continue
            s = (pow(k, -1, self.curve.n) * (z + r * private_key)) % self.curve.n
            if s == 0:
                continue
            return r, s

    def verify(self, message, signature, public_key):
        r, s = signature
        if not (1 <= r < self.curve.n and 1 <= s < self.curve.n):
            return False
        z = int.from_bytes(hashlib.sha256(message.encode()).digest(), 'big')
        w = pow(s, -1, self.curve.n)
        u1 = (z * w) % self.curve.n
        u2 = (r * w) % self.curve.n
        P = self.curve.point_add(
            self.curve.scalar_multiply(u1, self.curve.G),
            self.curve.scalar_multiply(u2, public_key)
        )
        if P is None:
            return False
        return r == P.x % self.curve.n

# --- Initialize secp256k1 curve ---
def initialize_curve():
    p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    a = 0
    b = 7
    Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
    Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
    n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    h = 1
    G = Point(Gx, Gy)
    return EllipticCurve(a, b, p, G, n, h)

# --- Metric Calculations ---
def bit_diff(sig1, sig2):
    b1 = bin(sig1[0])[2:] + bin(sig1[1])[2:]
    b2 = bin(sig2[0])[2:] + bin(sig2[1])[2:]
    max_len = max(len(b1), len(b2))
    b1 = b1.zfill(max_len)
    b2 = b2.zfill(max_len)
    diff = sum(bit1 != bit2 for bit1, bit2 in zip(b1, b2))
    return diff / max_len * 100

def measure_confusion(ecdsa, message):
    priv1, _ = ecdsa.generate_keypair()
    priv2 = priv1 + 1
    sig1 = ecdsa.sign(message, priv1)
    sig2 = ecdsa.sign(message, priv2)
    return bit_diff(sig1, sig2)

def measure_diffusion(ecdsa, private_key, message):
    sig1 = ecdsa.sign(message, private_key)
    if message[-1] != "A":
        message2 = message[:-1] + chr(ord(message[-1]) + 1)
    else:
        message2 = message[:-1] + "B"
    sig2 = ecdsa.sign(message2, private_key)
    return bit_diff(sig1, sig2)

def measure_collision(ecdsa, private_key, messages):
    signatures = [ecdsa.sign(msg, private_key) for msg in messages]
    sig_set = set(signatures)
    return len(signatures) != len(sig_set)

def measure_time(ecdsa, private_key, message):
    start = time.time()
    signature = ecdsa.sign(message, private_key)
    sign_time = (time.time() - start) * 1000
    start = time.time()
    valid = ecdsa.verify(message, signature, ecdsa.curve.scalar_multiply(private_key, ecdsa.curve.G))
    verify_time = (time.time() - start) * 1000
    return sign_time, verify_time

# --- Main ---
if __name__ == "__main__":
    curve = initialize_curve()
    ecdsa = ECDSA(curve)

    private_key, public_key = ecdsa.generate_keypair()
    print(f"Private key: {private_key}")
    print(f"Public key: {public_key}")

    message = "Hello, ECDSA!"

    # Confusion %
    confusion = measure_confusion(ecdsa, message)
    print(f"Confusion %: {confusion:.2f}%")

    # Diffusion %
    diffusion = measure_diffusion(ecdsa, private_key, message)
    print(f"Diffusion %: {diffusion:.2f}%")

    # Collision resistance
    messages = ["Hello", "Hi", "ECDSA", "Test", "Message"]
    collision = measure_collision(ecdsa, private_key, messages)
    print(f"Collision occurred? {collision}")

    # Signing / Verification time
    sign_time, verify_time = measure_time(ecdsa, private_key, message)
    print(f"Signing time: {sign_time:.3f} ms")
    print(f"Verification time: {verify_time:.3f} ms")
