#!/usr/bin/env python3
"""Reference values for test/host_test.vani, from Python's hashlib/hmac.
The grand hash must equal RFC 7693 Appendix E's published
6a411f08ce25adcdfb02aba641451cec53c598b24f4fc787fbdc88797f4c1dfe."""
import hashlib, hmac

def seq(n, seed):
    a = (0xDEAD4BAD * seed) & 0xFFFFFFFF; b = 1; out = []
    for _ in range(n):
        t = (a + b) & 0xFFFFFFFF; a = b; b = t; out.append(t >> 24)
    return bytes(out)

def hm(k, m): return hmac.new(k, m, hashlib.blake2s).digest()

st = hashlib.blake2s()
for ol in (16, 20, 28, 32):
    for il in (0, 3, 64, 65, 255, 1024):
        m = seq(il, il)
        st.update(hashlib.blake2s(m, digest_size=ol).digest())
        st.update(hashlib.blake2s(m, digest_size=ol, key=seq(ol, ol)).digest())
print("grand    ", st.hexdigest())
key = bytes(range(32))
print("abc      ", hashlib.blake2s(b"abc").hexdigest())
print("kat0     ", hashlib.blake2s(b"", key=key).hexdigest())
print("kat255   ", hashlib.blake2s(bytes(range(255)), key=key).hexdigest())
print("hmac     ", hm(b"key", b"The quick brown fox jumps over the lazy dog").hex())
print("hmac_long", hm(bytes(range(100)), bytes(range(200))).hex())
ck = hashlib.blake2s(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s").digest()
t0 = hm(ck, key); t1 = hm(t0, b"\x01"); t2 = hm(t0, t1 + b"\x02"); t3 = hm(t0, t2 + b"\x03")
print("ck       ", ck.hex())
for n, t in (("t1", t1), ("t2", t2), ("t3", t3)): print(n.ljust(9), t.hex())
