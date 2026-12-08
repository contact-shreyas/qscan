# Test fixture: deliberately weak / quantum-vulnerable crypto. Not executed by tests.
import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.ciphers import algorithms, modes

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
small = rsa.generate_private_key(public_exponent=65537, key_size=1024)
ec_key = ec.generate_private_key(ec.SECP256R1())
digest = hashlib.md5(b"password").hexdigest()
legacy = hashlib.sha1(b"x")
cipher = algorithms.TripleDES(b"k" * 24)
mode = modes.ECB()
h = hashes.SHA256()
