# Convert hex strings to byte objects
k1 = bytes.fromhex("3c3f0193af37d2ebbc50cc6b91d27cf61197")
k21 = bytes.fromhex("ff76edcad455b6881b92f726987cbf30c68c")  # KEY2 ^ KEY1
k23 = bytes.fromhex("611568312c102d4d921f26199d39fe973118")  # KEY2 ^ KEY3
k1234 = bytes.fromhex(
    "91ec5a6fa8a12f908f161850c591459c3887"
)  # KEY4 ^ KEY1 ^ KEY3 ^ KEY2
f45 = bytes.fromhex("0269dd12fe3435ea63f63aef17f8362cdba8")  # FLAG ^ KEY4 ^ KEY5

# Lambda function for XORing two byte strings
bxor = lambda a, b: bytes(x ^ y for x, y in zip(a, b))

# Isolate the keys by reversing the XOR operations
k2 = bxor(k21, k1)  # KEY2 = (KEY2 ^ KEY1) ^ KEY1
k3 = bxor(k23, k2)  # KEY3 = (KEY2 ^ KEY3) ^ KEY2
k4 = bxor(k1234, bxor(k1, bxor(k2, k3)))  # KEY4 = (KEY4 ^ K1^K2^K3) ^ K1^K2^K3

# Isolate the FLAG XORed with KEY5
f5 = bxor(f45, k4)  # (FLAG ^ KEY4 ^ KEY5) ^ KEY4

# Perform a known-plaintext attack to find the 4-byte KEY5
known_plaintext = b"cry{"
k5 = bxor(f5[:4], known_plaintext)

# Reconstruct the full KEY5 keystream by repeating the 4-byte key
k5 = (k5 * (len(f5) // len(k5) + 1))[: len(f5)]

# Decrypt the final flag
flag = bxor(f5, k5)

print(flag.decode())
