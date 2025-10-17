# Cryptography Challenges

This repository contains solutions to various cryptography challenges as part of a practical homework assignment. Each challenge explores different aspects of cryptography, from fundamental XOR operations to hash cracking techniques.

## Challenges

### 1. XOR Challenge (`xorxor.py`)

#### Analysis
The xorxor challenge exploits fundamental properties of the XOR (exclusive OR) logical operation:
- XOR is its own inverse
- XOR is commutative and associative
- These properties allow for the reversal of encryption steps by XORing ciphertexts with known keys

A key vulnerability exists in KEY5:
- It's a secret 4-byte key that's repeated to encrypt the entire flag
- Since the flag format `cry{...}` is known, this enables a known-plaintext attack
- The first four bytes of the encrypted flag can be XORed with `b'cry{'` to recover KEY5

#### Methodology
1. Convert all hexadecimal strings (k1, k21, k23, etc.) to byte arrays
2. Recover intermediate keys systematically:
   - Find KEY2 by XORing k21 with k1
   - Find KEY3 by XORing k23 with KEY2
   - Continue until KEY4 is isolated
3. Calculate FLAG ^ KEY5 by XORing f45 with KEY4
4. Execute known-plaintext attack:
   - XOR first four bytes with ASCII `cry{` to reveal 4-byte KEY5
5. Construct full-length keystream by repeating KEY5
6. Recover plaintext flag by XORing FLAG ^ KEY5 with the keystream

**Result:** `cry{xorxor_is_fun}`

### 2. Diffie-Hellman & RSA Challenge (`dh-rsa.py`)

#### Analysis
This challenge implements a two-layered cryptographic scheme with two key vulnerabilities:

1. **RSA Low Exponent Attack**
   - Public exponent e is set to 3
   - Allows message recovery by calculating integer cube root
   - Works when $m^3 < n$

2. **Flawed Diffie-Hellman Implementation**
   - Uses bitwise XOR (^) instead of proper modular exponentiation
   - Creates an easily reversible encryption layer
   - Decrypted RSA value is FLAG ^ shared_int

#### Methodology
1. **Break RSA Encryption**
   - Calculate integer cube root of ciphertext c using gmpy2
   - Recovers intermediate value flag2 (= FLAG ^ shared_int)

2. **Reverse Flawed Key Exchange**
   - Find private value b: b = B ^ g
   - Calculate shared_int: shared_int = A ^ b
   - Recover FLAG: FLAG = flag2 ^ shared_int
   - Convert resulting integer to byte string

**Result:** `cry{aarrghh}`

### 3. Hash Cracking Challenge (`hash.sh`)

#### Analysis
This challenge required cracking two different hash digests:

1. **First Hash (28cc...)**
   - 64-character hash
   - Initially misidentified as SHA-256
   - Actually Keccak-256
   - Plaintext found in rockyou.txt wordlist

2. **Second Hash (6c56...)**
   - 32-character hash
   - Correctly identified as MD5
   - Also found in rockyou.txt wordlist

Key Learning: Correct hash identification is crucial for successful cracking.

#### Methodology
1. **MD5 Hash Solution**
   - Standard dictionary attack using John the Ripper
   - Used rockyou.txt wordlist
   - Quick solution once algorithm identified

2. **Keccak-256 Hash Solution**
   - Initial attempts with SHA-256 failed
   - Breakthrough came with correct algorithm identification
   - Used John the Ripper with `--format=raw-keccak-256`
   - Simple dictionary attack succeeded

**Results:**
- Keccak-256 (28cc...): `Password`
- MD5 (6c56...): `password!`

## Files in Repository

### Main Challenge Files
- `xorxor.py` - XOR challenge solution implementation
- `dh-rsa.py` - Diffie-Hellman/RSA challenge solution
- `hash.sh` - Hash cracking shell script

### Supporting Files
- `hashes.txt` - Contains target hashes for the cracking challenge
- `rockyou.txt` - Dictionary file used for hash cracking attempts
  > Note: Due to its large size (~134MB), `rockyou.txt` is not included in this repository. You can download it from various sources:
  > - Kali Linux: Located at `/usr/share/wordlists/rockyou.txt.gz` (need to unzip)
  > - SecLists GitHub: [Download Link](https://github.com/danielmiessler/SecLists/raw/master/Passwords/Leaked-Databases/rockyou.txt.tar.gz)
  > 
  > After downloading, extract and place it in the project root directory.

## Running the Challenges

### XOR Challenge
```bash
python xorxor.py
```

### Diffie-Hellman/RSA Challenge
```bash
python dh-rsa.py
```

### Hash Cracking
The hashes can be cracked individually using John the Ripper:

1. Crack the MD5 hash:
```bash
john --format=raw-md5 --wordlist=rockyou.txt hashes.txt
```

2. View the cracked MD5 password:
```bash
john --show --format=raw-md5 hashes.txt
```

3. Crack the Keccak-256 hash:
```bash
john --format=raw-keccak-256 --wordlist=rockyou.txt hashes.txt
```

4. View the cracked Keccak-256 password:
```bash
john --show --format=raw-keccak-256 hashes.txt
```

Alternatively, you can run all commands at once using the script:
```bash
./hash.sh
```
Note: Ensure `rockyou.txt` is in the same directory and `hash.sh` has execute permissions (`chmod +x hash.sh`).

## Mathematical Background

### XOR Properties Used
- a ⊕ a = 0
- a ⊕ 0 = a
- a ⊕ b = b ⊕ a (commutative)
- (a ⊕ b) ⊕ c = a ⊕ (b ⊕ c) (associative)

### RSA Attack
When e = 3 and $m^3 < n$:
- Ciphertext c = $m^3 \bmod n$
- If $m^3 < n$, then $c = m^3$
- Therefore, $m = \sqrt[3]{c}$ (integer cube root)
