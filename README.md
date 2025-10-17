# Cryptography Challenges

This repository contains solutions to three cryptography challenges, each focusing on different aspects of cryptographic techniques and vulnerabilities. The challenges explore XOR operations, RSA encryption, Diffie-Hellman key exchange, and hash cracking.

## Table of Contents
- [Prerequisites](#prerequisites)
- [Challenges](#challenges)
  - [1. XOR Challenge](#1-xor-challenge)
  - [2. Diffie-Hellman & RSA Challenge](#2-diffie-hellman--rsa-challenge)
  - [3. Hash Cracking Challenge](#3-hash-cracking-challenge)
- [Solutions](#solutions)
  - [XOR Challenge Solution](#1-xor-challenge-xorxorpy)
  - [Diffie-Hellman & RSA Solution](#2-diffie-hellman--rsa-challenge-dh-rsapy)
  - [Hash Cracking Solution](#3-hash-cracking-challenge-hashsh)
- [Running the Challenges](#running-the-challenges)
- [Mathematical Background](#mathematical-background)

## Prerequisites

### System Requirements
- Python 3.x
- John the Ripper (for hash cracking)

### Python Dependencies
Install required Python packages:
```bash
pip install -r requirements.txt
```

### Additional Files
- `rockyou.txt` wordlist (needed for hash cracking challenge)
  > Due to its large size (~134MB), this file is not included in the repository.
  > See [Hash Cracking Challenge](#3-hash-cracking-challenge) section for download instructions.

## Challenges

Challenge #1 and #2 solutions output flags in the format: `cry{}`

### 1. XOR Challenge
A multi-layer XOR encryption scheme where the flag is encrypted with multiple keys and finally XORed with a secret 4-byte repeating key (KEY5).

Given equations:
```
k1    = KEY1 
k21   = KEY2 ^ KEY1 
k23   = KEY2 ^ KEY3 
k1234 = KEY4 ^ KEY1 ^ KEY3 ^ KEY2 
f45   = FLAG ^ KEY4 ^ KEY5
```

Known values:
```
k1    = 3c3f0193af37d2ebbc50cc6b91d27cf61197
k21   = ff76edcad455b6881b92f726987cbf30c68c
k23   = 611568312c102d4d921f26199d39fe973118
k1234 = 91ec5a6fa8a12f908f161850c591459c3887
f45   = 0269dd12fe3435ea63f63aef17f8362cdba8
```

### 2. Diffie-Hellman & RSA Challenge
A cryptographic scheme that combines RSA encryption with a Diffie-Hellman key exchange. Your task is to analyze the implementation and find potential weaknesses that could lead to recovering the flag.

Implementation:
```python
from Crypto.Util.number import getPrime, bytes_to_long, long_to_bytes
import gmpy2

p = getPrime(1024)
q = getPrime(1024)
p_dh = getPrime(2048)
g = getPrime(512)
a = getPrime(512)
b = getPrime(512)

def generate_public_int(g, a, p):
    return g ^ a % p

def generate_shared_secret(A, b, p):
    return A ^ b % p

n = p * q
e = 3
flag = SECRET
flag_int = bytes_to_long(flag)
A = generate_public_int(g,a,p_dh)
B = generate_public_int(g,b,p_dh)
shared_int = generate_shared_secret(A, b, p_dh)
flag2 = flag_int ^ shared_int
c = pow(flag2, e, n)

print(f"e = {e}")
print(f"n = {n}")
print(f"c = {c}")
print(f"p_dh = {p_dh}")
print(f"g = {g}")
print(f"A = {A}")
print(f"B = {B}")
```

Output:
```
e = 3
n = 15759615042180649041596658287668414489189077112235860100211911115250431302849683276285731106548115937638289979087969524234208611870710633515079991373663766423874055118662541824187955220440397928304236310603796796313625606897016057576744677359943486392344503145709579678674348318782229297647714174217516018694539007160608944430937034544250573079612716803553232903441662736871400867227470549648830376257722171953827226464889796516771624865677860133545288603942196828709012321175773472875667188338169400264134585468501056099033472619127264375071663751561759303474430334279790862834581749708954285104699644046613927076737

c = 2344291097829188983579466594189698282383664262684774986896537805572522683128055047748300247696394242490422027188454859807664457337978658793000777936459309009372856166671075431096156773955444505970263472075618053238322211277550632944972952128574619481153303321045511668987706883106816408769713058690096813388100618801583589770113565361941160389675526436558849335309158887629222188384623313561824109056628841144631219564014897602033727802336373408793274102135597864

# Diffie-Hellman parameters
p_dh = 27418193655772318021836560801851416050692903432601761932322590631270856398846653223338769831601648160706338272455764128686694641329287363057124701884832655950429213044756229849133583778169948663310001940172285290324913736206656993532304071874389264706939842819610194020225775853088482880701572674061964002978113499344301009342814017383033244358886218297201525801832550215845980216778276302227039948212464281320312461226020648259134986770846870958550047603251642455520856609564172643782801942407985734762749720889604382796256436877614065358000405891185557651690273462831344090087006816576227532248090921032709043449811

g = 12050955267775767537568470242064572761840816042113877738976273507498444199871887767403180170097289251517250563450741923892010644458668065104572122677069707

A = 4454616487663596538806517973478271079131182042349146941797659062793031468845492590250220972656964845848862358234779851686655635425033976780511424646136324

B = 4124156168261670138441671835404469967345593457632202994459118983978680881665901731998435347814290648119083726613759685795578080384055344519189024908147976
```

### 3. Hash Cracking Challenge
A password recovery challenge involving two different hash algorithms. The task is to identify the correct hash algorithms and recover the original plaintexts.

Target hashes:
* `28cc09d8d8959871a97b24a07d87bcb05b9f3e7ac6d9f20ff82196ca5f908b2c` (64 characters)
* `6c569aabbf7775ef8fc570e228c16b98` (32 characters)

The challenge involves:
- Hash algorithm identification
- Dictionary-based password cracking
- Using appropriate hash cracking tools

## Solutions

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
