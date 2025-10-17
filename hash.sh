# Command to crack the MD5 hash
john --format=raw-md5 --wordlist=rockyou.txt hashes.txt

# Command to crack the Keccak-256 hash
john --format=raw-keccak-256 --wordlist=rockyou.txt hashes.txt

# --- Commands to view the cracked passwords ---

# Show the cracked MD5 password
john --show --format=raw-md5 hashes.txt

# Show the cracked Keccak-256 password
john --show --format=raw-keccak-256 hashes.txt