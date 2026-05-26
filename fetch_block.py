import urllib.request
import sys

HEIGHT = int(sys.argv[1]) if len(sys.argv) > 1 else 826421

print(f"Завантаження блоку {HEIGHT}...")

url_hash = f"https://blockstream.info/api/block-height/{HEIGHT}"
with urllib.request.urlopen(url_hash) as r:
    block_hash = r.read().decode().strip()
print(f"Hash: {block_hash}")

url_raw = f"https://blockstream.info/api/block/{block_hash}/raw"
with urllib.request.urlopen(url_raw) as r:
    raw_bytes = r.read()

with open("real_block.hex", "w") as f:
    f.write(raw_bytes.hex())

print(f"Збережено real_block.hex ({len(raw_bytes)} байтів)")

