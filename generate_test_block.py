#!/usr/bin/env python3
import struct
import hashlib


def varint(n: int) -> bytes:
    if n < 0xfd:
        return bytes([n])
    elif n <= 0xffff:
        return b'\xfd' + struct.pack("<H", n)
    elif n <= 0xffffffff:
        return b'\xfe' + struct.pack("<I", n)
    else:
        return b'\xff' + struct.pack("<Q", n)


def make_output(value: int, script: bytes) -> bytes:
    return struct.pack("<Q", value) + varint(len(script)) + script


def make_input(txid=b'\x00'*32, vout=0xffffffff, script=b'\x03\xab\xcd\xef', seq=0xffffffff) -> bytes:
    return txid + struct.pack("<I", vout) + varint(len(script)) + script + struct.pack("<I", seq)


def make_tx(inputs, outputs, version=1, locktime=0) -> bytes:
    tx = struct.pack("<i", version)
    tx += varint(len(inputs))
    for inp in inputs:
        tx += inp
    tx += varint(len(outputs))
    for out in outputs:
        tx += out
    tx += struct.pack("<I", locktime)
    return tx


p2pkh = bytes([0x76, 0xa9, 0x14]) + bytes(20) + bytes([0x88, 0xac])

p2sh  = bytes([0xa9, 0x14]) + bytes(20) + bytes([0x87])

p2wpkh = bytes([0x00, 0x14]) + bytes(20)

p2wsh  = bytes([0x00, 0x20]) + bytes(32)

p2tr   = bytes([0x51, 0x20]) + bytes(32)

p2pk_compressed = bytes([0x21, 0x02]) + bytes(32) + bytes([0xac])

p2pk_uncompressed = bytes([0x41, 0x04]) + bytes(64) + bytes([0xac])

op_return = bytes([0x6a, 0x0c]) + b'Hello Bitcoin'[:12]

def make_pubkey(seed: int) -> bytes:
    return bytes([0x02]) + seed.to_bytes(32, 'big')

multisig = (bytes([0x52])  # OP_2
    + bytes([0x21]) + make_pubkey(1)
    + bytes([0x21]) + make_pubkey(2)
    + bytes([0x21]) + make_pubkey(3)
    + bytes([0x53])  # OP_3
    + bytes([0xae]))  # OP_CHECKMULTISIG

nonstandard = bytes([0x51, 0x51, 0x93])  # OP_1 OP_1 OP_ADD (довільний)



coinbase_input = make_input() 

tx_coinbase = make_tx(
    [coinbase_input],
    [make_output(625000000, p2wpkh), make_output(0, op_return)]
)

tx1 = make_tx(
    [make_input(b'\x01'*32, 0)],
    [make_output(100000, p2pkh),
     make_output(200000, p2sh),
     make_output(300000, p2wpkh)]
)

tx2 = make_tx(
    [make_input(b'\x02'*32, 0)],
    [make_output(100000, p2wsh),
     make_output(200000, p2tr),
     make_output(300000, p2pk_compressed)]
)

tx3 = make_tx(
    [make_input(b'\x03'*32, 0)],
    [make_output(100000, multisig),
     make_output(200000, nonstandard),
     make_output(300000, p2pk_uncompressed)]
)

tx4 = make_tx(
    [make_input(b'\x04'*32, 0)],
    [make_output(100000, p2tr),
     make_output(200000, p2tr),
     make_output(300000, p2tr)]
)


transactions = [tx_coinbase, tx1, tx2, tx3, tx4]


def dsha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()

tx_hashes = [dsha256(tx) for tx in transactions]
merkle = dsha256(b''.join(tx_hashes))

header = (
    struct.pack("<I", 2)         
    + b'\x00'*32                 
    + merkle                       
    + struct.pack("<I", 1700000000)  
    + struct.pack("<I", 0x1d00ffff)  
    + struct.pack("<I", 42)          
)

block = header + varint(len(transactions)) + b''.join(transactions)

with open("test_block.hex", "w") as f:
    f.write(block.hex())

print("✓ test_block.hex згенеровано успішно.")
print(f"  Розмір блоку: {len(block)} байтів")
print(f"  Транзакцій:   {len(transactions)}")
print(f"  Виходів:      {sum(1 for tx in [tx_coinbase, tx1, tx2, tx3, tx4] for _ in range(1))}")
print()

