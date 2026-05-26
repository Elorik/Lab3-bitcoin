import sys
import struct
from collections import Counter
from io import BytesIO


OP_DUP          = 0x76
OP_HASH160      = 0xa9
OP_EQUALVERIFY  = 0x88
OP_CHECKSIG     = 0xac
OP_EQUAL        = 0x87
OP_CHECKMULTISIG = 0xae
OP_RETURN       = 0x6a
OP_0            = 0x00
OP_1            = 0x51  
OP_16           = 0x60



def classify_script(script: bytes) -> str:
    """
    Класифікує scriptPubKey за його сирими байтами.
    Повертає один із рядків:
      P2PK | P2PKH | P2SH | P2WPKH | P2WSH | P2TR | Multisig | OP_RETURN | Nonstandard
    """
    n = len(script)
    if n == 0:
        return "Nonstandard"

    if script[0] == OP_RETURN:
        return "OP_RETURN"

    if (n == 25
            and script[0] == OP_DUP
            and script[1] == OP_HASH160
            and script[2] == 0x14       
            and script[23] == OP_EQUALVERIFY
            and script[24] == OP_CHECKSIG):
        return "P2PKH"

    if (n == 23
            and script[0] == OP_HASH160
            and script[1] == 0x14       
            and script[22] == OP_EQUAL):
        return "P2SH"

    if (n == 22
            and script[0] == OP_0
            and script[1] == 0x14):
        return "P2WPKH"

    if (n == 34
            and script[0] == OP_0
            and script[1] == 0x20):
        return "P2WSH"

    if (n == 34
            and script[0] == OP_1
            and script[1] == 0x20):
        return "P2TR"

    if (n == 35
            and script[0] == 0x21        # push 33 байтів
            and script[1] in (0x02, 0x03)
            and script[34] == OP_CHECKSIG):
        return "P2PK"
    if (n == 67
            and script[0] == 0x41        # push 65 байтів
            and script[1] in (0x04, 0x06, 0x07)
            and script[66] == OP_CHECKSIG):
        return "P2PK"

    if n >= 37 and script[-1] == OP_CHECKMULTISIG:
        result = _try_classify_multisig(script)
        if result:
            return "Multisig"

    return "Nonstandard"


def _try_classify_multisig(script: bytes) -> bool:
    """
    Перевіряє, чи є скрипт голим bare multisig вигляду:
    <m> <pubkey_1> ... <pubkey_n> <n> OP_CHECKMULTISIG
    де m, n є OP_1..OP_16.
    """
    if len(script) < 3:
        return False
    m_byte = script[0]
    if not (OP_1 <= m_byte <= OP_16):
        return False
    m = m_byte - OP_1 + 1

    pos = 1
    pubkeys_found = 0
    while pos < len(script) - 2:
        push_len = script[pos]
        if push_len not in (0x21, 0x41):  # 33 або 65 байтів
            break
        key_len = push_len
        pos += 1
        if pos + key_len > len(script) - 2:
            break
        pos += key_len
        pubkeys_found += 1

    if pubkeys_found == 0:
        return False

    # Далі має бути <n> OP_CHECKMULTISIG
    if pos + 2 != len(script):
        return False
    n_byte = script[pos]
    if not (OP_1 <= n_byte <= OP_16):
        return False
    n = n_byte - OP_1 + 1
    if script[pos + 1] != OP_CHECKMULTISIG:
        return False
    if m > n or pubkeys_found != n:
        return False
    return True


def read_varint(stream: BytesIO) -> int:
    """Читає CompactSize (varint) з потоку."""
    first = stream.read(1)[0]
    if first < 0xfd:
        return first
    elif first == 0xfd:
        return struct.unpack("<H", stream.read(2))[0]
    elif first == 0xfe:
        return struct.unpack("<I", stream.read(4))[0]
    else:
        return struct.unpack("<Q", stream.read(8))[0]


def parse_block(data: bytes):
    """
    Розбирає серіалізований блок.
    Повертає (block_header_bytes, list_of_transactions).
    Кожна транзакція — словник із полями 'inputs' та 'outputs'.
    Кожен output — словник {'value': int, 'script': bytes}.
    """
    stream = BytesIO(data)

    header = stream.read(80)

    tx_count = read_varint(stream)
    transactions = []

    for _ in range(tx_count):
        tx = parse_transaction(stream)
        transactions.append(tx)

    return header, transactions


def parse_transaction(stream: BytesIO) -> dict:
    """Розбирає одну транзакцію з потоку, підтримує SegWit-формат."""
    start_pos = stream.tell()

    version = struct.unpack("<i", stream.read(4))[0]

    # Перевірка на SegWit-маркер
    marker = stream.read(1)[0]
    flag = 0
    is_segwit = False
    if marker == 0x00:
        flag = stream.read(1)[0]
        is_segwit = True
        input_count = read_varint(stream)
    else:
        # marker — це перший байт varint кількості входів
        if marker < 0xfd:
            input_count = marker
        elif marker == 0xfd:
            rest = stream.read(1)
            input_count = struct.unpack("<H", rest + stream.read(1))[0]
        elif marker == 0xfe:
            input_count = struct.unpack("<I", stream.read(4))[0]
        else:
            input_count = struct.unpack("<Q", stream.read(8))[0]

    inputs = []
    for _ in range(input_count):
        txid = stream.read(32)
        vout = struct.unpack("<I", stream.read(4))[0]
        script_len = read_varint(stream)
        script = stream.read(script_len)
        sequence = struct.unpack("<I", stream.read(4))[0]
        inputs.append({'txid': txid, 'vout': vout, 'script': script, 'sequence': sequence})

    output_count = read_varint(stream)
    outputs = []
    for _ in range(output_count):
        value = struct.unpack("<Q", stream.read(8))[0]
        script_len = read_varint(stream)
        script = stream.read(script_len)
        outputs.append({'value': value, 'script': script})

    if is_segwit:
        for _ in range(input_count):
            witness_count = read_varint(stream)
            for _ in range(witness_count):
                item_len = read_varint(stream)
                stream.read(item_len)

    locktime = struct.unpack("<I", stream.read(4))[0]

    return {'version': version, 'inputs': inputs, 'outputs': outputs, 'locktime': locktime}


def block_hash(header: bytes) -> str:
    """Повертає block hash у вигляді hex-рядка (little-endian → big-endian)."""
    import hashlib
    h = hashlib.sha256(hashlib.sha256(header).digest()).digest()
    return h[::-1].hex()


def analyze(hex_path: str, height: int | None = None):
    with open(hex_path, "r") as f:
        raw_hex = f.read().strip()

    data = bytes.fromhex(raw_hex)
    header, transactions = parse_block(data)
    bhash = block_hash(header)

    counts: Counter = Counter()
    total_outputs = 0

    for tx in transactions:
        for out in tx["outputs"]:
            script_type = classify_script(out["script"])
            counts[script_type] += 1
            total_outputs += 1

    height_str = str(height) if height is not None else "?"
    print(f"\nBlock {height_str} ({bhash})")
    print(f"Transactions: {len(transactions)}")
    print(f"Outputs:      {total_outputs}\n")

    ORDER = ["P2TR", "P2WPKH", "P2SH", "P2PKH", "OP_RETURN",
             "P2WSH", "Multisig", "P2PK", "Nonstandard"]

    found_ordered = sorted(counts.keys(),
                           key=lambda t: (-counts[t], ORDER.index(t) if t in ORDER else 99))

    col_w = max(len(t) for t in found_ordered) + 2
    for t in found_ordered:
        cnt = counts[t]
        pct = cnt / total_outputs * 100
        print(f"  {t:<{col_w}} {cnt:>6}   {pct:>6.2f}%")

    print()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Використання: python analyze_block.py <block.hex> [висота]")
        print("  block.hex  — файл з виводом bitcoin-cli getblock <hash> 0")
        print("  висота     — необов'язково, лише для відображення у звіті")
        sys.exit(1)

    height_arg = int(sys.argv[2]) if len(sys.argv) >= 3 else None
    analyze(sys.argv[1], height_arg)
