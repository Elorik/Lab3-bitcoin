# Bitcoin Block Script Analyzer

Програма для аналізу типів scriptPubKey у серіалізованих Bitcoin-блоках.  
Класифікатор реалізований на сирих байтах — без бібліотечних методів розпізнавання скриптів.

---

## Файли проєкту

| Файл | Призначення |
|------|-------------|
| `analyze_block.py` | Основна програма: парсинг блоку та класифікація скриптів |
| `fetch_block.py` | Завантаження реального блоку через blockstream.info API |
| `generate_test_block.py` | Генерація синтетичного блоку з усіма 9 типами скриптів |

---

## Вимоги

- Python 3.10+
- Зовнішні бібліотеки не потрібні (лише стандартна бібліотека)

---

## Використання

### 1. Аналіз реального блоку

**Крок 1.** Завантажити блок з мережі (через blockstream.info):

```bash
python fetch_block.py 826421
```

Збереже файл `real_block.hex` у поточній директорії.

**Крок 2.** Запустити аналізатор:

```bash
python analyze_block.py real_block.hex 826421
```

Аргументи:
- `real_block.hex` — шлях до hex-файлу блоку
- `826421` — висота блоку (необов'язково, лише для відображення у звіті)

**Альтернатива через Bitcoin Core:**

```bash
HASH=$(bitcoin-cli getblockhash 826421)
bitcoin-cli getblock $HASH 0 > block.hex
python analyze_block.py block.hex 826421
```

---

### 2. Тест на синтетичному блоці

Генерує блок із усіма 9 типами скриптів і одразу аналізує:

```bash
python generate_test_block.py
python analyze_block.py test_block.hex
```

---

## Приклад виводу

```
Block 826421 (0000000000000000000024d09a15cf2964da88ba13afbb68c3d714797846e73f)
Transactions: 3536
Outputs:      8563

  P2TR          4618   53.93%
  P2WPKH        1868   21.81%
  P2SH           648    7.57%
  OP_RETURN      633    7.39%
  P2PKH          617    7.21%
  P2WSH          167    1.95%
  Multisig        12    0.14%
```

---

## Типи скриптів, що розпізнаються

| Тип | Правило (байти) |
|-----|-----------------|
| P2PKH | `0x76 0xa9 0x14 <20B> 0x88 0xac` |
| P2SH | `0xa9 0x14 <20B> 0x87` |
| P2WPKH | `0x00 0x14 <20B>` |
| P2WSH | `0x00 0x20 <32B>` |
| P2TR | `0x51 0x20 <32B>` |
| P2PK | `<0x21\|0x41> <pubkey> 0xac` |
| OP_RETURN | перший байт `0x6a` |
| Multisig | `<m> <pubkeys> <n> 0xae` |
| Nonstandard | не відповідає жодному шаблону |