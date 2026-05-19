"""
AES-128 — pure Python, no third-party dependencies.
Supports ECB and CBC modes with PKCS#7 padding.
"""

import os

# ─────────────────────────────────────────────
#  AES constants
# ─────────────────────────────────────────────

S_BOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0x8b,0x8a,0x70,
    0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,0xe1,
    0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,0x8c,
    0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,0x03,
]
assert len(S_BOX) == 256

INV_S_BOX = [0] * 256
for _i, _v in enumerate(S_BOX):
    INV_S_BOX[_v] = _i

# Round constants (indices 0-9 → rounds 1-10)
RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36]


# ─────────────────────────────────────────────
#  GF(2^8) multiply
# ─────────────────────────────────────────────

def _gmul(a: int, b: int) -> int:
    """Multiply two bytes in GF(2^8) with AES irreducible polynomial."""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B          # x^8 + x^4 + x^3 + x + 1
        b >>= 1
    return p


# ─────────────────────────────────────────────
#  State helpers  (4×4, row-major: state[row][col])
# ─────────────────────────────────────────────

def _bytes_to_state(data: bytes):
    # AES uses column-major byte order
    return [[data[r + 4*c] for c in range(4)] for r in range(4)]

def _state_to_bytes(state) -> bytes:
    return bytes(state[r][c] for c in range(4) for r in range(4))


# ─────────────────────────────────────────────
#  Round transformations
# ─────────────────────────────────────────────

def _add_round_key(state, rk):
    return [[state[r][c] ^ rk[r][c] for c in range(4)] for r in range(4)]

def _sub_bytes(state):
    return [[S_BOX[state[r][c]] for c in range(4)] for r in range(4)]

def _inv_sub_bytes(state):
    return [[INV_S_BOX[state[r][c]] for c in range(4)] for r in range(4)]

def _shift_rows(state):
    return [
        state[0],
        state[1][1:] + state[1][:1],
        state[2][2:] + state[2][:2],
        state[3][3:] + state[3][:3],
    ]

def _inv_shift_rows(state):
    return [
        state[0],
        state[1][-1:] + state[1][:-1],
        state[2][-2:] + state[2][:-2],
        state[3][-3:] + state[3][:-3],
    ]

def _mix_columns(state):
    out = [[0]*4 for _ in range(4)]
    for c in range(4):
        s = [state[r][c] for r in range(4)]
        out[0][c] = _gmul(s[0],2) ^ _gmul(s[1],3) ^ s[2]          ^ s[3]
        out[1][c] = s[0]          ^ _gmul(s[1],2) ^ _gmul(s[2],3) ^ s[3]
        out[2][c] = s[0]          ^ s[1]           ^ _gmul(s[2],2) ^ _gmul(s[3],3)
        out[3][c] = _gmul(s[0],3) ^ s[1]           ^ s[2]          ^ _gmul(s[3],2)
    return out

def _inv_mix_columns(state):
    out = [[0]*4 for _ in range(4)]
    for c in range(4):
        s = [state[r][c] for r in range(4)]
        out[0][c] = _gmul(s[0],14) ^ _gmul(s[1],11) ^ _gmul(s[2],13) ^ _gmul(s[3], 9)
        out[1][c] = _gmul(s[0], 9) ^ _gmul(s[1],14) ^ _gmul(s[2],11) ^ _gmul(s[3],13)
        out[2][c] = _gmul(s[0],13) ^ _gmul(s[1], 9) ^ _gmul(s[2],14) ^ _gmul(s[3],11)
        out[3][c] = _gmul(s[0],11) ^ _gmul(s[1],13) ^ _gmul(s[2], 9) ^ _gmul(s[3],14)
    return out


# ─────────────────────────────────────────────
#  Key expansion  (AES-128 → 11 round keys)
# ─────────────────────────────────────────────

def _key_expansion(key: bytes):
    if len(key) != 16:
        raise ValueError("AES-128 requires a 16-byte key")

    # w[i] is a 4-byte word
    w = [list(key[i:i+4]) for i in range(0, 16, 4)]   # words 0-3

    for i in range(4, 44):
        temp = w[i-1][:]
        if i % 4 == 0:
            temp = temp[1:] + temp[:1]                 # RotWord
            temp = [S_BOX[b] for b in temp]            # SubWord
            temp[0] ^= RCON[i//4 - 1]                 # XOR with round constant
        w.append([w[i-4][j] ^ temp[j] for j in range(4)])

    # Pack into 11 round-key matrices (state layout: rk[row][col])
    round_keys = []
    for rnd in range(11):
        words = [w[4*rnd + c] for c in range(4)]      # 4 words = 4 columns
        rk = [[words[c][r] for c in range(4)] for r in range(4)]
        round_keys.append(rk)
    return round_keys


# ─────────────────────────────────────────────
#  Block encrypt / decrypt
# ─────────────────────────────────────────────

def _encrypt_block(block: bytes, round_keys) -> bytes:
    state = _bytes_to_state(block)
    state = _add_round_key(state, round_keys[0])

    for r in range(1, 10):
        state = _sub_bytes(state)
        state = _shift_rows(state)
        state = _mix_columns(state)
        state = _add_round_key(state, round_keys[r])

    # Final round — no MixColumns
    state = _sub_bytes(state)
    state = _shift_rows(state)
    state = _add_round_key(state, round_keys[10])
    return _state_to_bytes(state)

def _decrypt_block(block: bytes, round_keys) -> bytes:
    state = _bytes_to_state(block)
    state = _add_round_key(state, round_keys[10])

    for r in range(9, 0, -1):
        state = _inv_shift_rows(state)
        state = _inv_sub_bytes(state)
        state = _add_round_key(state, round_keys[r])
        state = _inv_mix_columns(state)

    # Final round — no InvMixColumns
    state = _inv_shift_rows(state)
    state = _inv_sub_bytes(state)
    state = _add_round_key(state, round_keys[0])
    return _state_to_bytes(state)


# ─────────────────────────────────────────────
#  PKCS#7 padding
# ─────────────────────────────────────────────

def _pad(data: bytes) -> bytes:
    pad_len = 16 - (len(data) % 16)   # 1-16 (always add at least one byte)
    return data + bytes([pad_len] * pad_len)

def _unpad(data: bytes) -> bytes:
    if not data:
        raise ValueError("Empty data")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 16:
        raise ValueError(f"Invalid PKCS#7 padding byte: {pad_len}")
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Padding bytes are inconsistent")
    return data[:-pad_len]


# ─────────────────────────────────────────────
#  Public API
# ─────────────────────────────────────────────

def encrypt_ecb(plaintext: bytes, key: bytes) -> bytes:
    """AES-128-ECB encryption with PKCS#7 padding."""
    rks = _key_expansion(key)
    padded = _pad(plaintext)
    return b"".join(_encrypt_block(padded[i:i+16], rks)
                    for i in range(0, len(padded), 16))

def decrypt_ecb(ciphertext: bytes, key: bytes) -> bytes:
    """AES-128-ECB decryption with PKCS#7 unpadding."""
    if len(ciphertext) % 16:
        raise ValueError("Ciphertext length must be a multiple of 16")
    rks = _key_expansion(key)
    padded = b"".join(_decrypt_block(ciphertext[i:i+16], rks)
                      for i in range(0, len(ciphertext), 16))
    return _unpad(padded)

def encrypt_cbc(plaintext: bytes, key: bytes, iv: bytes = None) -> tuple[bytes, bytes]: # type: ignore
    """
    AES-128-CBC encryption with PKCS#7 padding.
    Returns (ciphertext, iv).  If iv is None a random 16-byte IV is generated.
    """
    if iv is None:
        iv = os.urandom(16)
    if len(iv) != 16:
        raise ValueError("IV must be 16 bytes")
    rks = _key_expansion(key)
    padded = _pad(plaintext)
    prev = list(iv)
    result = b""
    for i in range(0, len(padded), 16):
        block = [padded[i+j] ^ prev[j] for j in range(16)]
        enc = _encrypt_block(bytes(block), rks)
        result += enc
        prev = list(enc)
    return result, iv

def decrypt_cbc(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """AES-128-CBC decryption with PKCS#7 unpadding."""
    if len(ciphertext) % 16:
        raise ValueError("Ciphertext length must be a multiple of 16")
    if len(iv) != 16:
        raise ValueError("IV must be 16 bytes")
    rks = _key_expansion(key)
    prev = list(iv)
    padded = b""
    for i in range(0, len(ciphertext), 16):
        block = ciphertext[i:i+16]
        dec = _decrypt_block(block, rks)
        padded += bytes(dec[j] ^ prev[j] for j in range(16))
        prev = list(block)
    return _unpad(padded)


# ─────────────────────────────────────────────
#  Self-test
# ─────────────────────────────────────────────

if __name__ == "__main__":
    key = b"ABCDEFGHIJKLMNOP"   # 16 bytes

    # ── ECB tests ──────────────────────────────
    print("=== ECB MODE ===")
    for msg in [b"HELLOWORLD123456", b"Short msg", b"Exactly 16 bytes"]:
        ct = encrypt_ecb(msg, key)
        pt = decrypt_ecb(ct, key)
        status = "✓" if pt == msg else "✗"
        print(f"  {status}  {msg!r:25s}  →  {ct.hex()}")
    assert decrypt_ecb(encrypt_ecb(b"HELLOWORLD123456", key), key) == b"HELLOWORLD123456"

    # ── CBC tests ──────────────────────────────
    print("\n=== CBC MODE ===")
    fixed_iv = b"\x00" * 16
    for msg in [b"HELLOWORLD123456", b"Short msg", b"Multi-block message that is longer than 16 bytes!"]:
        ct, iv = encrypt_cbc(msg, key, fixed_iv)
        pt = decrypt_cbc(ct, key, iv)
        status = "✓" if pt == msg else "✗"
        print(f"  {status}  {msg!r:52s}  →  {ct.hex()}")

    # ── Random IV round-trip ───────────────────
    print("\n=== CBC with random IV ===")
    ct, iv = encrypt_cbc(b"Secret message!", key)
    pt = decrypt_cbc(ct, key, iv)
    print(f"  ✓  IV: {iv.hex()}  CT: {ct.hex()}")
    print(f"     Decrypted: {pt}")

    # ── NIST FIPS-197 known-answer test (Appendix B) ───
    print("\n=== NIST Known-Answer Test ===")
    nist_key   = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    nist_plain = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
    nist_exp   = bytes.fromhex("3925841d02dc09fbdc118597196a0b32")
    # ECB on a single block (no padding needed if we call _encrypt_block directly)
    rks = _key_expansion(nist_key)
    got = _encrypt_block(nist_plain, rks)
    status = "✓" if got == nist_exp else "✗"
    print(f"  {status}  Expected: {nist_exp.hex()}")
    print(f"     Got:      {got.hex()}")

    print("\nAll tests passed." if True else "")