class KeyManagement:
    
    """
    AES-128 KEY SCHEDULING (KEY EXPANSION)

    Goal:
    Generate 11 round keys from 1 original 128-bit key.

    AES-128 Details:
    - Original Key Size  : 16 bytes (128 bits)
    - Number of Rounds   : 10
    - Total Round Keys   : 11
    - Total Words Needed : 44

    Definitions:
    - 1 word = 4 bytes
    - 4 words = 1 round key

    ---------------------------------------------------
    STEP 1 — TAKE ORIGINAL KEY
    ---------------------------------------------------

    Original key contains:
    16 bytes

    Split into:
    W0, W1, W2, W3

    Example:
    W0 = [k0, k1, k2, k3]
    W1 = [k4, k5, k6, k7]
    W2 = [k8, k9, k10, k11]
    W3 = [k12, k13, k14, k15]

    ---------------------------------------------------
    STEP 2 — GENERATE NEW WORDS
    ---------------------------------------------------

    Generate:
    W4 → W43

    General AES formula:

    Wi = Wi-4 XOR Wi-1

    BUT...

    Every 4th word uses special transformation.

    Condition:
    if i % 4 == 0

    Apply:
    1. RotWord()
    2. SubWord()
    3. RCON XOR

    ---------------------------------------------------
    STEP 3 — RotWord()
    ---------------------------------------------------

    Rotate bytes left by one position.

    Example:

    Before:
    [AA BB CC DD]

    After:
    [BB CC DD AA]

    ---------------------------------------------------
    STEP 4 — SubWord()
    ---------------------------------------------------

    Apply AES S-BOX substitution
    to each byte of the word.

    Example:

    Before:
    [BB CC DD AA]

    After:
    [S(BB) S(CC) S(DD) S(AA)]

    ---------------------------------------------------
    STEP 5 — RCON XOR
    ---------------------------------------------------

    XOR first byte with round constant.

    Example:

    Before:
    [12 34 56 78]

    RCON = 01

    After:
    [13 34 56 78]

    RCON values:
    01 02 04 08 10 20 40 80 1B 36

    ---------------------------------------------------
    STEP 6 — GENERATE WORD
    ---------------------------------------------------

    Special case:

    Wi = Wi-4 XOR g(Wi-1)

    Where:
    g() = RotWord + SubWord + RCON

    Normal case:

    Wi = Wi-4 XOR Wi-1

    ---------------------------------------------------
    STEP 7 — BUILD ROUND KEYS
    ---------------------------------------------------

    Every 4 words form one round key.

    Round Key 0:
    W0 W1 W2 W3

    Round Key 1:
    W4 W5 W6 W7

    ...

    Round Key 10:
    W40 W41 W42 W43

    ---------------------------------------------------
    IMPORTANT NOTES
    ---------------------------------------------------

    - AES key scheduling is deterministic.
    - Same key always generates same round keys.
    - RCON prevents symmetry attacks.
    - SubWord introduces nonlinearity.
    - RotWord provides diffusion.
    - XOR combines previous key material.

    """

    # AES-128 Round Constants
    RCON = [
        0x01, 0x02, 0x04, 0x08,
        0x10, 0x20, 0x40, 0x80,
        0x1B, 0x36
    ]

    def __init__(self,s_box: list[int]) -> None:
        # reuse AES S-BOX
        self.S_BOX = s_box

    """
    Rotate word left by 1 byte

    Example:
    [AA BB CC DD]
        ↓
    [BB CC DD AA]
    """
    def rotWord(self, word: list[int]) -> list[int]:

        return word[1:] + word[:1]
    
    """
    Apply AES S-BOX substitution
    to all 4 bytes
    """
    def subWord(self, word: list[int]) -> list[int]:

        return [self.S_BOX[byte] for byte in word]

    """
    XOR two 4-byte words

    Example:
    [1,2,3,4]
    XOR
    [5,6,7,8]
    """
    def xorWords(
        self,
        word1: list[int],
        word2: list[int]
    ) -> list[int]:

        return [
            word1[i] ^ word2[i]
            for i in range(4)
        ]


    """
    AES g() function

    Performs:
    1. RotWord
    2. SubWord
    3. RCON XOR
    """
    def gFunction(
        self,
        word: list[int],
        round_index: int
    ) -> list[int]:

        # Step 1 — Rotate
        word = self.rotWord(word)

        # Step 2 — S-BOX substitute
        word = self.subWord(word)

        # Step 3 — XOR first byte with RCON
        word[0] ^= self.RCON[round_index]

        return word


    """
    Generate all AES-128 round keys

    Input:
    16-byte original key

    Output:
    44 words
    """
    def keyScheduling(
        self,
        key: str
    ) -> list[list[int]]:

        # Convert key into bytes
        key_bytes = list(key.encode("ascii"))

        if len(key_bytes) != 16:
            raise ValueError(
                "AES-128 key must be exactly 16 characters"
            )

        words = []

        # ------------------------------------------------
        # STEP 1 — CREATE W0 W1 W2 W3
        # ------------------------------------------------
        for i in range(4):

            word = key_bytes[i*4:(i+1)*4]

            words.append(word)

        # ------------------------------------------------
        # STEP 2 — GENERATE W4 → W43
        # ------------------------------------------------
        for i in range(4, 44):

            temp = words[i - 1][:]

            # Every 4th word
            if i % 4 == 0:

                temp = self.gFunction(
                    temp,
                    (i // 4) - 1
                )

            new_word = self.xorWords(
                words[i - 4],
                temp
            )

            words.append(new_word)

        return words