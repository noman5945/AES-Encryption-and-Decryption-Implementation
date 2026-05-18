from aes import AES
from key_management import KeyManagement

def main():
    aes = AES()
    key_manager = KeyManagement(aes.s_box)

    plainText = "HELLOWORLD123456"
    key = "ABCDEFGHIJKLMNOP"

    # --------------------------------------------------
    # KEY EXPANSION
    # --------------------------------------------------
    round_words = key_manager.keyScheduling(key)

    print("\nROUND WORDS GENERATED\n")
    for i, word in enumerate(round_words):
        print(f"W{i} =", word)

    # --------------------------------------------------
    # INITIAL STATE
    # --------------------------------------------------
    state = aes.convertPlainTextToMatrix(plainText)

    print("\nINITIAL STATE")
    print(state)

    # --------------------------------------------------
    # BUILD ROUND KEYS (11 keys)
    # --------------------------------------------------
    round_keys = []

    for r in range(11):
        rk = []

        for i in range(4):
            rk.append(round_words[r*4 + i])

        round_keys.append(rk)

    # --------------------------------------------------
    # INITIAL ADD ROUND KEY
    # --------------------------------------------------
    state = aes.addRoundKey(state, round_keys[0])

    print("\nAFTER INITIAL ADDROUNDKEY")
    print(state)

    # --------------------------------------------------
    # 9 MAIN ROUNDS
    # --------------------------------------------------
    for round_num in range(1, 10):

        print(f"\nROUND {round_num}")

        state = aes.substituteBytes(state)
        state = aes.shiftRows(state)
        state = aes.mixColumn(state)
        state = aes.addRoundKey(state, round_keys[round_num])

        print(state)

    # --------------------------------------------------
    # FINAL ROUND (NO MIXCOLUMNS)
    # --------------------------------------------------
    print("\nFINAL ROUND")

    state = aes.substituteBytes(state)
    state = aes.shiftRows(state)
    state = aes.addRoundKey(state, round_keys[10])

    print(state)

main()