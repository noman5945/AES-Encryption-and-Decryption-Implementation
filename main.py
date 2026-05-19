from old_versions.aes_v3 import AES
from aes_mit_pakages import MessageEncryptDecrypt

def main():
    #     # ----------------------------
    # # INIT AES SYSTEM
    # # ----------------------------
    #aes = AES()

    # key_manager = KeyManagement(aes.s_box)

    # # ----------------------------
    # # INPUT DATA
    # # ----------------------------
    # plainText = "HELLOWORLD123456"
    # key = "ABCDEFGHIJKLMNOP"   # 16-byte AES-128 key

    # print("\nROUND WORDS GENERATED\n")

    # # ----------------------------
    # # KEY SCHEDULING
    # # ----------------------------
    # round_words = key_manager.keyScheduling(key)

    # for i, word in enumerate(round_words):
    #     print(f"W{i} =", word)

    # # ----------------------------
    # # BUILD ROUND KEYS (0–10)
    # # ----------------------------
    # round_keys = []

    # for r in range(11):
    #     words = round_words[r * 4:(r + 1) * 4]
    #     round_key = aes.build_round_key(words)
    #     round_keys.append(round_key)

    # # ----------------------------
    # # INITIAL STATE
    # # ----------------------------
    # state = aes.convertPlainTextToMatrix(plainText)

    # print("\nINITIAL STATE")
    # print(state)

    # # ----------------------------
    # # ENCRYPTION
    # # ----------------------------
    # state = aes.addRoundKey(state, round_keys[0])
    # print("\nAFTER INITIAL ADDROUNDKEY")
    # print(state)

    # for r in range(1, 10):
    #     print(f"\nROUND {r}")
    #     state = aes.substituteBytes(state)
    #     state = aes.shiftRows(state)
    #     state = aes.mixColumn(state)
    #     state = aes.addRoundKey(state, round_keys[r])
    #     print(state)

    # # Final round (no MixColumns)
    # print("\nFINAL ROUND")
    # state = aes.substituteBytes(state)
    # state = aes.shiftRows(state)
    # state = aes.addRoundKey(state, round_keys[10])
    # print(state)

    # ciphertext = state

    # # ----------------------------
    # # DECRYPTION
    # # ----------------------------
    # print("\n============================")
    # print("START DECRYPTION")
    # print("============================\n")

    # decrypted_state = aes.decrypt(ciphertext, round_keys)

    # # print("\nFINAL DECRYPTED TEXT")
    # # print(aes.matrixToPlainText(decrypted_state))

    aes = AES()

    # Test 1: Single block (no padding needed)
    # key = b"ABCDEFGHIJKLMNOP"
    # plain = b"HELLOWORLD123456"   # exactly 16 bytes
    # cipher = aes.encrypt(plain, key)
    # decrypted = aes.decrypt(cipher, key)
    # print("Plaintext :", plain)
    # print("Ciphertext:", cipher.hex())
    # print("Decrypted :", decrypted)
    # assert plain == decrypted, "Encryption/decryption failed"

    # # Test 2: Arbitrary length (with padding)
    # plain2 = b"Hello, this is a longer message that needs padding."
    # cipher2 = aes.encrypt(plain2, key)
    # decrypted2 = aes.decrypt(cipher2, key)
    # print("\nLong message test:")
    # print("Original :", plain2)
    # print("Decrypted:", decrypted2)
    # assert plain2 == decrypted2

    msgEncryptDecrypt=MessageEncryptDecrypt()

    msg="Hello this is secret chat between CIA and KGB!"
    nonce,cipherText,tag=msgEncryptDecrypt.encrypt(msg)
    print(cipherText)
    plainText=msgEncryptDecrypt.decrypt(nonce,cipherText,tag)
    print(plainText)




main()