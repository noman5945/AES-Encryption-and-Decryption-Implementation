from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from secrets import token_bytes

class SecuredMessageEncryptDecrypt:
    
    def __init__(self) -> None:
        self.key = AESGCM.generate_key(bit_length=128)  # AES-128 key
        self.aesgcm = AESGCM(self.key)

    def encrypt(self,plainText:str):
        nonce = token_bytes(12)  # REQUIRED for GCM (unique per message)
        ciphertext = self.aesgcm.encrypt(
            nonce,
            plainText.encode(),
            None  # optional AAD (can be used for HMAC-style metadata)
        )
        return nonce, ciphertext

    def decrypt(self,nonce: bytes, ciphertext: bytes):
        return self.aesgcm.decrypt(
            nonce,
            ciphertext,
            None
        ).decode()