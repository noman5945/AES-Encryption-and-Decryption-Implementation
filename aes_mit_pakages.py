from Crypto.Cipher import AES
from secrets import token_bytes

class MessageEncryptDecrypt:
    """
    Encrypting and decrypting chat message using AES method with packeges
    """
    _key_:bytes
    
    def __init__(self) -> None:
        self._key_=token_bytes(16)

    def encrypt(self,plainText:str)->tuple[bytes,bytes,bytes]:
        cipher=AES.new(self._key_,AES.MODE_EAX)
        nonce=cipher.nonce
        cipherText,tag=cipher.encrypt_and_digest(plainText.encode("ascii"))
        return nonce,cipherText,tag

    
    def decrypt(self,nonce:bytes,cipherText:bytes,tag:bytes):
        cipher=AES.new(self._key_,AES.MODE_EAX,nonce)
        plainText=cipher.decrypt(cipherText)
        try:
            cipher.verify(tag)
            return plainText.decode("ascii")
        except:
            return False


