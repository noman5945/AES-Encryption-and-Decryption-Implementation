from old_versions.aes_v3 import AES
from aes_mit_pakages import MessageEncryptDecrypt
from aes_mit_cryptography_package import SecuredMessageEncryptDecrypt

def main():
    
    msgEncryptDecrypt=MessageEncryptDecrypt()
    securedEncDec=SecuredMessageEncryptDecrypt()

    msg="Hello this is secret chat between CIA and KGB!"
    # nonce,cipherText,tag=msgEncryptDecrypt.encrypt(msg)
    # print(cipherText)
    # plainText=msgEncryptDecrypt.decrypt(nonce,cipherText,tag)
    # print(plainText)

    nonce,cipherText=securedEncDec.encrypt(msg)
    print(cipherText)
    return_plainText=securedEncDec.decrypt(nonce,cipherText)
    print(return_plainText)



main()