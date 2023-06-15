from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import base64


def encrypt_AES_GCM(plaintext, key):
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return ciphertext + cipher.nonce + tag


def decrypt_AES_GCM(raw_ciphertext, key):
    # split nonce and tag from cipher
    ciphertext = raw_ciphertext[:len(raw_ciphertext)-32]
    temp_ = raw_ciphertext[len(ciphertext):]
    nonce = temp_[:16]
    tag = temp_[16:]
    # decrypt
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)  
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    
    return plaintext


def Test():
    key = get_random_bytes(16)
    print("key: ",key)
    key2 = get_random_bytes(16)
    plain_row = (1,'BK0000001','ABC','127 dot zero three times.')
    plaintext = ""
    for index in range(len(plain_row)):
        if(index == len(plain_row)-1):
            plaintext += str(plain_row[index])
        else:
            plaintext += str(plain_row[index])+'\x00'

    print("PLAIN: ", plaintext)   # <str>

    ret_ciphertext = encrypt_AES_GCM(plaintext.encode(), key) #<byte>
    print(ret_ciphertext)
    b64_ret_ciphertext = base64.b64encode(ret_ciphertext) # <byte> of b64
    b64_ret_ciphertext = b64_ret_ciphertext.decode() # string
    '''
    ciphertext = ret_ciphertext[:len(ret_ciphertext)-32]
    temp_ = ret_ciphertext[len(ciphertext):]
    nonce = temp_[:16]
    tag = temp_[16:]
    '''
    str_b64_2_byte64 = b64_ret_ciphertext.encode()
    str_b64_2_byte64 = base64.b64decode(str_b64_2_byte64)
    decrypted_text = decrypt_AES_GCM(str_b64_2_byte64, key) #<byte>

    my_tuple = tuple(decrypted_text.decode().split("\x00"))
    print("Decrypted text:", my_tuple)

# Test()