#server-bank thực hiện encrypt data raw bằng AES.
# NoTE: server-bank là trusted, khác hoàn toàn với cloud(semi-trusted)
#vd giờ có một đứa insert row đi, thì đứa đó kiểu mang danh data owner, nó gửi cho server-bank gồm:
# data+policy+attribute gì đấy (kiểu cho đủ tham số để truyền vào hàm encrypt của scheme á). Nếu vậy em nghĩ node server bank cũng cần set up scheme lun 
# Thằng này thay mặt data owner đóa.

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

def encrypt_AES_GCM(plaintext, key, nonce):
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    #return ciphertext, cipher.nonce, tag
    
    return ciphertext, tag


def decrypt_AES_GCM(ciphertext, key, nonce, tag):
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)  
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    
    return plaintext


key = get_random_bytes(16) 
print("key: ",key)

plaintext = "Table_TransactionLog"      # cái này plaintext dự định là 1 table sẽ encrypt bằng 1 key

#cũng muốn 1 row 1 key nhma vấn đề nan giải là query key ntn? kiểu key có bị xáo trộn hay gì không á
#nhma thật ra nhớ lúc đầu em với anh cũng có bàn vấn đề này
# thì sẽ kiểu encrypt data raw sau đó encrypt key bằng abe 
# scheme thì 2 cái cipher này sẽ gửi theo cặp như thế sẽ không bị lẫn lộn đâu nhỉ?
# Anh nghĩ sao? 

ciphertext, nonce, tag = encrypt_AES_GCM(plaintext.encode(), key)
print("Ciphertext:", ciphertext)
print("Nonce:", nonce)
print("Tag:", tag)

decrypted_text = decrypt_AES_GCM(ciphertext, key, nonce, tag)
print("Decrypted text:", decrypted_text.decode())
