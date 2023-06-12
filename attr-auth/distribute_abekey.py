import os
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.primitives.asymmetric import padding


uid = input("uid: ")

certificate = []
while True:
    line = input("Input: ")
    if line != '':
        print(line)
        certificate.append(line)
    else:
        break

'''
print(certificate)
certificate = '\n'.join(certificate)

if not os.path.isfile(f"/home/attr-auth/user-public-key-{uid}.pem"):
    with open(f"/home/attr-auth/user-public-key-{uid}.pem", "w") as f:
        f.write(certificate + "\n")
    f.close()
'''

'''
pem_issuer_public_key = open(f"/home/attr-auth/user-public-key-{uid}.pem")
issuer_public_key = load_pem_public_key(pem_issuer_public_key)
cert_to_check = x509.load_pem_x509_certificate(pem_data_to_check)
try:
    issuer_public_key.verify(
        cert_to_check.signature,
        cert_to_check.tbs_certificate_bytes,
        # Depends on the algorithm used to create the certificate
        padding.PKCS1v15(),
        cert_to_check.signature_hash_algorithm,
    )
except cryptography.exceptions.InvalidSignature:
    print("Failed")
'''