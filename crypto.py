import os, base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.fernet import Fernet, InvalidToken

def ensure_master_key(master_key_b64):
    if not master_key_b64:
        raise ValueError('DOCUVAULT_MASTER_KEY not set')
    return master_key_b64.encode() if isinstance(master_key_b64, str) else master_key_b64

def get_fernet(master_key_b64):
    mk = ensure_master_key(master_key_b64)
    return Fernet(mk)

def encrypt_bytes(plaintext_bytes, master_key_b64):
    file_key = os.urandom(32)
    aesgcm = AESGCM(file_key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext_bytes, None)
    f = get_fernet(master_key_b64)
    wrapped_key = f.encrypt(file_key)
    return {'ciphertext': ciphertext, 'nonce': base64.urlsafe_b64encode(nonce).decode(), 'wrapped_key': base64.urlsafe_b64encode(wrapped_key).decode()}

def decrypt_bytes(ciphertext, nonce_b64, wrapped_key_b64, master_key_b64):
    f = get_fernet(master_key_b64)
    wrapped_key = base64.urlsafe_b64decode(wrapped_key_b64)
    file_key = f.decrypt(wrapped_key)
    nonce = base64.urlsafe_b64decode(nonce_b64)
    aesgcm = AESGCM(file_key)
    return aesgcm.decrypt(nonce, ciphertext, None)
