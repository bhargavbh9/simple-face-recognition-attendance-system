# encryption_utils.py
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import base64
import hashlib

SECRET_KEY = "my_super_secret_key"

def pad(text):
    pad_len = 16 - len(text) % 16
    return text + chr(pad_len) * pad_len

def unpad(text):
    pad_len = ord(text[-1])
    return text[:-pad_len]

def get_aes_key():
    return hashlib.sha256(SECRET_KEY.encode()).digest()[:16]  # 128-bit

def encrypt(plain_text):
    key = get_aes_key()
    iv = get_random_bytes(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded_text = pad(plain_text)
    encrypted = cipher.encrypt(padded_text.encode())
    return base64.b64encode(iv + encrypted).decode('utf-8')

def decrypt(encrypted_text):
    key = get_aes_key()
    raw = base64.b64decode(encrypted_text)
    iv = raw[:16]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted = cipher.decrypt(raw[16:]).decode('utf-8')
    return unpad(decrypted)
