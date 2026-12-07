"""Edge protection. Uses standard cryptography; not a new cipher."""
import hashlib
import hmac
import json
from cryptography.fernet import Fernet

class EdgeSecurityModule:
    def __init__(self, encryption_key: bytes, identity_key: bytes):
        self.cipher = Fernet(encryption_key)
        self.identity_key = identity_key

    def pseudonym(self, value: str, field: str) -> str:
        return hmac.new(self.identity_key, (field + ':' + value).encode(), hashlib.sha256).hexdigest()

    def protect_packet(self, raw: dict) -> dict:
        phone = raw['owner_phone']
        return {
            'packet_id': raw['packet_id'], 'device_id': raw['device_id'], 'timestamp': raw['timestamp'],
            'car_number_hash': self.pseudonym(raw['car_number'], 'car_number'),
            'owner_iin_hash': self.pseudonym(raw['owner_iin'], 'iin'),
            'owner_phone_masked': phone[:4] + '*' * max(0, len(phone)-8) + phone[-4:],
            'encrypted_payload': self.cipher.encrypt(json.dumps({'location':raw['location']}).encode()).decode(),
        }

    def encrypt_file(self, content: bytes) -> bytes:
        return self.cipher.encrypt(content)

    def decrypt_file(self, token: bytes) -> bytes:
        return self.cipher.decrypt(token)
