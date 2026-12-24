"""Gera chaves para colar no .env: python -m scripts.generate_keys"""
import base64
import secrets

print(f"SECRET_KEY={secrets.token_urlsafe(48)}")
print(f"DATA_ENCRYPTION_KEY={base64.b64encode(secrets.token_bytes(32)).decode()}")
