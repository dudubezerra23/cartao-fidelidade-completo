"""Criptografia dos dados pessoais no banco (AES-256-GCM + índice cego)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import unicodedata

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import Text
from sqlalchemy.types import TypeDecorator

_PREFIX = "enc:v1:"
_key: bytes | None = None
_index_key: bytes | None = None


def configure_crypto(material: str) -> None:
    global _key, _index_key
    raw = (material or "").strip()
    try:
        decoded = base64.b64decode(raw, validate=True)
        _key = decoded if len(decoded) == 32 else hashlib.sha256(
            f"cartao-fidelidade:data-key:v1:{raw}".encode()).digest()
    except Exception:
        _key = hashlib.sha256(
            f"cartao-fidelidade:data-key:v1:{raw}".encode()).digest()
    _index_key = hashlib.sha256(b"cartao-fidelidade:blind-index:v1:" + _key).digest()


def _keys() -> tuple[bytes, bytes]:
    if _key is None:
        configure_crypto(os.getenv("DATA_ENCRYPTION_KEY")
                         or os.getenv("SECRET_KEY")
                         or "troque-esta-chave-em-producao")
    assert _key is not None and _index_key is not None
    return _key, _index_key


def encrypt_text(value: str | None) -> str | None:
    if value is None:
        return None
    key, _ = _keys()
    nonce = os.urandom(12)
    return _PREFIX + base64.b64encode(
        nonce + AESGCM(key).encrypt(nonce, value.encode(), None)).decode()


def decrypt_text(value: str | None) -> str | None:
    if value is None or not value.startswith(_PREFIX):
        return value
    key, _ = _keys()
    blob = base64.b64decode(value[len(_PREFIX):])
    return AESGCM(key).decrypt(blob[:12], blob[12:], None).decode()


def normalize_name(value: str | None) -> str:
    """Nome comparável: sem acentos, sem caixa, espaços únicos.

    "José  da Silva", "jose da silva" e "JOSÉ DA SILVA" viram a
    mesma coisa — é assim que o cadastro reconhece nome repetido
    na mesma loja sem guardar o nome em texto puro."""
    plain = unicodedata.normalize("NFKD", value or "").encode(
        "ascii", "ignore").decode()
    return re.sub(r"\s+", " ", plain).strip().lower()


def normalize_phone(value: str | None) -> str:
    """Telefone comparável: só dígitos, sem o código do país.

    "(71) 99999-1234", "71999991234" e "+55 71 99999-1234" viram
    os mesmos dígitos — cadastro repetido é reconhecido em
    qualquer formato."""
    digits = re.sub(r"\D", "", value or "")
    if len(digits) in (12, 13) and digits.startswith("55"):
        digits = digits[2:]
    return digits


def blind_index(value: str | None, purpose: str) -> str | None:
    if value is None:
        return None
    _, index_key = _keys()
    normalized = "".join(ch for ch in value.upper() if ch.isalnum())
    return hmac.new(index_key, f"{purpose}:{normalized}".encode(),
                    hashlib.sha256).hexdigest()


class EncryptedText(TypeDecorator):
    impl = Text
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return encrypt_text(value)

    def process_result_value(self, value, dialect):
        return decrypt_text(value)
