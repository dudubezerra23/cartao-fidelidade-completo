from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

try:
    from dotenv import load_dotenv

    load_dotenv(PROJECT_ROOT / ".env")
except Exception:
    pass


def normalize_database_url(raw: str) -> str:
    """Aceita a URL que hospedagens como o Render entregam.

    Render/Heroku entregam ``postgres://...`` ou ``postgresql://...``;
    o SQLAlchemy com o driver psycopg precisa de
    ``postgresql+psycopg://...``.
    """
    url = (raw or "").strip()
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


def _path_env(name: str) -> str:
    raw = os.getenv(name, "").strip()
    if not raw:
        return ""
    path = Path(raw).expanduser()
    return str(path if path.is_absolute() else (PROJECT_ROOT / path).resolve())


@dataclass
class Settings:
    database_url: str = field(default_factory=lambda: normalize_database_url(
        os.getenv("DATABASE_URL", "sqlite:///./data/fidelidade.db")))
    secret_key: str = field(default_factory=lambda: os.getenv(
        "SECRET_KEY", "troque-esta-chave-em-producao"))
    data_encryption_key: str = field(default_factory=lambda: os.getenv(
        "DATA_ENCRYPTION_KEY", ""))
    admin_username: str = field(default_factory=lambda: os.getenv(
        "ADMIN_USERNAME", "admin"))
    admin_password: str = field(default_factory=lambda: os.getenv(
        "ADMIN_PASSWORD", ""))
    # ADM geral (dono do sistema, cadastra as lojas). Por padrão é o
    # mesmo usuário de ADMIN_USERNAME: na subida, esse usuário é
    # promovido a ADM geral automaticamente, sem passo manual e sem
    # trocar a senha. Só defina SUPER_ADMIN_USERNAME se quiser que o
    # dono do sistema seja outro usuário já existente.
    super_admin_username: str = field(default_factory=lambda: os.getenv(
        "SUPER_ADMIN_USERNAME", ""))
    public_base_url: str = field(default_factory=lambda: os.getenv(
        "PUBLIC_BASE_URL", "").rstrip("/"))

    # ---- Apple Wallet (exige conta Apple Developer do dono do negócio)
    apple_pass_type_id: str = field(default_factory=lambda: os.getenv(
        "APPLE_PASS_TYPE_ID", ""))          # ex.: pass.com.sualoja.fidelidade
    apple_team_id: str = field(default_factory=lambda: os.getenv(
        "APPLE_TEAM_ID", ""))
    apple_cert_path: str = field(default_factory=lambda: _path_env(
        "APPLE_CERT_PATH"))                  # certificado Pass Type ID (.pem)
    apple_key_path: str = field(default_factory=lambda: _path_env(
        "APPLE_KEY_PATH"))                   # chave privada (.pem)
    apple_key_password: str = field(default_factory=lambda: os.getenv(
        "APPLE_KEY_PASSWORD", ""))
    apple_wwdr_path: str = field(default_factory=lambda: _path_env(
        "APPLE_WWDR_PATH"))                  # certificado intermediário Apple WWDR

    # ---- Google Wallet (exige conta de emissor no Google Pay & Wallet Console)
    google_issuer_id: str = field(default_factory=lambda: os.getenv(
        "GOOGLE_ISSUER_ID", ""))
    google_service_account_path: str = field(default_factory=lambda: _path_env(
        "GOOGLE_SERVICE_ACCOUNT_PATH"))      # JSON da conta de serviço

    def sqlite_path(self) -> Path | None:
        prefix = "sqlite:///"
        if not self.database_url.startswith(prefix):
            return None
        raw = self.database_url[len(prefix):]
        if not raw or raw == ":memory:":
            return None
        path = Path(raw).expanduser()
        if not path.is_absolute():
            path = (PROJECT_ROOT / path).resolve()
        return path

    def ensure_sqlite_dir(self) -> None:
        path = self.sqlite_path()
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            self.database_url = f"sqlite:///{path}"

    @property
    def apple_wallet_ready(self) -> bool:
        return bool(self.apple_pass_type_id and self.apple_team_id
                    and self.apple_cert_path and Path(self.apple_cert_path).exists()
                    and self.apple_key_path and Path(self.apple_key_path).exists()
                    and self.apple_wwdr_path and Path(self.apple_wwdr_path).exists())

    @property
    def google_wallet_ready(self) -> bool:
        return bool(self.google_issuer_id and self.google_service_account_path
                    and Path(self.google_service_account_path).exists())
