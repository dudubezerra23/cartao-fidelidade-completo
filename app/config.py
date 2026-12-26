from __future__ import annotations

import json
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


class GoogleWalletConfigError(Exception):
    """Configuração da Google Wallet inválida, com motivo seguro.

    O ``reason`` é um código curto para diagnóstico (health/log) e
    nunca carrega conteúdo da chave nem dado pessoal.
    """

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _normalize_private_key(raw: str) -> str:
    """Aceita a chave como o Google entrega e como ela costuma colar.

    No JSON baixado do Google Cloud os ``\\n`` já viram quebras reais
    ao ler o JSON. Mas se o conteúdo foi copiado de algum lugar onde
    os ``\\n`` ficaram literais, ou veio com espaços/aspas em volta,
    normaliza para o PEM que o PyJWT/cryptography aceita.
    """
    key = (raw or "").strip().strip('"').strip("'").strip()
    if "\\n" in key:
        key = key.replace("\\r\\n", "\n").replace("\\n", "\n")
    return key.strip() + "\n"


def load_google_service_account(issuer_id: str, path: str) -> dict:
    """Lê e valida de verdade a conta de serviço da Google Wallet.

    Existir o arquivo não basta: ele precisa ser JSON válido (com ou
    sem BOM), ter ``client_email`` e ``private_key`` e a chave
    precisa carregar como RSA. Qualquer problema vira
    GoogleWalletConfigError com motivo seguro, nunca um 500 cru.
    """
    if not (issuer_id or "").strip():
        raise GoogleWalletConfigError("emissor_nao_configurado")
    if not (path or "").strip():
        raise GoogleWalletConfigError("arquivo_nao_configurado")
    file_path = Path(path)
    if not file_path.is_file():
        raise GoogleWalletConfigError("arquivo_nao_encontrado")
    try:
        # utf-8-sig descarta BOM se o arquivo foi salvo com ele.
        text = file_path.read_bytes().decode("utf-8-sig")
    except (OSError, UnicodeDecodeError):
        raise GoogleWalletConfigError("arquivo_ilegivel") from None
    try:
        data = json.loads(text.strip())
    except (json.JSONDecodeError, ValueError):
        raise GoogleWalletConfigError("arquivo_invalido") from None
    if not isinstance(data, dict):
        raise GoogleWalletConfigError("arquivo_invalido")
    client_email = str(data.get("client_email") or "").strip()
    if not client_email or "@" not in client_email:
        raise GoogleWalletConfigError("sem_client_email")
    private_key = _normalize_private_key(str(data.get("private_key") or ""))
    if "PRIVATE KEY" not in private_key:
        raise GoogleWalletConfigError("sem_private_key")
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        loaded = serialization.load_pem_private_key(
            private_key.encode(), password=None)
    except Exception:
        raise GoogleWalletConfigError("chave_invalida") from None
    if not isinstance(loaded, rsa.RSAPrivateKey):
        raise GoogleWalletConfigError("chave_invalida")
    token_uri = str(data.get("token_uri") or "").strip()
    return {"client_email": client_email, "private_key": private_key,
            "token_uri": token_uri or "https://oauth2.googleapis.com/token"}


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
        "PUBLIC_BASE_URL", "").strip().rstrip("/"))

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
        "GOOGLE_ISSUER_ID", "").strip())
    google_service_account_path: str = field(default_factory=lambda: _path_env(
        "GOOGLE_SERVICE_ACCOUNT_PATH"))      # JSON da conta de serviço
    # Endpoints da API REST/OAuth do Google Wallet. Os padrões são os
    # oficiais; só troque em teste, para apontar para um mock local.
    google_wallet_api_base_url: str = field(default_factory=lambda: os.getenv(
        "GOOGLE_WALLET_API_BASE_URL",
        "https://walletobjects.googleapis.com/walletobjects/v1"
    ).strip().rstrip("/"))
    google_oauth_token_url: str = field(default_factory=lambda: os.getenv(
        "GOOGLE_OAUTH_TOKEN_URL", "").strip())
    # ---- Geocodificação do endereço da loja (localização)
    # Fonte gratuita e sem chave: Nominatim (OpenStreetMap). O
    # ADM digita só o endereço; as coordenadas são internas.
    # GEOCODER_BASE_URL só troca em teste (mock local) ou se um
    # dia houver instância própria/provedor pago.
    geocoder_base_url: str = field(default_factory=lambda: os.getenv(
        "GEOCODER_BASE_URL", "https://nominatim.openstreetmap.org"
    ).strip().rstrip("/"))
    geocoder_user_agent: str = field(default_factory=lambda: os.getenv(
        "GEOCODER_USER_AGENT", "").strip())

    # ---- Recuperação de senha por e-mail
    # O código de 6 dígitos sai por um canal configurado SÓ por
    # variáveis de ambiente (chave/senha vão no Render, nunca no
    # código, no GitHub ou em chat):
    # 1) Brevo por API HTTPS (preferido): funciona no Render
    #    gratuito, que bloqueia a saída SMTP nas portas
    #    25/465/587 dos serviços web gratuitos.
    # 2) SMTP (alternativa): plano pago do Render ou outro
    #    servidor com as portas 465/587 abertas.
    # Sem nenhum canal, a recuperação por e-mail fica "em
    # ativação" e a tela orienta falar com o suporte.
    brevo_api_key: str = field(default_factory=lambda: os.getenv(
        "BREVO_API_KEY", "").strip())
    # Só troca em teste (mock local); o padrão é o oficial.
    brevo_api_base_url: str = field(default_factory=lambda: os.getenv(
        "BREVO_API_BASE_URL", "https://api.brevo.com"
    ).strip().rstrip("/"))
    # Remetente comum aos dois canais. EMAIL_FROM/EMAIL_FROM_NAME
    # têm preferência; sem eles, valem SMTP_FROM/SMTP_FROM_NAME
    # (configuração já existente continua valendo).
    email_from_env: str = field(default_factory=lambda: os.getenv(
        "EMAIL_FROM", "").strip())
    email_from_name_env: str = field(default_factory=lambda: os.getenv(
        "EMAIL_FROM_NAME", "").strip())
    smtp_host: str = field(default_factory=lambda: os.getenv(
        "SMTP_HOST", "").strip())
    smtp_port: int = field(default_factory=lambda: int(
        os.getenv("SMTP_PORT", "587") or 587))
    smtp_username: str = field(default_factory=lambda: os.getenv(
        "SMTP_USERNAME", "").strip())
    smtp_password: str = field(default_factory=lambda: os.getenv(
        "SMTP_PASSWORD", ""))
    smtp_from: str = field(default_factory=lambda: os.getenv(
        "SMTP_FROM", "").strip())
    smtp_from_name: str = field(default_factory=lambda: os.getenv(
        "SMTP_FROM_NAME", "Cartão Fidelidade").strip())
    # TLS (STARTTLS) na porta 587; na 465 o SSL é implícito.
    # SMTP_USE_TLS=0 só para servidor local de teste.
    smtp_use_tls: bool = field(default_factory=lambda: os.getenv(
        "SMTP_USE_TLS", "1").strip().lower() not in {"0", "false", "nao"})

    @property
    def email_from(self) -> str:
        return self.email_from_env or self.smtp_from

    @property
    def email_from_name(self) -> str:
        return (self.email_from_name_env or self.smtp_from_name
                or "Cartão Fidelidade")

    @property
    def brevo_ready(self) -> bool:
        return bool(self.brevo_api_key and self.email_from)

    @property
    def smtp_ready(self) -> bool:
        return bool(self.smtp_host and self.email_from)

    @property
    def email_provider(self) -> str | None:
        """Canal que será usado: Brevo (HTTPS) antes de SMTP."""
        if self.brevo_ready:
            return "brevo"
        if self.smtp_ready:
            return "smtp"
        return None

    @property
    def email_ready(self) -> bool:
        return self.email_provider is not None

    def geocoder_agent(self) -> str:
        """User-Agent identificado que a política do Nominatim
        pede: nome do sistema + endereço público dele."""
        if self.geocoder_user_agent:
            return self.geocoder_user_agent
        suffix = f" ({self.public_base_url})" if self.public_base_url else ""
        return f"cartao-fidelidade-wallet/1.0{suffix}"

    # Atualização do cartão salvo roda em thread separada para não
    # travar a venda no caixa. O modo inline existe só para testes.
    google_wallet_update_inline: bool = field(
        default_factory=lambda: os.getenv(
            "GOOGLE_WALLET_UPDATE_INLINE", "").strip().lower()
        in {"1", "true", "sim"})
    _google_status_cache: tuple | None = field(
        default=None, repr=False, compare=False)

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

    def google_wallet_status(self) -> tuple[bool, str | None]:
        """(pronto, motivo seguro). Valida o arquivo, não só a existência.

        O resultado fica em cache enquanto emissor/caminho/arquivo
        (tamanho e modificação) não mudarem, para o /health não reler
        e recarregar a chave a cada chamada.
        """
        path = Path(self.google_service_account_path) \
            if self.google_service_account_path else None
        try:
            stat = path.stat() if path is not None else None
            stamp = (stat.st_mtime_ns, stat.st_size) if stat else None
        except OSError:
            stamp = None
        cache_key = (self.google_issuer_id,
                     self.google_service_account_path, stamp)
        if self._google_status_cache is not None \
                and self._google_status_cache[0] == cache_key:
            return self._google_status_cache[1]
        try:
            load_google_service_account(self.google_issuer_id,
                                        self.google_service_account_path)
            status = (True, None)
        except GoogleWalletConfigError as exc:
            status = (False, exc.reason)
        self._google_status_cache = (cache_key, status)
        return status

    @property
    def google_wallet_ready(self) -> bool:
        return self.google_wallet_status()[0]
