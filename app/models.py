from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (Boolean, DateTime, Float, ForeignKey, Integer,
                        String, Text, event)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from .crypto import (EncryptedText, blind_index, normalize_name,
                     normalize_phone)


class Base(DeclarativeBase):
    pass


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    """Conta de acesso. Papéis:
    superadmin = ADM geral, dono do sistema (cadastra/desativa lojas);
    admin = dono/ADM de uma loja; caixa = quem lança pontos na loja."""
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(EncryptedText)
    username_hash: Mapped[str | None] = mapped_column(
        String(64), unique=True, index=True, nullable=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    # Sobe a cada troca de senha: tokens de sessão antigos (com a
    # versão anterior) param de valer na hora.
    password_version: Mapped[int] = mapped_column(Integer, default=1)
    role: Mapped[str] = mapped_column(
        String(20), default="caixa")  # superadmin|admin|caixa
    # E-mail de recuperação de senha do dono/ADM da loja
    # (criptografado, como os outros dados pessoais; o índice
    # cego permite achar a conta pelo e-mail sem texto puro).
    # Sem e-mail, a recuperação é só pelo ADM geral.
    recovery_email: Mapped[str | None] = mapped_column(
        EncryptedText, nullable=True)
    recovery_email_hash: Mapped[str | None] = mapped_column(
        String(64), unique=True, index=True, nullable=True)
    # Senha temporária gerada pelo ADM geral: no primeiro login
    # a pessoa é obrigada a trocar por uma senha só dela.
    must_change_password: Mapped[bool] = mapped_column(
        Boolean, default=False)
    business_id: Mapped[int | None] = mapped_column(
        ForeignKey("businesses.id"), nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow)


class Business(Base):
    """A loja: marca, regra de pontos e localização (para o cartão
    aparecer na tela quando o cliente estiver perto)."""
    __tablename__ = "businesses"
    id: Mapped[int] = mapped_column(primary_key=True)
    slug: Mapped[str] = mapped_column(String(60), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(120))
    reward_label: Mapped[str] = mapped_column(
        String(120), default="um prêmio grátis")   # ex.: "um açaí grátis"
    goal_points: Mapped[int] = mapped_column(Integer, default=10)
    points_per_purchase: Mapped[int] = mapped_column(Integer, default=1)
    welcome_points: Mapped[int] = mapped_column(Integer, default=1)
    # Validade por inatividade DESTA loja (meses sem comprar/pontuar
    # até o cadastro e os pontos serem excluídos). Cada loja define
    # a sua no painel; o padrão continua 3 meses.
    inactivity_months: Mapped[int] = mapped_column(Integer, default=3)
    background_color: Mapped[str] = mapped_column(String(20), default="#14532d")
    foreground_color: Mapped[str] = mapped_column(String(20), default="#ffffff")
    label_color: Mapped[str] = mapped_column(String(20), default="#bbf7d0")
    # Localização da loja para o aviso de proximidade. O ADM
    # digita só o ENDEREÇO no painel; latitude/longitude são
    # detalhe interno, geradas pela geocodificação do endereço
    # (app/geocoding.py) e usadas pela Carteira. Lojas antigas
    # podem ter só coordenadas, sem endereço salvo.
    address: Mapped[str | None] = mapped_column(String(300), nullable=True)
    # Endereço como o buscador reconheceu, para o ADM conferir
    # se achou o lugar certo.
    address_display: Mapped[str | None] = mapped_column(
        String(500), nullable=True)
    latitude: Mapped[float | None] = mapped_column(Float, nullable=True)
    longitude: Mapped[float | None] = mapped_column(Float, nullable=True)
    relevant_text: Mapped[str] = mapped_column(
        String(200), default="Você tem pontos aqui! Passe para aproveitar.")
    # Design do cartão (editável somente pelo ADM/dono no painel)
    logo_text: Mapped[str | None] = mapped_column(String(60), nullable=True)
    strip_symbol: Mapped[str] = mapped_column(String(10), default="★")
    # Logomarca da loja (imagem enviada pelo ADM da loja). Fica NO
    # BANCO, não em arquivo do servidor: no Render o sistema de
    # arquivos é efêmero e a logo sumiria a cada deploy/reinício.
    # Guardada já redimensionada/comprimida pelo servidor, em base64.
    # Sem logo (NULL), as telas mostram a estrela padrão.
    logo_image: Mapped[str | None] = mapped_column(Text, nullable=True)
    logo_content_type: Mapped[str | None] = mapped_column(
        String(40), nullable=True)
    logo_updated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    # Tema de cores das telas (painel + páginas do cliente), em JSON:
    # gerado automaticamente das cores da logomarca ao salvar a logo,
    # ou ajustado manualmente pelo ADM da loja no design. Fica no
    # banco para sobreviver aos deploys do Render. NULL = tema
    # padrão do sistema (loja sem logomarca).
    theme_palette: Mapped[str | None] = mapped_column(Text, nullable=True)
    # padrao | logomarca | manual
    theme_source: Mapped[str] = mapped_column(String(20), default="padrao")
    # Raio (metros) em que o cartão aparece na tela perto da loja
    max_distance_m: Mapped[int] = mapped_column(Integer, default=200)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow)

    customers: Mapped[list["Customer"]] = relationship(back_populates="business")


class Customer(Base):
    __tablename__ = "customers"
    id: Mapped[int] = mapped_column(primary_key=True)
    business_id: Mapped[int] = mapped_column(
        ForeignKey("businesses.id"), index=True)
    name: Mapped[str] = mapped_column(EncryptedText)
    phone: Mapped[str] = mapped_column(EncryptedText)
    phone_hash: Mapped[str | None] = mapped_column(
        String(64), index=True, nullable=True)
    # Índice cego do nome normalizado (sem acento/caixa/espaço
    # extra): reconhece cadastro repetido pelo nome na mesma loja
    # sem guardar o nome em texto puro.
    name_hash: Mapped[str | None] = mapped_column(
        String(64), index=True, nullable=True)
    # Código público do cartão (vai no QR/barcode e no serial do passe).
    card_code: Mapped[str] = mapped_column(String(40), unique=True, index=True)
    # Token secreto do passe (autentica atualizações da Apple Wallet).
    auth_token_hash: Mapped[str] = mapped_column(String(64))
    points: Mapped[int] = mapped_column(Integer, default=0)
    total_earned: Mapped[int] = mapped_column(Integer, default=0)
    total_redeemed: Mapped[int] = mapped_column(Integer, default=0)
    pass_version: Mapped[int] = mapped_column(Integer, default=1)
    # Aceite do aviso de privacidade (LGPD) e dos termos no cadastro.
    # Clientes antigos (antes desta função) ficam com NULL.
    terms_accepted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    terms_version: Mapped[str | None] = mapped_column(
        String(40), nullable=True)
    # Prazo de validade (meses) que valia no aceite/compra mais
    # recente deste cliente. Se a loja encurtar o prazo, quem já
    # estava não é apagado de surpresa: o prazo novo só passa a
    # contar da próxima compra dele. Se a loja alongar, o prazo
    # maior já vale na hora (ver customer_expires_at).
    terms_inactivity_months: Mapped[int | None] = mapped_column(
        Integer, nullable=True)
    # Cartão desativado pela loja (só este cliente): não pontua nem
    # resgata e o relógio de validade dele PAUSA enquanto estiver
    # desativado. paused_seconds acumula o tempo já passado
    # desativado; deactivated_at marca o início da pausa atual.
    # Ao reativar, o prazo restante continua de onde parou.
    card_active: Mapped[bool] = mapped_column(Boolean, default=True)
    deactivated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    paused_seconds: Mapped[int] = mapped_column(Integer, default=0)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    business: Mapped[Business] = relationship(back_populates="customers")


class PointEvent(Base):
    __tablename__ = "point_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    customer_id: Mapped[int] = mapped_column(
        ForeignKey("customers.id"), index=True)
    business_id: Mapped[int] = mapped_column(
        ForeignKey("businesses.id"), index=True)
    delta: Mapped[int] = mapped_column(Integer)  # +ganho / -resgate
    balance_after: Mapped[int] = mapped_column(Integer)
    kind: Mapped[str] = mapped_column(String(30))  # boas_vindas|compra|resgate|ajuste
    actor: Mapped[str] = mapped_column(EncryptedText)
    detail: Mapped[str | None] = mapped_column(EncryptedText, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True)


class PassDevice(Base):
    """Aparelhos iPhone registrados para receber atualização do passe
    (protocolo web service da Apple Wallet)."""
    __tablename__ = "pass_devices"
    id: Mapped[int] = mapped_column(primary_key=True)
    device_library_id: Mapped[str] = mapped_column(String(120), index=True)
    push_token: Mapped[str] = mapped_column(String(200))
    pass_type_id: Mapped[str] = mapped_column(String(120))
    serial_number: Mapped[str] = mapped_column(String(40), index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow)


class CustomerEditRequest(Base):
    """Pedido do ADM para alterar dados do cliente. Só é aplicado
    depois que o próprio cliente aprova na página do cartão dele."""
    __tablename__ = "customer_edit_requests"
    id: Mapped[int] = mapped_column(primary_key=True)
    customer_id: Mapped[int] = mapped_column(
        ForeignKey("customers.id"), index=True)
    business_id: Mapped[int] = mapped_column(
        ForeignKey("businesses.id"), index=True)
    requested_by: Mapped[str] = mapped_column(EncryptedText)
    # Antes -> depois (criptografados, como os dados do cliente).
    old_name: Mapped[str | None] = mapped_column(EncryptedText, nullable=True)
    new_name: Mapped[str | None] = mapped_column(EncryptedText, nullable=True)
    old_phone: Mapped[str | None] = mapped_column(EncryptedText, nullable=True)
    new_phone: Mapped[str | None] = mapped_column(EncryptedText, nullable=True)
    status: Mapped[str] = mapped_column(
        String(20), default="pendente", index=True)  # pendente|aprovada|recusada
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True)
    decided_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)


class AdminAlert(Base):
    """Alerta para o ADM no painel (ex.: cliente a 2 pontos do prêmio).

    status: ativa (não vista) | dispensada (ADM marcou como vista) |
    encerrada (cliente saiu da faixa; se voltar, gera alerta novo).
    """
    __tablename__ = "admin_alerts"
    id: Mapped[int] = mapped_column(primary_key=True)
    customer_id: Mapped[int] = mapped_column(
        ForeignKey("customers.id"), index=True)
    business_id: Mapped[int] = mapped_column(
        ForeignKey("businesses.id"), index=True)
    kind: Mapped[str] = mapped_column(String(30), default="quase_premio")
    points: Mapped[int] = mapped_column(Integer)
    goal_points: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(
        String(20), default="ativa", index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True)
    dismissed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    dismissed_by: Mapped[str | None] = mapped_column(
        EncryptedText, nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(primary_key=True)
    actor: Mapped[str] = mapped_column(EncryptedText)
    action: Mapped[str] = mapped_column(String(120))
    detail: Mapped[str | None] = mapped_column(EncryptedText, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True)


class PasswordResetCode(Base):
    """Código de 6 dígitos enviado ao e-mail cadastrado da loja.

    Vale para os dois caminhos de recuperação: "esqueci minha
    senha" na tela de login e a redefinição iniciada pelo ADM
    geral (que só gera a senha temporária depois que a loja
    informa o código recebido, provando que é ela). O código
    fica guardado só como hash, expira em poucos minutos, é de
    uso único e aceita poucas tentativas erradas.
    """
    __tablename__ = "password_reset_codes"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id"), index=True)
    # esqueci_senha | adm_geral
    purpose: Mapped[str] = mapped_column(String(20), index=True)
    code_hash: Mapped[str] = mapped_column(String(64))
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True)


def _fill_hashes(mapper, connection, target) -> None:
    if hasattr(target, "username"):
        target.username_hash = blind_index(target.username, "username")
        email = (target.recovery_email or "").strip().lower()
        target.recovery_email_hash = blind_index(email, "email") \
            if email else None
    if hasattr(target, "phone"):
        # Telefone e nome comparáveis: o mesmo cadastro é
        # reconhecido com ou sem +55, parênteses, acento e caixa.
        target.phone_hash = blind_index(
            normalize_phone(target.phone), "phone")
        target.name_hash = blind_index(
            normalize_name(target.name), "name")


for _model in (User, Customer):
    event.listen(_model, "before_insert", _fill_hashes)
    event.listen(_model, "before_update", _fill_hashes)


class GeocodeCache(Base):
    """Cache de geocodificação: endereço normalizado -> coordenadas.

    Evita buscar o mesmo endereço de novo no Nominatim (política
    de uso da fonte gratuita) e guarda o endereço reconhecido.
    """
    __tablename__ = "geocode_cache"
    id: Mapped[int] = mapped_column(primary_key=True)
    address_hash: Mapped[str] = mapped_column(
        String(64), unique=True, index=True)
    latitude: Mapped[float] = mapped_column(Float)
    longitude: Mapped[float] = mapped_column(Float)
    display_name: Mapped[str] = mapped_column(String(500), default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow)
