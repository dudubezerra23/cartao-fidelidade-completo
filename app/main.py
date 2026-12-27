from __future__ import annotations

import base64
import calendar
import colorsys
import csv
import hashlib
import html as html_lib
import io
import json
import logging
import re
import secrets
import threading
from types import SimpleNamespace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import qrcode
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import (FileResponse, HTMLResponse, JSONResponse,
                               Response)
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, delete, func, select
from sqlalchemy.orm import Session, sessionmaker

from .brand import FIDELIZA_LOGO_PNG, FIDELIZA_SYMBOL_PNG
from .config import GoogleWalletConfigError, Settings
from .crypto import (blind_index, configure_crypto, normalize_name,
                     normalize_phone)
from .geocoding import (GeocodeNotFound, GeocodeUnavailable,
                        geocode_address, normalize_address)
from .mailer import (EmailNotConfigured, EmailSendFailed,
                     email_last_send, send_recovery_code_email,
                     send_test_email)
from .models import (AdminAlert, AuditLog, Base, Business, Customer,
                     CustomerEditRequest, GeocodeCache, PassDevice,
                     PasswordResetCode, PointEvent, User)
from .push import notify_devices
from .security import (create_token, decode_token, hash_password,
                       hash_token, new_auth_token, new_card_code,
                       verify_password)
from .wallet import (build_pkpass, google_save_url, progress_text,
                     sync_google_wallet_business,
                     sync_google_wallet_customer)

STATIC_DIR = Path(__file__).parent / "static"
logger = logging.getLogger(__name__)

# Limite simples de tentativas de login do cliente (nome +
# telefone na página da loja): no máximo 10 nomes errados para o
# mesmo telefone na mesma loja em 15 minutos; depois disso a
# tela pede para aguardar/falar com a loja. Fica na memória do
# processo (um servidor só no Render) e zera ao reiniciar — é
# para dificultar chute de nome, não para travar cliente real,
# que acerta o próprio nome de primeira.
_login_failures: dict[tuple[int, str], list[datetime]] = {}
_login_failures_lock = threading.Lock()
LOGIN_MAX_FAILURES = 10
LOGIN_WINDOW = timedelta(minutes=15)


def _login_blocked(business_id: int, phone_hash: str) -> bool:
    now = datetime.now(timezone.utc)
    with _login_failures_lock:
        recent = [t for t in _login_failures.get(
            (business_id, phone_hash), []) if now - t < LOGIN_WINDOW]
        _login_failures[(business_id, phone_hash)] = recent
        return len(recent) >= LOGIN_MAX_FAILURES


def _login_failed(business_id: int, phone_hash: str) -> None:
    with _login_failures_lock:
        _login_failures.setdefault(
            (business_id, phone_hash), []).append(
                datetime.now(timezone.utc))


def _login_succeeded(business_id: int, phone_hash: str) -> None:
    with _login_failures_lock:
        _login_failures.pop((business_id, phone_hash), None)


class LoginIn(BaseModel):
    username: str
    password: str


# Recuperação de senha por código de 6 dígitos no e-mail
# cadastrado da loja: validade curta, uso único, poucas
# tentativas erradas e limite de pedidos por conta/IP.
RESET_CODE_MINUTES = 10
RESET_CODE_MAX_ATTEMPTS = 5
RESET_REQUEST_MAX = 5          # pedidos por conta/IP na janela
RESET_REQUEST_WINDOW = timedelta(hours=1)
_reset_requests: dict[str, list[datetime]] = {}
_reset_requests_lock = threading.Lock()


def _reset_request_allowed(key: str) -> bool:
    now = datetime.now(timezone.utc)
    with _reset_requests_lock:
        recent = [t for t in _reset_requests.get(key, [])
                  if now - t < RESET_REQUEST_WINDOW]
        if len(recent) >= RESET_REQUEST_MAX:
            _reset_requests[key] = recent
            return False
        recent.append(now)
        _reset_requests[key] = recent
        return True


EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def normalize_email(value: str | None) -> str:
    return (value or "").strip().lower()


def valid_email(value: str) -> bool:
    return bool(EMAIL_RE.match(value)) and len(value) <= 254


class ForgotPasswordIn(BaseModel):
    # Usuário do painel OU e-mail cadastrado da loja.
    identifier: str = Field(min_length=3, max_length=254)


class ResetPasswordIn(BaseModel):
    identifier: str = Field(min_length=3, max_length=254)
    code: str = Field(min_length=6, max_length=6)
    new_password: str
    confirm_password: str


class RecoveryEmailIn(BaseModel):
    email: str = Field(default="", max_length=254)
    current_password: str


class SuperResetCodeIn(BaseModel):
    # Código que a loja recebeu no e-mail e passou ao ADM geral.
    code: str = Field(min_length=6, max_length=6)


class BusinessIn(BaseModel):
    name: str
    slug: str | None = None
    reward_label: str = "um prêmio grátis"
    goal_points: int = Field(default=10, ge=1)
    points_per_purchase: int = Field(default=1, ge=1)
    welcome_points: int = Field(default=1, ge=0)
    # Validade sem comprar, em meses, definida por cada loja.
    # None = não mexer (formulários de design/localização e
    # clientes antigos não enviam; loja nova nasce com 3).
    inactivity_months: int | None = Field(default=None, ge=1, le=24)
    background_color: str = "#14532d"
    foreground_color: str = "#ffffff"
    label_color: str = "#bbf7d0"
    relevant_text: str = "Você tem pontos aqui! Passe para aproveitar."
    logo_text: str | None = None
    strip_symbol: str = "★"
    # Ajuste manual das cores das telas (só o formulário de design
    # envia; None = não mexer no tema atual).
    theme_primary: str | None = None
    theme_background: str | None = None
    max_distance_m: int = Field(default=200, ge=10, le=5000)
    # None = não mexer (formulários antigos não enviam este campo).
    active: bool | None = None


class SuperBusinessIn(BusinessIn):
    """Cadastro de loja nova pelo ADM geral, já com o ADM da loja."""
    admin_username: str = Field(min_length=3, max_length=60)
    admin_password: str = Field(min_length=8, max_length=200)
    # E-mail do dono/ADM da loja para recuperação de senha
    # (a tela pede; a API aceita vazio por compatibilidade e o
    # painel avisa para cadastrar depois).
    admin_email: str = Field(default="", max_length=254)


class ActiveIn(BaseModel):
    active: bool


class LogoIn(BaseModel):
    # Imagem em base64 (aceita também data URL "data:image/png;base64,...").
    # Vai em JSON para não depender de upload multipart no navegador
    # do celular; o servidor valida formato/tamanho e re-codifica.
    image_base64: str


class LocationIn(BaseModel):
    # Localização da loja SÓ pelo endereço completo: o servidor
    # converte em coordenadas para o aviso de proximidade da
    # Carteira. Endereço vazio limpa a localização.
    address: str = Field(default="", max_length=300)
    max_distance_m: int = Field(default=200, ge=10, le=5000)
    relevant_text: str = Field(
        default="Você tem pontos aqui! Passe para aproveitar.",
        max_length=200)


class DeleteBusinessIn(BaseModel):
    # Confirmação forte: digitar o nome ou o endereço (slug) da loja.
    confirm: str


class ChangePasswordIn(BaseModel):
    current_password: str
    new_password: str
    confirm_password: str


class SignupIn(BaseModel):
    name: str
    phone: str
    # Aceite do aviso de privacidade (LGPD) e dos termos: obrigatório.
    accept_terms: bool = False
    terms_version: str | None = None


class EditRequestIn(BaseModel):
    name: str | None = None
    phone: str | None = None


class EditDecisionIn(BaseModel):
    approve: bool


class PointsIn(BaseModel):
    card_code: str
    points: int | None = None      # vazio = pontos por compra da loja
    detail: str | None = None


class RedeemIn(BaseModel):
    card_code: str


class UserIn(BaseModel):
    username: str
    password: str = Field(min_length=8)
    role: str = "caixa"
    business_id: int | None = None
    email: str = Field(default="", max_length=254)


def _slugify(text: str) -> str:
    import unicodedata
    plain = unicodedata.normalize("NFKD", text).encode(
        "ascii", "ignore").decode()
    slug = re.sub(r"[^a-z0-9]+", "-", plain.lower()).strip("-")
    return slug[:60].strip("-") or "loja"


def _iso(value) -> str | None:
    return value.isoformat() if value else None


# Fuso da loja para datas mostradas/baixadas (validade, planilha).
STORE_TZ = ZoneInfo("America/Bahia")


def _date_br(value) -> str:
    """Data dd/mm/aaaa no fuso da loja (banco guarda em UTC)."""
    if value is None:
        return ""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(STORE_TZ).strftime("%d/%m/%Y")


def _csv_cell(value) -> str:
    """Texto seguro para planilha: célula que começa com =, +, -
    ou @ vira fórmula no Excel/Planilhas; o apóstrofo na frente
    mantém como texto (nome/telefone de cliente é texto livre)."""
    text = "" if value is None else str(value)
    if text[:1] in {"=", "+", "-", "@", "\t", "\r"}:
        return "'" + text
    return text


# Logomarca da loja: PNG, JPG/JPEG ou WEBP de até 1 MB. SVG é
# recusado de propósito: é um arquivo de texto que pode carregar
# script dentro, e logo de loja não precisa disso — exporte em PNG.
# O servidor confere o conteúdo de verdade (não só a extensão),
# redimensiona para no máximo 512 px e re-codifica a imagem antes
# de guardar no banco, então nenhum arquivo estranho é servido
# do jeito que veio.
LOGO_MAX_UPLOAD_BYTES = 1_048_576        # 1 MB no envio
LOGO_MAX_STORED_BYTES = 512 * 1_024      # 512 KB guardado no banco
LOGO_MAX_DIMENSION = 512                 # px, maior lado
LOGO_FORMATS = {"PNG": "image/png", "JPEG": "image/jpeg",
                "WEBP": "image/webp"}
LOGO_FORMAT_ERROR = ("formato não aceito: envie a logomarca em PNG, "
                     "JPG ou WEBP (SVG não é aceito por segurança; "
                     "exporte a logo em PNG)")


def process_logo_image(raw_base64: str) -> tuple[bytes, str]:
    """Valida e normaliza a logomarca enviada. Retorna (bytes, tipo).

    Levanta HTTPException 422 com mensagem clara em pt-BR para
    arquivo grande demais, formato não aceito ou imagem inválida.
    """
    text = (raw_base64 or "").strip()
    if text.startswith("data:"):
        text = text.split(",", 1)[-1]
    try:
        raw = base64.b64decode(text, validate=True)
    except Exception:
        raise HTTPException(422, "não consegui ler a imagem enviada; "
                                 "tente escolher o arquivo de novo")
    if not raw:
        raise HTTPException(422, "nenhuma imagem foi enviada")
    if len(raw) > LOGO_MAX_UPLOAD_BYTES:
        raise HTTPException(
            422, "a imagem é grande demais: envie uma logomarca de "
                 "até 1 MB (PNG, JPG ou WEBP)")
    from PIL import Image, UnidentifiedImageError
    try:
        with Image.open(io.BytesIO(raw)) as probe:
            image_format = probe.format
            probe.verify()
        if image_format not in LOGO_FORMATS:
            raise HTTPException(422, LOGO_FORMAT_ERROR)
        with Image.open(io.BytesIO(raw)) as opened:
            image = opened.copy()
    except HTTPException:
        raise
    except (UnidentifiedImageError, OSError, ValueError):
        raise HTTPException(422, LOGO_FORMAT_ERROR)
    image.thumbnail((LOGO_MAX_DIMENSION, LOGO_MAX_DIMENSION))
    has_alpha = image.mode in ("RGBA", "LA") or (
        image.mode == "P" and "transparency" in image.info)
    # Re-codifica do zero: o que fica guardado é só pixel, sem
    # metadado nem conteúdo escondido do arquivo original.
    for scale in (1.0, 0.75, 0.5, 0.35):
        candidate = image
        if scale < 1.0:
            candidate = image.resize(
                (max(1, round(image.width * scale)),
                 max(1, round(image.height * scale))))
        buffer = io.BytesIO()
        if has_alpha:
            candidate.convert("RGBA").save(buffer, format="PNG",
                                           optimize=True)
            content_type = "image/png"
        else:
            candidate.convert("RGB").save(buffer, format="JPEG",
                                          quality=88, optimize=True)
            content_type = "image/jpeg"
        data = buffer.getvalue()
        if len(data) <= LOGO_MAX_STORED_BYTES:
            return data, content_type
    raise HTTPException(
        422, "não consegui reduzir a imagem o suficiente; envie uma "
             "logomarca menor ou mais simples (PNG, JPG ou WEBP)")


def logo_url(business: Business) -> str | None:
    """Endereço público da logomarca da loja (ou None = estrela).

    O ?v= muda a cada troca, então o navegador busca a logo nova
    sem precisar limpar cache."""
    if not business.logo_image:
        return None
    # Milissegundos: trocar a logo duas vezes seguidas também muda a
    # URL, e o ícone da aba acompanha sem limpar cache.
    version = int(business.logo_updated_at.timestamp() * 1000) \
        if business.logo_updated_at else 0
    return f"/api/public/businesses/{business.slug}/logo?v={version}"


# ---------- tema de cores a partir da logomarca ----------
# Ao salvar a logomarca, o sistema reconhece as cores dela e monta
# a paleta das telas (painel da loja + cadastro/cartão do cliente):
# cor principal (botões/destaques), fundo, superfície dos cartões,
# texto e texto secundário — sempre com contraste legível, mesmo
# se a logo for muito clara ou muito escura. O ADM da loja pode
# ajustar manualmente no design e voltar às cores da logomarca com
# um toque; remover a logo volta ao tema padrão do sistema.
DEFAULT_CARD_COLORS = {"background_color": "#14532d",
                       "foreground_color": "#ffffff",
                       "label_color": "#bbf7d0"}


def _hex_to_rgb(value: str) -> tuple[int, int, int] | None:
    text = (value or "").strip().lstrip("#")
    if len(text) == 3:
        text = "".join(c * 2 for c in text)
    if len(text) != 6:
        return None
    try:
        return tuple(int(text[i:i + 2], 16) for i in (0, 2, 4))
    except ValueError:
        return None


def _rgb_to_hex(rgb) -> str:
    return "#" + "".join(
        f"{max(0, min(255, round(c))):02x}" for c in rgb)


def _luminance(rgb) -> float:
    def channel(c):
        c = c / 255
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = (channel(c) for c in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contrast(rgb_a, rgb_b) -> float:
    light, dark = sorted((_luminance(rgb_a), _luminance(rgb_b)),
                         reverse=True)
    return (light + 0.05) / (dark + 0.05)


def _with_lightness(rgb, lightness: float):
    """Mesma cor (matiz/saturação), outra claridade (0..1)."""
    h, _l, s = colorsys.rgb_to_hls(*(c / 255 for c in rgb))
    r, g, b = colorsys.hls_to_rgb(h, max(0.0, min(1.0, lightness)), s)
    return (r * 255, g * 255, b * 255)


def _lightness(rgb) -> float:
    return colorsys.rgb_to_hls(*(c / 255 for c in rgb))[1]


def _saturation(rgb) -> float:
    return colorsys.rgb_to_hls(*(c / 255 for c in rgb))[2]


def _ensure_contrast(rgb, against, minimum: float = 4.5):
    """Clareia ou escurece a cor até o contraste com `against`
    ficar legível (WCAG AA para texto)."""
    if _contrast(rgb, against) >= minimum:
        return rgb
    # Direção: afastar da claridade do fundo.
    step = 0.04 if _luminance(against) < 0.18 else -0.04
    current = rgb
    for _ in range(30):
        current = _with_lightness(
            current, _lightness(current) + step)
        if _contrast(current, against) >= minimum:
            return current
        if _lightness(current) <= 0.0 or _lightness(current) >= 1.0:
            break
    # Último recurso: preto ou branco, o que contrastar mais.
    black, white = (0, 0, 0), (255, 255, 255)
    return black if _contrast(black, against) >= _contrast(
        white, against) else white


def _card_surface(background_rgb, surface_rgb, dark: bool):
    """Superfície da caixa do cartão do cliente (nome da loja,
    pontos, carimbos e "Faltam X para..."): visivelmente mais
    clara que o fundo da página, para a caixa não se misturar com
    ele. Tema escuro: tom da loja bem mais claro que o fundo e que
    a superfície comum. Tema claro: branco, com a borda do CSS
    separando do fundo clarinho."""
    if not dark:
        return (255, 255, 255)
    card = _with_lightness(
        background_rgb,
        min(0.36, max(_lightness(background_rgb) + 0.16,
                      _lightness(surface_rgb) + 0.09)))
    while _contrast(card, background_rgb) < 1.45 and \
            _lightness(card) < 0.42:
        card = _with_lightness(card, _lightness(card) + 0.03)
    return card


def derive_palette(primary_rgb, background_rgb) -> dict:
    """Paleta completa das telas a partir da cor principal e do
    fundo escolhidos (pela logomarca ou pelo ajuste manual)."""
    dark = _luminance(background_rgb) < 0.18
    background = background_rgb
    if dark:
        surface = _with_lightness(
            background, min(0.30, _lightness(background) + 0.07))
        text_base = _with_lightness(primary_rgb, 0.94)
    else:
        surface = _with_lightness(
            background, min(1.0, _lightness(background) + 0.04))
        if _contrast(surface, background) < 1.05:
            surface = (255, 255, 255)
        text_base = _with_lightness(primary_rgb, 0.14)
    text = _ensure_contrast(text_base, background)
    text = _ensure_contrast(text, surface)
    muted = _ensure_contrast(
        _with_lightness(text, _lightness(text)
                        + (-0.22 if dark else 0.22)), background)
    muted = _ensure_contrast(muted, surface)
    # Botão principal: cor da marca com texto legível em cima.
    primary = _ensure_contrast(primary_rgb, background, minimum=3.0)
    on_primary = max(((0, 0, 0), (255, 255, 255)),
                     key=lambda c: _contrast(c, primary))
    if _contrast(on_primary, primary) < 4.5:
        primary = _ensure_contrast(primary, on_primary)
    primary_dark = _with_lightness(
        primary, _lightness(primary) + (0.10 if dark else -0.10))
    line = _with_lightness(
        background, _lightness(background) + (0.14 if dark else -0.12))
    # Caixa do cartão do cliente mais clara que o fundo da página,
    # com texto legível em cima dela.
    card_surface = _card_surface(background, surface, dark)
    card_surface_text = _ensure_contrast(text, card_surface)
    return {
        "primary": _rgb_to_hex(primary),
        "primary_dark": _rgb_to_hex(primary_dark),
        "on_primary": _rgb_to_hex(on_primary),
        "background": _rgb_to_hex(background),
        "surface": _rgb_to_hex(surface),
        "card_surface": _rgb_to_hex(card_surface),
        "card_surface_text": _rgb_to_hex(card_surface_text),
        "text": _rgb_to_hex(text),
        "muted": _rgb_to_hex(muted),
        "line": _rgb_to_hex(line),
        "dark": dark,
    }


def card_colors_from_palette(palette: dict, primary_rgb,
                             dominant_rgb) -> dict:
    """Cores do cartão de pontos combinando com o tema: fundo
    escuro da marca, texto legível e rótulo na cor de destaque."""
    if palette["dark"]:
        card_bg = _with_lightness(
            dominant_rgb, max(0.08, min(0.20, _lightness(dominant_rgb))))
    else:
        card_bg = _ensure_contrast(
            _with_lightness(primary_rgb,
                            min(0.38, _lightness(primary_rgb))),
            (255, 255, 255))
    foreground = _ensure_contrast((255, 255, 255), card_bg)
    label = _ensure_contrast(
        _with_lightness(primary_rgb, 0.78 if palette["dark"] else 0.85),
        card_bg, minimum=3.0)
    return {"background_color": _rgb_to_hex(card_bg),
            "foreground_color": _rgb_to_hex(foreground),
            "label_color": _rgb_to_hex(label)}


def palette_from_logo_bytes(image_bytes: bytes) -> tuple[dict, dict] | None:
    """Reconhece as cores dominantes da logomarca e devolve
    (paleta das telas, cores do cartão). None se não der para ler."""
    from PIL import Image
    try:
        with Image.open(io.BytesIO(image_bytes)) as opened:
            image = opened.convert("RGBA")
    except Exception:
        return None
    image.thumbnail((160, 160))
    buckets: dict[tuple, list] = {}
    pixels = (image.get_flattened_data()
              if hasattr(image, "get_flattened_data")
              else image.getdata())
    for r, g, b, a in pixels:
        if a < 128:
            continue  # transparente não é cor da marca
        key = (r // 32, g // 32, b // 32)
        bucket = buckets.setdefault(key, [0, 0, 0, 0])
        bucket[0] += 1
        bucket[1] += r
        bucket[2] += g
        bucket[3] += b
    if not buckets:
        return None
    colors = []
    for count, sr, sg, sb in buckets.values():
        colors.append((count, (sr / count, sg / count, sb / count)))
    colors.sort(key=lambda item: item[0], reverse=True)
    dominant = colors[0][1]
    # Cor principal: a cor viva mais presente (ex.: o dourado numa
    # logo escura, o vermelho numa logo de fundo branco). Cor neutra
    # (preto/branco/cinza) só vira principal se não houver cor viva.
    def primary_score(item):
        count, rgb = item
        # "Viveza" da cor: distância entre o canal maior e o menor.
        # Fundo preto/marrom escuro tem viveza quase zero, então o
        # dourado da marca ganha mesmo ocupando menos área.
        chroma = (max(rgb) - min(rgb)) / 255
        return count * (0.05 + chroma ** 1.5)
    primary = max(colors, key=primary_score)[1]
    if _luminance(dominant) < 0.25:
        # Logo escura: telas escuras no tom dela.
        background = _with_lightness(
            dominant, max(0.07, min(0.16, _lightness(dominant))))
    else:
        # Logo clara: fundo bem clarinho no tom da cor principal.
        background = _with_lightness(primary, 0.96)
        if _saturation(background) > 0.35:
            h, _l, _s = colorsys.rgb_to_hls(
                *(c / 255 for c in background))
            r, g, b = colorsys.hls_to_rgb(h, 0.96, 0.35)
            background = (r * 255, g * 255, b * 255)
    palette = derive_palette(primary, background)
    return palette, card_colors_from_palette(palette, primary, dominant)


def business_theme(business: Business) -> dict | None:
    """Paleta guardada da loja (ou None = tema padrão do sistema).
    Paleta salva antes da caixa clara do cartão ganha a superfície
    dela derivada aqui, sem precisar reenviar a logomarca."""
    if not business.theme_palette:
        # Loja nova/sem logomarca: design atual completo, não o
        # visual primário. A paleta padrão também é gravada na
        # subida/criação; aqui é a rede de segurança da leitura.
        return dict(DEFAULT_THEME)
    try:
        palette = json.loads(business.theme_palette)
    except (ValueError, TypeError):
        return dict(DEFAULT_THEME)
    if not isinstance(palette, dict):
        return dict(DEFAULT_THEME)
    if not palette.get("card_surface") or \
            not palette.get("card_surface_text"):
        background = _hex_to_rgb(palette.get("background", ""))
        surface = _hex_to_rgb(palette.get("surface", "")) or background
        text = _hex_to_rgb(palette.get("text", ""))
        if background is not None and text is not None:
            card_surface = _card_surface(
                background, surface, bool(palette.get("dark")))
            palette = {**palette,
                       "card_surface": _rgb_to_hex(card_surface),
                       "card_surface_text": _rgb_to_hex(
                           _ensure_contrast(text, card_surface))}
    return palette


# Tema padrão COMPLETO do sistema (design atual): loja nova ou sem
# logomarca nasce com a paleta inteira — painel, cadastro e cartão
# com o mesmo visual das lojas com tema, nunca o visual primário
# cru do CSS. Ao salvar a logomarca, as cores dela substituem.
DEFAULT_THEME = derive_palette(_hex_to_rgb("#1d7a4f"),
                               _hex_to_rgb("#f6f2e9"))


def ensure_default_theme(business: Business) -> None:
    """Loja sem paleta ganha o tema padrão completo do sistema."""
    if not business.theme_palette:
        business.theme_palette = json.dumps(DEFAULT_THEME)
        if not business.theme_source:
            business.theme_source = "padrao"


def apply_logo_palette(business: Business, image_bytes: bytes) -> bool:
    """Gera e guarda a paleta das cores da logomarca (telas +
    cartão). Retorna False se a imagem não puder ser lida."""
    result = palette_from_logo_bytes(image_bytes)
    if result is None:
        return False
    palette, card_colors = result
    business.theme_palette = json.dumps(palette)
    business.theme_source = "logomarca"
    for field_name, value in card_colors.items():
        setattr(business, field_name, value)
    return True


# Versão do aviso de privacidade/termos mostrada no cadastro. Se o
# texto mudar, troque a versão: o aceite de cada cliente guarda qual
# versão ele aceitou e quando.
TERMS_VERSION = "2026-12-26-v6"


def terms_text(business_name: str, inactivity_months: int = 3) -> str:
    return (
        f"Aviso de privacidade (LGPD) e termos de responsabilidade — "
        f"{business_name}\n\n"
        "1. O que coletamos: seu nome e seu telefone/WhatsApp, informados "
        "por você neste cadastro, além dos pontos que você ganha e resgata "
        "no programa de fidelidade.\n"
        "2. Para que usamos: somente para identificar seu cartão, contar "
        "seus pontos, liberar seu prêmio e falar com você sobre o programa "
        "(por exemplo, avisar quando estiver perto de resgatar). Não "
        "vendemos seus dados nem usamos para outra finalidade.\n"
        "3. Como guardamos: nome e telefone ficam criptografados no banco "
        "de dados e só a loja acessa, com login e senha. O administrador "
        "desta loja pode baixar a lista dos clientes dela (nome, "
        "telefone e pontos) para cuidar do programa; essa lista é só "
        "da loja, não é compartilhada com outras lojas nem com o "
        "administrador do sistema.\n"
        "4. Seus direitos (LGPD): você pode pedir para ver, corrigir ou "
        "apagar seus dados a qualquer momento, falando com a loja. Se "
        "pedir para apagar, seu cartão e seus pontos são encerrados.\n"
        "5. Termos do programa: os pontos são pessoais e intransferíveis, "
        "valem só nesta loja e não viram dinheiro. A loja pode ajustar "
        "regras, meta e prêmio do programa, avisando no próprio cartão. "
        "Ao resgatar, os pontos da meta são descontados do saldo.\n"
        "6. Responsabilidade: confira se seu nome e telefone estão certos "
        "no cadastro — é por eles que a loja identifica seu cartão. "
        "Guarde o link/QR do seu cartão: quem tiver acesso a ele pode ver "
        "seus pontos.\n"
        f"7. Validade por uso: se você ficar {inactivity_months} "
        f"{'mês' if inactivity_months == 1 else 'meses'} sem "
        "comprar/pontuar nesta loja (contados do cadastro ou da última "
        "compra/resgate, o que for mais recente), seu cadastro e seus "
        "pontos são excluídos automaticamente. Para voltar a "
        "participar, é só se cadastrar de novo e começar a juntar "
        "pontos do zero. A data limite aparece no seu cartão e é "
        "renovada a cada compra. Se a loja desativar o seu cartão, o "
        "prazo de validade pausa enquanto ele estiver desativado e "
        "continua de onde parou quando for reativado.\n"
        "8. Câmera para ler o QR Code: no painel da loja, a equipe "
        "pode usar a câmera do aparelho (celular ou computador) só "
        "para ler o QR Code do seu cartão e lançar seus pontos. A "
        "imagem da câmera é processada no próprio aparelho, não é "
        "gravada, não é enviada para o servidor e a câmera é "
        "desligada assim que o código é lido ou a tela é fechada. "
        "Se preferir, a loja pode digitar o código do cartão em vez "
        "de usar a câmera.\n"
        "9. Aviso ao passar perto da loja: se você salvar o cartão "
        "na Carteira do celular, o próprio aparelho pode mostrar o "
        "cartão na tela quando você estiver perto do endereço da "
        "loja. Quem percebe a proximidade é a Carteira do seu "
        "celular; a loja e este sistema não coletam nem acompanham "
        "a sua localização.\n\n"
        "Ao marcar a caixa de aceite e criar o cartão, você confirma que "
        "leu este aviso e concorda com o uso dos seus dados como descrito "
        "acima.")


# Expiração por inatividade: cliente que ficar o prazo da loja
# (meses corridos, padrão 3, cada loja define o seu) sem atualizar
# o cartão perde pontos E cadastro, e precisa se cadastrar de
# novo. O prazo conta da atividade mais recente entre o cadastro e
# o último evento de pontos (boas-vindas, compra, resgate ou
# ajuste). Edição de dados aprovada NÃO renova o prazo.
# Regra da troca de prazo (sem apagar ninguém de surpresa): o
# cliente guarda o prazo que valia no aceite/última compra
# (terms_inactivity_months). Se a loja ENCURTAR, o prazo novo só
# passa a contar da próxima compra dele; se ALONGAR, o prazo
# maior já vale na hora. Cadastro novo já nasce no prazo atual.
INACTIVITY_MONTHS = 3  # padrão de loja nova
# De quanto em quanto tempo o servidor confere quem venceu (além de
# conferir na subida). No Render gratuito o serviço dorme; ao acordar,
# a primeira requisição dispara a limpeza se já passou o intervalo.
INACTIVITY_PURGE_INTERVAL = timedelta(hours=6)


def _months_label(months: int) -> str:
    return f"{months} {'mês' if months == 1 else 'meses'}"


def inactivity_notice(months: int) -> str:
    return (
        f"⏰ Validade do cartão: se você ficar {_months_label(months)} "
        "sem comprar/pontuar nesta loja, seu cadastro e seus pontos "
        "serão excluídos automaticamente e você precisará se "
        "cadastrar de novo, começando do zero. Cada compra renova o "
        "prazo — a data limite aparece no seu cartão.")


INACTIVITY_NOTICE = inactivity_notice(INACTIVITY_MONTHS)


def _as_utc(value: datetime) -> datetime:
    """SQLite devolve datetime sem fuso; trata como UTC."""
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def add_months(value: datetime, months: int) -> datetime:
    """Soma meses corridos (ex.: 31/jan + 3 meses = 30/abr)."""
    month = value.month - 1 + months
    year = value.year + month // 12
    month = month % 12 + 1
    day = min(value.day, calendar.monthrange(year, month)[1])
    return value.replace(year=year, month=month, day=day)


def business_inactivity_months(business) -> int:
    months = getattr(business, "inactivity_months", None) or INACTIVITY_MONTHS
    return max(1, min(24, int(months)))


def effective_inactivity_months(business, customer: Customer) -> int:
    """Prazo que vale para ESTE cliente agora (regra da troca)."""
    current = business_inactivity_months(business)
    accepted = getattr(customer, "terms_inactivity_months", None)
    if accepted:
        return max(int(accepted), current)
    return current


def customer_last_activity(db, customer: Customer) -> datetime:
    last_event = db.scalar(select(func.max(PointEvent.created_at)).where(
        PointEvent.customer_id == customer.id))
    candidates = [_as_utc(customer.created_at)]
    if last_event is not None:
        candidates.append(_as_utc(last_event))
    return max(candidates)


def customer_expires_at(db, customer: Customer, business=None,
                        now: datetime | None = None) -> datetime:
    """Data limite do cliente, com o relógio pausado enquanto o
    cartão estiver desativado pela loja: o tempo desativado é
    somado ao prazo, então o restante continua de onde parou ao
    reativar — e cartão desativado nunca vence na pausa."""
    if business is None:
        business = db.get(Business, customer.business_id)
    months = effective_inactivity_months(business, customer)
    deadline = add_months(customer_last_activity(db, customer), months)
    deadline += timedelta(seconds=customer.paused_seconds or 0)
    if customer.deactivated_at is not None:
        now = now or datetime.now(timezone.utc)
        deadline += now - _as_utc(customer.deactivated_at)
    return deadline


def delete_customer(db, customer: Customer) -> None:
    """Apaga o cliente e tudo dele, sem tocar em mais ninguém."""
    db.execute(delete(PassDevice).where(
        PassDevice.serial_number == customer.card_code))
    db.execute(delete(AdminAlert).where(
        AdminAlert.customer_id == customer.id))
    db.execute(delete(CustomerEditRequest).where(
        CustomerEditRequest.customer_id == customer.id))
    db.execute(delete(PointEvent).where(
        PointEvent.customer_id == customer.id))
    db.delete(customer)


def purge_expired_customers(db, now: datetime | None = None) -> int:
    """Exclui quem passou do prazo da loja sem pontuar (cartão
    desativado não vence: o relógio dele está pausado). Auditoria só com a
    quantidade, sem nenhum dado pessoal. Retorna quantos saíram."""
    now = now or datetime.now(timezone.utc)
    expired = [c for c in db.scalars(select(Customer)).all()
               if c.card_active is not False
               and customer_expires_at(db, c, now=now) <= now]
    for customer in expired:
        delete_customer(db, customer)
    if expired:
        db.add(AuditLog(actor="sistema",
                        action="excluir_clientes_inativos",
                        detail=f"{len(expired)} cliente(s) sem pontuar "
                               "dentro do prazo de validade da loja"))
    db.commit()
    return len(expired)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    configure_crypto(settings.data_encryption_key or settings.secret_key)
    settings.ensure_sqlite_dir()
    engine = create_engine(
        settings.database_url,
        connect_args={"check_same_thread": False}
        if settings.database_url.startswith("sqlite") else {},
        pool_pre_ping=True)
    Base.metadata.create_all(engine)
    # Migração leve: colunas de design/localização em bancos antigos.
    from sqlalchemy import inspect as _inspect, text as _text
    _insp = _inspect(engine)
    if _insp.has_table("businesses"):
        _existing = {c["name"] for c in _insp.get_columns("businesses")}
        with engine.begin() as _conn:
            for _name, _type in [("logo_text", "VARCHAR(60)"),
                                 ("strip_symbol", "VARCHAR(10) DEFAULT '★'"),
                                 ("max_distance_m", "INTEGER DEFAULT 200"),
                                 # Logomarca no banco (aditiva): lojas
                                 # existentes começam sem logo, com a
                                 # estrela padrão, sem perder nada.
                                 ("logo_image", "TEXT"),
                                 ("logo_content_type", "VARCHAR(40)"),
                                 ("logo_updated_at", "TIMESTAMP"),
                                 # Tema de cores das telas (aditiva):
                                 # lojas existentes começam no padrão
                                 # e quem já tem logo ganha a paleta
                                 # dela na subida (abaixo).
                                 ("theme_palette", "TEXT"),
                                 ("theme_source",
                                  "VARCHAR(20) DEFAULT 'padrao'"),
                                 # Validade por loja (aditiva): lojas
                                 # existentes começam com 3 meses.
                                 ("inactivity_months",
                                  "INTEGER DEFAULT 3"),
                                 # Endereço da loja (aditiva): lojas
                                 # antigas podem ter só coordenadas.
                                 ("address", "VARCHAR(300)"),
                                 ("address_display",
                                  "VARCHAR(500)")]:
                if _name not in _existing:
                    _conn.execute(_text(
                        f"ALTER TABLE businesses ADD COLUMN {_name} {_type}"))
    # Migração leve: aceite de termos em bancos antigos (aditiva, sem
    # apagar nada). As tabelas novas (pedidos de edição e alertas) são
    # criadas pelo create_all acima.
    if _insp.has_table("customers"):
        _existing = {c["name"] for c in _insp.get_columns("customers")}
        with engine.begin() as _conn:
            for _name, _type in [("terms_accepted_at", "TIMESTAMP"),
                                 ("terms_version", "VARCHAR(40)"),
                                 # Nome comparável + cartão
                                 # desativável com relógio pausado
                                 # (aditivas, ninguém perde nada).
                                 ("name_hash", "VARCHAR(64)"),
                                 ("terms_inactivity_months", "INTEGER"),
                                 ("card_active",
                                  "BOOLEAN DEFAULT TRUE"),
                                 ("deactivated_at", "TIMESTAMP"),
                                 ("paused_seconds",
                                  "INTEGER DEFAULT 0")]:
                if _name not in _existing:
                    _conn.execute(_text(
                        f"ALTER TABLE customers ADD COLUMN {_name} {_type}"))
    # Migração leve: versão da senha em bancos antigos (aditiva).
    # Quem já existe começa na versão 1 e os tokens já emitidos (sem
    # "pv") continuam valendo até a primeira troca de senha.
    if _insp.has_table("users"):
        _existing = {c["name"] for c in _insp.get_columns("users")}
        with engine.begin() as _conn:
            for _name, _type in [
                    ("password_version", "INTEGER DEFAULT 1"),
                    # Recuperação de senha (aditivas): lojas
                    # existentes começam sem e-mail cadastrado e
                    # o painel avisa para cadastrar, sem travar.
                    ("recovery_email", "TEXT"),
                    ("recovery_email_hash", "VARCHAR(64)"),
                    ("must_change_password", "BOOLEAN DEFAULT FALSE")]:
                if _name not in _existing:
                    _conn.execute(_text(
                        f"ALTER TABLE users ADD COLUMN {_name} {_type}"))
    session_factory = sessionmaker(bind=engine, autoflush=False,
                                   expire_on_commit=False)

    app = FastAPI(title="Fideliza", version="1.0.0")
    app.state.settings = settings
    app.state.session_factory = session_factory
    app.state.last_inactivity_purge = None

    @app.middleware("http")
    async def purge_inactive_customers(request: Request, call_next):
        """Timer de inatividade: confere na subida (abaixo) e depois
        no máximo a cada INACTIVITY_PURGE_INTERVAL, aproveitando as
        requisições — assim funciona mesmo no Render gratuito, que
        dorme: ao acordar, a primeira visita limpa quem venceu."""
        now = datetime.now(timezone.utc)
        last = app.state.last_inactivity_purge
        if last is None or now - last >= INACTIVITY_PURGE_INTERVAL:
            # Marca antes de rodar: trava contra rodar toda hora e
            # contra duas requisições simultâneas dispararem juntas.
            app.state.last_inactivity_purge = now
            try:
                with session_factory() as db:
                    purge_expired_customers(db, now)
            except Exception:
                pass  # limpeza nunca pode derrubar uma requisição
        return await call_next(request)

    # Loja de demonstração + admin inicial (primeira subida).
    with session_factory() as db:
        # Loja de demonstração só na primeira subida (banco vazio).
        # Se o ADM geral excluir todas as lojas, ela NÃO ressuscita
        # no reinício: já existe usuário, então não é primeira subida.
        if db.scalar(select(func.count(Business.id))) == 0 and \
                db.scalar(select(func.count(User.id))) == 0:
            db.add(Business(
                slug="acai-do-cais", name="Açaí do Cais",
                reward_label="um açaí grátis", goal_points=10,
                latitude=-12.9777, longitude=-38.5016,
                relevant_text="Tá aqui perto? Você tem pontos no Açaí do Cais!"))
            db.commit()
        if settings.admin_password and \
                db.scalar(select(func.count(User.id))) == 0:
            business = db.scalar(select(Business).order_by(Business.id))
            db.add(User(username=settings.admin_username,
                        password_hash=hash_password(settings.admin_password),
                        role="superadmin",
                        business_id=business.id if business else None))
            db.commit()
        # ADM geral (dono do sistema): promovido automaticamente na
        # subida, sem trocar senha e sem passo manual no Render.
        # Regra segura (correção de 2026-12-24, caso real: dono com
        # usuário "ADMIN" em maiúsculas e papel antigo "caixa" não
        # via a tela geral):
        # 1. Se já existe um superadmin, ninguém mais é promovido —
        #    assim um ADM de loja chamado "admin"/"Admin" criado
        #    depois pela tela geral nunca vira dono do sistema.
        # 2. Sem superadmin, promove o usuário MAIS ANTIGO cujo nome
        #    case com SUPER_ADMIN_USERNAME/ADMIN_USERNAME sem
        #    diferenciar maiúsculas/minúsculas (comparação no nome
        #    descriptografado, não só no blind_index), qualquer que
        #    seja o papel antigo dele (admin ou caixa).
        # 3. Se nenhum nome casar (ex.: ADMIN_USERNAME no Render
        #    diferente do usuário real do dono) e ainda não há
        #    superadmin, promove o usuário mais antigo do sistema:
        #    sem dono, o primeiro usuário criado é o dono; lojas
        #    criadas pela tela geral só existem se já houver dono,
        #    então nenhum ADM de loja é atingido por esta regra.
        owner_username = (settings.super_admin_username
                          or settings.admin_username).strip().lower()
        has_super = db.scalar(select(func.count(User.id)).where(
            User.role == "superadmin")) > 0
        if not has_super:
            users = list(db.scalars(select(User).order_by(User.id)))
            owner = next(
                (u for u in users
                 if (u.username or "").strip().lower() == owner_username),
                None) if owner_username else None
            if owner is None and users:
                owner = users[0]
            if owner is not None:
                owner.role = "superadmin"
                db.add(AuditLog(actor="sistema",
                                action="promoveu_adm_geral",
                                detail=owner.username))
                db.commit()
        # Loja que já tinha logomarca antes desta função ganha a
        # paleta das cores dela agora, sem precisar reenviar a logo.
        # Quem ajustou manualmente não é tocado.
        for business in db.scalars(select(Business).where(
                Business.logo_image.is_not(None),
                Business.theme_palette.is_(None))).all():
            try:
                apply_logo_palette(
                    business, base64.b64decode(business.logo_image))
            except Exception:
                pass  # tema nunca pode derrubar a subida
        # Loja criada antes do tema (ou sem logomarca) ganha o
        # design atual completo, não o visual primário.
        for business in db.scalars(select(Business)).all():
            ensure_default_theme(business)
        # Clientes antigos: índice de telefone normalizado para
        # o cadastro reconhecer duplicado em qualquer formato
        # (o nome não é parâmetro de duplicado).
        for customer in db.scalars(select(Customer)).all():
            name_hash = blind_index(normalize_name(customer.name), "name")
            phone_hash = blind_index(
                normalize_phone(customer.phone), "phone")
            if customer.name_hash != name_hash:
                customer.name_hash = name_hash
            if customer.phone_hash != phone_hash:
                customer.phone_hash = phone_hash
        db.commit()
        # Timer de inatividade na subida: quem venceu o prazo da
        # loja enquanto o servidor dormia/estava desligado sai agora.
        purge_expired_customers(db)
        app.state.last_inactivity_purge = datetime.now(timezone.utc)

    def get_db():
        with session_factory() as db:
            yield db

    def current_user(request: Request,
                     authorization: str | None = Header(default=None),
                     db: Session = Depends(get_db)) -> User:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "faça login")
        try:
            payload = decode_token(authorization[7:], settings.secret_key)
        except Exception:
            raise HTTPException(401, "token inválido ou expirado")
        user = db.get(User, int(payload["sub"]))
        if user is None or not user.active:
            raise HTTPException(401, "usuário inativo")
        # Troca de senha invalida as outras sessões: o token carrega a
        # versão da senha e ela precisa ser a atual. Tokens antigos,
        # emitidos antes desta função (sem "pv"), valem como versão 1.
        if int(payload.get("pv", 1)) != (user.password_version or 1):
            raise HTTPException(
                401, "senha alterada; faça login de novo")
        # Loja desativada pelo ADM geral: a equipe dela perde o acesso
        # na hora, mesmo com token válido. O ADM geral nunca é barrado.
        if user.role != "superadmin" and user.business_id:
            business = db.get(Business, user.business_id)
            if business is not None and not business.active:
                raise HTTPException(
                    403, "esta loja foi desativada pelo administrador "
                         "do sistema")
        # Senha temporária (redefinição pelo ADM geral): no
        # primeiro login a pessoa só consegue ver quem é e trocar
        # a senha por uma só dela; o resto do painel espera.
        if user.must_change_password and request.url.path not in {
                "/api/auth/me", "/api/auth/change-password"}:
            raise HTTPException(
                403, "troque a senha temporária por uma senha sua "
                     "para continuar")
        return user

    def is_super(user: User) -> bool:
        return user.role == "superadmin"

    def require_admin(user: User = Depends(current_user)) -> User:
        """ADM da loja ou ADM geral (configurações da loja)."""
        if user.role not in {"admin", "superadmin"}:
            raise HTTPException(403, "somente o dono/ADM faz isso")
        return user

    def require_superadmin(user: User = Depends(current_user)) -> User:
        if user.role != "superadmin":
            raise HTTPException(
                403, "somente o ADM geral (dono do sistema) faz isso")
        return user

    def ensure_business_access(user: User, business_id: int) -> None:
        """Isolamento entre lojas no painel operacional: TODO usuário,
        inclusive o ADM geral, só enxerga e altera a loja vinculada ao
        próprio login. O ADM geral gerencia as lojas (criar/ativar/
        desativar/excluir) na seção própria /api/super/*, mas não vê
        clientes, alertas nem pontos das lojas dos outros."""
        if not user.business_id:
            raise HTTPException(
                403, "você não tem uma loja vinculada ao seu login; "
                     "use a seção ADM geral para gerenciar as lojas")
        if user.business_id != business_id:
            raise HTTPException(403, "isso é de outra loja")

    def ensure_logo_access(user: User, business_id: int) -> None:
        """Logomarca é de cada loja: só o ADM da própria loja altera
        ou remove a dela. Pedido de Eduardo em 2026-12-25: o ADM
        geral NÃO tem acesso à troca de logomarca das lojas que
        gerencia — cada loja cuida da própria marca. Ele só altera
        a da loja vinculada ao login dele, onde é o ADM daquela
        loja. Caixa nunca (require_admin já barra)."""
        ensure_business_access(user, business_id)

    def audit(db, actor, action, detail=None):
        db.add(AuditLog(actor=actor, action=action, detail=detail))

    # ---------- recuperação de senha ----------
    def find_user_by_identifier(db, identifier: str) -> User | None:
        """Acha o login pelo usuário OU pelo e-mail de recuperação,
        sem revelar para fora se a conta existe."""
        ident = (identifier or "").strip()
        if not ident:
            return None
        user = db.scalar(select(User).where(
            User.username_hash == blind_index(ident, "username")))
        if user is None and "@" in ident:
            user = db.scalar(select(User).where(
                User.recovery_email_hash == blind_index(
                    normalize_email(ident), "email")))
        return user

    def issue_reset_code(db, user: User, purpose: str) -> str:
        """Gera o código de 6 dígitos, guarda só o hash e invalida
        os códigos anteriores ainda não usados deste caminho."""
        for old in db.scalars(select(PasswordResetCode).where(
                PasswordResetCode.user_id == user.id,
                PasswordResetCode.purpose == purpose,
                PasswordResetCode.used_at.is_(None))).all():
            old.used_at = datetime.now(timezone.utc)
        code = f"{secrets.randbelow(1_000_000):06d}"
        db.add(PasswordResetCode(
            user_id=user.id, purpose=purpose,
            code_hash=hash_token(f"{user.id}:{purpose}:{code}"),
            expires_at=datetime.now(timezone.utc)
            + timedelta(minutes=RESET_CODE_MINUTES)))
        db.commit()
        return code

    def check_reset_code(db, user: User, purpose: str,
                         code: str) -> bool:
        """Confere o código: validade curta, uso único e limite de
        tentativas erradas. Código certo é consumido na hora."""
        row = db.scalar(select(PasswordResetCode).where(
            PasswordResetCode.user_id == user.id,
            PasswordResetCode.purpose == purpose,
            PasswordResetCode.used_at.is_(None))
            .order_by(PasswordResetCode.id.desc()))
        if row is None:
            return False
        now = datetime.now(timezone.utc)
        expires = row.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if now > expires or row.attempts >= RESET_CODE_MAX_ATTEMPTS:
            row.used_at = now
            db.commit()
            return False
        expected = hash_token(f"{user.id}:{purpose}:{(code or '').strip()}")
        if not secrets.compare_digest(expected, row.code_hash):
            row.attempts = (row.attempts or 0) + 1
            if row.attempts >= RESET_CODE_MAX_ATTEMPTS:
                row.used_at = now
            db.commit()
            return False
        row.used_at = now
        db.commit()
        return True

    def send_code_to_user(db, user: User, purpose: str) -> None:
        """Envia o código ao e-mail cadastrado. Levanta
        EmailNotConfigured/EmailSendFailed sem vazar nada."""
        business = db.get(Business, user.business_id) \
            if user.business_id else None
        code = issue_reset_code(db, user, purpose)
        send_recovery_code_email(
            settings, user.recovery_email, code,
            business.name if business else None,
            purpose=purpose, valid_minutes=RESET_CODE_MINUTES)

    def validate_new_password(new_password: str,
                              confirm_password: str,
                              current_password: str | None = None):
        if len(new_password) < 8:
            raise HTTPException(
                422, "a nova senha precisa de pelo menos 8 caracteres")
        if new_password != confirm_password:
            raise HTTPException(
                422, "a confirmação não é igual à nova senha")
        if current_password is not None \
                and new_password == current_password:
            raise HTTPException(
                422, "a nova senha precisa ser diferente da atual")

    def base_url(request: Request) -> str:
        return settings.public_base_url or str(request.base_url).rstrip("/")

    def business_or_404(db, slug: str) -> Business:
        business = db.scalar(select(Business).where(
            Business.slug == slug, Business.active.is_(True)))
        if business is None:
            raise HTTPException(404, "loja não encontrada")
        return business

    def customer_or_404(db, card_code: str) -> Customer:
        customer = db.scalar(select(Customer).where(
            Customer.card_code == card_code.strip().upper(),
            Customer.active.is_(True)))
        if customer is None:
            raise HTTPException(404, "cartão não encontrado")
        business = db.get(Business, customer.business_id)
        if customer.card_active is not False and \
                customer_expires_at(db, customer, business) \
                <= datetime.now(timezone.utc):
            # Passou do prazo da loja sem pontuar: cadastro e
            # pontos excluídos; para voltar, cadastra do zero.
            # Cartão desativado não vence: relógio pausado.
            delete_customer(db, customer)
            db.add(AuditLog(actor="sistema",
                            action="excluir_clientes_inativos",
                            detail="1 cliente(s) sem pontuar dentro "
                                   "do prazo de validade da loja"))
            db.commit()
            raise HTTPException(
                404, "cartão expirado por inatividade: cadastre-se de "
                     "novo na loja para começar do zero")
        return customer

    def card_payload(db, business, customer, request) -> dict:
        return {
            "business": {"name": business.name, "slug": business.slug,
                         "reward_label": business.reward_label,
                         "goal_points": business.goal_points,
                         "strip_symbol": business.strip_symbol or "★",
                         "logo_url": logo_url(business),
                         "theme": business_theme(business),
                         "background_color": business.background_color,
                         "foreground_color": business.foreground_color},
            "customer": {"name": customer.name,
                         "card_code": customer.card_code,
                         "points": customer.points,
                         "card_active": customer.card_active is not False,
                         "deactivated_at": _iso(customer.deactivated_at),
                         "expires_at": _iso(customer_expires_at(
                             db, customer, business)),
                         "inactivity_months": effective_inactivity_months(
                             business, customer),
                         "inactivity_notice": inactivity_notice(
                             effective_inactivity_months(
                                 business, customer)),
                         "progress": progress_text(business, customer,
                                               include_row=False),
                         "reward_ready": customer.points >= business.goal_points},
            "apple_wallet_ready": settings.apple_wallet_ready,
            "google_wallet_ready": settings.google_wallet_ready,
            "apple_pass_url": f"/api/cards/{customer.card_code}/apple.pkpass",
            "google_save_url": f"/api/cards/{customer.card_code}/google",
            "customer_qr_url": f"/api/cards/{customer.card_code}/qr",
        }

    def bump_and_notify(db, customer: Customer) -> None:
        customer.pass_version += 1
        customer.updated_at = datetime.now(timezone.utc)
        db.flush()
        tokens = [d.push_token for d in db.scalars(select(PassDevice).where(
            PassDevice.serial_number == customer.card_code)).all()]
        notify_devices(settings, tokens)

    # ---- atualização do cartão salvo na Google Wallet ----
    # Salvar o cartão é só a foto do momento; sem avisar o Google, o
    # saldo fica congelado no aparelho. A sincronização roda depois
    # do commit, em thread separada com timeout curto no cliente
    # HTTP, para nunca travar nem quebrar a venda no caixa: falha
    # vira só log. Os dados vão em snapshot simples, sem objeto do
    # banco, porque a sessão já fechou quando a thread roda.
    def business_snapshot(business: Business) -> SimpleNamespace:
        return SimpleNamespace(
            slug=business.slug, name=business.name,
            reward_label=business.reward_label,
            goal_points=business.goal_points,
            strip_symbol=business.strip_symbol,
            background_color=business.background_color,
            latitude=business.latitude, longitude=business.longitude,
            logo_image=business.logo_image,
            logo_updated_at=business.logo_updated_at)

    def customer_snapshot(customer: Customer) -> SimpleNamespace:
        return SimpleNamespace(
            card_code=customer.card_code, name=customer.name,
            points=customer.points,
            card_active=customer.card_active is not False)

    def schedule_google_customer_sync(business, customer,
                                      request=None) -> None:
        if not settings.google_wallet_ready:
            return
        args = (settings, business_snapshot(business),
                customer_snapshot(customer),
                settings.public_base_url
                or (base_url(request) if request is not None else ""))
        if settings.google_wallet_update_inline:
            sync_google_wallet_customer(*args)
        else:
            threading.Thread(
                target=sync_google_wallet_customer, args=args,
                daemon=True, name="google-wallet-sync").start()

    def schedule_google_business_sync(db, business, request=None) -> None:
        if not settings.google_wallet_ready:
            return
        customers = [customer_snapshot(c) for c in db.scalars(
            select(Customer).where(
                Customer.business_id == business.id,
                Customer.active.is_(True))).all()]
        args = (settings, business_snapshot(business), customers,
                settings.public_base_url
                or (base_url(request) if request is not None else ""))
        if settings.google_wallet_update_inline:
            sync_google_wallet_business(*args)
        else:
            threading.Thread(
                target=sync_google_wallet_business, args=args,
                daemon=True, name="google-wallet-sync").start()

    def qr_data_uri(url: str) -> str:
        buffer = io.BytesIO()
        qrcode.make(url).save(buffer, format="PNG")
        return ("data:image/png;base64,"
                + base64.b64encode(buffer.getvalue()).decode())

    def refresh_near_reward_alert(db, business, customer) -> bool:
        """Alerta do ADM quando o cliente fica a exatamente 2 pontos
        do prêmio. Não duplica enquanto ele continuar nessa faixa
        (mesmo se o ADM dispensar); se sair da faixa, o alerta é
        encerrado e, se voltar, um novo é gerado.
        Retorna True se um alerta novo foi criado."""
        near = (business.goal_points > 2
                and customer.points == business.goal_points - 2)
        open_alerts = db.scalars(select(AdminAlert).where(
            AdminAlert.customer_id == customer.id,
            AdminAlert.kind == "quase_premio",
            AdminAlert.status.in_(["ativa", "dispensada"]))).all()
        if not near:
            for alert in open_alerts:
                alert.status = "encerrada"
            return False
        if open_alerts:
            return False
        db.add(AdminAlert(customer_id=customer.id,
                          business_id=business.id, kind="quase_premio",
                          points=customer.points,
                          goal_points=business.goal_points,
                          status="ativa"))
        db.flush()
        return True

    # ---------- páginas ----------
    # Sem cache nas páginas e nos arquivos da tela: depois de uma
    # atualização, o celular precisa mostrar a versão nova na hora,
    # sem o dono ter que limpar o cache do navegador (foi assim que
    # a seção de logomarca "não apareceu" para o Eduardo no iPhone).
    NO_CACHE = {"Cache-Control": "no-cache, no-store, must-revalidate",
                "Pragma": "no-cache", "Expires": "0"}

    @app.get("/")
    def home():
        return FileResponse(STATIC_DIR / "index.html", headers=NO_CACHE)

    @app.get("/favicon.ico")
    def favicon_ico():
        # Navegador pede /favicon.ico sozinho: responde o ícone
        # padrão do produto (símbolo Fideliza), nunca o globo
        # genérico. Nas páginas da loja o <link rel="icon"> aponta
        # para a logomarca dela e tem prioridade sobre este.
        return Response(FIDELIZA_SYMBOL_PNG,
                        media_type="image/png", headers=NO_CACHE)

    @app.get("/admin")
    def admin_page():
        # O login fica no navegador, então quem troca o ícone da aba
        # pela logomarca da loja vinculada é o JavaScript do painel
        # (setFavicon em app.js); sem logo/loja fica o padrão.
        return FileResponse(STATIC_DIR / "admin.html", headers=NO_CACHE)

    def store_page(filename: str, business) -> HTMLResponse:
        """Página do cliente já abrindo com a cara da loja: ícone da
        aba = logomarca dela (com ?v=, muda a cada troca) e título
        com o nome da loja. Sem logo, fica o ícone padrão do
        sistema que já vem no HTML."""
        page = (STATIC_DIR / filename).read_text(encoding="utf-8")
        if business is not None:
            page = page.replace(
                "<title>Meu cartão fidelidade</title>",
                "<title>" + html_lib.escape(business.name)
                + " — Meu cartão fidelidade</title>", 1)
            url = logo_url(business)
            if url:
                page = page.replace(
                    'href="/static/favicon.png?v=2026-12-26-fideliza"',
                    f'href="{html_lib.escape(url, quote=True)}"', 1)
                page = page.replace(
                    'href="/static/favicon.png?v=2026-12-26-fideliza"',
                    f'href="{html_lib.escape(url, quote=True)}"', 1)
                # Loja com logomarca própria: ela substitui a
                # Fideliza também no cartão da página do cliente.
                page = page.replace(
                    'id="storeLogo" '
                    'src="/static/favicon.png?v=2026-12-26-fideliza" '
                    'alt="Fideliza"',
                    'id="storeLogo" src="'
                    + html_lib.escape(url, quote=True)
                    + '" alt="Logomarca da loja"', 1)
                # A logo pode ser PNG/JPG/WEBP: sem type fixo.
                page = page.replace(
                    '<link rel="icon" type="image/png"',
                    '<link rel="icon"', 1)
        return HTMLResponse(page, headers=NO_CACHE)

    @app.get("/loja/{slug}")
    def signup_page(slug: str, db: Session = Depends(get_db)):
        business = db.scalar(select(Business).where(
            Business.slug == slug, Business.active.is_(True)))
        return store_page("cadastro.html", business)

    @app.get("/cartao/{card_code}")
    def card_page(card_code: str, db: Session = Depends(get_db)):
        customer = db.scalar(select(Customer).where(
            Customer.card_code == card_code.strip().upper(),
            Customer.active.is_(True)))
        business = (db.get(Business, customer.business_id)
                    if customer is not None else None)
        if business is not None and not business.active:
            business = None
        return store_page("cartao.html", business)

    @app.get("/static/{filename}")
    def static_file(filename: str):
        # Marca Fideliza embutida em texto base64 (app/brand.py):
        # servida nas mesmas URLs de antes, sem arquivo binário no
        # repositório. Tem prioridade sobre qualquer PNG antigo que
        # ainda exista na pasta static do servidor.
        if filename == "fideliza-logo.png":
            return Response(FIDELIZA_LOGO_PNG,
                            media_type="image/png", headers=NO_CACHE)
        if filename == "favicon.png":
            return Response(FIDELIZA_SYMBOL_PNG,
                            media_type="image/png", headers=NO_CACHE)
        path = (STATIC_DIR / filename).resolve()
        if STATIC_DIR.resolve() not in path.parents or not path.is_file():
            raise HTTPException(404, "arquivo não encontrado")
        return FileResponse(path, headers=NO_CACHE)

    @app.get("/health")
    def health(db: Session = Depends(get_db)):
        google_ready, google_reason = settings.google_wallet_status()
        return {"status": "ok",
                "database": str(settings.sqlite_path() or "externo"),
                "apple_wallet_ready": settings.apple_wallet_ready,
                "google_wallet_ready": google_ready,
                # Motivo seguro quando não está pronto (sem segredo):
                # emissor_nao_configurado, arquivo_nao_configurado,
                # arquivo_nao_encontrado, arquivo_ilegivel,
                # arquivo_invalido, sem_client_email, sem_private_key
                # ou chave_invalida. None quando pronto.
                "google_wallet_reason": google_reason,
                # Recuperação de senha por e-mail: canal
                # configurado (brevo/smtp) e resultado honesto
                # do último envio, sem código, chave nem e-mail
                # de destinatário. email_last_error é motivo
                # seguro: nao_configurado, conexao_bloqueada,
                # autenticacao_recusada ou provedor_recusou.
                "email_recovery_ready": settings.email_ready,
                "email_provider": settings.email_provider,
                "email_last_send_ok": email_last_send()["ok"],
                "email_last_error": email_last_send()["error"],
                "email_last_send_at": email_last_send()["at"],
                "counts": {
                    "businesses": db.scalar(select(func.count(Business.id))),
                    "customers": db.scalar(select(func.count(Customer.id))),
                    "point_events": db.scalar(select(func.count(PointEvent.id))),
                }}

    # ---------- autenticação e lojas ----------
    @app.post("/api/auth/login")
    def login(data: LoginIn, db: Session = Depends(get_db)):
        user = db.scalar(select(User).where(
            User.username_hash == blind_index(data.username, "username")))
        if user is None or not user.active or \
                not verify_password(data.password, user.password_hash):
            raise HTTPException(401, "usuário ou senha incorretos")
        if user.role != "superadmin" and user.business_id:
            business = db.get(Business, user.business_id)
            if business is not None and not business.active:
                raise HTTPException(
                    403, "esta loja foi desativada pelo administrador "
                         "do sistema")
        return {"token": create_token(user.id, user.username, user.role,
                                      user.business_id, settings.secret_key,
                                      user.password_version or 1),
                "username": user.username, "role": user.role,
                "is_super_admin": user.role == "superadmin",
                "must_change_password": bool(user.must_change_password),
                "business_id": user.business_id}

    @app.get("/api/auth/me")
    def me(user: User = Depends(current_user)):
        return {"id": user.id, "username": user.username, "role": user.role,
                "is_super_admin": user.role == "superadmin",
                "recovery_email": user.recovery_email or "",
                "must_change_password": bool(user.must_change_password),
                "email_recovery_ready": settings.email_ready,
                "business_id": user.business_id}

    @app.post("/api/auth/change-password")
    def change_password(data: ChangePasswordIn,
                        db: Session = Depends(get_db),
                        user: User = Depends(current_user)):
        """Troca a senha do PRÓPRIO usuário logado (ADM geral, ADM da
        loja ou caixa). É assim que o dono da loja troca a senha
        inicial entregue pelo ADM geral. Ninguém troca a senha de
        outra pessoa por aqui: não há campo de usuário-alvo."""
        if not verify_password(data.current_password, user.password_hash):
            raise HTTPException(422, "senha atual incorreta")
        validate_new_password(data.new_password, data.confirm_password,
                              data.current_password)
        user.password_hash = hash_password(data.new_password)
        user.password_version = (user.password_version or 1) + 1
        user.must_change_password = False
        audit(db, user.username, "trocar_propria_senha")
        db.commit()
        # Devolve token novo para esta sessão continuar logada; as
        # outras sessões (versão antiga) param de valer na hora.
        return {"ok": True,
                "token": create_token(user.id, user.username, user.role,
                                      user.business_id, settings.secret_key,
                                      user.password_version)}

    GENERIC_RESET_MESSAGE = (
        "Se houver um cadastro com esses dados e um e-mail de "
        "recuperação, o código de 6 dígitos foi enviado para "
        "esse e-mail. Ele vale por 10 minutos.")

    @app.post("/api/auth/forgot-password")
    def forgot_password(data: ForgotPasswordIn, request: Request,
                        db: Session = Depends(get_db)):
        """Esqueci minha senha: envia o código ao e-mail cadastrado.

        A resposta é sempre a mesma, exista a conta ou não, para
        ninguém descobrir quais usuários/e-mails têm cadastro.
        Sem o envio de e-mail configurado, a tela explica que a
        recuperação está em ativação e orienta falar com o
        suporte — também sem revelar se a conta existe."""
        if not settings.email_ready:
            return {"ok": False, "email_recovery_ready": False,
                    "message": "A recuperação de senha por e-mail "
                               "ainda está em ativação. Fale com o "
                               "suporte do sistema para redefinir "
                               "a sua senha."}
        client_ip = request.client.host if request.client else "?"
        allowed = _reset_request_allowed(f"ip:{client_ip}")
        user = find_user_by_identifier(db, data.identifier)
        if user is not None:
            allowed = _reset_request_allowed(f"user:{user.id}") \
                and allowed
        if allowed and user is not None and user.active \
                and user.recovery_email:
            try:
                send_code_to_user(db, user, "esqueci_senha")
                audit(db, user.username, "pediu_codigo_recuperacao")
                db.commit()
            except EmailSendFailed as exc:
                # Resposta pública continua genérica; a falha
                # fica visível para o dono no log e no /health.
                logger.warning(
                    "falha ao enviar código de recuperação "
                    "(provedor=%s, motivo=%s)",
                    settings.email_provider, exc.reason)
            except EmailNotConfigured:
                logger.warning(
                    "código de recuperação pedido sem canal de "
                    "e-mail configurado")
        return {"ok": True, "email_recovery_ready": True,
                "message": GENERIC_RESET_MESSAGE}

    @app.post("/api/auth/reset-password")
    def reset_password(data: ResetPasswordIn,
                       db: Session = Depends(get_db)):
        """Troca a senha com o código recebido no e-mail."""
        validate_new_password(data.new_password, data.confirm_password)
        user = find_user_by_identifier(db, data.identifier)
        if user is None or not user.active or not check_reset_code(
                db, user, "esqueci_senha", data.code):
            raise HTTPException(
                422, "código inválido ou expirado. Confira o "
                     "código do e-mail ou peça um novo.")
        user.password_hash = hash_password(data.new_password)
        user.password_version = (user.password_version or 1) + 1
        user.must_change_password = False
        audit(db, user.username, "redefiniu_senha_por_email")
        db.commit()
        return {"ok": True,
                "message": "Senha redefinida. 🔑 Entre com a "
                           "senha nova."}

    @app.put("/api/auth/recovery-email")
    def set_recovery_email(data: RecoveryEmailIn,
                           db: Session = Depends(get_db),
                           user: User = Depends(current_user)):
        """O dono/ADM da loja vê e altera o próprio e-mail de
        recuperação, confirmando a senha atual. E-mail vazio
        remove o cadastro (a recuperação volta a ser só pelo
        ADM geral, quando o envio estiver ativo)."""
        if not verify_password(data.current_password,
                               user.password_hash):
            raise HTTPException(422, "senha atual incorreta")
        email = normalize_email(data.email)
        if email and not valid_email(email):
            raise HTTPException(
                422, "informe um e-mail válido, ex.: "
                     "loja@exemplo.com")
        if email:
            other = db.scalar(select(User).where(
                User.recovery_email_hash == blind_index(email, "email"),
                User.id != user.id))
            if other is not None:
                raise HTTPException(
                    409, "este e-mail já é o e-mail de recuperação "
                         "de outro login")
        user.recovery_email = email or None
        audit(db, user.username, "alterou_email_recuperacao")
        db.commit()
        return {"ok": True, "recovery_email": user.recovery_email or ""}

    @app.post("/api/users", status_code=201)
    def create_user(data: UserIn, db: Session = Depends(get_db),
                    admin: User = Depends(require_admin)):
        if data.role not in {"admin", "caixa"}:
            raise HTTPException(422, "role deve ser admin ou caixa")
        username = data.username.strip()
        if len(username) < 3:
            raise HTTPException(422, "usuário precisa de ao menos 3 letras")
        # Usuário novo nasce só na loja vinculada a quem cria — nem o
        # ADM geral cria usuário dentro da loja de outra pessoa por
        # aqui (ADM de loja nova nasce no cadastro da loja, /api/super).
        if data.business_id is not None and \
                data.business_id != admin.business_id:
            raise HTTPException(403, "isso é de outra loja")
        if not is_super(admin) and data.role != "caixa":
            # ADM de loja só cria caixa, e só da própria loja.
            raise HTTPException(
                403, "o ADM da loja só cria usuário de caixa; "
                     "ADM de loja quem cria é o ADM geral")
        business_id = admin.business_id
        if not business_id or db.get(Business, business_id) is None:
            raise HTTPException(
                403, "você não tem uma loja vinculada ao seu login")
        if db.scalar(select(User).where(
                User.username_hash == blind_index(username, "username"))):
            raise HTTPException(409, "usuário já existe")
        email = normalize_email(data.email)
        if email and not valid_email(email):
            raise HTTPException(422, "informe um e-mail válido")
        if email and db.scalar(select(User).where(
                User.recovery_email_hash
                == blind_index(email, "email"))):
            raise HTTPException(
                409, "este e-mail já é o e-mail de recuperação "
                     "de outro login")
        user = User(username=username,
                    password_hash=hash_password(data.password),
                    role=data.role, business_id=business_id,
                    recovery_email=email or None)
        db.add(user)
        audit(db, admin.username, "criar_usuario", username)
        db.commit()
        return {"id": user.id, "username": user.username, "role": user.role,
                "business_id": user.business_id}

    def business_payload(b: Business) -> dict:
        return {"id": b.id, "slug": b.slug, "name": b.name,
                "reward_label": b.reward_label, "goal_points": b.goal_points,
                "points_per_purchase": b.points_per_purchase,
                "welcome_points": b.welcome_points,
                "inactivity_months": business_inactivity_months(b),
                "background_color": b.background_color,
                # Localização para a tela: só o endereço. As
                # coordenadas são internas (Carteira) e nunca vão
                # como campo editável para o painel.
                "address": b.address or "",
                "address_display": b.address_display or "",
                "has_location": b.latitude is not None
                and b.longitude is not None,
                "relevant_text": b.relevant_text,
                "foreground_color": b.foreground_color,
                "label_color": b.label_color,
                "logo_text": b.logo_text, "strip_symbol": b.strip_symbol,
                # Só o endereço da imagem, nunca a imagem em si aqui:
                # o painel busca a logo pela rota própria da loja.
                "has_logo": bool(b.logo_image), "logo_url": logo_url(b),
                "theme": business_theme(b),
                "theme_source": b.theme_source or "padrao",
                "max_distance_m": b.max_distance_m, "active": b.active}

    @app.get("/api/businesses")
    def list_businesses(db: Session = Depends(get_db),
                        user: User = Depends(current_user)):
        # Painel operacional: só a loja vinculada ao login, inclusive
        # para o ADM geral (a lista de todas as lojas é /api/super/*).
        if not user.business_id:
            return []
        query = select(Business).where(
            Business.id == user.business_id).order_by(Business.name)
        return [business_payload(b) for b in db.scalars(query).all()]

    @app.post("/api/businesses", status_code=201)
    def create_business(data: BusinessIn, db: Session = Depends(get_db),
                        admin: User = Depends(require_superadmin)):
        slug = _slugify(data.slug or data.name)
        if db.scalar(select(Business).where(Business.slug == slug)):
            raise HTTPException(409, "já existe loja com esse endereço (slug)")
        fields = data.model_dump(
            exclude={"theme_primary", "theme_background"})
        if fields.get("active") is None:
            fields["active"] = True
        if not fields.get("inactivity_months"):
            fields["inactivity_months"] = INACTIVITY_MONTHS
        business = Business(**{**fields, "slug": slug})
        ensure_default_theme(business)
        db.add(business)
        audit(db, admin.username, "criar_loja", business.name)
        db.commit()
        return {"id": business.id, "slug": business.slug, "name": business.name}

    # ---------- ADM geral: cadastrar e gerenciar as lojas ----------
    @app.get("/api/super/businesses")
    def super_list_businesses(request: Request,
                              db: Session = Depends(get_db),
                              admin: User = Depends(require_superadmin)):
        rows = db.scalars(select(Business).order_by(Business.name)).all()
        result = []
        for b in rows:
            store_admin = db.scalar(select(User).where(
                User.business_id == b.id, User.role == "admin")
                .order_by(User.id))
            result.append({**business_payload(b),
                           "admin_username": store_admin.username
                           if store_admin else None,
                           "admin_has_recovery_email": bool(
                               store_admin
                               and store_admin.recovery_email),
                           "customers": db.scalar(select(
                               func.count(Customer.id)).where(
                               Customer.business_id == b.id)) or 0,
                           "team": db.scalar(select(
                               func.count(User.id)).where(
                               User.business_id == b.id)) or 0,
                           "signup_url": f"{base_url(request)}/loja/{b.slug}",
                           "admin_url": f"{base_url(request)}/admin"})
        return result

    @app.post("/api/super/businesses", status_code=201)
    def super_create_business(data: SuperBusinessIn, request: Request,
                              db: Session = Depends(get_db),
                              admin: User = Depends(require_superadmin)):
        """Cria a loja e o usuário ADM dela de uma vez. A senha é
        definida aqui pelo ADM geral, guardada só como hash e nunca
        aparece de novo em nenhuma tela."""
        name = data.name.strip()
        if not name:
            raise HTTPException(422, "informe o nome da loja")
        slug = _slugify(data.slug or name)
        if db.scalar(select(Business).where(Business.slug == slug)):
            raise HTTPException(
                409, f"já existe loja com o endereço /loja/{slug}; "
                     "escolha outro endereço")
        admin_username = data.admin_username.strip()
        if db.scalar(select(User).where(
                User.username_hash == blind_index(admin_username,
                                                  "username"))):
            raise HTTPException(
                409, "já existe usuário com esse nome; escolha outro "
                     "usuário para o ADM da loja")
        admin_email = normalize_email(data.admin_email)
        if admin_email and not valid_email(admin_email):
            raise HTTPException(
                422, "informe um e-mail válido para o ADM da loja "
                     "(é para ele que vai o código se a loja "
                     "esquecer a senha)")
        if admin_email and db.scalar(select(User).where(
                User.recovery_email_hash
                == blind_index(admin_email, "email"))):
            raise HTTPException(
                409, "este e-mail já é o e-mail de recuperação "
                     "de outro login")
        fields = data.model_dump(exclude={"admin_username",
                                          "admin_password",
                                          "admin_email",
                                          "theme_primary",
                                          "theme_background"})
        fields["name"] = name
        if fields.get("active") is None:
            fields["active"] = True
        if not fields.get("inactivity_months"):
            fields["inactivity_months"] = INACTIVITY_MONTHS
        business = Business(**{**fields, "slug": slug})
        # Loja nova já nasce com o design atual completo do painel
        # e das páginas do cliente, não com o visual primário.
        ensure_default_theme(business)
        db.add(business)
        db.flush()
        store_admin = User(username=admin_username,
                           password_hash=hash_password(data.admin_password),
                           role="admin", business_id=business.id,
                           recovery_email=admin_email or None)
        db.add(store_admin)
        audit(db, admin.username, "criar_loja_com_adm",
              f"{business.name} ({business.slug})")
        db.commit()
        return {**business_payload(business), "customers": 0,
                "admin_username": store_admin.username,
                "signup_url": f"{base_url(request)}/loja/{business.slug}",
                "admin_url": f"{base_url(request)}/admin"}

    @app.patch("/api/super/businesses/{business_id}/active")
    def super_set_business_active(business_id: int, data: ActiveIn,
                                  db: Session = Depends(get_db),
                                  admin: User = Depends(require_superadmin)):
        """Desativar não apaga nada: bloqueia cadastro novo e o login
        da equipe da loja até o ADM geral reativar."""
        business = db.get(Business, business_id)
        if business is None:
            raise HTTPException(404, "loja não encontrada")
        business.active = data.active
        audit(db, admin.username,
              "ativar_loja" if data.active else "desativar_loja",
              business.name)
        db.commit()
        return business_payload(business)

    def store_admin_or_422(db, business_id: int) -> tuple[Business, User]:
        business = db.get(Business, business_id)
        if business is None:
            raise HTTPException(404, "loja não encontrada")
        store_admin = db.scalar(select(User).where(
            User.business_id == business.id, User.role == "admin")
            .order_by(User.id))
        if store_admin is None:
            raise HTTPException(
                422, "esta loja não tem um ADM cadastrado para "
                     "redefinir a senha")
        return business, store_admin

    @app.post("/api/super/businesses/{business_id}"
              "/reset-admin-password/request-code")
    def super_request_reset_code(
            business_id: int, request: Request,
            db: Session = Depends(get_db),
            admin: User = Depends(require_superadmin)):
        """ADM geral inicia a redefinição: o código de 6 dígitos
        vai para o e-mail cadastrado DA LOJA. A senha temporária
        só é gerada depois que a loja informa o código recebido
        (provando que é ela). Sem código certo, nada muda."""
        business, store_admin = store_admin_or_422(db, business_id)
        if not store_admin.recovery_email:
            raise HTTPException(
                422, f"a loja {business.name} ainda não tem e-mail "
                     "de recuperação cadastrado. Peça para o dono "
                     "cadastrar o e-mail no painel dele (seção "
                     "E-mail de recuperação) e tente de novo.")
        if not settings.email_ready:
            raise HTTPException(
                503, "o envio de e-mail ainda está em ativação, "
                     "então o código não pode ser enviado agora. "
                     "Ative o envio (Brevo por API ou SMTP) nas "
                     "variáveis de ambiente do servidor (ver "
                     "README) e tente de novo.")
        client_ip = request.client.host if request.client else "?"
        if not _reset_request_allowed(f"ip:{client_ip}") or \
                not _reset_request_allowed(f"user:{store_admin.id}"):
            raise HTTPException(
                429, "muitos pedidos de código seguidos. Aguarde "
                     "um pouco e tente de novo.")
        try:
            send_code_to_user(db, store_admin, "adm_geral")
        except EmailSendFailed as exc:
            logger.warning(
                "falha ao enviar código de redefinição do ADM "
                "geral (provedor=%s, motivo=%s)",
                settings.email_provider, exc.reason)
            raise HTTPException(
                503, "não consegui enviar o código agora "
                     f"(motivo: {exc.reason}). Confira a "
                     "configuração de e-mail do servidor e "
                     "tente de novo.")
        except EmailNotConfigured:
            raise HTTPException(
                503, "não consegui enviar o código agora. Confira "
                     "a configuração de e-mail do servidor e "
                     "tente de novo.")
        audit(db, admin.username, "adm_geral_pediu_codigo_redefinicao",
              f"{business.name} ({business.slug})")
        db.commit()
        return {"ok": True,
                "message": f"Código enviado para o e-mail "
                           f"cadastrado da loja {business.name}. "
                           "Peça para a loja te passar o código "
                           "(vale por 10 minutos) e informe aqui "
                           "para gerar a senha temporária."}

    @app.post("/api/super/businesses/{business_id}"
              "/reset-admin-password")
    def super_reset_admin_password(
            business_id: int, data: SuperResetCodeIn,
            db: Session = Depends(get_db),
            admin: User = Depends(require_superadmin)):
        """Com o código certo da loja, gera a senha temporária do
        ADM dela, mostrada uma única vez. No primeiro login ele é
        obrigado a trocar por uma senha só dele e as sessões
        antigas param de valer. Código errado: nada muda."""
        business, store_admin = store_admin_or_422(db, business_id)
        if not check_reset_code(db, store_admin, "adm_geral",
                                data.code):
            raise HTTPException(
                422, "código inválido ou expirado. Nada foi "
                     "alterado: a senha atual da loja continua "
                     "valendo. Confira o código com a loja ou "
                     "peça um novo.")
        alphabet = "ABCDEFGHJKMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789"
        temporary = "".join(secrets.choice(alphabet) for _ in range(12))
        store_admin.password_hash = hash_password(temporary)
        store_admin.password_version = \
            (store_admin.password_version or 1) + 1
        store_admin.must_change_password = True
        audit(db, admin.username, "adm_geral_redefiniu_senha_loja",
              f"{business.name} ({business.slug})")
        db.commit()
        return {"ok": True, "username": store_admin.username,
                "temporary_password": temporary,
                "message": "Senha temporária gerada. Entregue ao "
                           "dono da loja: no primeiro login ele "
                           "troca por uma senha só dele."}

    @app.post("/api/super/email-test")
    def super_email_test(
            db: Session = Depends(get_db),
            admin: User = Depends(require_superadmin)):
        """E-mail de teste para o próprio ADM geral: prova o
        canal (Brevo/SMTP) sem depender de loja. Vai para o
        e-mail de recuperação dele ou, sem ele, para o
        remetente configurado. Falha volta com motivo seguro."""
        to_email = admin.recovery_email or settings.email_from
        if not settings.email_ready or not to_email:
            raise HTTPException(
                503, "o envio de e-mail ainda está em ativação. "
                     "Configure o Brevo (BREVO_API_KEY + "
                     "EMAIL_FROM) ou o SMTP nas variáveis de "
                     "ambiente do servidor (ver README).")
        try:
            provider = send_test_email(settings, to_email)
        except EmailSendFailed as exc:
            logger.warning(
                "falha no e-mail de teste (provedor=%s, "
                "motivo=%s)", settings.email_provider, exc.reason)
            raise HTTPException(
                503, "não consegui enviar o e-mail de teste "
                     f"(motivo: {exc.reason}). Confira a chave/"
                     "remetente no provedor e tente de novo.")
        except EmailNotConfigured:
            raise HTTPException(
                503, "o envio de e-mail ainda está em ativação.")
        audit(db, admin.username, "adm_geral_email_teste", provider)
        db.commit()
        return {"ok": True, "provider": provider,
                "message": "E-mail de teste enviado 📧 Confira "
                           "a caixa de entrada (e o spam) do "
                           "e-mail cadastrado."}

    @app.delete("/api/super/businesses/{business_id}")
    def super_delete_business(business_id: int, data: DeleteBusinessIn,
                              db: Session = Depends(get_db),
                              admin: User = Depends(require_superadmin)):
        """Exclui a loja e TUDO dela, sem volta: clientes, pontos,
        usuários da loja, pedidos de edição, alertas e aparelhos de
        passe. Só o ADM geral, e só digitando o nome ou o endereço
        (slug) da loja como confirmação. Para só pausar uma loja,
        use Desativar (não apaga nada).

        Se a loja excluída for a do próprio ADM geral, ele NÃO fica
        trancado para fora: o vínculo dele com a loja é desfeito
        (business_id vazio) e ele continua logando como ADM geral,
        podendo cadastrar outra loja. As outras lojas e os dados
        delas não são tocados."""
        business = db.get(Business, business_id)
        if business is None:
            raise HTTPException(404, "loja não encontrada")
        typed = (data.confirm or "").strip().casefold()
        if typed not in {business.name.strip().casefold(),
                         business.slug.strip().casefold()}:
            raise HTTPException(
                422, "confirmação não confere: digite o nome ou o "
                     "endereço (slug) da loja para excluir")
        name, slug = business.name, business.slug
        customer_ids = list(db.scalars(select(Customer.id).where(
            Customer.business_id == business.id)))
        card_codes = list(db.scalars(select(Customer.card_code).where(
            Customer.business_id == business.id)))
        # Ordem segura para as chaves estrangeiras (Postgres/SQLite):
        # filhos primeiro, a loja por último.
        if card_codes:
            db.execute(delete(PassDevice).where(
                PassDevice.serial_number.in_(card_codes)))
        db.execute(delete(AdminAlert).where(
            AdminAlert.business_id == business.id))
        db.execute(delete(CustomerEditRequest).where(
            CustomerEditRequest.business_id == business.id))
        db.execute(delete(PointEvent).where(
            PointEvent.business_id == business.id))
        db.execute(delete(Customer).where(
            Customer.business_id == business.id))
        # Equipe da loja some junto; o ADM geral nunca é apagado —
        # só perde o vínculo com a loja excluída.
        for linked in db.scalars(select(User).where(
                User.business_id == business.id)).all():
            db.execute(delete(PasswordResetCode).where(
                PasswordResetCode.user_id == linked.id))
            if linked.role == "superadmin":
                linked.business_id = None
            else:
                db.delete(linked)
        db.flush()
        db.delete(business)
        audit(db, admin.username, "excluir_loja", f"{name} ({slug})")
        db.commit()
        return {"ok": True, "deleted": {"name": name, "slug": slug},
                "customers_deleted": len(customer_ids)}

    @app.patch("/api/businesses/{business_id}")
    def update_business(business_id: int, data: BusinessIn,
                        request: Request,
                        db: Session = Depends(get_db),
                        admin: User = Depends(require_admin)):
        business = db.get(Business, business_id)
        if business is None:
            raise HTTPException(404, "loja não encontrada")
        ensure_business_access(admin, business.id)
        if data.active is not None and data.active != business.active:
            raise HTTPException(
                403, "ativar/desativar loja é na seção ADM geral")
        for field_name, value in data.model_dump(
                exclude={"slug", "theme_primary",
                         "theme_background"}).items():
            if field_name == "active" and value is None:
                continue
            if field_name == "inactivity_months" and value is None:
                continue  # formulário sem o campo não reseta o prazo
            setattr(business, field_name, value)
        # Ajuste manual das cores das telas (formulário de design):
        # o ADM escolhe cor principal e fundo; o resto da paleta é
        # derivado com contraste legível e passa a valer até ele
        # voltar às cores da logomarca.
        if data.theme_primary is not None or \
                data.theme_background is not None:
            current = business_theme(business) or {}
            primary = _hex_to_rgb(data.theme_primary
                                  or current.get("primary", ""))
            background = _hex_to_rgb(data.theme_background
                                     or current.get("background", ""))
            if primary is None or background is None:
                raise HTTPException(
                    422, "cor inválida: escolha as cores no seletor "
                         "de cores do design")
            business.theme_palette = json.dumps(
                derive_palette(primary, background))
            business.theme_source = "manual"
        # Se a meta mudou, quem ficou a 2 pontos do prêmio gera alerta.
        db.flush()
        for customer in db.scalars(select(Customer).where(
                Customer.business_id == business.id,
                Customer.active.is_(True))).all():
            refresh_near_reward_alert(db, business, customer)
        audit(db, admin.username, "editar_loja", business.name)
        db.commit()
        # Meta/prêmio/nome/cor/localização mudam o cartão salvo:
        # atualiza classe e progresso de todos no Google Wallet.
        schedule_google_business_sync(db, business, request)
        return {"id": business.id, "slug": business.slug, "name": business.name}

    @app.put("/api/businesses/{business_id}/location")
    def set_business_location(business_id: int, data: LocationIn,
                              request: Request,
                              db: Session = Depends(get_db),
                              admin: User = Depends(require_admin)):
        """Localização da loja só pelo endereço completo.

        O ADM digita rua, número, bairro, cidade, UF e CEP se
        tiver; o servidor geocodifica (Nominatim/OpenStreetMap,
        com cache no banco) e guarda as coordenadas por baixo,
        para o aviso de proximidade da Carteira. Só o ADM da
        própria loja (ADM geral só na vinculada); caixa leva 403.
        Endereço não encontrado ou busca fora do ar NÃO apaga a
        localização anterior: erro claro em pt-BR e nada muda.
        Endereço vazio limpa a localização."""
        business = db.get(Business, business_id)
        if business is None:
            raise HTTPException(404, "loja não encontrada")
        ensure_business_access(admin, business.id)
        address = " ".join((data.address or "").split())
        if not address:
            business.address = None
            business.address_display = None
            business.latitude = None
            business.longitude = None
            business.max_distance_m = data.max_distance_m
            business.relevant_text = data.relevant_text
            audit(db, admin.username, "limpar_localizacao_loja",
                  business.name)
            db.commit()
            schedule_google_business_sync(db, business, request)
            return {**business_payload(business),
                    "message": "Localização removida. O cartão não "
                               "vai mais aparecer ao passar perto."}
        if len(address) < 10:
            raise HTTPException(
                422, "endereço muito curto: informe rua, número, "
                     "bairro, cidade e UF (e o CEP, se tiver)")
        # Cache no banco: mesmo endereço não é buscado de novo.
        cache_key = hashlib.sha256(
            normalize_address(address).encode()).hexdigest()
        cached = db.scalar(select(GeocodeCache).where(
            GeocodeCache.address_hash == cache_key))
        if cached is not None:
            found = {"latitude": cached.latitude,
                     "longitude": cached.longitude,
                     "display_name": cached.display_name}
        else:
            try:
                found = geocode_address(
                    address, base_url=settings.geocoder_base_url,
                    user_agent=settings.geocoder_agent())
            except GeocodeNotFound:
                raise HTTPException(
                    422, "não encontrei esse endereço. Confira e "
                         "tente com o endereço mais completo: rua, "
                         "número, bairro, cidade, UF e CEP. A "
                         "localização anterior foi mantida.") from None
            except GeocodeUnavailable:
                raise HTTPException(
                    502, "a busca de endereço está indisponível "
                         "agora. Tente de novo em alguns minutos; "
                         "a localização anterior foi mantida.") from None
            db.add(GeocodeCache(
                address_hash=cache_key,
                latitude=found["latitude"],
                longitude=found["longitude"],
                display_name=found["display_name"][:500]))
        business.address = address
        business.address_display = found["display_name"][:500]
        business.latitude = found["latitude"]
        business.longitude = found["longitude"]
        business.max_distance_m = data.max_distance_m
        business.relevant_text = data.relevant_text
        audit(db, admin.username, "editar_localizacao_loja",
              business.name)
        db.commit()
        # Localização nova muda o cartão salvo na Carteira.
        schedule_google_business_sync(db, business, request)
        return {**business_payload(business),
                "message": "Localização salva. 📍 Endereço "
                           f"reconhecido: {business.address_display}. "
                           "Confira se é o lugar certo; o cartão vai "
                           "aparecer quando o cliente passar perto."}

    # ---------- logomarca da loja (no lugar da estrela) ----------
    @app.put("/api/businesses/{business_id}/logo")
    def set_business_logo(business_id: int, data: LogoIn,
                          request: Request,
                          db: Session = Depends(get_db),
                          admin: User = Depends(require_admin)):
        """Envia/troca a logomarca da loja. Só o ADM da própria loja
        (o ADM geral apenas na loja vinculada a ele, nunca nas lojas
        que gerencia); caixa leva 403. A imagem fica no banco,
        redimensionada, para sobreviver aos deploys do Render."""
        business = db.get(Business, business_id)
        if business is None:
            raise HTTPException(404, "loja não encontrada")
        ensure_logo_access(admin, business.id)
        image_bytes, content_type = process_logo_image(data.image_base64)
        business.logo_image = base64.b64encode(image_bytes).decode()
        business.logo_content_type = content_type
        business.logo_updated_at = datetime.now(timezone.utc)
        # As telas ganham as cores da marca: paleta reconhecida da
        # logomarca (painel + páginas do cliente + cartão).
        apply_logo_palette(business, image_bytes)
        audit(db, admin.username, "trocar_logomarca", business.name)
        db.commit()
        schedule_google_business_sync(db, business, request)
        return {"ok": True, "has_logo": True,
                "logo_url": logo_url(business),
                "theme": business_theme(business),
                "theme_source": business.theme_source}

    @app.delete("/api/businesses/{business_id}/logo")
    def remove_business_logo(business_id: int, request: Request,
                             db: Session = Depends(get_db),
                             admin: User = Depends(require_admin)):
        """Remove a logomarca: as telas voltam para a estrela padrão."""
        business = db.get(Business, business_id)
        if business is None:
            raise HTTPException(404, "loja não encontrada")
        ensure_logo_access(admin, business.id)
        business.logo_image = None
        business.logo_content_type = None
        business.logo_updated_at = datetime.now(timezone.utc)
        # Sem logomarca, as telas voltam ao tema padrão COMPLETO
        # do sistema (design atual), não ao visual primário.
        business.theme_palette = json.dumps(DEFAULT_THEME)
        business.theme_source = "padrao"
        for field_name, value in DEFAULT_CARD_COLORS.items():
            setattr(business, field_name, value)
        audit(db, admin.username, "remover_logomarca", business.name)
        db.commit()
        schedule_google_business_sync(db, business, request)
        return {"ok": True, "has_logo": False, "logo_url": None,
                "theme": business_theme(business),
                "theme_source": "padrao"}

    @app.post("/api/businesses/{business_id}/theme/from-logo")
    def theme_from_logo(business_id: int, request: Request,
                        db: Session = Depends(get_db),
                        admin: User = Depends(require_admin)):
        """Volta às cores automáticas da logomarca, desfazendo o
        ajuste manual. Mesma regra da logomarca: só o ADM da
        própria loja (ADM geral só na loja vinculada a ele)."""
        business = db.get(Business, business_id)
        if business is None:
            raise HTTPException(404, "loja não encontrada")
        ensure_logo_access(admin, business.id)
        if not business.logo_image:
            raise HTTPException(
                422, "esta loja ainda não tem logomarca: salve a "
                     "logomarca primeiro para usar as cores dela")
        try:
            image_bytes = base64.b64decode(business.logo_image)
        except Exception:
            raise HTTPException(
                422, "não consegui ler a logomarca salva; envie a "
                     "logomarca de novo")
        if not apply_logo_palette(business, image_bytes):
            raise HTTPException(
                422, "não consegui reconhecer as cores da logomarca; "
                     "envie a logomarca de novo")
        audit(db, admin.username, "cores_da_logomarca", business.name)
        db.commit()
        schedule_google_business_sync(db, business, request)
        return {"ok": True, "theme": business_theme(business),
                "theme_source": business.theme_source}

    @app.get("/api/public/businesses/{slug}/logo")
    def public_business_logo(slug: str, request: Request,
                             db: Session = Depends(get_db)):
        """Serve a logomarca da loja para o painel e para as páginas
        do cliente dela. É a marca pública da loja, sem dado pessoal.
        Loja sem logo (ou desativada) responde 404 e as telas mostram
        a estrela padrão."""
        business = business_or_404(db, slug)
        if not business.logo_image:
            raise HTTPException(404, "esta loja ainda não tem logomarca")
        try:
            image_bytes = base64.b64decode(business.logo_image)
        except Exception:
            raise HTTPException(404, "esta loja ainda não tem logomarca")
        etag = '"' + hashlib.sha256(image_bytes).hexdigest()[:32] + '"'
        if request.headers.get("if-none-match") == etag:
            return Response(status_code=304, headers={"ETag": etag})
        return Response(
            image_bytes,
            media_type=business.logo_content_type or "image/png",
            headers={"ETag": etag,
                     # O ?v= do endereço muda a cada troca, então pode
                     # guardar em cache sem mostrar logo velha.
                     "Cache-Control": "public, max-age=86400",
                     "X-Content-Type-Options": "nosniff"})

    @app.get("/api/businesses/{slug}/register-qr")
    def register_qr(slug: str, request: Request,
                    db: Session = Depends(get_db),
                    user: User = Depends(current_user)):
        """QR para imprimir e deixar no caixa (cliente lê e se cadastra)."""
        business = business_or_404(db, slug)
        ensure_business_access(user, business.id)
        url = f"{base_url(request)}/loja/{business.slug}"
        image = qrcode.make(url)
        buffer = io.BytesIO()
        image.save(buffer, format="PNG")
        return {"url": url, "qr_image": "data:image/png;base64,"
                + base64.b64encode(buffer.getvalue()).decode()}

    # ---------- cadastro do cliente (QR do caixa) ----------
    @app.get("/api/public/businesses/{slug}")
    def public_business(slug: str, db: Session = Depends(get_db)):
        business = business_or_404(db, slug)
        return {"name": business.name, "slug": business.slug,
                "reward_label": business.reward_label,
                "goal_points": business.goal_points,
                "strip_symbol": business.strip_symbol or "★",
                "welcome_points": business.welcome_points,
                "logo_url": logo_url(business),
                "theme": business_theme(business),
                "background_color": business.background_color,
                "foreground_color": business.foreground_color,
                "inactivity_months": business_inactivity_months(business),
                "inactivity_notice": inactivity_notice(
                    business_inactivity_months(business)),
                "terms_version": TERMS_VERSION,
                "terms_text": terms_text(
                    business.name,
                    business_inactivity_months(business))}

    @app.post("/api/public/businesses/{slug}/signup", status_code=201)
    def signup(slug: str, data: SignupIn, request: Request,
               db: Session = Depends(get_db)):
        business = business_or_404(db, slug)
        if not data.name.strip() or len(re.sub(r"\D", "", data.phone)) < 10:
            raise HTTPException(422, "informe nome e telefone/WhatsApp válido")
        if not data.accept_terms:
            raise HTTPException(
                422, "para criar o cartão é preciso ler e aceitar o aviso "
                     "de privacidade (LGPD) e os termos de responsabilidade")
        # A tela da loja é login E cadastro, com nome + telefone.
        # O TELEFONE é o identificador NAQUELA loja (comparado
        # normalizado: sem +55/parênteses/espaços); nome repetido
        # NÃO bloqueia — pode haver várias pessoas com o mesmo
        # nome, cada uma com seu telefone e seu cartão. Em outra
        # loja, o mesmo telefone é um cadastro independente.
        phone_hash = blind_index(normalize_phone(data.phone), "phone")
        matches = db.scalars(select(Customer).where(
            Customer.business_id == business.id,
            Customer.active.is_(True),
            Customer.phone_hash == phone_hash)).all()
        for existing in matches:
            if existing.card_active is not False and \
                    customer_expires_at(db, existing, business) \
                    <= datetime.now(timezone.utc):
                # Venceu o prazo sem pontuar: o cadastro antigo é
                # excluído e este vira um cadastro novo, do zero.
                delete_customer(db, existing)
                db.flush()
                continue
            # Telefone já cadastrado: é login. Só entra se o nome
            # conferir com o cadastro (sem acento/caixa/espaço
            # extra). Nada do cartão (código, pontos, nome
            # cadastrado) é revelado antes de conferir.
            if _login_blocked(business.id, phone_hash):
                raise HTTPException(
                    429, "Muitas tentativas com esse telefone. "
                         "Aguarde alguns minutos e tente de novo, "
                         "ou fale com o proprietário da loja.")
            if normalize_name(existing.name) != \
                    normalize_name(data.name):
                _login_failed(business.id, phone_hash)
                raise HTTPException(
                    401, "Não foi possível entrar: confira se o "
                         "nome e o telefone são os mesmos do seu "
                         "cadastro nesta loja. Se não lembrar, "
                         "fale com o proprietário da loja.")
            _login_succeeded(business.id, phone_hash)
            # Entra no cartão existente, com os pontos que já tem:
            # sem cadastro novo e sem ponto de boas-vindas de
            # novo. Cartão desativado entra vendo o aviso de
            # desativado (não pontua/resgata/salva na carteira),
            # sem furar a desativação. Novo token do aparelho
            # (o anterior deixa de valer para gerar o passe).
            auth_token = new_auth_token()
            existing.auth_token_hash = hash_token(auth_token)
            existing.terms_accepted_at = datetime.now(timezone.utc)
            existing.terms_version = TERMS_VERSION
            existing.terms_inactivity_months = \
                business_inactivity_months(business)
            audit(db, "cliente", "login_fidelidade",
                  existing.card_code)
            db.commit()
            return JSONResponse(
                status_code=200,
                content={**card_payload(db, business, existing,
                                         request),
                         "auth_token": auth_token,
                         "already_registered": True})
        # Telefone novo na loja: cria o cadastro normalmente,
        # mesmo que o nome já exista com outro telefone.
        auth_token = new_auth_token()
        customer = Customer(
            business_id=business.id, name=data.name.strip(),
            phone=data.phone.strip(), card_code=new_card_code(),
            auth_token_hash=hash_token(auth_token),
            points=business.welcome_points,
            total_earned=business.welcome_points,
            terms_accepted_at=datetime.now(timezone.utc),
            terms_version=TERMS_VERSION,
            terms_inactivity_months=business_inactivity_months(business))
        db.add(customer)
        db.flush()
        # Guarda o token puro só na sessão do cadastro via cookie-like:
        # ele é necessário para gerar o .pkpass; fica no navegador do
        # cliente (localStorage) e nunca em texto puro no banco.
        db.add(PointEvent(customer_id=customer.id, business_id=business.id,
                          delta=business.welcome_points,
                          balance_after=customer.points,
                          kind="boas_vindas", actor="cadastro_qr"))
        refresh_near_reward_alert(db, business, customer)
        audit(db, "cliente", "cadastro_fidelidade", customer.card_code)
        db.commit()
        return {**card_payload(db, business, customer, request),
                "auth_token": auth_token, "already_registered": False}

    @app.get("/api/cards/{card_code}")
    def get_card(card_code: str, request: Request,
                 db: Session = Depends(get_db)):
        customer = customer_or_404(db, card_code)
        business = db.get(Business, customer.business_id)
        return card_payload(db, business, customer, request)

    @app.get("/api/cards/{card_code}/qr")
    def customer_qr(card_code: str, request: Request,
                    db: Session = Depends(get_db)):
        """QR Code próprio do cliente, para mostrar no caixa.

        Aponta para o painel da loja já com o cliente selecionado
        (/admin?cliente=CODIGO): quem lê precisa estar logado como
        caixa/ADM para lançar pontos. O QR só carrega o código do
        cartão, nenhum dado pessoal."""
        customer = customer_or_404(db, card_code)
        url = f"{base_url(request)}/admin?cliente={customer.card_code}"
        return {"url": url, "card_code": customer.card_code,
                "qr_image": qr_data_uri(url)}

    # ---------- autorização do cliente para o ADM editar dados ----------
    def edit_request_payload(req: CustomerEditRequest) -> dict:
        changes = []
        if req.new_name is not None:
            changes.append({"field": "name", "label": "Nome",
                            "before": req.old_name, "after": req.new_name})
        if req.new_phone is not None:
            changes.append({"field": "phone", "label": "Telefone/WhatsApp",
                            "before": req.old_phone, "after": req.new_phone})
        return {"id": req.id, "status": req.status, "changes": changes,
                "requested_by": req.requested_by,
                "created_at": _iso(req.created_at),
                "decided_at": _iso(req.decided_at)}

    @app.get("/api/cards/{card_code}/edit-requests")
    def customer_edit_requests(card_code: str,
                               db: Session = Depends(get_db)):
        """Pedidos pendentes que o cliente vê na página do cartão."""
        customer = customer_or_404(db, card_code)
        rows = db.scalars(select(CustomerEditRequest).where(
            CustomerEditRequest.customer_id == customer.id,
            CustomerEditRequest.status == "pendente")
            .order_by(CustomerEditRequest.created_at.desc())).all()
        return [edit_request_payload(r) for r in rows]

    @app.post("/api/cards/{card_code}/edit-requests/{request_id}/decision")
    def customer_edit_decision(card_code: str, request_id: int,
                               data: EditDecisionIn, request: Request,
                               db: Session = Depends(get_db)):
        """Cliente aprova ou recusa. Só com aprovação muda alguma coisa."""
        customer = customer_or_404(db, card_code)
        req = db.get(CustomerEditRequest, request_id)
        if req is None or req.customer_id != customer.id:
            raise HTTPException(404, "pedido não encontrado")
        if req.status != "pendente":
            raise HTTPException(409, "este pedido já foi decidido")
        if data.approve:
            # Outra pessoa pode ter se cadastrado com o telefone
            # novo enquanto o pedido esperava: não cria telefone
            # duplicado na loja nem com aprovação. Nome repetido
            # é permitido (várias pessoas podem ter o mesmo nome).
            clash_query = select(Customer).where(
                Customer.business_id == customer.business_id,
                Customer.id != customer.id, Customer.active.is_(True))
            if req.new_phone is not None and db.scalar(
                    clash_query.where(Customer.phone_hash == blind_index(
                        normalize_phone(req.new_phone), "phone"))):
                raise HTTPException(
                    409, "já existe outro cliente com esse telefone; "
                         "fale com a loja")
        req.decided_at = datetime.now(timezone.utc)
        if data.approve:
            if req.new_name is not None:
                customer.name = req.new_name
            if req.new_phone is not None:
                customer.phone = req.new_phone
            customer.updated_at = datetime.now(timezone.utc)
            req.status = "aprovada"
            bump_and_notify(db, customer)
            audit(db, "cliente", "autorizou_edicao_dados",
                  customer.card_code)
        else:
            req.status = "recusada"
            audit(db, "cliente", "recusou_edicao_dados", customer.card_code)
        db.commit()
        business = db.get(Business, customer.business_id)
        if data.approve and business is not None:
            schedule_google_customer_sync(business, customer, request)
        return {"request": edit_request_payload(req),
                "customer": {"name": customer.name, "phone": customer.phone,
                             "card_code": customer.card_code,
                             "points": customer.points,
                             "goal_points": business.goal_points
                             if business else None}}

    # ---------- botões da carteira ----------
    @app.get("/api/cards/{card_code}/apple.pkpass")
    def apple_pass(card_code: str, request: Request,
                   token: str = "", db: Session = Depends(get_db)):
        customer = customer_or_404(db, card_code)
        if customer.card_active is False:
            raise HTTPException(
                403, "⏸ Seu cartão está desativado pela loja. Fale "
                     "com o proprietário da loja para reativar.")
        if not settings.apple_wallet_ready:
            raise HTTPException(
                503, "Apple Wallet ainda não configurada: falta o "
                     "certificado Pass Type ID da conta Apple Developer "
                     "(veja docs/GUIA_APPLE_E_GOOGLE_WALLET.md)")
        if not token or hash_token(token) != customer.auth_token_hash:
            raise HTTPException(403, "link do cartão inválido; "
                                     "abra pelo seu cartão salvo")
        business = db.get(Business, customer.business_id)
        content = build_pkpass(settings, business, customer, token,
                               base_url(request))
        return Response(content, media_type="application/vnd.apple.pkpass",
                        headers={"Content-Disposition":
                                 f'attachment; filename="{customer.card_code}.pkpass"'})

    @app.get("/api/cards/{card_code}/google")
    def google_pass(card_code: str, request: Request,
                    db: Session = Depends(get_db)):
        customer = customer_or_404(db, card_code)
        if customer.card_active is False:
            raise HTTPException(
                403, "⏸ Seu cartão está desativado pela loja. Fale "
                     "com o proprietário da loja para reativar.")
        business = db.get(Business, customer.business_id)
        try:
            return {"save_url": google_save_url(
                settings, business, customer, base_url(request))}
        except GoogleWalletConfigError as exc:
            # Configuração incompleta/inválida: avisa sem 500 cru e
            # registra só o motivo seguro, sem chave nem dado pessoal.
            logger.warning(
                "Google Wallet não pronta para a loja %s: %s",
                business.slug if business else "?", exc.reason)
            raise HTTPException(
                503, "A Google Wallet desta loja ainda está em "
                     "ativação. Seu cartão e seus pontos já estão "
                     "salvos aqui; tente de novo mais tarde.") from None
        except Exception:
            logger.exception(
                "Erro inesperado ao gerar o link da Google Wallet "
                "para a loja %s", business.slug if business else "?")
            raise HTTPException(
                503, "Não consegui gerar o cartão da Google Wallet "
                     "agora. Seu cartão e seus pontos já estão "
                     "salvos aqui; tente de novo mais tarde.") from None

    # ---------- operação da loja: pontos e resgate ----------
    def apply_points(db, user, customer, delta, kind, detail=None,
                     request=None):
        business = db.get(Business, customer.business_id)
        ensure_business_access(user, business.id)
        if not business.active:
            raise HTTPException(403, "esta loja está desativada")
        if customer.card_active is False:
            raise HTTPException(
                403, "este cartão está desativado pela loja e não "
                     "pontua nem resgata; reative o cartão do cliente "
                     "no painel para voltar a usar")
        new_balance = customer.points + delta
        if new_balance < 0:
            raise HTTPException(422, "pontos insuficientes para resgatar")
        customer.points = new_balance
        # Compra/resgate renova o prazo já no prazo atual da loja.
        customer.terms_inactivity_months = \
            business_inactivity_months(business)
        if delta > 0:
            customer.total_earned += delta
        else:
            customer.total_redeemed += -delta
        db.add(PointEvent(customer_id=customer.id, business_id=business.id,
                          delta=delta, balance_after=new_balance,
                          kind=kind, actor=user.username, detail=detail))
        alert_created = refresh_near_reward_alert(db, business, customer)
        bump_and_notify(db, customer)
        db.commit()
        # Cartão salvo na Google Wallet acompanha o novo saldo.
        schedule_google_customer_sync(business, customer, request)
        return {"card_code": customer.card_code, "name": customer.name,
                "points": customer.points,
                "goal_points": business.goal_points,
                "progress": progress_text(business, customer),
                "reward_ready": customer.points >= business.goal_points,
                "near_reward": business.goal_points > 2 and
                customer.points == business.goal_points - 2,
                "admin_alert_created": alert_created}

    @app.post("/api/points/add")
    def add_points(data: PointsIn, request: Request,
                   db: Session = Depends(get_db),
                   user: User = Depends(current_user)):
        customer = customer_or_404(db, data.card_code)
        ensure_business_access(user, customer.business_id)
        business = db.get(Business, customer.business_id)
        points = data.points or business.points_per_purchase
        if points <= 0:
            raise HTTPException(422, "pontos precisam ser positivos")
        return apply_points(db, user, customer, points, "compra",
                            data.detail, request=request)

    @app.post("/api/points/redeem")
    def redeem(data: RedeemIn, request: Request,
               db: Session = Depends(get_db),
               user: User = Depends(current_user)):
        customer = customer_or_404(db, data.card_code)
        ensure_business_access(user, customer.business_id)
        business = db.get(Business, customer.business_id)
        if customer.card_active is False:
            raise HTTPException(
                403, "este cartão está desativado pela loja e não "
                     "pontua nem resgata; reative o cartão do cliente "
                     "no painel para voltar a usar")
        if customer.points < business.goal_points:
            raise HTTPException(
                422, f"faltam {business.goal_points - customer.points} "
                     f"pontos para {business.reward_label}")
        return apply_points(db, user, customer, -business.goal_points,
                            "resgate", business.reward_label,
                            request=request)

    @app.get("/api/customers")
    def list_customers(q: str = "", db: Session = Depends(get_db),
                       user: User = Depends(current_user)):
        if not user.business_id:
            return []
        query = select(Customer).where(
            Customer.business_id == user.business_id).order_by(
            Customer.updated_at.desc())
        rows = db.scalars(query.limit(500)).all()
        pending_query = select(CustomerEditRequest.customer_id).where(
            CustomerEditRequest.status == "pendente",
            CustomerEditRequest.business_id == user.business_id)
        pending_edit_ids = set(db.scalars(pending_query).all())
        needle = q.strip().lower()
        result = []
        for c in rows:
            business = db.get(Business, c.business_id)
            if needle and needle not in (
                    f"{c.name} {c.phone} {c.card_code}").lower():
                continue
            result.append({
                "id": c.id, "name": c.name, "phone": c.phone,
                "card_code": c.card_code, "points": c.points,
                "goal_points": business.goal_points if business else None,
                "business": business.name if business else None,
                "total_earned": c.total_earned,
                "total_redeemed": c.total_redeemed,
                "terms_accepted_at": _iso(c.terms_accepted_at),
                "terms_version": c.terms_version,
                "pending_edit_request": c.id in pending_edit_ids,
                "card_active": c.card_active is not False,
                "deactivated_at": _iso(c.deactivated_at),
                "expires_at": _iso(customer_expires_at(db, c, business)),
                "updated_at": _iso(c.updated_at)})
        return result

    # ---------- planilha de clientes (só o ADM da própria loja) ----------
    @app.get("/api/businesses/{business_id}/customers/export.csv")
    def export_customers_csv(business_id: int,
                             db: Session = Depends(get_db),
                             admin: User = Depends(require_admin)):
        """Baixa a lista de clientes DESTA loja em planilha (CSV).

        Regra de Eduardo (2026-12-26): a lista é da loja. Só o ADM
        da própria loja baixa — caixa leva 403 (require_admin) e o
        ADM geral NÃO baixa nem vê a lista das lojas que gerencia:
        ensure_business_access só libera a loja vinculada ao login
        dele, onde ele é o ADM daquela loja, igual aos outros
        donos. Nenhuma loja baixa clientes de outra.

        O arquivo é gerado na hora, com login válido, e não fica
        salvo em endereço nenhum. Sem código do cartão nem token
        de aparelho: só nome, telefone, pontos e datas. Ordem:
        mais pontos primeiro, depois nome (A-Z)."""
        ensure_business_access(admin, business_id)
        business = db.get(Business, business_id)
        if business is None:
            raise HTTPException(404, "loja não encontrada")
        customers = db.scalars(select(Customer).where(
            Customer.business_id == business.id)).all()
        last_events = dict(db.execute(
            select(PointEvent.customer_id,
                   func.max(PointEvent.created_at)).where(
                PointEvent.business_id == business.id).group_by(
                PointEvent.customer_id)).all())
        customers.sort(key=lambda c: (-(c.points or 0),
                                      (c.name or "").casefold()))
        buffer = io.StringIO()
        # ";" e BOM UTF-8: abre no Excel e no Google Planilhas em
        # pt-BR com os acentos certos, sem passo de importação.
        writer = csv.writer(buffer, delimiter=";")
        writer.writerow([
            "Nome", "Telefone", "Pontos atuais", "Meta de pontos",
            "Prêmio", "Faltam para o prêmio", "Situação",
            "Data de cadastro", "Última compra/pontuação",
            "Validade (data limite)"])
        for c in customers:
            goal = business.goal_points or 0
            if c.card_active is False:
                situacao = "Cartão desativado"
            elif goal and (c.points or 0) >= goal:
                situacao = "Ativo — prêmio liberado"
            else:
                situacao = "Ativo"
            last = last_events.get(c.id) or c.created_at
            writer.writerow([
                _csv_cell(c.name), _csv_cell(c.phone),
                c.points or 0, goal,
                _csv_cell(business.reward_label),
                max(0, goal - (c.points or 0)), situacao,
                _date_br(c.created_at), _date_br(last),
                _date_br(customer_expires_at(db, c, business))])
        # Auditoria de quem baixou e quantos, sem gravar nenhum
        # dado dos clientes no log.
        audit(db, admin.username, "exportar_clientes",
              f"{business.name}: {len(customers)} cliente(s)")
        db.commit()
        today = datetime.now(STORE_TZ).strftime("%Y-%m-%d")
        filename = f"clientes-{business.slug}-{today}.csv"
        return Response(
            content=buffer.getvalue().encode("utf-8-sig"),
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition":
                    f'attachment; filename="{filename}"',
                "Cache-Control": "no-store"})

    # ---------- desativar/reativar o cartão de UM cliente ----------
    @app.patch("/api/customers/{card_code}/active")
    def set_customer_card_active(card_code: str, data: ActiveIn,
                                 request: Request,
                                 db: Session = Depends(get_db),
                                 admin: User = Depends(require_admin)):
        """Desativa ou reativa o cartão deste cliente (só o ADM da
        própria loja; caixa leva 403 e outra loja também).

        Desativado: não pontua, não resgata e o relógio de
        validade DELE pausa — ao reativar, o prazo restante
        continua de onde parou, sem perder os dias desativado.
        Os outros clientes seguem contando normalmente."""
        customer = customer_or_404(db, card_code)
        ensure_business_access(admin, customer.business_id)
        business = db.get(Business, customer.business_id)
        now = datetime.now(timezone.utc)
        if data.active:
            if customer.card_active is False:
                if customer.deactivated_at is not None:
                    paused = now - _as_utc(customer.deactivated_at)
                    customer.paused_seconds = (
                        (customer.paused_seconds or 0)
                        + max(0, int(paused.total_seconds())))
                customer.deactivated_at = None
                customer.card_active = True
                audit(db, admin.username, "reativar_cartao_cliente",
                      customer.card_code)
        else:
            if customer.card_active is not False:
                customer.card_active = False
                customer.deactivated_at = now
                # Sem alerta de quase-prêmio enquanto desativado.
                for alert in db.scalars(select(AdminAlert).where(
                        AdminAlert.customer_id == customer.id,
                        AdminAlert.status.in_(
                            ["ativa", "dispensada"]))).all():
                    alert.status = "encerrada"
                audit(db, admin.username, "desativar_cartao_cliente",
                      customer.card_code)
        bump_and_notify(db, customer)
        db.commit()
        schedule_google_customer_sync(business, customer, request)
        return {"card_code": customer.card_code,
                "name": customer.name,
                "card_active": customer.card_active is not False,
                "points": customer.points,
                "expires_at": _iso(customer_expires_at(
                    db, customer, business))}

    # ---------- ADM propõe edição; cliente autoriza no site dele ----------
    @app.post("/api/customers/{card_code}/edit-request", status_code=201)
    def propose_edit(card_code: str, data: EditRequestIn,
                     db: Session = Depends(get_db),
                     admin: User = Depends(require_admin)):
        """Somente o ADM propõe. Nada muda até o cliente aprovar na
        página do cartão dele."""
        customer = customer_or_404(db, card_code)
        ensure_business_access(admin, customer.business_id)
        new_name = data.name.strip() if data.name else None
        new_phone = data.phone.strip() if data.phone else None
        if new_name is not None and not new_name:
            raise HTTPException(422, "nome não pode ficar vazio")
        if new_phone is not None and \
                len(re.sub(r"\D", "", new_phone)) < 10:
            raise HTTPException(422, "telefone/WhatsApp inválido")
        if new_name == customer.name:
            new_name = None
        if new_phone == customer.phone:
            new_phone = None
        if new_name is None and new_phone is None:
            raise HTTPException(422, "nenhuma alteração para propor")
        clash_query = select(Customer).where(
            Customer.business_id == customer.business_id,
            Customer.id != customer.id, Customer.active.is_(True))
        # Só o telefone é parâmetro de duplicado; nome repetido
        # na loja é permitido.
        if new_phone is not None and db.scalar(clash_query.where(
                Customer.phone_hash == blind_index(
                    normalize_phone(new_phone), "phone"))):
            raise HTTPException(
                409, "já existe outro cliente com esse telefone")
        req = CustomerEditRequest(
            customer_id=customer.id, business_id=customer.business_id,
            requested_by=admin.username,
            old_name=customer.name if new_name is not None else None,
            new_name=new_name,
            old_phone=customer.phone if new_phone is not None else None,
            new_phone=new_phone, status="pendente")
        db.add(req)
        audit(db, admin.username, "propos_edicao_dados", customer.card_code)
        db.commit()
        return {**edit_request_payload(req),
                "card_code": customer.card_code,
                "customer_name": customer.name}

    @app.get("/api/edit-requests")
    def list_edit_requests(db: Session = Depends(get_db),
                           admin: User = Depends(require_admin)):
        if not admin.business_id:
            return []
        query = select(CustomerEditRequest).where(
            CustomerEditRequest.business_id == admin.business_id).order_by(
            CustomerEditRequest.created_at.desc())
        rows = db.scalars(query.limit(100)).all()
        result = []
        for req in rows:
            customer = db.get(Customer, req.customer_id)
            result.append({**edit_request_payload(req),
                           "card_code": customer.card_code if customer
                           else None,
                           "customer_name": customer.name if customer
                           else None})
        return result

    # ---------- alertas do ADM (cliente a 2 pontos do prêmio) ----------
    @app.get("/api/alerts")
    def list_alerts(db: Session = Depends(get_db),
                    admin: User = Depends(require_admin)):
        if not admin.business_id:
            return []
        query = select(AdminAlert).where(
            AdminAlert.status == "ativa",
            AdminAlert.business_id == admin.business_id).order_by(
            AdminAlert.created_at.desc())
        rows = db.scalars(query).all()
        result = []
        for alert in rows:
            customer = db.get(Customer, alert.customer_id)
            if customer is None:
                continue
            result.append({
                "id": alert.id, "kind": alert.kind,
                "name": customer.name, "phone": customer.phone,
                "card_code": customer.card_code,
                "points": customer.points,
                "goal_points": alert.goal_points,
                "missing_points": alert.goal_points - customer.points,
                "created_at": _iso(alert.created_at)})
        return result

    @app.post("/api/alerts/{alert_id}/dismiss")
    def dismiss_alert(alert_id: int, db: Session = Depends(get_db),
                      admin: User = Depends(require_admin)):
        alert = db.get(AdminAlert, alert_id)
        if alert is None:
            raise HTTPException(404, "alerta não encontrado")
        ensure_business_access(admin, alert.business_id)
        if alert.status == "ativa":
            alert.status = "dispensada"
            alert.dismissed_at = datetime.now(timezone.utc)
            alert.dismissed_by = admin.username
            audit(db, admin.username, "dispensou_alerta",
                  f"alerta {alert.id}")
            db.commit()
        return {"id": alert.id, "status": alert.status}

    @app.get("/api/reports/summary")
    def summary(db: Session = Depends(get_db),
                user: User = Depends(current_user)):
        # Resumo só da loja vinculada — ADM geral sem loja vê zeros,
        # nunca os números das lojas dos outros.
        customers_query = select(func.count(Customer.id)).where(
            Customer.business_id == user.business_id)
        events_query = select(PointEvent).where(
            PointEvent.business_id == user.business_id)
        customers = db.scalar(customers_query) or 0
        events = db.scalars(events_query).all()
        return {
            "customers": customers,
            "points_issued": sum(e.delta for e in events if e.delta > 0),
            "rewards_redeemed": sum(1 for e in events if e.kind == "resgate"),
            "purchases": sum(1 for e in events if e.kind == "compra"),
        }

    # ---------- web service da Apple Wallet (atualização do passe) ----------
    def apple_auth(db, serial: str, authorization: str | None) -> Customer:
        customer = customer_or_404(db, serial)
        token = (authorization or "").removeprefix("ApplePass ").strip()
        if not token or hash_token(token) != customer.auth_token_hash:
            raise HTTPException(401, "token do passe inválido")
        return customer

    @app.post("/apple-wallet/v1/devices/{device_id}/registrations/"
              "{pass_type_id}/{serial}")
    async def apple_register(device_id: str, pass_type_id: str, serial: str,
                             request: Request,
                             authorization: str | None = Header(default=None),
                             db: Session = Depends(get_db)):
        apple_auth(db, serial, authorization)
        body = await request.json()
        push_token = body.get("pushToken", "")
        existing = db.scalar(select(PassDevice).where(
            PassDevice.device_library_id == device_id,
            PassDevice.serial_number == serial))
        if existing is not None:
            existing.push_token = push_token
            db.commit()
            return Response(status_code=200)
        db.add(PassDevice(device_library_id=device_id, push_token=push_token,
                          pass_type_id=pass_type_id, serial_number=serial))
        db.commit()
        return Response(status_code=201)

    @app.delete("/apple-wallet/v1/devices/{device_id}/registrations/"
                "{pass_type_id}/{serial}")
    def apple_unregister(device_id: str, pass_type_id: str, serial: str,
                         authorization: str | None = Header(default=None),
                         db: Session = Depends(get_db)):
        apple_auth(db, serial, authorization)
        device = db.scalar(select(PassDevice).where(
            PassDevice.device_library_id == device_id,
            PassDevice.serial_number == serial))
        if device is not None:
            db.delete(device)
            db.commit()
        return Response(status_code=200)

    @app.get("/apple-wallet/v1/devices/{device_id}/registrations/"
             "{pass_type_id}")
    def apple_updated_serials(device_id: str, pass_type_id: str,
                              passesUpdatedSince: str | None = None,
                              db: Session = Depends(get_db)):
        devices = db.scalars(select(PassDevice).where(
            PassDevice.device_library_id == device_id,
            PassDevice.pass_type_id == pass_type_id)).all()
        serials = []
        for device in devices:
            customer = db.scalar(select(Customer).where(
                Customer.card_code == device.serial_number))
            if customer is None:
                continue
            if passesUpdatedSince and \
                    str(customer.pass_version) <= passesUpdatedSince:
                continue
            serials.append(device.serial_number)
        if not serials:
            return Response(status_code=204)
        last_updated = max(
            (db.scalar(select(Customer).where(
                Customer.card_code == s)).pass_version for s in serials),
            default=0)
        return {"serialNumbers": serials, "lastUpdated": str(last_updated)}

    @app.get("/apple-wallet/v1/passes/{pass_type_id}/{serial}")
    def apple_latest_pass(pass_type_id: str, serial: str, request: Request,
                          authorization: str | None = Header(default=None),
                          db: Session = Depends(get_db)):
        customer = apple_auth(db, serial, authorization)
        token = (authorization or "").removeprefix("ApplePass ").strip()
        business = db.get(Business, customer.business_id)
        content = build_pkpass(settings, business, customer, token,
                               base_url(request))
        return Response(content, media_type="application/vnd.apple.pkpass")

    @app.post("/apple-wallet/v1/log")
    async def apple_log(request: Request):
        return JSONResponse({"ok": True})

    return app


app = create_app()
