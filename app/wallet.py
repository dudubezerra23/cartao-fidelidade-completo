"""Geração dos cartões de fidelidade para Apple Wallet e Google Wallet.

Apple Wallet (.pkpass):
- pass.json do tipo storeCard com pontos, progresso para o prêmio,
  código de barras/QR do cliente e `locations` (latitude/longitude da
  loja + texto) — é isso que faz o cartão aparecer na tela de bloqueio
  quando o cliente está perto da loja.
- `webServiceURL` + `authenticationToken`: o iPhone registra o aparelho
  e o servidor avisa via APNs quando os pontos mudam; o cartão atualiza
  sozinho, sem o cliente abrir nada.
- Assinatura PKCS#7 com o certificado Pass Type ID da conta Apple
  Developer do dono do negócio + certificado intermediário WWDR.
  Sem esse certificado a Apple não aceita o passe — por isso ele é
  configuração (.env), nunca vem embutido no código.

Google Wallet:
- Loyalty class/object assinados em JWT (RS256) com a conta de serviço
  do emissor; o botão "Salvar no Google Wallet" abre o link de save.
- Depois de salvo, o cartão NÃO se atualiza sozinho: a cada mudança
  de pontos/progresso o servidor faz PATCH no LoyaltyObject (e na
  LoyaltyClass quando a loja muda) via API REST do Google Wallet,
  autenticando por OAuth2 com a mesma conta de serviço. Falha nessa
  sincronização nunca bloqueia a venda; fica só no log.
"""
from __future__ import annotations

import hashlib
import io
import logging
import json
import re
import time
import zipfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs7
from PIL import Image, ImageDraw, ImageFont

from .config import Settings, load_google_service_account
from .models import Business, Customer

logger = logging.getLogger(__name__)


def _hex_to_rgb(value: str) -> tuple[int, int, int]:
    value = (value or "#14532d").lstrip("#")
    if len(value) == 3:
        value = "".join(ch * 2 for ch in value)
    try:
        return tuple(int(value[i:i + 2], 16) for i in (0, 2, 4))  # type: ignore
    except Exception:
        return (20, 83, 45)


def _rgb_string(value: str) -> str:
    r, g, b = _hex_to_rgb(value)
    return f"rgb({r}, {g}, {b})"


def progress_text(business: Business, customer: Customer,
                  include_row: bool = True) -> str:
    if getattr(customer, "card_active", True) is False:
        return ("⏸ Cartão desativado pela loja. Fale com o "
                "proprietário da loja para reativar.")
    missing = max(0, business.goal_points - customer.points)
    if missing == 0:
        text = f"Prêmio liberado: {business.reward_label}! 🎉"
    else:
        text = f"Faltam {missing} para {business.reward_label}"
    # Fileira de carimbos com o símbolo da loja (ex.: 🍔🍔🍔☆☆☆)
    # só no cartão salvo na carteira, onde não há desenho grande.
    # Na página do cliente os carimbos grandes já mostram a
    # contagem, então lá vai só o texto (include_row=False), sem
    # duplicar. Meta muito grande não vira fileira infinita no
    # cartão: acima de 20, só o texto.
    goal = business.goal_points or 0
    if include_row and 0 < goal <= 20:
        symbol = getattr(business, "strip_symbol", None) or "★"
        earned = min(customer.points, goal)
        row = symbol * earned + "☆" * (goal - earned)
        return f"{row}\n{text}"
    return text


def build_pass_json(settings: Settings, business: Business,
                    customer: Customer, auth_token: str,
                    base_url: str) -> dict:
    """Monta o pass.json (storeCard) do cartão fidelidade."""
    locations = []
    if business.latitude is not None and business.longitude is not None:
        locations.append({
            "latitude": business.latitude,
            "longitude": business.longitude,
            "relevantText": business.relevant_text,
        })
    return {
        "formatVersion": 1,
        "passTypeIdentifier": settings.apple_pass_type_id,
        "teamIdentifier": settings.apple_team_id,
        "serialNumber": customer.card_code,
        "organizationName": business.name,
        "description": f"Cartão fidelidade {business.name}",
        "logoText": business.logo_text or business.name,
        "foregroundColor": _rgb_string(business.foreground_color),
        "backgroundColor": _rgb_string(business.background_color),
        "labelColor": _rgb_string(business.label_color),
        "webServiceURL": f"{base_url}/apple-wallet",
        "authenticationToken": auth_token,
        # Cartão desativado pela loja aparece riscado na Carteira.
        "voided": getattr(customer, "card_active", True) is False,
        "locations": locations,
        "maxDistance": business.max_distance_m or 200,
        "barcodes": [{
            "format": "PKBarcodeFormatQR",
            "message": customer.card_code,
            "messageEncoding": "iso-8859-1",
            "altText": customer.card_code,
        }],
        "storeCard": {
            "headerFields": [{
                "key": "points",
                "label": "PONTOS",
                "value": f"{customer.points}/{business.goal_points}",
            }],
            "primaryFields": [{
                "key": "progress",
                "label": "FIDELIDADE",
                "value": progress_text(business, customer),
            }],
            "secondaryFields": [
                {"key": "customer", "label": "CLIENTE", "value": customer.name},
                {"key": "reward", "label": "PRÊMIO",
                 "value": business.reward_label},
            ],
            "auxiliaryFields": [{
                "key": "code", "label": "CÓDIGO", "value": customer.card_code,
            }],
            "backFields": [
                {"key": "how", "label": "Como funciona",
                 "value": "A cada compra, apresente este cartão no caixa "
                          "para ganhar pontos. Ao completar a meta, "
                          "resgate o prêmio na loja."},
                {"key": "store", "label": "Loja", "value": business.name},
            ],
        },
    }


def _png(size: tuple[int, int], business: Business, text: str,
         font_size: int) -> bytes:
    image = Image.new("RGB", size, _hex_to_rgb(business.background_color))
    draw = ImageDraw.Draw(image)
    try:
        font = ImageFont.truetype(
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", font_size)
    except Exception:
        font = ImageFont.load_default()
    draw.text((size[0] // 2, size[1] // 2), text,
              fill=_hex_to_rgb(business.foreground_color),
              font=font, anchor="mm")
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def pass_images(business: Business) -> dict[str, bytes]:
    initial = (business.name or "L").strip()[:1].upper()
    return {
        "icon.png": _png((58, 58), business, initial, 34),
        "icon@2x.png": _png((116, 116), business, initial, 68),
        "logo.png": _png((320, 100), business, business.name[:18], 36),
        "logo@2x.png": _png((640, 200), business, business.name[:18], 72),
        "strip.png": _png((750, 246), business,
                          (business.strip_symbol or "★") * min(business.goal_points, 10), 72),
        "strip@2x.png": _png((1500, 492), business,
                             (business.strip_symbol or "★") * min(business.goal_points, 10), 144),
    }


def sign_manifest(manifest: bytes, settings: Settings) -> bytes:
    """Assina o manifest.json (PKCS#7 detached, formato exigido pela Apple)."""
    cert = x509.load_pem_x509_certificate(
        Path(settings.apple_cert_path).read_bytes())
    wwdr = x509.load_pem_x509_certificate(
        Path(settings.apple_wwdr_path).read_bytes())
    key = serialization.load_pem_private_key(
        Path(settings.apple_key_path).read_bytes(),
        password=(settings.apple_key_password.encode()
                  if settings.apple_key_password else None))
    return (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(manifest)
        .add_signer(cert, key, hashes.SHA256())
        .add_certificate(wwdr)
        .sign(serialization.Encoding.DER,
              [pkcs7.PKCS7Options.Binary, pkcs7.PKCS7Options.DetachedSignature])
    )


def build_pkpass(settings: Settings, business: Business,
                 customer: Customer, auth_token: str,
                 base_url: str) -> bytes:
    """Gera o arquivo .pkpass assinado, pronto para o iPhone."""
    files: dict[str, bytes] = {
        "pass.json": json.dumps(
            build_pass_json(settings, business, customer, auth_token, base_url),
            ensure_ascii=False).encode(),
        **pass_images(business),
    }
    manifest = {name: hashlib.sha1(content).hexdigest()
                for name, content in files.items()}
    manifest_bytes = json.dumps(manifest).encode()
    files["manifest.json"] = manifest_bytes
    files["signature"] = sign_manifest(manifest_bytes, settings)

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


# ---------------- Google Wallet ----------------

def _google_program_logo(business: Business, base_url: str) -> dict:
    """programLogo é OBRIGATÓRIO na LoyaltyClass (documentação oficial
    do Google Wallet); sem ele o Google recusa o cartão com erro
    genérico no aparelho. Usa a logomarca pública da loja quando há
    e o ícone padrão público do sistema quando não há, sempre URL
    HTTPS acessível sem login."""
    if business.logo_image:
        version = int(business.logo_updated_at.timestamp() * 1000) \
            if business.logo_updated_at else 0
        uri = (f"{base_url}/api/public/businesses/{business.slug}"
               f"/logo?v={version}")
    else:
        uri = f"{base_url}/static/favicon.png"
    return {
        "sourceUri": {"uri": uri},
        "contentDescription": {
            "defaultValue": {
                "language": "pt-BR",
                "value": f"Logomarca de {business.name}",
            },
        },
    }


def _google_ids(settings: Settings, business: Business,
                customer: Customer) -> tuple[str, str]:
    issuer = settings.google_issuer_id.strip()
    # Identificador só com alfanuméricos, '.', '_' ou '-'.
    class_suffix = re.sub(r"[^A-Za-z0-9._-]", "-", business.slug)
    object_suffix = re.sub(r"[^A-Za-z0-9._-]", "-", customer.card_code)
    return (f"{issuer}.{class_suffix}-fidelidade",
            f"{issuer}.{object_suffix}")


def google_loyalty_class(settings: Settings, business: Business,
                         customer: Customer, base_url: str) -> dict:
    """LoyaltyClass no formato da documentação oficial do Google."""
    class_id, _ = _google_ids(settings, business, customer)
    base_url = (base_url or "").rstrip("/")
    background = business.background_color or ""
    if not re.fullmatch(r"#[0-9a-fA-F]{6}", background):
        background = "#14532d"
    merchant_locations = []
    if (business.latitude is not None and business.longitude is not None
            and -90 <= business.latitude <= 90
            and -180 <= business.longitude <= 180):
        merchant_locations.append({
            "latitude": business.latitude,
            "longitude": business.longitude,
        })
    return {
        "id": class_id,
        "issuerName": business.name,
        "programName": f"Fidelidade {business.name}",
        "programLogo": _google_program_logo(business, base_url),
        "reviewStatus": "UNDER_REVIEW",
        "hexBackgroundColor": background,
        "countryCode": "BR",
        "accountNameLabel": "Cliente",
        "accountIdLabel": "Código",
        "merchantLocations": merchant_locations,
    }


def google_loyalty_object(settings: Settings, business: Business,
                          customer: Customer) -> dict:
    """LoyaltyObject: é aqui que moram saldo e progresso do cliente."""
    class_id, object_id = _google_ids(settings, business, customer)
    return {
        "id": object_id,
        "classId": class_id,
        # Desativado pela loja: INACTIVE na carteira também.
        "state": ("ACTIVE" if getattr(customer, "card_active", True)
                  is not False else "INACTIVE"),
        "accountId": customer.card_code,
        "accountName": customer.name,
        "loyaltyPoints": {
            "label": "Pontos",
            "balance": {"int": customer.points},
        },
        "barcode": {
            "type": "QR_CODE",
            "value": customer.card_code,
            "alternateText": customer.card_code,
        },
        "textModulesData": [{
            "header": "Progresso",
            "body": progress_text(business, customer),
        }],
    }


def google_save_url(settings: Settings, business: Business,
                    customer: Customer, base_url: str) -> str:
    """Link 'Salvar no Google Wallet' (JWT RS256 da conta de serviço).

    Payload conferido contra a documentação oficial (LoyaltyClass,
    LoyaltyObject e JWT savetowallet): classe com id, issuerName,
    programName, programLogo (obrigatório) e reviewStatus
    UNDER_REVIEW; objeto com id, classId, state ACTIVE; localização
    em merchantLocations (o campo locations é depreciado e não
    dispara notificação de proximidade).
    """
    import jwt as pyjwt

    # Valida emissor, JSON, client_email e chave carregável; qualquer
    # problema vira GoogleWalletConfigError com motivo seguro.
    service_account = load_google_service_account(
        settings.google_issuer_id, settings.google_service_account_path)
    base_url = (base_url or "").rstrip("/")
    claims = {
        "iss": service_account["client_email"],
        "aud": "google",
        "typ": "savetowallet",
        "iat": int(time.time()),
        "origins": [base_url] if base_url else [],
        "payload": {
            "loyaltyClasses": [google_loyalty_class(
                settings, business, customer, base_url)],
            "loyaltyObjects": [google_loyalty_object(
                settings, business, customer)],
        },
    }
    token = pyjwt.encode(claims, service_account["private_key"],
                         algorithm="RS256")
    return f"https://pay.google.com/gp/v/save/{token}"


# ---- Atualização do cartão já salvo (API REST do Google Wallet) ----
#
# Salvar o cartão é só a foto do momento: se ninguém avisar o Google,
# saldo e progresso ficam congelados no aparelho. A documentação
# oficial manda PATCH no LoyaltyObject
# (walletobjects.googleapis.com/walletobjects/v1/loyaltyObject/{id})
# com OAuth2 da conta de serviço no escopo wallet_object.issuer, e
# PATCH na LoyaltyClass quando a loja (nome, logo, cor, localização)
# muda. É a mesma conta de serviço e a mesma Google Wallet API já
# configuradas para o link de salvar; nada novo para o dono ativar.

GOOGLE_WALLET_SCOPE = "https://www.googleapis.com/auth/wallet_object.issuer"
_GOOGLE_TIMEOUT_SECONDS = 5.0
# Cache do token OAuth por conta de serviço: (token, expira_em).
_google_token_cache: dict[str, tuple[str, float]] = {}


def _google_http_client():
    import httpx

    # trust_env=False: variável de proxy malformada no ambiente não
    # pode derrubar a sincronização com o Google.
    return httpx.Client(timeout=_GOOGLE_TIMEOUT_SECONDS,
                        trust_env=False)


def _google_access_token(settings: Settings, service_account: dict,
                         client) -> str | None:
    """Token OAuth2 da conta de serviço (JWT assertion RS256)."""
    import jwt as pyjwt

    cached = _google_token_cache.get(service_account["client_email"])
    if cached and cached[1] > time.time() + 60:
        return cached[0]
    token_url = (settings.google_oauth_token_url
                 or service_account.get("token_uri")
                 or "https://oauth2.googleapis.com/token")
    now = int(time.time())
    assertion = pyjwt.encode({
        "iss": service_account["client_email"],
        "scope": GOOGLE_WALLET_SCOPE,
        "aud": token_url,
        "iat": now,
        "exp": now + 3600,
    }, service_account["private_key"], algorithm="RS256")
    try:
        response = client.post(token_url, data={
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": assertion,
        })
    except Exception:
        logger.warning("Google Wallet: falha de rede ao pedir token OAuth")
        return None
    if response.status_code != 200:
        logger.warning(
            "Google Wallet: token OAuth recusado (HTTP %s)",
            response.status_code)
        return None
    try:
        data = response.json()
    except Exception:
        logger.warning("Google Wallet: resposta de token OAuth inválida")
        return None
    access_token = str(data.get("access_token") or "")
    if not access_token:
        logger.warning("Google Wallet: token OAuth sem access_token")
        return None
    expires_in = data.get("expires_in") or 3600
    try:
        expires_in = float(expires_in)
    except (TypeError, ValueError):
        expires_in = 3600
    _google_token_cache[service_account["client_email"]] = (
        access_token, time.time() + expires_in)
    return access_token


def _google_patch(settings: Settings, client, access_token: str,
                  resource: str, resource_id: str, body: dict,
                  business_slug: str) -> str:
    """PATCH de um recurso; retorna ok/nao_existe/erro, sem levantar."""
    url = (f"{settings.google_wallet_api_base_url}/{resource}/"
           f"{resource_id}")
    try:
        response = client.patch(
            url, json=body,
            headers={"Authorization": f"Bearer {access_token}"})
    except Exception:
        logger.warning(
            "Google Wallet: falha de rede ao atualizar %s da loja %s",
            resource, business_slug)
        return "erro"
    if response.status_code in (200, 201):
        return "ok"
    if response.status_code == 404:
        # Cliente nunca salvou o cartão (ou classe ainda não existe):
        # normal, sem ruído. Ao salvar, o link já leva o saldo atual.
        logger.info(
            "Google Wallet: %s ainda não existe no Google (loja %s); "
            "nada a atualizar", resource, business_slug)
        return "nao_existe"
    logger.warning(
        "Google Wallet: atualização de %s da loja %s recusada "
        "(HTTP %s)", resource, business_slug, response.status_code)
    return "erro"


def sync_google_wallet_customer(settings: Settings, business: Business,
                                customer: Customer,
                                base_url: str = "") -> str:
    """Atualiza saldo/progresso do cartão salvo do cliente no Google.

    Nunca levanta exceção: Google fora do ar, sem aprovação, chave
    inválida ou cliente que nunca salvou o cartão viram só log, e a
    venda no painel conclui normalmente. Retorna um código curto
    (ok/nao_existe/erro/nao_configurado) para testes e diagnóstico.
    """
    try:
        service_account = load_google_service_account(
            settings.google_issuer_id,
            settings.google_service_account_path)
    except Exception as exc:
        reason = getattr(exc, "reason", "configuracao_invalida")
        logger.info("Google Wallet não configurada (%s); cartão salvo "
                    "não foi atualizado", reason)
        return "nao_configurado"
    loyalty_object = google_loyalty_object(settings, business, customer)
    # PATCH parcial: só os campos que mudam com pontos/progresso e
    # identificação visível, no mesmo formato do payload de salvar.
    body = {field: loyalty_object[field] for field in (
        "state", "accountId", "accountName", "loyaltyPoints",
        "barcode", "textModulesData")}
    try:
        with _google_http_client() as client:
            access_token = _google_access_token(
                settings, service_account, client)
            if not access_token:
                return "erro"
            return _google_patch(
                settings, client, access_token, "loyaltyObject",
                loyalty_object["id"], body, business.slug)
    except Exception:
        logger.exception(
            "Google Wallet: erro inesperado ao atualizar o cartão "
            "da loja %s", business.slug)
        return "erro"


def sync_google_wallet_business(settings: Settings, business: Business,
                                customers: list[Customer],
                                base_url: str = "") -> str:
    """Atualiza a classe da loja e o progresso de todos os clientes.

    Usado quando meta/prêmio/nome/logo/cor/localização mudam: a
    classe carrega a marca da loja e cada objeto carrega o texto de
    progresso, que depende da meta e do prêmio. Falha em um cliente
    não impede os demais nem quebra o painel.
    """
    try:
        service_account = load_google_service_account(
            settings.google_issuer_id,
            settings.google_service_account_path)
    except Exception as exc:
        reason = getattr(exc, "reason", "configuracao_invalida")
        logger.info("Google Wallet não configurada (%s); loja não "
                    "foi atualizada", reason)
        return "nao_configurado"
    if not customers:
        return "ok"
    loyalty_class = google_loyalty_class(
        settings, business, customers[0], base_url)
    class_body = {field: value for field, value in loyalty_class.items()
                  if field != "id"}
    results = []
    try:
        with _google_http_client() as client:
            access_token = _google_access_token(
                settings, service_account, client)
            if not access_token:
                return "erro"
            results.append(_google_patch(
                settings, client, access_token, "loyaltyClass",
                loyalty_class["id"], class_body, business.slug))
            for customer in customers:
                loyalty_object = google_loyalty_object(
                    settings, business, customer)
                body = {field: loyalty_object[field] for field in (
                    "state", "accountId", "accountName",
                    "loyaltyPoints", "barcode", "textModulesData")}
                results.append(_google_patch(
                    settings, client, access_token, "loyaltyObject",
                    loyalty_object["id"], body, business.slug))
    except Exception:
        logger.exception(
            "Google Wallet: erro inesperado ao atualizar a loja %s",
            business.slug)
        return "erro"
    if "erro" in results:
        return "erro"
    if all(result == "nao_existe" for result in results):
        return "nao_existe"
    return "ok"
