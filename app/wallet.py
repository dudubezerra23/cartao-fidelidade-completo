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
"""
from __future__ import annotations

import hashlib
import io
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


def progress_text(business: Business, customer: Customer) -> str:
    missing = max(0, business.goal_points - customer.points)
    if missing == 0:
        return f"Prêmio liberado: {business.reward_label}! 🎉"
    return f"Faltam {missing} para {business.reward_label}"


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
    issuer = settings.google_issuer_id.strip()
    base_url = (base_url or "").rstrip("/")
    background = business.background_color or ""
    if not re.fullmatch(r"#[0-9a-fA-F]{6}", background):
        background = "#14532d"
    # Identificador só com alfanuméricos, '.', '_' ou '-'.
    class_suffix = re.sub(r"[^A-Za-z0-9._-]", "-", business.slug)
    object_suffix = re.sub(r"[^A-Za-z0-9._-]", "-", customer.card_code)
    class_id = f"{issuer}.{class_suffix}-fidelidade"
    object_id = f"{issuer}.{object_suffix}"
    merchant_locations = []
    if (business.latitude is not None and business.longitude is not None
            and -90 <= business.latitude <= 90
            and -180 <= business.longitude <= 180):
        merchant_locations.append({
            "latitude": business.latitude,
            "longitude": business.longitude,
        })
    claims = {
        "iss": service_account["client_email"],
        "aud": "google",
        "typ": "savetowallet",
        "iat": int(time.time()),
        "origins": [base_url] if base_url else [],
        "payload": {
            "loyaltyClasses": [{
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
            }],
            "loyaltyObjects": [{
                "id": object_id,
                "classId": class_id,
                "state": "ACTIVE",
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
            }],
        },
    }
    token = pyjwt.encode(claims, service_account["private_key"],
                         algorithm="RS256")
    return f"https://pay.google.com/gp/v/save/{token}"
