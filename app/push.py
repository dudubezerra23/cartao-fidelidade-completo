"""Aviso de atualização do passe via APNs (Apple Push Notification).

Quando os pontos mudam, o servidor manda um push silencioso para cada
iPhone registrado; o iPhone então busca o passe atualizado no
web service. Usa o mesmo certificado Pass Type ID (HTTP/2 + TLS).
Falha de push nunca bloqueia o lançamento de pontos.
"""
from __future__ import annotations

import ssl

from .config import Settings


def notify_devices(settings: Settings, push_tokens: list[str]) -> int:
    """Envia o push de atualização; retorna quantos foram aceitos."""
    if not settings.apple_wallet_ready or not push_tokens:
        return 0
    try:
        import httpx
    except Exception:
        return 0
    context = ssl.create_default_context()
    try:
        context.load_cert_chain(
            settings.apple_cert_path, settings.apple_key_path,
            password=settings.apple_key_password or None)
    except Exception:
        return 0
    sent = 0
    try:
        with httpx.Client(http2=True, verify=context, timeout=10) as client:
            for token in push_tokens:
                try:
                    response = client.post(
                        f"https://api.push.apple.com/3/device/{token}",
                        json={},
                        headers={"apns-topic": settings.apple_pass_type_id,
                                 "apns-push-type": "background",
                                 "apns-priority": "5"})
                    if response.status_code == 200:
                        sent += 1
                except Exception:
                    continue
    except Exception:
        return sent
    return sent
