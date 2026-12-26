"""Geocodificação de endereço da loja (endereço -> coordenadas).

O ADM da loja digita só o endereço completo no painel; as
coordenadas são detalhe interno, usadas pelo aviso de
proximidade da Carteira (Google ``merchantLocations`` e Apple
``locations``). Fonte gratuita e sem chave: Nominatim, o
buscador do OpenStreetMap.

Política de uso do Nominatim público respeitada aqui:
- User-Agent identificado com o nome do sistema (e o endereço
  público dele, quando configurado), nunca o padrão da biblioteca;
- no máximo 1 requisição por segundo (trava com espera);
- resultado guardado em cache no banco (tabela ``geocode_cache``,
  ver ``app/main.py``), para o mesmo endereço não ser buscado de
  novo a cada salvamento;
- timeout curto: busca fora do ar vira erro claro na tela, sem
  apagar a localização anterior nem travar o painel.

Limites honestos da fonte gratuita: endereços muito novos,
informais ou sem número podem não ser encontrados ou cair no
centro da rua/bairro; por isso o painel mostra o endereço
reconhecido para o ADM conferir. Se um dia o volume crescer,
troca-se ``GEOCODER_BASE_URL`` por uma instância própria ou
outro provedor, sem mudar a tela.
"""
from __future__ import annotations

import threading
import time
import unicodedata

import httpx

# Trava simples de ritmo: o Nominatim público pede no máximo
# 1 requisição/segundo por aplicação.
_rate_lock = threading.Lock()
_last_call_at = 0.0
MIN_INTERVAL_SECONDS = 1.1


class GeocodeNotFound(Exception):
    """Endereço não encontrado pelo buscador."""


class GeocodeUnavailable(Exception):
    """Buscador fora do ar / resposta inválida."""


def normalize_address(address: str) -> str:
    """Forma comparável do endereço para o cache: sem acento,
    caixa baixa e espaços repetidos."""
    text = unicodedata.normalize("NFKD", address or "")
    text = "".join(c for c in text if not unicodedata.combining(c))
    return " ".join(text.lower().split())


def _wait_turn() -> None:
    global _last_call_at
    with _rate_lock:
        wait = MIN_INTERVAL_SECONDS - (time.monotonic() - _last_call_at)
        if wait > 0:
            time.sleep(wait)
        _last_call_at = time.monotonic()


def geocode_address(address: str, *, base_url: str,
                    user_agent: str, timeout: float = 8.0,
                    transport: httpx.BaseTransport | None = None,
                    ) -> dict:
    """Busca o endereço e devolve {latitude, longitude,
    display_name}. Levanta GeocodeNotFound se nada for achado e
    GeocodeUnavailable se a busca falhar."""
    query = " ".join((address or "").split())
    if not query:
        raise GeocodeNotFound("endereço vazio")
    _wait_turn()
    try:
        with httpx.Client(
                base_url=base_url.rstrip("/"), timeout=timeout,
                transport=transport, trust_env=False,
                headers={"User-Agent": user_agent,
                         "Accept-Language": "pt-BR"}) as client:
            response = client.get("/search", params={
                "q": query, "format": "jsonv2", "limit": 1,
                "countrycodes": "br", "addressdetails": 1})
            response.raise_for_status()
            results = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise GeocodeUnavailable(str(exc)) from None
    if not isinstance(results, list) or not results:
        raise GeocodeNotFound(query)
    first = results[0] if isinstance(results[0], dict) else {}
    try:
        latitude = float(first["lat"])
        longitude = float(first["lon"])
    except (KeyError, TypeError, ValueError):
        raise GeocodeUnavailable("resposta sem coordenadas") from None
    if not (-90 <= latitude <= 90 and -180 <= longitude <= 180):
        raise GeocodeUnavailable("coordenadas fora da faixa") from None
    display = str(first.get("display_name") or "").strip()
    return {"latitude": latitude, "longitude": longitude,
            "display_name": display or query}
