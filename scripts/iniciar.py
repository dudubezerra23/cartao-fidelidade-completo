"""Inicia o Cartão Fidelidade Wallet com um comando só:

    python -m scripts.iniciar

Cria o .env com chaves próprias (se ainda não existir), garante o
banco em data/fidelidade.db dentro do projeto, cria a loja/admin de
demonstração na primeira subida e abre http://localhost:8000.
Pode rodar de qualquer pasta.
"""
from __future__ import annotations

import base64
import os
import re
import secrets
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
os.chdir(PROJECT_ROOT)


def ensure_env() -> None:
    env_path = PROJECT_ROOT / ".env"
    if env_path.exists():
        return
    example = (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")
    generated = {
        "SECRET_KEY": secrets.token_urlsafe(48),
        "DATA_ENCRYPTION_KEY": base64.b64encode(secrets.token_bytes(32)).decode(),
    }
    for key, value in generated.items():
        example = re.sub(rf"^{key}=.*$", f"{key}={value}", example, flags=re.M)
    env_path.write_text(example, encoding="utf-8")
    print("📄 .env criado com chaves próprias (guarde backup dele).")


def main() -> None:
    ensure_env()
    from app.config import Settings

    settings = Settings()
    settings.ensure_sqlite_dir()
    print(f"🗄️  Banco: {settings.sqlite_path() or settings.database_url}")
    print("🍎 Apple Wallet:", "✅ ativa" if settings.apple_wallet_ready
          else "⏳ aguardando certificado (docs/GUIA_APPLE_E_GOOGLE_WALLET.md)")
    print("🤖 Google Wallet:", "✅ ativa" if settings.google_wallet_ready
          else "⏳ aguardando emissor (docs/GUIA_APPLE_E_GOOGLE_WALLET.md)")
    import socket

    lan_ip = None
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.connect(("8.8.8.8", 80))
        lan_ip = probe.getsockname()[0]
        probe.close()
    except Exception:
        pass
    print("⭐ Neste computador: http://localhost:8000  (Ctrl+C para parar)")
    print("   Loja: admin / senha do .env (ADMIN_PASSWORD)")
    if lan_ip:
        print(f"📱 No celular (mesmo Wi-Fi): http://{lan_ip}:8000")
        print(f"   Cadastro do cliente: http://{lan_ip}:8000/loja/acai-do-cais")
        print(f"   Painel da loja:      http://{lan_ip}:8000/admin")

    import uvicorn

    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=False)


if __name__ == "__main__":
    main()
