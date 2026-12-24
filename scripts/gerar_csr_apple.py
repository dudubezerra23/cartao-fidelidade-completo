"""Gera a chave privada + CSR para o certificado Apple Wallet.

Uso:
    python -m scripts.gerar_csr_apple "Seu Nome ou Empresa"

Cria certs/pass-key.pem (NUNCA compartilhe) e certs/pass.csr.
Envie o .csr no portal Apple Developer ao criar o certificado do
seu Pass Type ID, baixe o certificado e salve como certs/pass-cert.pem.
Passo a passo completo: docs/GUIA_APPLE_E_GOOGLE_WALLET.md
"""
from __future__ import annotations

import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def main() -> None:
    name = sys.argv[1] if len(sys.argv) > 1 else "Cartao Fidelidade"
    certs = PROJECT_ROOT / "certs"
    certs.mkdir(exist_ok=True)
    key_path = certs / "pass-key.pem"
    if key_path.exists():
        print(f"⚠️  {key_path} já existe — não vou sobrescrever a chave.")
        return
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([
               x509.NameAttribute(NameOID.COMMON_NAME, name),
               x509.NameAttribute(NameOID.COUNTRY_NAME, "BR"),
           ]))
           .sign(key, hashes.SHA256()))
    (certs / "pass.csr").write_bytes(
        csr.public_bytes(serialization.Encoding.PEM))
    print(f"✅ Chave privada: {key_path} (guarde em segredo)")
    print(f"✅ CSR para enviar à Apple: {certs / 'pass.csr'}")


if __name__ == "__main__":
    main()
