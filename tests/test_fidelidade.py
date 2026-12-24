"""Fluxo completo do cartão fidelidade + carteiras + permissões."""
import hashlib
import io
import json
import sqlite3
import zipfile
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from app.config import Settings, normalize_database_url
from app.main import create_app


def make_settings(tmp_path, **overrides):
    values = dict(
        database_url=f"sqlite:///{tmp_path}/fidelidade.db",
        secret_key="segredo-de-teste-bem-longo-para-jwt",
        admin_username="admin", admin_password="admin12345",
        public_base_url="https://fidelidade.exemplo.com",
    )
    values.update(overrides)
    return Settings(**values)


@pytest.fixture()
def client(tmp_path):
    return TestClient(create_app(make_settings(tmp_path)))


def login(client, username="admin", password="admin12345"):
    response = client.post("/api/auth/login",
                           json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['token']}"}


def signup(client, name="Ana Souza", phone="(71) 99999-1234"):
    response = client.post("/api/public/businesses/acai-do-cais/signup",
                           json={"name": name, "phone": phone,
                                 "accept_terms": True})
    assert response.status_code == 201, response.text
    return response.json()


def test_full_flow_signup_points_redeem_and_persistence(client, tmp_path):
    admin = login(client)
    card = signup(client)
    assert card["customer"]["points"] == 1  # boas-vindas
    code = card["customer"]["card_code"]

    # Cadastro repetido com o mesmo telefone devolve o mesmo cartão.
    again = signup(client)
    assert again["already_registered"] is True
    assert again["customer"]["card_code"] == code

    for _ in range(9):
        result = client.post("/api/points/add", headers=admin,
                             json={"card_code": code}).json()
    assert result["points"] == 10 and result["reward_ready"] is True

    redeemed = client.post("/api/points/redeem", headers=admin,
                           json={"card_code": code}).json()
    assert redeemed["points"] == 0
    assert client.post("/api/points/redeem", headers=admin,
                       json={"card_code": code}).status_code == 422

    # Reinicia o servidor no mesmo banco: cliente e pontos continuam.
    client2 = TestClient(create_app(make_settings(tmp_path)))
    admin2 = login(client2)
    customers = client2.get("/api/customers", headers=admin2).json()
    assert customers[0]["name"] == "Ana Souza"
    assert client2.get("/health").json()["counts"]["customers"] == 1

    # Nome/telefone nunca em texto puro no banco.
    raw = sqlite3.connect(tmp_path / "fidelidade.db")
    dump = str([row for (table,) in raw.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")
        for row in raw.execute(f"SELECT * FROM {table}")])
    assert "Ana Souza" not in dump and "99999-1234" not in dump
    assert "enc:v1:" in dump


def self_signed_cert(tmp_path, name):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    cert = (x509.CertificateBuilder()
            .subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc) - timedelta(days=1))
            .not_valid_after(datetime.now(timezone.utc) + timedelta(days=365))
            .sign(key, hashes.SHA256()))
    cert_path = tmp_path / f"{name}-cert.pem"
    key_path = tmp_path / f"{name}-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    return cert_path, key_path


def test_apple_pkpass_signed_with_location_and_points(tmp_path):
    cert_path, key_path = self_signed_cert(tmp_path, "pass")
    wwdr_path, _ = self_signed_cert(tmp_path, "wwdr")
    settings = make_settings(
        tmp_path, apple_pass_type_id="pass.com.exemplo.fidelidade",
        apple_team_id="TEAM123456", apple_cert_path=str(cert_path),
        apple_key_path=str(key_path), apple_wwdr_path=str(wwdr_path))
    client = TestClient(create_app(settings))
    admin = login(client)
    card = signup(client)
    code, token = card["customer"]["card_code"], card["auth_token"]
    client.post("/api/points/add", headers=admin,
                json={"card_code": code, "points": 7})

    # Sem o token do cartão, ninguém baixa o passe de outra pessoa.
    assert client.get(f"/api/cards/{code}/apple.pkpass").status_code == 403

    response = client.get(f"/api/cards/{code}/apple.pkpass",
                          params={"token": token})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith(
        "application/vnd.apple.pkpass")
    archive = zipfile.ZipFile(io.BytesIO(response.content))
    assert {"pass.json", "manifest.json", "signature",
            "icon.png", "logo.png", "strip.png"} <= set(archive.namelist())
    pass_json = json.loads(archive.read("pass.json"))
    assert pass_json["passTypeIdentifier"] == "pass.com.exemplo.fidelidade"
    assert pass_json["serialNumber"] == code
    assert pass_json["storeCard"]["headerFields"][0]["value"] == "8/10"
    assert "Faltam 2" in pass_json["storeCard"]["primaryFields"][0]["value"]
    # Localização da loja: é o que faz o cartão aparecer na tela perto dela.
    assert pass_json["locations"][0]["latitude"] == pytest.approx(-12.9777)
    assert "perto" in pass_json["locations"][0]["relevantText"]
    assert pass_json["webServiceURL"].endswith("/apple-wallet")
    # Manifest confere com os arquivos e há assinatura PKCS#7.
    manifest = json.loads(archive.read("manifest.json"))
    for name, digest in manifest.items():
        assert hashlib.sha1(archive.read(name)).hexdigest() == digest
    assert len(archive.read("signature")) > 100

    # Web service da Apple: registro do aparelho e passe atualizado.
    headers = {"Authorization": f"ApplePass {token}"}
    registered = client.post(
        f"/apple-wallet/v1/devices/device-1/registrations/"
        f"pass.com.exemplo.fidelidade/{code}",
        json={"pushToken": "push-token-1"}, headers=headers)
    assert registered.status_code == 201
    client.post("/api/points/add", headers=admin, json={"card_code": code})
    updated = client.get(
        "/apple-wallet/v1/devices/device-1/registrations/"
        "pass.com.exemplo.fidelidade").json()
    assert updated["serialNumbers"] == [code]
    latest = client.get(
        f"/apple-wallet/v1/passes/pass.com.exemplo.fidelidade/{code}",
        headers=headers)
    assert latest.status_code == 200
    latest_json = json.loads(zipfile.ZipFile(
        io.BytesIO(latest.content)).read("pass.json"))
    assert latest_json["storeCard"]["headerFields"][0]["value"] == "9/10"


def test_google_wallet_save_url(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    service_account = {
        "client_email": "wallet@exemplo.iam.gserviceaccount.com",
        "private_key": key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()).decode(),
    }
    sa_path = tmp_path / "google.json"
    sa_path.write_text(json.dumps(service_account))
    settings = make_settings(tmp_path, google_issuer_id="3388000000000000000",
                             google_service_account_path=str(sa_path))
    client = TestClient(create_app(settings))
    card = signup(client)
    code = card["customer"]["card_code"]
    response = client.get(f"/api/cards/{code}/google")
    assert response.status_code == 200
    assert response.json()["save_url"].startswith(
        "https://pay.google.com/gp/v/save/")


def test_wallet_buttons_present_and_honest_without_certificates(client):
    card = signup(client)
    assert card["apple_wallet_ready"] is False
    page = client.get(f"/cartao/{card['customer']['card_code']}").text
    assert "Adicionar à Carteira da Apple" in page
    assert "Salvar no Google Wallet" in page
    # Sem certificado, o endpoint explica em vez de entregar arquivo inválido.
    response = client.get(
        f"/api/cards/{card['customer']['card_code']}/apple.pkpass",
        params={"token": card["auth_token"]})
    assert response.status_code == 503
    assert "certificado" in response.json()["detail"]


def test_design_and_location_editable_only_by_admin(client):
    admin = login(client)
    client.post("/api/users", headers=admin, json={
        "username": "caixa", "password": "caixa12345", "role": "caixa"})
    caixa = login(client, "caixa", "caixa12345")
    business = client.get("/api/businesses", headers=admin).json()[0]

    body = {**business, "name": business["name"],
            "background_color": "#7c2d12", "logo_text": "Açaí do Cais",
            "strip_symbol": "🍧", "latitude": -12.97, "longitude": -38.50,
            "max_distance_m": 300,
            "relevant_text": "Você tem pontos aqui perto!"}
    # Caixa não altera design nem localização.
    assert client.patch(f"/api/businesses/{business['id']}",
                        headers=caixa, json=body).status_code == 403
    # ADM (Eduardo) altera quando quiser.
    assert client.patch(f"/api/businesses/{business['id']}",
                        headers=admin, json=body).status_code == 200
    updated = client.get("/api/businesses", headers=admin).json()[0]
    assert updated["background_color"] == "#7c2d12"
    assert updated["logo_text"] == "Açaí do Cais"
    assert updated["max_distance_m"] == 300
    # Painel separa design e localização, só para o ADM.
    page = client.get("/admin").text
    assert "Design do cartão da loja" in page
    assert "Localização da loja" in page
    assert "editável somente para você" in page


def test_database_url_do_render_e_normalizada():
    # O Render entrega postgres:// ou postgresql://; o app usa psycopg.
    assert normalize_database_url(
        "postgres://u:p@host:5432/db") == "postgresql+psycopg://u:p@host:5432/db"
    assert normalize_database_url(
        "postgresql://u:p@host/db") == "postgresql+psycopg://u:p@host/db"
    assert normalize_database_url(
        "sqlite:///./data/fidelidade.db") == "sqlite:///./data/fidelidade.db"
    # Arquivos de publicação online vão junto no pacote.
    from pathlib import Path
    raiz = Path(__file__).resolve().parent.parent
    assert (raiz / "Dockerfile").exists()
    assert (raiz / "render.yaml").exists()
    assert (raiz / "docs" / "PUBLICAR_ONLINE.md").exists()


def test_signup_requires_lgpd_terms_acceptance(client):
    # Sem aceite, não cadastra.
    response = client.post("/api/public/businesses/acai-do-cais/signup",
                           json={"name": "Beto Lima",
                                 "phone": "(71) 98888-0000"})
    assert response.status_code == 422
    assert "LGPD" in response.json()["detail"]
    assert client.get("/health").json()["counts"]["customers"] == 0

    # O texto do aviso vem com o nome da loja e tem versão.
    public = client.get("/api/public/businesses/acai-do-cais").json()
    assert "Açaí do Cais" in public["terms_text"]
    assert "LGPD" in public["terms_text"]
    assert public["terms_version"]

    # Com aceite, cadastra e o aceite fica registrado (data + versão).
    card = signup(client, "Beto Lima", "(71) 98888-0000")
    admin = login(client)
    row = client.get("/api/customers", headers=admin).json()[0]
    assert row["card_code"] == card["customer"]["card_code"]
    assert row["terms_accepted_at"]
    assert row["terms_version"] == public["terms_version"]

    # A página de cadastro mostra o aviso e a caixa de aceite.
    page = client.get("/loja/acai-do-cais").text
    assert "Aviso de privacidade (LGPD)" in page
    assert "acceptTerms" in page


def test_customer_qr_code_points_to_admin_with_customer(client):
    card = signup(client)
    code = card["customer"]["card_code"]
    qr = client.get(f"/api/cards/{code}/qr").json()
    assert qr["url"].endswith(f"/admin?cliente={code}")
    assert qr["qr_image"].startswith("data:image/png;base64,")
    # Nenhum dado pessoal no QR: só o código do cartão.
    assert "Ana" not in qr["url"] and "99999" not in qr["url"]
    page = client.get(f"/cartao/{code}").text
    assert "Meu QR Code" in page
    assert "customerQr" in page


def test_admin_edit_only_applies_after_customer_approval(client):
    admin = login(client)
    client.post("/api/users", headers=admin, json={
        "username": "caixa", "password": "caixa12345", "role": "caixa"})
    caixa = login(client, "caixa", "caixa12345")
    card = signup(client)
    code = card["customer"]["card_code"]

    # Caixa não propõe edição; só o ADM.
    assert client.post(f"/api/customers/{code}/edit-request",
                       headers=caixa,
                       json={"name": "Ana S. Souza"}).status_code == 403

    # ADM propõe; nada muda ainda.
    proposed = client.post(f"/api/customers/{code}/edit-request",
                           headers=admin,
                           json={"name": "Ana S. Souza",
                                 "phone": "(71) 97777-2222"})
    assert proposed.status_code == 201, proposed.text
    request_id = proposed.json()["id"]
    row = client.get("/api/customers", headers=admin).json()[0]
    assert row["name"] == "Ana Souza" and row["pending_edit_request"]

    # Cliente vê o pedido com antes -> depois na página do cartão.
    pending = client.get(f"/api/cards/{code}/edit-requests").json()
    assert len(pending) == 1
    changes = {c["field"]: c for c in pending[0]["changes"]}
    assert changes["name"]["before"] == "Ana Souza"
    assert changes["name"]["after"] == "Ana S. Souza"
    assert changes["phone"]["after"] == "(71) 97777-2222"

    # Recusar não muda nada.
    refused = client.post(
        f"/api/cards/{code}/edit-requests/{request_id}/decision",
        json={"approve": False}).json()
    assert refused["request"]["status"] == "recusada"
    assert refused["request"]["decided_at"]
    assert client.get("/api/customers", headers=admin).json()[0]["name"] \
        == "Ana Souza"

    # Nova proposta + aprovação aplica e registra a decisão.
    proposed2 = client.post(f"/api/customers/{code}/edit-request",
                            headers=admin,
                            json={"name": "Ana S. Souza"}).json()
    approved = client.post(
        f"/api/cards/{code}/edit-requests/{proposed2['id']}/decision",
        json={"approve": True}).json()
    assert approved["request"]["status"] == "aprovada"
    assert approved["customer"]["name"] == "Ana S. Souza"
    assert client.get("/api/customers", headers=admin).json()[0]["name"] \
        == "Ana S. Souza"
    # Decisão repetida é recusada.
    assert client.post(
        f"/api/cards/{code}/edit-requests/{proposed2['id']}/decision",
        json={"approve": True}).status_code == 409


def test_alert_when_customer_is_two_points_from_reward(client):
    admin = login(client)
    client.post("/api/users", headers=admin, json={
        "username": "caixa", "password": "caixa12345", "role": "caixa"})
    caixa = login(client, "caixa", "caixa12345")
    card = signup(client)  # 1 ponto de boas-vindas, meta 10
    code = card["customer"]["card_code"]
    assert client.get("/api/alerts", headers=admin).json() == []

    # Sobe até 8/10: faltam exatamente 2 -> alerta para o ADM.
    result = client.post("/api/points/add", headers=admin,
                         json={"card_code": code, "points": 7}).json()
    assert result["points"] == 8 and result["near_reward"] is True
    assert result["admin_alert_created"] is True
    alerts = client.get("/api/alerts", headers=admin).json()
    assert len(alerts) == 1
    assert alerts[0]["name"] == "Ana Souza"
    assert alerts[0]["phone"] == "(71) 99999-1234"
    assert alerts[0]["missing_points"] == 2
    # Caixa não vê os alertas do ADM.
    assert client.get("/api/alerts", headers=caixa).status_code == 403

    # ADM dispensa; continuar a 2 pontos não gera alerta novo.
    alert_id = alerts[0]["id"]
    dismissed = client.post(f"/api/alerts/{alert_id}/dismiss",
                            headers=admin).json()
    assert dismissed["status"] == "dispensada"
    assert client.get("/api/alerts", headers=admin).json() == []

    # Sai da faixa (9/10) e volta (resgata não dá; usa ajuste via
    # novo ciclo): ganha até 10, resgata para 0 e sobe de novo até 8.
    client.post("/api/points/add", headers=admin,
                json={"card_code": code, "points": 2})
    client.post("/api/points/redeem", headers=admin,
                json={"card_code": code})
    result = client.post("/api/points/add", headers=admin,
                         json={"card_code": code, "points": 8}).json()
    assert result["admin_alert_created"] is True
    alerts = client.get("/api/alerts", headers=admin).json()
    assert len(alerts) == 1 and alerts[0]["id"] != alert_id
