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

from PIL import Image

from app.brand import FIDELIZA_LOGO_PNG, FIDELIZA_SYMBOL_PNG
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

    # Voltar à tela da loja com nome + telefone certos é LOGIN:
    # entra no mesmo cartão, sem cadastro novo nem boas-vindas
    # de novo (continua com 1 ponto).
    again = client.post(
        "/api/public/businesses/acai-do-cais/signup",
        json={"name": "ana souza", "phone": "+55 71 99999-1234",
              "accept_terms": True})
    assert again.status_code == 200, again.text
    assert again.json()["already_registered"] is True
    assert again.json()["customer"]["card_code"] == code
    assert again.json()["customer"]["points"] == 1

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


def _fake_google_service_account():
    """Conta de serviço falsa local (nunca a chave real do dono)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    service_account = {
        "client_email": "wallet@exemplo.iam.gserviceaccount.com",
        "private_key": key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()).decode(),
    }
    return key, service_account


def test_google_wallet_save_url(tmp_path):
    import time

    import jwt as pyjwt

    key, service_account = _fake_google_service_account()
    sa_path = tmp_path / "google.json"
    sa_path.write_text(json.dumps(service_account))
    settings = make_settings(tmp_path, google_issuer_id="3388000000000000000",
                             google_service_account_path=str(sa_path))
    client = TestClient(create_app(settings))
    card = signup(client)
    code = card["customer"]["card_code"]
    assert card["google_wallet_ready"] is True
    health = client.get("/health").json()
    assert health["google_wallet_ready"] is True
    assert health["google_wallet_reason"] is None
    response = client.get(f"/api/cards/{code}/google")
    assert response.status_code == 200
    save_url = response.json()["save_url"]
    assert save_url.startswith("https://pay.google.com/gp/v/save/")
    # O JWT decodifica, a assinatura confere com a chave pública e os
    # claims são os que o Google espera, com iat no horário atual.
    token = save_url.rsplit("/", 1)[-1]
    claims = pyjwt.decode(token, key.public_key(), algorithms=["RS256"],
                          audience="google")
    assert claims["iss"] == "wallet@exemplo.iam.gserviceaccount.com"
    assert claims["aud"] == "google"
    assert claims["typ"] == "savetowallet"
    assert abs(claims["iat"] - int(time.time())) < 120
    loyalty_class = claims["payload"]["loyaltyClasses"][0]
    assert loyalty_class["id"] == "3388000000000000000.acai-do-cais-fidelidade"
    loyalty_object = claims["payload"]["loyaltyObjects"][0]
    assert loyalty_object["id"] == f"3388000000000000000.{code}"
    assert loyalty_object["classId"] == loyalty_class["id"]
    assert loyalty_object["accountName"] == "Ana Souza"
    # Campos obrigatórios da documentação oficial do Google Wallet:
    # programLogo na classe (sem ele o Google recusa com erro
    # genérico), reviewStatus, cor hex e objeto completo.
    assert loyalty_class["issuerName"]
    assert loyalty_class["programName"]
    assert loyalty_class["reviewStatus"] == "UNDER_REVIEW"
    assert loyalty_class["hexBackgroundColor"].startswith("#")
    # Loja de demonstração sem logomarca: ícone padrão público.
    logo_uri = loyalty_class["programLogo"]["sourceUri"]["uri"]
    assert logo_uri == "https://fidelidade.exemplo.com/static/favicon.png"
    assert loyalty_class["programLogo"]["contentDescription"][
        "defaultValue"]["language"] == "pt-BR"
    assert claims["origins"] == ["https://fidelidade.exemplo.com"]
    assert loyalty_object["state"] == "ACTIVE"
    assert loyalty_object["loyaltyPoints"]["balance"]["int"] >= 0
    assert loyalty_object["barcode"]["type"] == "QR_CODE"


def test_google_wallet_program_logo_da_loja_e_localizacao(tmp_path):
    # Com logomarca e localização, o programLogo aponta para a logo
    # pública da loja e a proximidade vai em merchantLocations
    # (locations é depreciado e não dispara notificação).
    import jwt as pyjwt

    key, service_account = _fake_google_service_account()
    sa_path = tmp_path / "google.json"
    sa_path.write_text(json.dumps(service_account))
    settings = make_settings(tmp_path, google_issuer_id="3388000000000000000",
                             google_service_account_path=str(sa_path))
    client = TestClient(create_app(settings))
    admin = login(client)
    business = client.get("/api/businesses", headers=admin).json()[0]
    body = {**business, "latitude": -12.97, "longitude": -38.50,
            "background_color": "#7c2d12"}
    assert client.patch(f"/api/businesses/{business['id']}",
                        headers=admin, json=body).status_code == 200
    sent = client.put(f"/api/businesses/{business['id']}/logo",
                      headers=admin,
                      json={"image_base64": _logo_base64()})
    assert sent.status_code == 200, sent.text
    card = signup(client)
    code = card["customer"]["card_code"]
    save_url = client.get(f"/api/cards/{code}/google").json()["save_url"]
    token = save_url.rsplit("/", 1)[-1]
    claims = pyjwt.decode(token, key.public_key(), algorithms=["RS256"],
                          audience="google")
    loyalty_class = claims["payload"]["loyaltyClasses"][0]
    logo_uri = loyalty_class["programLogo"]["sourceUri"]["uri"]
    assert logo_uri.startswith(
        "https://fidelidade.exemplo.com/api/public/businesses/"
        "acai-do-cais/logo?v=")
    # Ao salvar a logomarca, a cor do cartão passa a vir das cores
    # dela (logo vermelha de teste), substituindo o ajuste anterior.
    updated = client.get("/api/businesses", headers=admin).json()[0]
    assert updated["theme_source"] == "logomarca"
    assert loyalty_class["hexBackgroundColor"] == \
        updated["background_color"] != "#7c2d12"
    # Coordenadas internas da loja (demo) vão para a Carteira,
    # mesmo sem campo de latitude/longitude na tela.
    assert loyalty_class["merchantLocations"] == [
        {"latitude": -12.9777, "longitude": -38.5016}]
    assert "locations" not in loyalty_class
    # A imagem do programLogo é pública, sem login.
    path = logo_uri.removeprefix("https://fidelidade.exemplo.com")
    assert client.get(path).status_code == 200
    assert client.get("/static/favicon.png").status_code == 200


def test_google_wallet_arquivo_com_bom_e_barra_n_literal(tmp_path):
    # Arquivo secreto salvo com BOM e private_key com \n literais
    # (como acontece ao copiar de alguns lugares) tem que funcionar.
    _, service_account = _fake_google_service_account()
    service_account["private_key"] = service_account["private_key"].replace(
        "\n", "\\n")
    sa_path = tmp_path / "google.json"
    sa_path.write_bytes(b"\xef\xbb\xbf" + json.dumps(
        service_account).encode())
    settings = make_settings(tmp_path, google_issuer_id="3388000000000000000",
                             google_service_account_path=str(sa_path))
    client = TestClient(create_app(settings))
    card = signup(client)
    assert card["google_wallet_ready"] is True
    response = client.get(f"/api/cards/{card['customer']['card_code']}/google")
    assert response.status_code == 200
    assert response.json()["save_url"].startswith(
        "https://pay.google.com/gp/v/save/")


def test_google_wallet_arquivo_invalido_sem_500(tmp_path):
    # Arquivo existe mas o conteúdo não é o JSON da conta de serviço:
    # nada de 500 cru; health mostra não-pronto com motivo seguro e o
    # endpoint explica em pt-BR.
    sa_path = tmp_path / "google.json"
    sa_path.write_text("isto nao e o json da conta de servico")
    settings = make_settings(tmp_path, google_issuer_id="3388000000000000000",
                             google_service_account_path=str(sa_path))
    client = TestClient(create_app(settings), raise_server_exceptions=False)
    card = signup(client)
    assert card["google_wallet_ready"] is False
    health = client.get("/health").json()
    assert health["google_wallet_ready"] is False
    assert health["google_wallet_reason"] == "arquivo_invalido"
    response = client.get(f"/api/cards/{card['customer']['card_code']}/google")
    assert response.status_code == 503
    assert "Google Wallet" in response.json()["detail"]
    assert "ativação" in response.json()["detail"]


def test_google_wallet_sem_campos_ou_chave_quebrada(tmp_path):
    casos = [
        ({"private_key": "x"}, "sem_client_email"),
        ({"client_email": "wallet@exemplo.iam.gserviceaccount.com"},
         "sem_private_key"),
        ({"client_email": "wallet@exemplo.iam.gserviceaccount.com",
          "private_key": "-----BEGIN PRIVATE KEY-----\nquebrada\n"
                         "-----END PRIVATE KEY-----\n"},
         "chave_invalida"),
    ]
    for indice, (conteudo, motivo) in enumerate(casos):
        pasta = tmp_path / f"caso{indice}"
        pasta.mkdir()
        sa_path = pasta / "google.json"
        sa_path.write_text(json.dumps(conteudo))
        settings = make_settings(
            pasta, google_issuer_id="3388000000000000000",
            google_service_account_path=str(sa_path))
        client = TestClient(create_app(settings),
                            raise_server_exceptions=False)
        health = client.get("/health").json()
        assert health["google_wallet_ready"] is False
        assert health["google_wallet_reason"] == motivo
        card = signup(client)
        response = client.get(
            f"/api/cards/{card['customer']['card_code']}/google")
        assert response.status_code == 503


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
    assert "Design e cores" in page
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


def create_store(client, super_headers, name="Pizzaria do Zé",
                 slug="pizzaria-do-ze", admin_username="pizzariaze",
                 admin_password="pizza12345", **overrides):
    body = {"name": name, "slug": slug, "reward_label": "uma pizza grátis",
            "goal_points": 8, "points_per_purchase": 1,
            "welcome_points": 1, "admin_username": admin_username,
            "admin_password": admin_password}
    body.update(overrides)
    return client.post("/api/super/businesses", headers=super_headers,
                       json=body)


def test_eduardo_vira_adm_geral_sem_trocar_senha(client, tmp_path):
    # Login de sempre (ADMIN_USERNAME/ADMIN_PASSWORD) continua igual,
    # mas o papel vira ADM geral automaticamente na subida.
    response = client.post("/api/auth/login", json={
        "username": "admin", "password": "admin12345"})
    assert response.status_code == 200
    assert response.json()["role"] == "superadmin"
    assert response.json()["is_super_admin"] is True
    headers = {"Authorization": f"Bearer {response.json()['token']}"}
    me = client.get("/api/auth/me", headers=headers).json()
    assert me["role"] == "superadmin"
    # A tela geral está no painel.
    page = client.get("/admin").text
    assert "ADM geral" in page and "Cadastrar loja nova" in page
    # Reiniciar não desfaz a promoção nem quebra o login.
    client2 = TestClient(create_app(make_settings(tmp_path)))
    assert login(client2)
    me2 = client2.get("/api/auth/me", headers=login(client2)).json()
    assert me2["role"] == "superadmin"


def test_banco_antigo_promove_admin_existente(tmp_path):
    # Simula o banco que já está no Render: usuário "admin" com papel
    # antigo "admin" e uma loja já configurada. Na subida do código
    # novo ele vira ADM geral, com a mesma senha e a loja intacta.
    import sqlite3 as _sqlite3
    from app.crypto import configure_crypto
    from app.security import hash_password as _hash
    configure_crypto("segredo-de-teste-bem-longo-para-jwt")
    from app.crypto import EncryptedText  # noqa: F401  (garante import)
    client = TestClient(create_app(make_settings(tmp_path)))
    signup(client)
    raw = _sqlite3.connect(tmp_path / "fidelidade.db")
    raw.execute("UPDATE users SET role='admin'")
    raw.execute("UPDATE businesses SET name='PASTEL DO CAMISOLA'")
    raw.commit(); raw.close()
    client2 = TestClient(create_app(make_settings(tmp_path)))
    headers = login(client2)  # mesma senha de sempre
    assert client2.get("/api/auth/me", headers=headers).json()["role"] \
        == "superadmin"
    stores = client2.get("/api/super/businesses", headers=headers).json()
    assert stores[0]["name"] == "PASTEL DO CAMISOLA"
    assert stores[0]["customers"] == 1


def test_dono_admin_maiusculo_caixa_vira_adm_geral(tmp_path):
    # Caso real de 2026-12-24: dono com usuário "ADMIN" (maiúsculas)
    # e papel antigo "caixa", ADMIN_USERNAME=admin no servidor.
    # Na subida ele vira ADM geral e enxerga a tela de lojas.
    import sqlite3 as _sqlite3
    client = TestClient(create_app(
        make_settings(tmp_path, admin_username="ADMIN")))
    signup(client)
    raw = _sqlite3.connect(tmp_path / "fidelidade.db")
    raw.execute("UPDATE users SET role='caixa'")
    raw.commit(); raw.close()
    # Sobe de novo com ADMIN_USERNAME em minúsculas.
    client2 = TestClient(create_app(make_settings(tmp_path)))
    headers = login(client2, username="ADMIN")
    me = client2.get("/api/auth/me", headers=headers).json()
    assert me["role"] == "superadmin"
    assert me["is_super_admin"] is True
    stores = client2.get("/api/super/businesses", headers=headers)
    assert stores.status_code == 200 and len(stores.json()) == 1
    # E mesmo se o ADMIN_USERNAME do servidor estiver diferente do
    # usuário real do dono, sem superadmin o mais antigo é promovido.
    raw = _sqlite3.connect(tmp_path / "fidelidade.db")
    raw.execute("UPDATE users SET role='caixa'")
    raw.commit(); raw.close()
    client3 = TestClient(create_app(
        make_settings(tmp_path, admin_username="outro-nome")))
    headers3 = login(client3, username="ADMIN")
    assert client3.get("/api/auth/me", headers=headers3).json()["role"] \
        == "superadmin"


def test_adm_de_loja_chamado_admin_nao_vira_adm_geral(client, tmp_path):
    # Com dono já promovido, nenhum ADM de loja vira ADM geral:
    # criar loja com usuário "ADMIN"/"Admin" é recusado (nome já
    # existe, sem diferenciar maiúsculas) e reiniciar não promove
    # ninguém além do dono.
    super_admin = login(client)
    refused = create_store(client, super_admin, admin_username="ADMIN")
    assert refused.status_code in (400, 409, 422)
    created = create_store(client, super_admin)
    assert created.status_code in (200, 201), created.text
    client2 = TestClient(create_app(make_settings(tmp_path)))
    store_admin = login(client2, username="pizzariaze",
                        password="pizza12345")
    me = client2.get("/api/auth/me", headers=store_admin).json()
    assert me["role"] == "admin"
    assert client2.get("/api/super/businesses",
                       headers=store_admin).status_code == 403


def test_so_adm_geral_cria_loja_e_loja_nasce_com_adm_proprio(client):
    super_admin = login(client)
    created = create_store(client, super_admin)
    assert created.status_code == 201, created.text
    store = created.json()
    assert store["slug"] == "pizzaria-do-ze"
    assert store["signup_url"].endswith("/loja/pizzaria-do-ze")
    assert store["admin_url"].endswith("/admin")
    assert store["admin_username"] == "pizzariaze"
    assert "admin_password" not in store  # senha nunca volta na tela

    # ADM da loja nova loga e só vê a loja dele.
    store_admin = login(client, "pizzariaze", "pizza12345")
    me = client.get("/api/auth/me", headers=store_admin).json()
    assert me["role"] == "admin" and me["business_id"] == store["id"]
    visible = client.get("/api/businesses", headers=store_admin).json()
    assert [b["slug"] for b in visible] == ["pizzaria-do-ze"]

    # ADM de loja e caixa não criam loja nem acessam a tela geral.
    assert create_store(client, store_admin, name="Outra",
                        slug="outra", admin_username="outraadm"
                        ).status_code == 403
    assert client.post("/api/businesses", headers=store_admin,
                       json={"name": "Outra"}).status_code == 403
    assert client.get("/api/super/businesses",
                      headers=store_admin).status_code == 403
    client.post("/api/users", headers=store_admin, json={
        "username": "caixapizza", "password": "caixa12345",
        "role": "caixa"})
    caixa = login(client, "caixapizza", "caixa12345")
    assert client.get("/api/super/businesses",
                      headers=caixa).status_code == 403
    # Caixa criado pelo ADM da loja nasce na loja dele.
    assert client.get("/api/auth/me", headers=caixa).json()["business_id"] \
        == store["id"]
    # ADM de loja não cria outro ADM nem usuário para outra loja.
    assert client.post("/api/users", headers=store_admin, json={
        "username": "novoadm", "password": "novoadm123",
        "role": "admin"}).status_code == 403

    # Slug e usuário repetidos são recusados com explicação.
    assert create_store(client, super_admin).status_code == 409
    assert create_store(client, super_admin, slug="outra-loja"
                        ).status_code == 409


def test_cliente_se_cadastra_na_loja_nova_e_isolamento(client):
    super_admin = login(client)
    demo_card = signup(client)  # cliente da loja de demonstração
    store = create_store(client, super_admin).json()
    store_admin = login(client, "pizzariaze", "pizza12345")

    # Cliente se cadastra na loja nova pelo slug, com aceite LGPD.
    response = client.post("/api/public/businesses/pizzaria-do-ze/signup",
                           json={"name": "Maria Pizza",
                                 "phone": "(71) 96666-3333",
                                 "accept_terms": True})
    assert response.status_code == 201, response.text
    pizza_card = response.json()
    assert pizza_card["business"]["name"] == "Pizzaria do Zé"
    assert pizza_card["customer"]["points"] == 1
    pizza_code = pizza_card["customer"]["card_code"]
    demo_code = demo_card["customer"]["card_code"]

    # Cada ADM só vê os clientes da própria loja.
    pizza_customers = client.get("/api/customers",
                                 headers=store_admin).json()
    assert [c["name"] for c in pizza_customers] == ["Maria Pizza"]
    demo_admin_customers = client.get("/api/customers",
                                      headers=super_admin).json()
    # ADM geral só opera a loja vinculada a ele (a de demonstração):
    # cliente da pizzaria NÃO aparece no painel dele.
    assert {c["name"] for c in demo_admin_customers} == {"Ana Souza"}

    # ADM da pizzaria não lança ponto nem resgata cartão da outra loja.
    assert client.post("/api/points/add", headers=store_admin,
                       json={"card_code": demo_code}).status_code == 403
    assert client.post("/api/points/redeem", headers=store_admin,
                       json={"card_code": demo_code}).status_code == 403
    # Nem propõe edição de cliente da outra loja.
    assert client.post(f"/api/customers/{demo_code}/edit-request",
                       headers=store_admin,
                       json={"name": "Invadida"}).status_code == 403
    # Nem altera regras/design/localização da outra loja.
    demo_business = [b for b in client.get(
        "/api/businesses", headers=super_admin).json()
        if b["slug"] == "acai-do-cais"][0]
    assert client.patch(f"/api/businesses/{demo_business['id']}",
                        headers=store_admin,
                        json={**demo_business, "name": "Invadida"}
                        ).status_code == 403
    # Nem pega o QR do caixa da outra loja.
    assert client.get("/api/businesses/acai-do-cais/register-qr",
                      headers=store_admin).status_code == 403
    # Resumo do ADM da loja só conta a loja dele.
    summary = client.get("/api/reports/summary",
                         headers=store_admin).json()
    assert summary["customers"] == 1

    # Na própria loja funciona: lança ponto até faltar 2 (meta 8) e o
    # alerta aparece SÓ para o ADM dela — não para o ADM geral.
    result = client.post("/api/points/add", headers=store_admin,
                         json={"card_code": pizza_code,
                               "points": 5}).json()
    assert result["points"] == 6 and result["near_reward"] is True
    alerts = client.get("/api/alerts", headers=store_admin).json()
    assert len(alerts) == 1 and alerts[0]["name"] == "Maria Pizza"
    assert alerts[0]["phone"] == "(71) 96666-3333"
    # ADM geral NÃO configura a loja dos outros (regras/design/
    # localização são do dono daquela loja) nem vê o alerta dela.
    assert client.patch(f"/api/businesses/{store['id']}",
                        headers=super_admin,
                        json={**store, "background_color": "#7c2d12",
                              "latitude": -12.97, "longitude": -38.50}
                        ).status_code == 403
    assert client.get("/api/alerts", headers=super_admin).json() == []
    # E o resumo dele só conta a loja dele.
    assert client.get("/api/reports/summary",
                      headers=super_admin).json()["customers"] == 1


def test_desativar_loja_bloqueia_cadastro_e_login_sem_apagar(client):
    super_admin = login(client)
    store = create_store(client, super_admin).json()
    store_admin = login(client, "pizzariaze", "pizza12345")
    client.post("/api/public/businesses/pizzaria-do-ze/signup",
                json={"name": "Maria Pizza", "phone": "(71) 96666-3333",
                      "accept_terms": True})

    # ADM de loja não desativa a própria loja; só o ADM geral.
    assert client.patch(f"/api/super/businesses/{store['id']}/active",
                        headers=store_admin,
                        json={"active": False}).status_code == 403
    deactivated = client.patch(
        f"/api/super/businesses/{store['id']}/active",
        headers=super_admin, json={"active": False})
    assert deactivated.status_code == 200
    assert deactivated.json()["active"] is False

    # Cadastro novo bloqueado e equipe sem login (nem token antigo).
    assert client.post("/api/public/businesses/pizzaria-do-ze/signup",
                       json={"name": "João", "phone": "(71) 95555-4444",
                             "accept_terms": True}).status_code == 404
    assert client.get("/api/public/businesses/pizzaria-do-ze"
                      ).status_code == 404
    assert client.post("/api/auth/login", json={
        "username": "pizzariaze", "password": "pizza12345"}
        ).status_code == 403
    assert client.get("/api/customers",
                      headers=store_admin).status_code == 403
    # ADM geral continua entrando e nada foi apagado.
    stores = client.get("/api/super/businesses",
                        headers=super_admin).json()
    pizza = [b for b in stores if b["slug"] == "pizzaria-do-ze"][0]
    assert pizza["active"] is False and pizza["customers"] == 1

    # Reativar devolve cadastro e login, com os dados intactos.
    client.patch(f"/api/super/businesses/{store['id']}/active",
                 headers=super_admin, json={"active": True})
    store_admin = login(client, "pizzariaze", "pizza12345")
    customers = client.get("/api/customers", headers=store_admin).json()
    assert [c["name"] for c in customers] == ["Maria Pizza"]


def test_so_adm_geral_exclui_loja_com_confirmacao(client):
    super_admin = login(client)
    demo_card = signup(client)  # cliente da loja de demonstração
    store = create_store(client, super_admin).json()
    store_admin = login(client, "pizzariaze", "pizza12345")
    client.post("/api/users", headers=store_admin, json={
        "username": "caixapizza", "password": "caixa12345",
        "role": "caixa"})
    caixa = login(client, "caixapizza", "caixa12345")
    pizza = client.post("/api/public/businesses/pizzaria-do-ze/signup",
                        json={"name": "Maria Pizza",
                              "phone": "(71) 96666-3333",
                              "accept_terms": True}).json()
    client.post("/api/points/add", headers=store_admin,
                json={"card_code": pizza["customer"]["card_code"],
                      "points": 5})  # gera alerta a 2 pontos da meta

    # ADM de loja e caixa não excluem loja nenhuma (nem a própria).
    for headers in (store_admin, caixa):
        assert client.request(
            "DELETE", f"/api/super/businesses/{store['id']}",
            headers=headers,
            json={"confirm": "pizzaria-do-ze"}).status_code == 403
    # Confirmação errada não exclui.
    wrong = client.request(
        "DELETE", f"/api/super/businesses/{store['id']}",
        headers=super_admin, json={"confirm": "outra-loja"})
    assert wrong.status_code == 422
    assert client.get("/api/public/businesses/pizzaria-do-ze"
                      ).status_code == 200

    # Com o slug digitado, exclui só aquela loja, inteira.
    deleted = client.request(
        "DELETE", f"/api/super/businesses/{store['id']}",
        headers=super_admin, json={"confirm": "pizzaria-do-ze"})
    assert deleted.status_code == 200, deleted.text
    assert deleted.json()["customers_deleted"] == 1
    assert client.get("/api/public/businesses/pizzaria-do-ze"
                      ).status_code == 404
    assert client.post("/api/public/businesses/pizzaria-do-ze/signup",
                       json={"name": "João", "phone": "(71) 95555-4444",
                             "accept_terms": True}).status_code == 404
    # Equipe da loja excluída não loga mais (nem com token antigo).
    assert client.post("/api/auth/login", json={
        "username": "pizzariaze", "password": "pizza12345"}
        ).status_code == 401
    assert client.get("/api/auth/me",
                      headers=store_admin).status_code == 401
    # A outra loja segue intacta, com cliente e pontos.
    stores = client.get("/api/super/businesses",
                        headers=super_admin).json()
    assert [b["slug"] for b in stores] == ["acai-do-cais"]
    customers = client.get("/api/customers", headers=super_admin).json()
    assert [c["name"] for c in customers] == ["Ana Souza"]
    assert customers[0]["card_code"] == demo_card["customer"]["card_code"]
    assert client.post("/api/points/add", headers=super_admin,
                       json={"card_code": demo_card["customer"]
                             ["card_code"]}).status_code == 200
    # Excluir de novo: loja não existe mais.
    assert client.request(
        "DELETE", f"/api/super/businesses/{store['id']}",
        headers=super_admin,
        json={"confirm": "pizzaria-do-ze"}).status_code == 404


def test_excluir_propria_loja_nao_tranca_adm_geral(client, tmp_path):
    super_admin = login(client)
    signup(client)
    demo = client.get("/api/businesses", headers=super_admin).json()[0]
    # Confirmação pelo NOME da loja também vale.
    deleted = client.request(
        "DELETE", f"/api/super/businesses/{demo['id']}",
        headers=super_admin, json={"confirm": demo["name"]})
    assert deleted.status_code == 200, deleted.text
    # Continua logando como ADM geral e pode cadastrar outra loja.
    super_admin = login(client)
    me = client.get("/api/auth/me", headers=super_admin).json()
    assert me["role"] == "superadmin" and me["business_id"] is None
    assert client.get("/api/super/businesses",
                      headers=super_admin).json() == []
    created = create_store(client, super_admin)
    assert created.status_code == 201, created.text
    # Reiniciar não ressuscita a loja de demonstração excluída.
    client2 = TestClient(create_app(make_settings(tmp_path)))
    super2 = login(client2)
    slugs = [b["slug"] for b in client2.get(
        "/api/super/businesses", headers=super2).json()]
    assert slugs == ["pizzaria-do-ze"]


def test_trocar_propria_senha(client):
    super_admin = login(client)
    store = create_store(client, super_admin).json()
    store_admin = login(client, "pizzariaze", "pizza12345")
    other_session = login(client, "pizzariaze", "pizza12345")

    # Senha atual errada, confirmação diferente e senha curta falham.
    assert client.post("/api/auth/change-password", headers=store_admin,
                       json={"current_password": "errada123",
                             "new_password": "novasenha123",
                             "confirm_password": "novasenha123"}
                       ).status_code == 422
    assert client.post("/api/auth/change-password", headers=store_admin,
                       json={"current_password": "pizza12345",
                             "new_password": "novasenha123",
                             "confirm_password": "outra12345"}
                       ).status_code == 422
    assert client.post("/api/auth/change-password", headers=store_admin,
                       json={"current_password": "pizza12345",
                             "new_password": "curta1",
                             "confirm_password": "curta1"}
                       ).status_code == 422

    # Com a senha atual certa, troca; a sessão atual recebe token novo.
    changed = client.post("/api/auth/change-password",
                          headers=store_admin,
                          json={"current_password": "pizza12345",
                                "new_password": "novasenha123",
                                "confirm_password": "novasenha123"})
    assert changed.status_code == 200, changed.text
    new_headers = {"Authorization": f"Bearer {changed.json()['token']}"}
    assert client.get("/api/auth/me",
                      headers=new_headers).status_code == 200
    # A outra sessão aberta com a senha antiga para de valer.
    assert client.get("/api/auth/me",
                      headers=other_session).status_code == 401
    # Senha antiga não loga mais; a nova loga, na mesma loja.
    assert client.post("/api/auth/login", json={
        "username": "pizzariaze", "password": "pizza12345"}
        ).status_code == 401
    relogged = login(client, "pizzariaze", "novasenha123")
    assert client.get("/api/auth/me", headers=relogged).json(
    )["business_id"] == store["id"]

    # Ninguém troca a senha de outro: a tela só mexe no próprio login.
    # (Mesmo tentando, o campo de alvo é ignorado e quem muda é o
    # próprio ADM geral — a senha do dono da loja continua a nova.)
    changed_super = client.post(
        "/api/auth/change-password", headers=super_admin,
        json={"current_password": "admin12345",
              "new_password": "super12345",
              "confirm_password": "super12345",
              "username": "pizzariaze"})
    assert changed_super.status_code == 200
    login(client, "pizzariaze", "novasenha123")  # intacta
    login(client, "admin", "super12345")

    # Caixa também troca a própria senha.
    client.post("/api/users", headers=relogged, json={
        "username": "caixapizza", "password": "caixa12345",
        "role": "caixa"})
    caixa = login(client, "caixapizza", "caixa12345")
    assert client.post("/api/auth/change-password", headers=caixa,
                       json={"current_password": "caixa12345",
                             "new_password": "caixaNova123",
                             "confirm_password": "caixaNova123"}
                       ).status_code == 200
    login(client, "caixapizza", "caixaNova123")


def _age_customer(tmp_path, card_code, days):
    """Envelhece cadastro e eventos do cliente no banco de teste."""
    import sqlite3 as _sqlite3
    when = (datetime.now(timezone.utc) - timedelta(days=days)).strftime(
        "%Y-%m-%d %H:%M:%S")
    raw = _sqlite3.connect(tmp_path / "fidelidade.db")
    raw.execute("UPDATE customers SET created_at=? WHERE card_code=?",
                (when, card_code))
    raw.execute(
        "UPDATE point_events SET created_at=? WHERE customer_id="
        "(SELECT id FROM customers WHERE card_code=?)", (when, card_code))
    raw.commit(); raw.close()


def test_alerta_da_loja_b_nao_vaza_para_adm_geral_nem_outra_loja(client):
    # Regressão do print de Eduardo: cliente da loja nova a 2 pontos
    # do prêmio gerava alerta também no login do ADM geral.
    super_admin = login(client)  # vinculado à loja de demonstração (A)
    demo_card = signup(client)
    demo_code = demo_card["customer"]["card_code"]
    store_b = create_store(client, super_admin).json()
    admin_b = login(client, "pizzariaze", "pizza12345")
    client.post("/api/users", headers=admin_b, json={
        "username": "caixapizza", "password": "caixa12345",
        "role": "caixa"})
    caixa_b = login(client, "caixapizza", "caixa12345")
    card_b = client.post(
        "/api/public/businesses/pizzaria-do-ze/signup",
        json={"name": "Maria Pizza", "phone": "(71) 96666-3333",
              "accept_terms": True}).json()
    code_b = card_b["customer"]["card_code"]
    # Cliente da loja B a exatamente 2 pontos (meta 8) e cliente da
    # loja A também a 2 pontos (meta 10): cada alerta só na sua loja.
    client.post("/api/points/add", headers=admin_b,
                json={"card_code": code_b, "points": 5})
    client.post("/api/points/add", headers=super_admin,
                json={"card_code": demo_code, "points": 7})

    alerts_super = client.get("/api/alerts", headers=super_admin).json()
    assert [a["name"] for a in alerts_super] == ["Ana Souza"]
    alerts_b = client.get("/api/alerts", headers=admin_b).json()
    assert [a["name"] for a in alerts_b] == ["Maria Pizza"]
    assert client.get("/api/alerts", headers=caixa_b).status_code == 403

    # Rota a rota: ADM geral (dono da A) não opera a loja B.
    assert [c["name"] for c in client.get(
        "/api/customers", headers=super_admin).json()] == ["Ana Souza"]
    assert client.get("/api/reports/summary",
                      headers=super_admin).json()["customers"] == 1
    assert [b["slug"] for b in client.get(
        "/api/businesses", headers=super_admin).json()] == ["acai-do-cais"]
    assert client.post("/api/points/add", headers=super_admin,
                       json={"card_code": code_b}).status_code == 403
    assert client.post("/api/points/redeem", headers=super_admin,
                       json={"card_code": code_b}).status_code == 403
    assert client.post(f"/api/customers/{code_b}/edit-request",
                       headers=super_admin,
                       json={"name": "Invadida"}).status_code == 403
    assert client.get("/api/edit-requests",
                      headers=super_admin).json() == []
    assert client.post(f"/api/alerts/{alerts_b[0]['id']}/dismiss",
                       headers=super_admin).status_code == 403
    assert client.get("/api/businesses/pizzaria-do-ze/register-qr",
                      headers=super_admin).status_code == 403
    assert client.patch(f"/api/businesses/{store_b['id']}",
                        headers=super_admin,
                        json={**store_b, "name": "Invadida"}
                        ).status_code == 403
    assert client.post("/api/users", headers=super_admin, json={
        "username": "invasor", "password": "invasor123", "role": "caixa",
        "business_id": store_b["id"]}).status_code == 403
    # Mas a seção ADM geral continua listando/gerenciando as lojas.
    stores = client.get("/api/super/businesses",
                        headers=super_admin).json()
    assert {b["slug"] for b in stores} == {"acai-do-cais",
                                           "pizzaria-do-ze"}


def test_adm_geral_sem_loja_vinculada_nao_ve_operacional(client, tmp_path):
    super_admin = login(client)
    store_b = create_store(client, super_admin).json()
    admin_b = login(client, "pizzariaze", "pizza12345")
    card_b = client.post(
        "/api/public/businesses/pizzaria-do-ze/signup",
        json={"name": "Maria Pizza", "phone": "(71) 96666-3333",
              "accept_terms": True}).json()
    client.post("/api/points/add", headers=admin_b,
                json={"card_code": card_b["customer"]["card_code"],
                      "points": 5})  # alerta ativo na loja B
    # Eduardo exclui a própria loja: continua ADM geral, sem vínculo.
    demo = [b for b in client.get("/api/super/businesses",
                                  headers=super_admin).json()
            if b["slug"] == "acai-do-cais"][0]
    assert client.request(
        "DELETE", f"/api/super/businesses/{demo['id']}",
        headers=super_admin,
        json={"confirm": demo["slug"]}).status_code == 200
    me = client.get("/api/auth/me", headers=super_admin).json()
    assert me["role"] == "superadmin" and me["business_id"] is None
    # Operacional vazio/zerado: nada da loja B vaza.
    assert client.get("/api/customers", headers=super_admin).json() == []
    assert client.get("/api/alerts", headers=super_admin).json() == []
    assert client.get("/api/edit-requests",
                      headers=super_admin).json() == []
    assert client.get("/api/businesses", headers=super_admin).json() == []
    summary = client.get("/api/reports/summary",
                         headers=super_admin).json()
    assert summary == {"customers": 0, "points_issued": 0,
                       "rewards_redeemed": 0, "purchases": 0}
    assert client.post("/api/points/add", headers=super_admin,
                       json={"card_code": card_b["customer"]["card_code"]}
                       ).status_code == 403
    assert client.get("/api/businesses/pizzaria-do-ze/register-qr",
                      headers=super_admin).status_code == 403
    # Página do painel tem o aviso de "sem loja vinculada".
    page = client.get("/admin").text
    assert "não tem uma loja vinculada" in page
    # E ele segue gerenciando lojas na seção geral.
    assert len(client.get("/api/super/businesses",
                          headers=super_admin).json()) == 1


def test_cliente_inativo_3_meses_excluido_e_recadastra_do_zero(
        client, tmp_path):
    admin = login(client)
    old = signup(client, name="Cliente Antigo",
                 phone="(71) 97777-1111")
    old_code = old["customer"]["card_code"]
    client.post("/api/points/add", headers=admin,
                json={"card_code": old_code, "points": 4})
    active = signup(client)  # Ana, ativa
    # Antigo: última atividade há mais de 3 meses.
    _age_customer(tmp_path, old_code, days=100)
    # Reiniciar o servidor dispara a limpeza na subida.
    client2 = TestClient(create_app(make_settings(tmp_path)))
    admin2 = login(client2)
    names = [c["name"] for c in client2.get(
        "/api/customers", headers=admin2).json()]
    assert names == ["Ana Souza"]  # ativo fica, vencido saiu
    assert client2.get(f"/api/cards/{old_code}").status_code == 404
    assert client2.get("/health").json()["counts"]["customers"] == 1
    # Recadastro com o mesmo telefone: cartão novo, do zero.
    again = client2.post(
        "/api/public/businesses/acai-do-cais/signup",
        json={"name": "Cliente Antigo", "phone": "(71) 97777-1111",
              "accept_terms": True})
    assert again.status_code == 201, again.text
    assert again.json()["already_registered"] is False
    assert again.json()["customer"]["card_code"] != old_code
    assert again.json()["customer"]["points"] == 1  # só boas-vindas


def test_compra_renova_prazo_e_dentro_do_prazo_nao_exclui(
        client, tmp_path):
    admin = login(client)
    card = signup(client)
    code = card["customer"]["card_code"]
    assert card["customer"]["expires_at"]  # data limite no cartão
    # 80 dias sem comprar: ainda dentro dos 3 meses, não exclui.
    _age_customer(tmp_path, code, days=80)
    client2 = TestClient(create_app(make_settings(tmp_path)))
    admin2 = login(client2)
    assert client2.get(f"/api/cards/{code}").status_code == 200
    before = client2.get(f"/api/cards/{code}").json(
    )["customer"]["expires_at"]
    # Compra renova: a data limite anda para daqui a 3 meses.
    client2.post("/api/points/add", headers=admin2,
                 json={"card_code": code})
    after = client2.get(f"/api/cards/{code}").json(
    )["customer"]["expires_at"]
    assert after > before
    # Mesmo envelhecendo o cadastro, a compra recente segura o cartão.
    import sqlite3 as _sqlite3
    raw = _sqlite3.connect(tmp_path / "fidelidade.db")
    raw.execute("UPDATE customers SET created_at=? WHERE card_code=?",
                ((datetime.now(timezone.utc)
                  - timedelta(days=200)).strftime("%Y-%m-%d %H:%M:%S"),
                 code))
    raw.commit(); raw.close()
    client3 = TestClient(create_app(make_settings(tmp_path)))
    assert client3.get(f"/api/cards/{code}").status_code == 200


def test_aviso_expiracao_no_cadastro_cartao_e_termos(client):
    public = client.get("/api/public/businesses/acai-do-cais").json()
    assert public["inactivity_months"] == 3
    assert "3 meses sem comprar" in public["inactivity_notice"]
    assert "excluídos" in public["inactivity_notice"]
    assert "3 meses sem comprar/pontuar" in public["terms_text"]
    assert public["terms_version"] == "2026-12-26-v6"
    # Faixa visível na página de cadastro, sem travar o formulário.
    page = client.get("/loja/acai-do-cais").text
    assert "Validade do cartão" in page
    assert "inactivity_notice" in page  # prazo da loja entra via API
    # Cartão mostra a data limite para não perder os pontos.
    card = signup(client)
    card_page = client.get(
        f"/cartao/{card['customer']['card_code']}").text
    assert "para não perder seus pontos" in card_page
    assert card["customer"]["expires_at"]
    assert "3 meses" in card["customer"]["inactivity_notice"]



def _logo_base64(fmt="PNG", size=(120, 80), color=(200, 30, 30, 255)):
    import base64 as _base64

    from PIL import Image
    buffer = io.BytesIO()
    mode = "RGBA" if fmt == "PNG" else "RGB"
    Image.new(mode, size, color if mode == "RGBA" else color[:3]).save(
        buffer, format=fmt)
    return _base64.b64encode(buffer.getvalue()).decode()


def test_logomarca_da_loja_envia_aparece_e_remove(client, tmp_path):
    super_admin = login(client)  # ADM geral vinculado à loja demo
    store_b = create_store(client, super_admin).json()
    admin_b = login(client, "pizzariaze", "pizza12345")
    client.post("/api/users", headers=admin_b, json={
        "username": "caixapizza", "password": "caixa12345",
        "role": "caixa"})
    caixa_b = login(client, "caixapizza", "caixa12345")
    demo = client.get("/api/businesses", headers=super_admin).json()[0]

    # Sem logo: payload sem logo_url e rota da imagem 404 (estrela).
    assert demo["has_logo"] is False and demo["logo_url"] is None
    assert client.get(
        "/api/public/businesses/pizzaria-do-ze/logo").status_code == 404
    assert client.get(
        "/api/public/businesses/pizzaria-do-ze").json()["logo_url"] is None

    # Caixa não altera a logomarca (regra do Eduardo desde o início).
    logo = {"image_base64": _logo_base64()}
    assert client.put(f"/api/businesses/{store_b['id']}/logo",
                      headers=caixa_b, json=logo).status_code == 403
    assert client.request(
        "DELETE", f"/api/businesses/{store_b['id']}/logo",
        headers=caixa_b).status_code == 403
    # ADM geral NÃO troca a logomarca das lojas que gerencia —
    # pedido de Eduardo em 2026-12-25: cada loja cuida da própria
    # marca. Tentativa dele leva 403 e a logo não muda.
    assert client.put(f"/api/businesses/{store_b['id']}/logo",
                      headers=super_admin, json=logo).status_code == 403
    assert client.request(
        "DELETE", f"/api/businesses/{store_b['id']}/logo",
        headers=super_admin).status_code == 403
    assert client.get(
        "/api/public/businesses/pizzaria-do-ze").json()["logo_url"] is None
    # Na loja vinculada a ele, onde é o ADM daquela loja, ele pode.
    own = client.put(f"/api/businesses/{demo['id']}/logo",
                     headers=super_admin, json=logo)
    assert own.status_code == 200, own.text
    assert client.request(
        "DELETE", f"/api/businesses/{demo['id']}/logo",
        headers=super_admin).status_code == 200

    # ADM da loja envia: aparece no painel dele, no cadastro e no
    # cartão do cliente da loja dele — e só nela.
    sent = client.put(f"/api/businesses/{store_b['id']}/logo",
                      headers=admin_b, json=logo)
    assert sent.status_code == 200, sent.text
    assert sent.json()["has_logo"] is True
    assert sent.json()["logo_url"].startswith(
        "/api/public/businesses/pizzaria-do-ze/logo?v=")
    mine = client.get("/api/businesses", headers=admin_b).json()
    assert [b["slug"] for b in mine] == ["pizzaria-do-ze"]
    assert mine[0]["has_logo"] is True and mine[0]["logo_url"]
    # Operacional do ADM geral continua só com a loja dele, sem logo.
    his = client.get("/api/businesses", headers=super_admin).json()
    assert [b["slug"] for b in his] == ["acai-do-cais"]
    assert his[0]["logo_url"] is None
    public_b = client.get("/api/public/businesses/pizzaria-do-ze").json()
    assert public_b["logo_url"] == sent.json()["logo_url"]
    assert client.get(
        "/api/public/businesses/acai-do-cais").json()["logo_url"] is None
    image = client.get(public_b["logo_url"])
    assert image.status_code == 200
    assert image.headers["content-type"].startswith("image/png")
    assert image.content.startswith(b"\x89PNG")
    assert "max-age" in image.headers["cache-control"]
    # Cache: ETag igual responde 304 sem baixar de novo.
    assert client.get(
        public_b["logo_url"],
        headers={"If-None-Match": image.headers["etag"]}
    ).status_code == 304
    card_b = client.post(
        "/api/public/businesses/pizzaria-do-ze/signup",
        json={"name": "Maria Pizza", "phone": "(71) 96666-3333",
              "accept_terms": True}).json()
    assert card_b["business"]["logo_url"] == sent.json()["logo_url"]
    # Páginas têm o lugar da logo (painel, cadastro e cartão).
    assert 'id="brandLogo"' in client.get("/admin").text
    assert "Salvar logomarca" in client.get("/admin").text
    assert 'id="storeLogo"' in client.get("/loja/pizzaria-do-ze").text
    assert 'id="storeLogo"' in client.get(
        f"/cartao/{card_b['customer']['card_code']}").text

    # Persiste após reiniciar o servidor (está no banco, não em arquivo).
    client2 = TestClient(create_app(make_settings(tmp_path)))
    admin_b2 = login(client2, "pizzariaze", "pizza12345")
    assert client2.get("/api/businesses", headers=admin_b2
                       ).json()[0]["has_logo"] is True
    assert client2.get(
        "/api/public/businesses/pizzaria-do-ze/logo").status_code == 200

    # Remover volta para a estrela padrão em todo lugar.
    removed = client2.request(
        "DELETE", f"/api/businesses/{store_b['id']}/logo",
        headers=admin_b2)
    assert removed.status_code == 200, removed.text
    assert removed.json()["ok"] is True
    assert removed.json()["has_logo"] is False
    assert removed.json()["logo_url"] is None
    # Remover a logo volta ao tema padrão COMPLETO do sistema.
    assert removed.json()["theme"]["card_surface"]
    assert removed.json()["theme"]["primary"]
    assert removed.json()["theme_source"] == "padrao"
    assert client2.get(
        "/api/public/businesses/pizzaria-do-ze/logo").status_code == 404
    assert client2.get(
        "/api/public/businesses/pizzaria-do-ze").json()["logo_url"] is None


def test_logomarca_recusa_formato_invalido_e_grande_demais(client):
    super_admin = login(client)
    demo = client.get("/api/businesses", headers=super_admin).json()[0]
    url = f"/api/businesses/{demo['id']}/logo"

    import base64 as _base64
    svg = _base64.b64encode(
        b'<svg xmlns="http://www.w3.org/2000/svg">'
        b"<script>alert(1)</script></svg>").decode()
    refused = client.put(url, headers=super_admin,
                         json={"image_base64": svg})
    assert refused.status_code == 422
    assert "PNG, JPG ou WEBP" in refused.json()["detail"]
    assert "SVG" in refused.json()["detail"]

    refused = client.put(url, headers=super_admin, json={
        "image_base64": _base64.b64encode(b"isto nao e imagem").decode()})
    assert refused.status_code == 422
    assert "PNG, JPG ou WEBP" in refused.json()["detail"]

    big = _base64.b64encode(b"\x89PNG" + b"0" * (1_048_576 + 1)).decode()
    refused = client.put(url, headers=super_admin,
                         json={"image_base64": big})
    assert refused.status_code == 422
    assert "1 MB" in refused.json()["detail"]

    refused = client.put(url, headers=super_admin,
                         json={"image_base64": "!!!nao-e-base64!!!"})
    assert refused.status_code == 422

    # JPG e WEBP válidos são aceitos; imagem enorme em pixels é
    # redimensionada pelo servidor antes de guardar.
    for fmt in ("JPEG", "WEBP"):
        ok = client.put(url, headers=super_admin, json={
            "image_base64": _logo_base64(fmt, size=(900, 900))})
        assert ok.status_code == 200, ok.text
        image = client.get(ok.json()["logo_url"])
        assert image.status_code == 200
        from PIL import Image
        with Image.open(io.BytesIO(image.content)) as served:
            assert max(served.size) <= 512
        assert len(image.content) <= 512 * 1_024


def test_termos_v4_com_clausula_da_camera_e_validade_da_loja(client):
    public = client.get("/api/public/businesses/acai-do-cais").json()
    assert public["terms_version"] == "2026-12-26-v6"
    terms = public["terms_text"]
    # Regra dos 3 meses continua, e entra a cláusula da câmera.
    assert "3 meses sem comprar/pontuar" in terms
    assert "Câmera para ler o QR Code" in terms
    assert "só para ler o QR Code do seu cartão" in terms
    assert "processada no próprio aparelho" in terms
    assert "não é gravada, não é enviada para o servidor" in terms
    # Aceite no cadastro guarda a versão nova.
    card = signup(client)
    admin = login(client)
    customers = client.get("/api/customers", headers=admin).json()
    assert customers[0]["terms_version"] == "2026-12-26-v6"
    assert card["customer"]["card_code"] == customers[0]["card_code"]


def test_painel_le_qr_pela_camera_sem_cdn(client):
    page = client.get("/admin").text
    # Leitor embutido no projeto, sem depender de CDN externo.
    assert '<script src="/static/jsQR.js?v=' in page
    assert 'src="http' not in page and "src='http" not in page
    # Pede permissão de câmera, prefere a traseira e tem fallback
    # por canvas onde o BarcodeDetector não existe.
    assert "getUserMedia" in page
    assert 'facingMode:{ideal:"environment"}' in page
    assert "BarcodeDetector" in page
    assert "jsQR(frame.data" in page
    assert 'id="camCanvas"' in page
    # A mensagem antiga que travava o navegador dele sumiu.
    assert "Este navegador não lê QR pela câmera" not in page
    # Mensagens claras + alternativa de digitar o código.
    assert "Permissão da câmera negada" in page
    assert "Não achei uma câmera neste aparelho" in page
    assert "câmera está ocupada por outro aplicativo" in page
    assert "digite o código do cartão" in page
    # Câmera desliga ao sair da tela; imagem não vai ao servidor.
    assert 'addEventListener("pagehide",stopCam)' in page
    assert "não é gravada nem enviada para o servidor" in page
    # A biblioteca vendorizada é servida pelo próprio sistema.
    library = client.get("/static/jsQR.js")
    assert library.status_code == 200
    assert "jsQR" in library.text
    assert "Apache" in library.text  # licença respeitada no arquivo


def test_jsqr_decodifica_qr_gerado_pelo_sistema(client, tmp_path):
    # Decodificação de verdade: QR que o sistema gera para o cliente,
    # lido pela biblioteca embutida (mesma que roda no navegador),
    # a partir dos pixels da imagem — como o canvas faz.
    import shutil
    import subprocess

    node = shutil.which("node")
    if not node:
        pytest.skip("node não disponível para rodar o jsQR no teste")
    card = signup(client)
    code = card["customer"]["card_code"]
    qr = client.get(f"/api/cards/{code}/qr").json()
    assert qr["url"].endswith(f"/admin?cliente={code}")

    import base64 as _base64

    from PIL import Image
    png = _base64.b64decode(qr["qr_image"].split(",", 1)[1])
    image = Image.open(io.BytesIO(png)).convert("RGBA")
    raw_path = tmp_path / "qr.rgba"
    raw_path.write_bytes(image.tobytes())
    from pathlib import Path
    library = Path(__file__).resolve().parent.parent / "app" / "static" \
        / "jsQR.js"
    script = (
        "const fs=require('fs');"
        f"const jsQR=require({json.dumps(str(library))});"
        f"const data=new Uint8ClampedArray(fs.readFileSync("
        f"{json.dumps(str(raw_path))}));"
        f"const found=jsQR(data,{image.width},{image.height});"
        "console.log(found?found.data:'');")
    result = subprocess.run([node, "-e", script], capture_output=True,
                            text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == qr["url"]


def test_logomarca_aparece_obvia_e_sem_cache_velho(client, tmp_path):
    """Regressão 2026-12-25: Eduardo, no iPhone, não achou a opção de
    logomarca em nenhum login. O cartão de edição precisa estar no
    começo do painel, com botão no topo, estrela clicável e páginas
    sem cache velho. Depois ele pediu: ADM geral sem botão de logo
    nas lojas da lista (cada loja cuida da própria marca) e botão
    de minimizar a seção, com estado lembrado no navegador."""
    super_admin = login(client)
    store_b = create_store(client, super_admin).json()
    admin_b = login(client, "pizzariaze", "pizza12345")

    page = client.get("/admin")
    html = page.text
    # Nada de página velha em cache no celular depois de atualizar.
    assert "no-store" in page.headers["cache-control"]
    assert "no-store" in client.get(
        "/static/app.js").headers["cache-control"]
    assert "app.js?v=" in html and "app.css?v=" in html
    # Botão óbvio no topo, estrela clicável e cartão próprio no
    # começo do painel (antes da grade operacional e dos clientes).
    assert 'id="logoMenuBtn"' in html and "🖼 Logomarca" in html
    assert '<button type="button" class="logo" id="brandLogo"' in html
    assert 'id="logoCard"' in html
    assert html.index('id="logoCard"') < html.index('id="opsGrid"')
    assert html.index('id="logoCard"') < html.index('id="customersCard"')
    assert 'id="logoFile"' in html and 'accept="image/*"' in html
    assert "2) Salvar logomarca" in html
    # ADM geral NÃO tem botão de logomarca nas lojas da lista dele.
    assert "data-super-logo" not in html
    # Minimizar/expandir a seção, acessível e lembrado no aparelho.
    assert 'id="logoToggleBtn"' in html
    assert 'aria-expanded' in html and 'aria-controls="logoCardBody"' in html
    assert 'id="logoCardBody"' in html
    assert "Minimizar" in html and "Expandir" in html
    assert "localStorage" in html
    assert "fidelidade.logoCardMinimized" in html
    # Botão do topo/estrela expandem a seção antes de rolar até ela.
    assert "setLogoCollapsed(false)" in html
    # Foto de celular grande é reduzida no navegador, não recusada
    # de cara; erro sempre aparece na tela (logoSay/showMsg).
    assert "20*1024*1024" in html
    assert "createImageBitmap" in html
    assert "logoSay" in html
    # Cartão de logo é liberado para ADM da loja e ADM geral no init.
    assert '"#logoCard").classList.remove("hidden")' in html

    logo = {"image_base64": _logo_base64()}
    # ADM da loja NÃO mexe na logo de outra loja (a demo do ADM geral).
    demo = client.get("/api/businesses", headers=super_admin).json()[0]
    assert client.put(f"/api/businesses/{demo['id']}/logo",
                      headers=admin_b, json=logo).status_code == 403

    # ADM geral sem loja vinculada (excluiu a própria) também não
    # troca a logo de loja nenhuma: 403 e nada muda.
    assert client.request(
        "DELETE", f"/api/super/businesses/{demo['id']}",
        headers=super_admin,
        json={"confirm": demo["slug"]}).status_code == 200
    me = client.get("/api/auth/me", headers=super_admin).json()
    assert me["business_id"] is None
    assert client.put(f"/api/businesses/{store_b['id']}/logo",
                      headers=super_admin, json=logo).status_code == 403
    assert client.request(
        "DELETE", f"/api/businesses/{store_b['id']}/logo",
        headers=super_admin).status_code == 403
    assert client.get(
        "/api/public/businesses/pizzaria-do-ze").json()["logo_url"] is None

    # Quem troca é o ADM da própria loja, normalmente.
    sent_b = client.put(f"/api/businesses/{store_b['id']}/logo",
                        headers=admin_b,
                        json={"image_base64": _logo_base64(
                            color=(30, 30, 220, 255))})
    assert sent_b.status_code == 200, sent_b.text

    # Persiste após reiniciar.
    client2 = TestClient(create_app(make_settings(tmp_path)))
    assert client2.get(
        "/api/public/businesses/pizzaria-do-ze/logo").status_code == 200


def test_icone_da_aba_e_a_logomarca_da_loja(client, tmp_path):
    """Pedido de Eduardo em 2026-12-25: o ícone da aba do navegador
    (favicon) é a logomarca da loja, não o globo genérico. Sem logo,
    ícone padrão do sistema (estrela em fundo verde). ADM geral sem
    loja vinculada usa o padrão, sem vazar logo de loja gerenciada."""
    super_admin = login(client)  # ADM geral vinculado à loja demo
    store_b = create_store(client, super_admin).json()
    admin_b = login(client, "pizzariaze", "pizza12345")
    client.post("/api/users", headers=admin_b, json={
        "username": "caixapizza", "password": "caixa12345",
        "role": "caixa"})
    caixa_b = login(client, "caixapizza", "caixa12345")
    demo = client.get("/api/businesses", headers=super_admin).json()[0]
    card_b = client.post(
        "/api/public/businesses/pizzaria-do-ze/signup",
        json={"name": "Maria Pizza", "phone": "(71) 96666-3333",
              "accept_terms": True}).json()
    code_b = card_b["customer"]["card_code"]
    padrao = "/static/favicon.png?v=2026-12-26-fideliza"

    # Sem logo: todas as páginas abrem com o ícone padrão do sistema
    # e /favicon.ico responde a estrela, nunca o globo genérico.
    for path in ["/", "/admin", "/loja/pizzaria-do-ze",
                 f"/cartao/{code_b}"]:
        html = client.get(path).text
        assert f'rel="icon" type="image/png" href="{padrao}"' in html
        assert 'rel="apple-touch-icon"' in html
    ico = client.get("/favicon.ico")
    assert ico.status_code == 200
    assert ico.headers["content-type"].startswith("image/png")
    assert ico.content.startswith(b"\x89PNG")
    assert client.get("/static/favicon.svg").status_code == 200
    assert client.get("/static/favicon.png").status_code == 200
    # Título da aba do cliente já traz o nome da loja.
    assert "<title>Pizzaria do Zé — Meu cartão fidelidade</title>" \
        in client.get("/loja/pizzaria-do-ze").text
    assert "<title>Pizzaria do Zé — Meu cartão fidelidade</title>" \
        in client.get(f"/cartao/{code_b}").text
    # Painel troca o ícone pelo JavaScript a partir da loja do login
    # (setFavicon em app.js, chamado no renderLogo).
    assert "setFavicon(ownUrl||null)" in client.get("/admin").text
    app_js = client.get("/static/app.js").text
    assert "function setFavicon(url)" in app_js
    assert padrao in app_js
    assert "setFavicon(biz.logo_url||null)" in client.get(
        "/loja/pizzaria-do-ze").text
    assert "setFavicon(data.business.logo_url||null)" in client.get(
        f"/cartao/{code_b}").text

    # ADM da loja envia a logo: cadastro e cartão dela passam a
    # referenciar a logo como ícone da aba (com ?v= da troca), e a
    # outra loja continua no padrão.
    sent = client.put(f"/api/businesses/{store_b['id']}/logo",
                      headers=admin_b,
                      json={"image_base64": _logo_base64()})
    assert sent.status_code == 200, sent.text
    logo_url = sent.json()["logo_url"]
    for path in ["/loja/pizzaria-do-ze", f"/cartao/{code_b}"]:
        html = client.get(path).text
        assert f'rel="icon" href="{logo_url}"' in html
        assert f'rel="apple-touch-icon" href="{logo_url}"' in html
        assert f'rel="icon" type="image/png" href="{padrao}"' not in html
    assert padrao in client.get("/loja/acai-do-cais").text
    assert logo_url not in client.get("/loja/acai-do-cais").text
    # Painel: quem está logado na loja recebe a logo_url dela para o
    # favicon — inclusive o caixa, que vê mas não altera a logo.
    assert client.get("/api/businesses", headers=admin_b
                      ).json()[0]["logo_url"] == logo_url
    assert client.get("/api/businesses", headers=caixa_b
                      ).json()[0]["logo_url"] == logo_url
    assert client.put(f"/api/businesses/{store_b['id']}/logo",
                      headers=caixa_b,
                      json={"image_base64": _logo_base64()}
                      ).status_code == 403
    # ADM geral vinculado a outra loja não recebe a logo alheia.
    assert client.get("/api/businesses", headers=super_admin
                      ).json()[0]["logo_url"] is None

    # Trocar a logo muda a URL do ícone (sem limpar cache) e remover
    # volta ao ícone padrão em todas as páginas da loja.
    sent2 = client.put(f"/api/businesses/{store_b['id']}/logo",
                       headers=admin_b,
                       json={"image_base64": _logo_base64(
                           color=(30, 30, 220, 255))})
    assert sent2.status_code == 200, sent2.text
    assert f'rel="icon" href="{sent2.json()["logo_url"]}"' in \
        client.get("/loja/pizzaria-do-ze").text

    # ADM geral sem loja vinculada: operacional vazio, sem logo de
    # loja gerenciada para virar favicon dele.
    assert client.request(
        "DELETE", f"/api/super/businesses/{demo['id']}",
        headers=super_admin,
        json={"confirm": demo["slug"]}).status_code == 200
    assert client.get("/api/auth/me", headers=super_admin
                      ).json()["business_id"] is None
    assert client.get("/api/businesses", headers=super_admin).json() == []
    assert padrao in client.get("/admin").text

    # Persiste após reiniciar e remover volta ao padrão.
    client2 = TestClient(create_app(make_settings(tmp_path)))
    assert sent2.json()["logo_url"] in client2.get(
        "/loja/pizzaria-do-ze").text
    admin_b2 = login(client2, "pizzariaze", "pizza12345")
    assert client2.request(
        "DELETE", f"/api/businesses/{store_b['id']}/logo",
        headers=admin_b2).status_code == 200
    html = client2.get("/loja/pizzaria-do-ze").text
    assert f'rel="icon" type="image/png" href="{padrao}"' in html
    assert "logo?v=" not in html


def _google_wallet_client(tmp_path, monkeypatch, handler):
    """Cliente com Google Wallet configurada e HTTP do Google mockado.

    A sincronização roda inline (sem thread) para o teste conferir a
    chamada na hora; em produção ela vai para thread separada.
    """
    import httpx

    import app.wallet as wallet_module

    wallet_module._google_token_cache.clear()
    _, service_account = _fake_google_service_account()
    sa_path = tmp_path / "google.json"
    sa_path.write_text(json.dumps(service_account))
    settings = make_settings(
        tmp_path, google_issuer_id="3388000000000000000",
        google_service_account_path=str(sa_path),
        google_wallet_update_inline=True)
    monkeypatch.setattr(
        wallet_module, "_google_http_client",
        lambda: httpx.Client(transport=httpx.MockTransport(handler),
                             timeout=5))
    return TestClient(create_app(settings))


def _google_handler(calls, object_status=200, class_status=200,
                    token_status=200):
    import httpx

    def handler(request):
        body = {}
        if request.headers.get("content-type", "").startswith(
                "application/json"):
            body = json.loads(request.content or b"{}")
        calls.append({
            "method": request.method, "url": str(request.url),
            "headers": dict(request.headers), "json": body,
            "form": request.content.decode(errors="replace"),
        })
        if "oauth2.googleapis.com" in str(request.url):
            if token_status != 200:
                return httpx.Response(token_status, json={"error": "x"})
            return httpx.Response(200, json={
                "access_token": "token-de-teste", "expires_in": 3600})
        if "/loyaltyClass/" in str(request.url):
            return httpx.Response(class_status, json={})
        return httpx.Response(object_status, json={})

    return handler


def test_google_wallet_atualiza_cartao_ao_lancar_ponto(
        tmp_path, monkeypatch):
    # Cartão salvo não pode ficar com a foto do momento em que foi
    # salvo: lançar ponto faz PATCH no LoyaltyObject com saldo e
    # progresso novos, autenticado por OAuth2 da conta de serviço.
    import jwt as pyjwt

    calls = []
    client = _google_wallet_client(
        tmp_path, monkeypatch, _google_handler(calls))
    admin = login(client)
    card = signup(client)  # 1 ponto de boas-vindas
    code = card["customer"]["card_code"]
    result = client.post("/api/points/add", headers=admin,
                         json={"card_code": code, "points": 2})
    assert result.status_code == 200 and result.json()["points"] == 3

    token_calls = [c for c in calls if "oauth2" in c["url"]]
    assert len(token_calls) == 1
    assert "grant_type=urn" in token_calls[0]["form"]
    assertion = token_calls[0]["form"].split("assertion=")[-1]
    claims = pyjwt.decode(assertion, options={"verify_signature": False})
    assert claims["scope"] == (
        "https://www.googleapis.com/auth/wallet_object.issuer")
    assert claims["iss"] == "wallet@exemplo.iam.gserviceaccount.com"

    patches = [c for c in calls if c["method"] == "PATCH"]
    assert len(patches) == 1
    patch = patches[0]
    assert patch["url"] == (
        "https://walletobjects.googleapis.com/walletobjects/v1/"
        f"loyaltyObject/3388000000000000000.{code}")
    assert patch["headers"]["authorization"] == "Bearer token-de-teste"
    assert patch["json"]["loyaltyPoints"]["balance"]["int"] == 3
    assert "Faltam 7" in patch["json"]["textModulesData"][0]["body"]
    assert patch["json"]["accountName"] == "Ana Souza"
    assert patch["json"]["state"] == "ACTIVE"


def test_google_wallet_atualiza_cartao_no_resgate(tmp_path, monkeypatch):
    calls = []
    client = _google_wallet_client(
        tmp_path, monkeypatch, _google_handler(calls))
    admin = login(client)
    card = signup(client)
    code = card["customer"]["card_code"]
    client.post("/api/points/add", headers=admin,
                json={"card_code": code, "points": 9})
    assert client.post("/api/points/redeem", headers=admin,
                       json={"card_code": code}).status_code == 200
    patches = [c for c in calls if c["method"] == "PATCH"]
    assert patches[-1]["json"]["loyaltyPoints"]["balance"]["int"] == 0
    assert "Faltam 10" in patches[-1]["json"]["textModulesData"][0]["body"]


def test_google_wallet_falha_nao_quebra_lancamento(tmp_path, monkeypatch):
    # Google fora do ar/recusando: a venda conclui normalmente.
    for handler in (
            _google_handler([], object_status=500),
            _google_handler([], token_status=500)):
        pasta = tmp_path / f"caso{len(list(tmp_path.iterdir()))}"
        pasta.mkdir()
        client = _google_wallet_client(pasta, monkeypatch, handler)
        admin = login(client)
        card = signup(client)
        code = card["customer"]["card_code"]
        result = client.post("/api/points/add", headers=admin,
                             json={"card_code": code})
        assert result.status_code == 200, result.text
        assert result.json()["points"] == 2

    # Nem falha de rede na chamada ao Google quebra o lançamento.
    import httpx

    def handler_rede(request):
        raise httpx.ConnectError("sem rede", request=request)

    pasta = tmp_path / "rede"
    pasta.mkdir()
    client = _google_wallet_client(pasta, monkeypatch, handler_rede)
    admin = login(client)
    card = signup(client)
    result = client.post(
        "/api/points/add", headers=admin,
        json={"card_code": card["customer"]["card_code"]})
    assert result.status_code == 200 and result.json()["points"] == 2


def test_google_wallet_cliente_sem_cartao_salvo_404(
        tmp_path, monkeypatch):
    # Cliente nunca salvou o cartão: o Google responde 404 no PATCH
    # e isso não gera erro visível no painel.
    calls = []
    client = _google_wallet_client(
        tmp_path, monkeypatch, _google_handler(calls, object_status=404))
    admin = login(client)
    card = signup(client)
    result = client.post(
        "/api/points/add", headers=admin,
        json={"card_code": card["customer"]["card_code"]})
    assert result.status_code == 200 and result.json()["points"] == 2
    assert any(c["method"] == "PATCH" for c in calls)


def test_google_wallet_meta_e_premio_atualizam_classe_e_progresso(
        tmp_path, monkeypatch):
    # Mudar meta/prêmio muda o texto de progresso de todo mundo:
    # PATCH na classe da loja e no objeto de cada cliente.
    calls = []
    client = _google_wallet_client(
        tmp_path, monkeypatch, _google_handler(calls))
    admin = login(client)
    card = signup(client)
    code = card["customer"]["card_code"]
    business = client.get("/api/businesses", headers=admin).json()[0]
    body = {**business, "goal_points": 5,
            "reward_label": "um hamburguer GRATIS!!"}
    assert client.patch(f"/api/businesses/{business['id']}",
                        headers=admin, json=body).status_code == 200
    class_patches = [c for c in calls
                     if "/loyaltyClass/" in c["url"]]
    assert len(class_patches) == 1
    assert class_patches[0]["json"]["programLogo"]["sourceUri"]["uri"]
    object_patches = [c for c in calls
                      if "/loyaltyObject/" in c["url"]]
    assert object_patches[-1]["url"].endswith(code)
    assert "Faltam 4" in object_patches[-1]["json"][
        "textModulesData"][0]["body"]
    assert "hamburguer" in object_patches[-1]["json"][
        "textModulesData"][0]["body"]


def test_simbolo_dos_carimbos_chega_as_paginas_do_cliente(client):
    # Regressão: Eduardo trocou o símbolo para 🍔 no painel (prévia
    # certa), mas a página do cliente seguia com ☆ fixas porque a
    # API pública não expunha o símbolo e o desenho era fixo no JS.
    admin = login(client)
    business = client.get("/api/businesses", headers=admin).json()[0]
    body = {**business, "strip_symbol": "🍔", "goal_points": 10}
    assert client.patch(f"/api/businesses/{business['id']}",
                        headers=admin, json=body).status_code == 200

    # API pública (cadastro) e API do cartão expõem o símbolo salvo.
    public = client.get("/api/public/businesses/acai-do-cais").json()
    assert public["strip_symbol"] == "🍔"
    card = signup(client)
    code = card["customer"]["card_code"]
    data = client.get(f"/api/cards/{code}").json()
    assert data["business"]["strip_symbol"] == "🍔"
    # Página do cliente: só o texto, sem a fileira pequena que
    # duplicava os carimbos grandes (pedido do Eduardo).
    assert "🍔" not in data["customer"]["progress"]
    assert "☆" not in data["customer"]["progress"]
    assert data["customer"]["progress"].startswith("Faltam ")
    # Cartão salvo na carteira mantém a fileira no progresso.
    from types import SimpleNamespace
    from app.wallet import progress_text
    wallet_progress = progress_text(
        SimpleNamespace(goal_points=10, reward_label="um hamburguer GRATIS!",
                        strip_symbol="🍔"),
        SimpleNamespace(points=9))
    assert wallet_progress.startswith("🍔" * 9 + "☆")
    assert "Faltam 1" in wallet_progress
    site_progress = progress_text(
        SimpleNamespace(goal_points=10, reward_label="um hamburguer GRATIS!",
                        strip_symbol="🍔"),
        SimpleNamespace(points=9), include_row=False)
    assert site_progress == "Faltam 1 para um hamburguer GRATIS!"

    # Páginas do cliente desenham com o símbolo da loja, não fixo.
    cadastro = client.get("/loja/acai-do-cais").text
    assert "renderStamps" in cadastro and "biz.strip_symbol" in cadastro
    cartao = client.get(f"/cartao/{code}").text
    assert "renderStamps" in cartao
    assert "data.business.strip_symbol" in cartao
    app_js = client.get(
        "/static/app.js?v=2026-12-25-caixa-cliente-minimizar-design").text
    assert "function renderStamps" in app_js
    assert '"★":"☆"' not in app_js  # desenho fixo antigo sumiu
    # Fileira quebra em linhas: meta 10/15/20 não estoura o cartão.
    css = client.get("/static/app.css?v=2026-12-25-caixa-cliente-minimizar-design").text
    assert ".stamps{display:flex;flex-wrap:wrap" in css
    assert ".stamps .stamp.empty" in css

    # Caixa continua sem alterar o design/símbolo.
    client.post("/api/users", headers=admin, json={
        "username": "caixa2", "password": "caixa12345", "role": "caixa"})
    caixa = login(client, "caixa2", "caixa12345")
    assert client.patch(f"/api/businesses/{business['id']}",
                        headers=caixa,
                        json={**body, "strip_symbol": "🍕"}
                        ).status_code == 403
    assert client.get("/api/public/businesses/acai-do-cais"
                      ).json()["strip_symbol"] == "🍔"


def test_simbolo_de_cada_loja_isolado(client):
    # Outra loja mantém o símbolo dela; trocar numa não vaza p/ outra.
    admin = login(client)
    business = client.get("/api/businesses", headers=admin).json()[0]
    assert client.patch(f"/api/businesses/{business['id']}",
                        headers=admin,
                        json={**business, "strip_symbol": "🍔"}
                        ).status_code == 200
    created = create_store(client, admin)
    assert created.status_code == 201, created.text
    other = client.get("/api/public/businesses/pizzaria-do-ze").json()
    assert other["strip_symbol"] == "★"  # padrão, sem herdar o 🍔
    assert client.get("/api/public/businesses/acai-do-cais"
                      ).json()["strip_symbol"] == "🍔"


def _logo_duas_cores_base64(fundo, destaque):
    import base64 as _base64

    from PIL import Image, ImageDraw
    image = Image.new("RGB", (200, 200), fundo)
    draw = ImageDraw.Draw(image)
    draw.ellipse([50, 50, 150, 150], fill=destaque)
    draw.rectangle([70, 160, 130, 180], fill=destaque)
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return _base64.b64encode(buffer.getvalue()).decode()


def _contraste(hex_a, hex_b):
    def luminancia(hex_color):
        canais = [int(hex_color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        canais = [c / 12.92 if c <= 0.03928
                  else ((c + 0.055) / 1.055) ** 2.4 for c in canais]
        return 0.2126 * canais[0] + 0.7152 * canais[1] + 0.0722 * canais[2]
    clara, escura = sorted((luminancia(hex_a), luminancia(hex_b)),
                           reverse=True)
    return (clara + 0.05) / (escura + 0.05)


def _luminancia(hex_color):
    canais = [int(hex_color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    canais = [c / 12.92 if c <= 0.03928
              else ((c + 0.055) / 1.055) ** 2.4 for c in canais]
    return 0.2126 * canais[0] + 0.7152 * canais[1] + 0.0722 * canais[2]


def _assert_tema_legivel(theme):
    assert theme and theme["primary"].startswith("#")
    # Texto sempre legível no fundo e nos cartões; botão principal
    # com texto legível em cima (WCAG AA).
    assert _contraste(theme["text"], theme["background"]) >= 4.5
    assert _contraste(theme["text"], theme["surface"]) >= 4.5
    assert _contraste(theme["muted"], theme["background"]) >= 4.5
    assert _contraste(theme["on_primary"], theme["primary"]) >= 4.5
    # Caixa do cartão do cliente visivelmente mais clara que o
    # fundo da página, sem se misturar com ele, e texto legível
    # em cima dela — nos temas escuro e claro.
    assert _luminancia(theme["card_surface"]) > \
        _luminancia(theme["background"])
    if theme["dark"]:
        assert _contraste(theme["card_surface"],
                          theme["background"]) >= 1.4
    assert _contraste(theme["card_surface_text"],
                      theme["card_surface"]) >= 4.5


def test_cores_automaticas_da_logomarca_e_ajuste_manual(client, tmp_path):
    super_admin = login(client)
    store_b = create_store(client, super_admin).json()
    admin_b = login(client, "pizzariaze", "pizza12345")
    client.post("/api/users", headers=admin_b, json={
        "username": "caixapizza", "password": "caixa12345",
        "role": "caixa"})
    caixa_b = login(client, "caixapizza", "caixa12345")
    demo = client.get("/api/businesses", headers=super_admin).json()[0]

    # Sem logomarca: tema padrão COMPLETO (design atual) no painel
    # e para o cliente, nunca o visual primário.
    assert demo["theme"]["card_surface"]
    assert demo["theme_source"] == "padrao"
    public_b = client.get("/api/public/businesses/pizzaria-do-ze").json()
    assert public_b["theme"]["primary"] == demo["theme"]["primary"]
    assert public_b["theme"]["card_surface"]

    # Logo escura com dourado (tipo Lambuzzi): telas escuras, cor
    # principal dourada e texto legível.
    logo_escura = {"image_base64": _logo_duas_cores_base64(
        (20, 16, 12), (212, 160, 32))}
    sent = client.put(f"/api/businesses/{store_b['id']}/logo",
                      headers=admin_b, json=logo_escura)
    assert sent.status_code == 200, sent.text
    theme = sent.json()["theme"]
    assert sent.json()["theme_source"] == "logomarca"
    assert theme["dark"] is True
    _assert_tema_legivel(theme)
    # Principal é o dourado da marca, não o fundo escuro.
    r, g, b = (int(theme["primary"][i:i + 2], 16) for i in (1, 3, 5))
    assert r > 150 and g > 100 and b < 90
    # Fundo escuro no tom da logo.
    assert _contraste(theme["background"], "#ffffff") > 10
    # Vale no painel da loja, no cadastro e no cartão do cliente.
    mine = client.get("/api/businesses", headers=admin_b).json()[0]
    assert mine["theme"] == theme
    assert mine["theme_source"] == "logomarca"
    public_b = client.get("/api/public/businesses/pizzaria-do-ze").json()
    assert public_b["theme"] == theme
    card_b = client.post(
        "/api/public/businesses/pizzaria-do-ze/signup",
        json={"name": "Maria Pizza", "phone": "(71) 96666-3333",
              "accept_terms": True}).json()
    assert card_b["business"]["theme"] == theme
    # Cartão de pontos acompanha: fundo escuro, texto legível.
    assert _contraste(card_b["business"]["foreground_color"],
                      card_b["business"]["background_color"]) >= 4.5
    # Isolamento: a outra loja continua no tema padrão completo,
    # sem herdar as cores da logomarca da vizinha.
    tema_demo = client.get(
        "/api/public/businesses/acai-do-cais").json()["theme"]
    assert tema_demo["primary"] != theme["primary"]
    assert tema_demo["card_surface"]
    # Páginas aplicam o tema da loja.
    assert "applyTheme(biz.theme" in client.get(
        "/loja/pizzaria-do-ze").text
    assert "applyTheme(data.business.theme" in client.get(
        f"/cartao/{card_b['customer']['card_code']}").text
    assert "applyTheme(business?business.theme:null)" in client.get(
        "/admin").text
    assert "function applyTheme" in client.get(
        "/static/app.js?v=2026-12-25-caixa-cliente-minimizar-design").text

    # Ajuste manual prevalece: ADM escolhe principal e fundo.
    body = {**mine, "theme_primary": "#0057ff",
            "theme_background": "#eef4ff"}
    assert client.patch(f"/api/businesses/{store_b['id']}",
                        headers=admin_b, json=body).status_code == 200
    manual = client.get("/api/businesses", headers=admin_b).json()[0]
    assert manual["theme_source"] == "manual"
    assert manual["theme"]["dark"] is False
    _assert_tema_legivel(manual["theme"])
    assert client.get(
        "/api/public/businesses/pizzaria-do-ze"
    ).json()["theme"] == manual["theme"]
    # Salvar regras sem mexer nas cores não desfaz o ajuste manual.
    regras = {**manual, "goal_points": 9}
    regras.pop("theme", None)
    regras.pop("theme_source", None)
    assert client.patch(f"/api/businesses/{store_b['id']}",
                        headers=admin_b, json=regras).status_code == 200
    assert client.get("/api/businesses", headers=admin_b
                      ).json()[0]["theme_source"] == "manual"

    # Caixa não ajusta cores nem volta ao automático (403).
    assert client.patch(f"/api/businesses/{store_b['id']}",
                        headers=caixa_b, json=body).status_code == 403
    assert client.post(
        f"/api/businesses/{store_b['id']}/theme/from-logo",
        headers=caixa_b).status_code == 403
    # ADM geral não mexe nas cores das lojas gerenciadas (403), só
    # na loja vinculada ao login dele.
    assert client.post(
        f"/api/businesses/{store_b['id']}/theme/from-logo",
        headers=super_admin).status_code == 403
    assert client.patch(f"/api/businesses/{store_b['id']}",
                        headers=super_admin, json=body).status_code == 403

    # Voltar às cores da logomarca com um toque.
    back = client.post(
        f"/api/businesses/{store_b['id']}/theme/from-logo",
        headers=admin_b)
    assert back.status_code == 200, back.text
    assert back.json()["theme_source"] == "logomarca"
    assert back.json()["theme"] == theme

    # Persiste após reiniciar (paleta no banco, não em arquivo).
    client2 = TestClient(create_app(make_settings(tmp_path)))
    admin_b2 = login(client2, "pizzariaze", "pizza12345")
    persisted = client2.get("/api/businesses", headers=admin_b2).json()[0]
    assert persisted["theme"] == theme
    assert persisted["theme_source"] == "logomarca"

    # Logo clara: telas claras, principal viva e texto legível.
    logo_clara = {"image_base64": _logo_duas_cores_base64(
        (255, 255, 255), (230, 30, 110))}
    sent_light = client2.put(f"/api/businesses/{store_b['id']}/logo",
                             headers=admin_b2, json=logo_clara)
    assert sent_light.status_code == 200, sent_light.text
    light_theme = sent_light.json()["theme"]
    assert light_theme["dark"] is False
    _assert_tema_legivel(light_theme)
    assert _contraste(light_theme["background"], "#000000") > 10

    # Remover a logomarca volta ao tema padrão em todo lugar.
    removed = client2.request(
        "DELETE", f"/api/businesses/{store_b['id']}/logo",
        headers=admin_b2)
    assert removed.status_code == 200, removed.text
    assert removed.json()["theme"]["card_surface"]
    assert removed.json()["theme_source"] == "padrao"
    assert client2.get(
        "/api/public/businesses/pizzaria-do-ze"
    ).json()["theme"]["card_surface"]
    # Sem logo, voltar às cores dela é recusado com mensagem clara.
    refused = client2.post(
        f"/api/businesses/{store_b['id']}/theme/from-logo",
        headers=admin_b2)
    assert refused.status_code == 422
    assert "logomarca" in refused.json()["detail"]


def test_menu_unico_no_topo_do_painel(client):
    html = client.get("/admin").text
    # Um menu só no lugar dos botões soltos: Atualizar, Logomarca,
    # Design e cores, Baixar lista de clientes e Sair dentro dele.
    assert 'id="menuBtn"' in html and "☰ Menu" in html
    assert 'id="menuPanel"' in html and 'role="menu"' in html
    assert 'aria-haspopup="menu"' in html
    assert 'aria-expanded="false"' in html
    for item in ('id="refreshBtn"', "↻ Atualizar",
                 'id="logoMenuBtn"', "🖼 Logomarca",
                 'id="designMenuBtn"', "🎨 Design e cores",
                 'id="exportCustomersBtn"', "⬇ Baixar lista de clientes",
                 'id="logoutBtn"', ">Sair<"):
        assert item in html
    # Todos dentro do painel do menu, na ordem pedida.
    panel = html[html.index('id="menuPanel"'):]
    assert panel.index("↻ Atualizar") < panel.index("🖼 Logomarca")
    assert panel.index("🖼 Logomarca") < panel.index("🎨 Design e cores")
    assert panel.index("🎨 Design e cores") < \
        panel.index("⬇ Baixar lista de clientes")
    assert panel.index("⬇ Baixar lista de clientes") < \
        panel.index(">Sair<")
    # Botões soltos antigos sumiram do topo.
    assert 'id="logoTopBtn"' not in html
    assert 'onclick="logout()"' not in html
    # Logomarca/Design/lista de clientes nascem escondidos e só
    # são liberados para o ADM da própria loja; caixa vê só
    # Atualizar e Sair.
    assert 'id="logoMenuBtn" class="hidden"' in html
    assert 'id="designMenuBtn" class="hidden"' in html
    assert 'id="exportCustomersBtn" class="hidden" role="menuitem"' \
        in html
    assert '$("#logoMenuBtn").classList.remove("hidden")' in html
    assert '$("#designMenuBtn").classList.remove("hidden")' in html
    assert '$("#exportCustomersBtn").classList.remove("hidden")' in html
    # O botão saiu da seção 👥 Clientes: aparece uma vez só, no menu.
    assert html.count('id="exportCustomersBtn"') == 1
    customers = html[html.index('id="customersCard"'):]
    customers = customers[:customers.index('id="settingsCard"')]
    assert "Baixar lista de clientes" not in customers
    # Menu fecha ao escolher, tocar fora ou apertar Esc; opções
    # levam às seções e Sair/Atualizar continuam funcionando.
    assert "setMenuOpen(false)" in html
    assert 'ev.key==="Escape"' in html
    assert "goToLogoEditor" in html and "goToDesign" in html
    assert '$("#logoutBtn").addEventListener("click",()=>logout())' in html
    assert '$("#refreshBtn").addEventListener("click"' in html
    # Seção de design com ajuste manual e voltar ao automático.
    assert "🎨 Design e cores" in html
    assert 'name="theme_primary"' in html
    assert 'name="theme_background"' in html
    assert 'id="themeFromLogoBtn"' in html
    assert "Usar cores da logomarca" in html
    assert 'id="themeStatus"' in html


def test_caixa_do_cliente_mais_clara_e_minimizar_design(client, tmp_path):
    super_admin = login(client)
    store_b = create_store(client, super_admin).json()
    admin_b = login(client, "pizzariaze", "pizza12345")

    # Logo escura: a caixa do cartão do cliente nasce mais clara
    # que o fundo da página (não se mistura com ele).
    logo_escura = {"image_base64": _logo_duas_cores_base64(
        (20, 16, 12), (212, 160, 32))}
    sent = client.put(f"/api/businesses/{store_b['id']}/logo",
                      headers=admin_b, json=logo_escura)
    assert sent.status_code == 200, sent.text
    theme = sent.json()["theme"]
    _assert_tema_legivel(theme)
    assert _contraste(theme["card_surface"],
                      theme["background"]) >= 1.4

    # Paleta salva antes desta função (sem a superfície da caixa,
    # como a loja já no ar): ganha a caixa clara ao ser lida, sem
    # reenviar a logomarca e sem perder o resto do tema.
    raw = sqlite3.connect(tmp_path / "fidelidade.db")
    palette = json.loads(raw.execute(
        "SELECT theme_palette FROM businesses WHERE slug=?",
        ("pizzaria-do-ze",)).fetchone()[0])
    palette.pop("card_surface")
    palette.pop("card_surface_text")
    raw.execute("UPDATE businesses SET theme_palette=? WHERE slug=?",
                (json.dumps(palette), "pizzaria-do-ze"))
    raw.commit()
    raw.close()
    client2 = TestClient(create_app(make_settings(tmp_path)))
    public_b = client2.get(
        "/api/public/businesses/pizzaria-do-ze").json()
    # (pode diferir 1 tom pelo arredondamento do hexadecimal)
    assert public_b["theme"]["card_surface"] != \
        public_b["theme"]["background"]
    _assert_tema_legivel(public_b["theme"])

    # Cadastro e cartão do cliente pintam a caixa com a superfície
    # clara da paleta; a prévia do painel acompanha.
    cadastro = client2.get("/loja/pizzaria-do-ze").text
    assert "paintLoyaltyCard($(\"#preview\"),biz)" in cadastro
    assert "#d1fae5" not in cadastro
    card = client2.post(
        "/api/public/businesses/pizzaria-do-ze/signup",
        json={"name": "Maria Pizza", "phone": "(71) 96666-3333",
              "accept_terms": True}).json()
    cartao = client2.get(
        f"/cartao/{card['customer']['card_code']}").text
    assert "paintLoyaltyCard($(\"#card\"),data.business)" in cartao
    app_js = client2.get(
        "/static/app.js?v=2026-12-25-caixa-cliente-minimizar-design"
    ).text
    assert "function paintLoyaltyCard" in app_js
    assert "theme.card_surface" in app_js
    css = client2.get(
        "/static/app.css?v=2026-12-25-caixa-cliente-minimizar-design"
    ).text
    # Borda e sombra separam a caixa do fundo nos dois temas, e a
    # fileira de carimbos continua quebrando em linhas.
    assert ".loyalty-card{" in css and "border:1.5px solid" in css
    assert ".stamps{display:flex;flex-wrap:wrap" in css

    # Minimizar/Expandir na seção de design, igual ao da
    # logomarca: botão acessível, estado lembrado no aparelho e o
    # item do menu expandindo a seção antes de rolar até ela.
    html = client2.get("/admin").text
    assert 'id="designToggleBtn"' in html
    assert 'aria-controls="designCardBody"' in html
    assert 'id="designCardBody"' in html
    assert "fidelidade.designCardMinimized" in html
    assert "function setDesignCollapsed" in html
    assert "localStorage.setItem(DESIGN_COLLAPSED_KEY" in html
    assert "localStorage.getItem(DESIGN_COLLAPSED_KEY)" in html
    go_to_design = html[html.index("function goToDesign"):]
    assert "setDesignCollapsed(false)" in go_to_design[:300]
    # Permissões intactas: design nasce escondido e só é liberado
    # para o ADM da própria loja; caixa nem vê a seção nem a opção.
    assert 'id="designCard" class="hidden"' in html or \
        'class="card hidden" id="designCard"' in html
    assert 'id="designMenuBtn" class="hidden"' in html


def _patch_business(client, headers, business_id, **patch):
    current = client.get("/api/businesses", headers=headers).json()
    mine = next(b for b in current if b["id"] == business_id)
    body = {k: mine[k] for k in (
        "name", "reward_label", "goal_points", "points_per_purchase",
        "welcome_points", "inactivity_months", "background_color",
        "foreground_color", "label_color",
        "relevant_text", "logo_text", "strip_symbol", "max_distance_m")}
    body.update(patch)
    response = client.patch(f"/api/businesses/{business_id}",
                            headers=headers, json=body)
    assert response.status_code == 200, response.text
    return response


def test_validade_configuravel_por_loja_sem_apagar_de_surpresa(
        client, tmp_path):
    super_admin = login(client)
    demo = client.get("/api/businesses", headers=super_admin).json()[0]
    assert demo["inactivity_months"] == 3  # padrão
    card = signup(client)
    code = card["customer"]["card_code"]
    assert card["customer"]["inactivity_months"] == 3

    # ADM encurta para 1 mês: quem já estava NÃO é apagado de
    # surpresa, mesmo já tendo passado de 1 mês sem comprar.
    _patch_business(client, super_admin, demo["id"], inactivity_months=1)
    public = client.get("/api/public/businesses/acai-do-cais").json()
    assert public["inactivity_months"] == 1
    assert "1 mês sem comprar" in public["inactivity_notice"]
    assert "1 mês sem comprar/pontuar" in public["terms_text"]
    _age_customer(tmp_path, code, days=45)
    client2 = TestClient(create_app(make_settings(tmp_path)))
    assert client2.get(f"/api/cards/{code}").status_code == 200
    # Comprou: o prazo novo (1 mês) passa a contar desta compra.
    admin2 = login(client2)
    client2.post("/api/points/add", headers=admin2,
                 json={"card_code": code})
    _age_customer(tmp_path, code, days=45)
    client3 = TestClient(create_app(make_settings(tmp_path)))
    assert client3.get(f"/api/cards/{code}").status_code == 404

    # Alongar vale na hora: loja com 12 meses não exclui quem está
    # há 100 dias sem comprar, e o aviso/termos refletem o prazo.
    card2 = signup(client3, name="Cliente Novo",
                   phone="(71) 97777-2222")
    code2 = card2["customer"]["card_code"]
    admin3 = login(client3)
    demo3 = client3.get("/api/businesses", headers=admin3).json()[0]
    _patch_business(client3, admin3, demo3["id"], inactivity_months=12)
    _age_customer(tmp_path, code2, days=100)
    client4 = TestClient(create_app(make_settings(tmp_path)))
    got = client4.get(f"/api/cards/{code2}")
    assert got.status_code == 200
    assert got.json()["customer"]["inactivity_months"] == 12
    assert "12 meses" in got.json()["customer"]["inactivity_notice"]
    # Limites sãos: 0 e 25 meses são recusados.
    for bad in (0, 25):
        body = {"name": demo3["name"], "inactivity_months": bad}
        assert client4.patch(
            f"/api/businesses/{demo3['id']}", headers=login(client4),
            json=body).status_code == 422
    # Campo no painel, só nas regras do ADM.
    html = client4.get("/admin").text
    assert 'name="inactivity_months"' in html
    assert "Validade sem comprar (meses)" in html


def test_desativar_cartao_pausa_validade_e_bloqueia_uso(
        client, tmp_path):
    super_admin = login(client)
    store_b = create_store(client, super_admin).json()
    admin_b = login(client, "pizzariaze", "pizza12345")
    client.post("/api/users", headers=admin_b, json={
        "username": "caixapizza", "password": "caixa12345",
        "role": "caixa"})
    caixa_b = login(client, "caixapizza", "caixa12345")
    card = client.post(
        "/api/public/businesses/pizzaria-do-ze/signup",
        json={"name": "Maria Pizza", "phone": "(71) 96666-3333",
              "accept_terms": True}).json()
    code = card["customer"]["card_code"]
    other = client.post(
        "/api/public/businesses/pizzaria-do-ze/signup",
        json={"name": "João Pizza", "phone": "(71) 96666-4444",
              "accept_terms": True}).json()
    other_code = other["customer"]["card_code"]

    # Caixa não desativa; ADM de outra loja também não.
    assert client.patch(f"/api/customers/{code}/active",
                        headers=caixa_b,
                        json={"active": False}).status_code == 403
    assert client.patch(f"/api/customers/{code}/active",
                        headers=super_admin,
                        json={"active": False}).status_code == 403

    # ADM da loja desativa: não pontua, não resgata, página avisa.
    off = client.patch(f"/api/customers/{code}/active",
                       headers=admin_b, json={"active": False})
    assert off.status_code == 200, off.text
    assert off.json()["card_active"] is False
    assert client.post("/api/points/add", headers=admin_b,
                       json={"card_code": code}).status_code == 403
    assert client.post("/api/points/redeem", headers=admin_b,
                       json={"card_code": code}).status_code == 403
    assert client.get(
        f"/api/cards/{code}/google").status_code == 403
    page_card = client.get(f"/api/cards/{code}").json()
    assert page_card["customer"]["card_active"] is False
    assert "desativado" in page_card["customer"]["progress"]
    assert "deactivatedNotice" in client.get(f"/cartao/{code}").text
    listed = {c["card_code"]: c for c in client.get(
        "/api/customers", headers=admin_b).json()}
    assert listed[code]["card_active"] is False
    assert listed[other_code]["card_active"] is True

    # Tempo passa além do prazo: o desativado NÃO vence (relógio
    # pausado) e o outro cliente, que seguiu contando, vence.
    _age_customer(tmp_path, code, days=200)
    _age_customer(tmp_path, other_code, days=200)
    raw = sqlite3.connect(tmp_path / "fidelidade.db")
    raw.execute(
        "UPDATE customers SET deactivated_at=? WHERE card_code=?",
        ((datetime.now(timezone.utc)
          - timedelta(days=200)).strftime("%Y-%m-%d %H:%M:%S"), code))
    raw.commit(); raw.close()
    client2 = TestClient(create_app(make_settings(tmp_path)))
    assert client2.get(f"/api/cards/{code}").status_code == 200
    assert client2.get(f"/api/cards/{other_code}").status_code == 404

    # Reativar retoma de onde parou: o restante do prazo continua
    # valendo (não zera nem já nasce vencido).
    admin_b2 = login(client2, "pizzariaze", "pizza12345")
    on = client2.patch(f"/api/customers/{code}/active",
                       headers=admin_b2, json={"active": True})
    assert on.status_code == 200, on.text
    assert on.json()["card_active"] is True
    assert client2.get(f"/api/cards/{code}").status_code == 200
    # E volta a pontuar normalmente.
    result = client2.post("/api/points/add", headers=admin_b2,
                          json={"card_code": code})
    assert result.status_code == 200, result.text
    # Botão no painel, só para ADM.
    html = client2.get("/admin").text
    assert "Desativar cartão" in html and "Reativar cartão" in html
    assert "toggle-card" in html


def test_login_cliente_e_duplicado_so_pelo_telefone(client):
    super_admin = login(client)
    create_store(client, super_admin)
    card = signup(client, name="José da Silva",
                  phone="(71) 99999-1234")
    code = card["customer"]["card_code"]
    admin = login(client)
    # Sobe os pontos para provar que o login traz o saldo real.
    client.post("/api/points/add", headers=admin,
                json={"card_code": code, "points": 4})

    # LOGIN: nome + telefone certos (formatos variados) entram
    # no cartão existente, com os pontos, sem boas-vindas novo.
    for name, phone in [("José da Silva", "(71) 99999-1234"),
                        ("jose  da silva", "+55 71 99999-1234"),
                        ("JOSÉ DA SILVA", "71999991234")]:
        response = client.post(
            "/api/public/businesses/acai-do-cais/signup",
            json={"name": name, "phone": phone, "accept_terms": True})
        assert response.status_code == 200, response.text
        assert response.json()["already_registered"] is True
        assert response.json()["customer"]["card_code"] == code
        assert response.json()["customer"]["points"] == 5

    # Telefone existente com nome ERRADO: não entra, não cria e
    # não revela nome cadastrado, código nem pontos.
    wrong = client.post(
        "/api/public/businesses/acai-do-cais/signup",
        json={"name": "Outra Pessoa", "phone": "(71) 99999-1234",
              "accept_terms": True})
    assert wrong.status_code == 401, wrong.text
    assert "confira" in wrong.json()["detail"]
    assert "proprietário da loja" in wrong.json()["detail"]
    assert code not in wrong.text
    assert "José" not in wrong.text and "99999" not in wrong.text

    # Mesmo NOME com telefones diferentes cadastra normalmente,
    # quantos forem: várias pessoas podem ter o mesmo nome.
    codes = {code}
    for phone in ["(71) 98888-0000", "(71) 97777-0000",
                  "(71) 96666-0000", "(71) 95555-0000"]:
        response = client.post(
            "/api/public/businesses/acai-do-cais/signup",
            json={"name": "José da Silva", "phone": phone,
                  "accept_terms": True})
        assert response.status_code == 201, response.text
        assert response.json()["already_registered"] is False
        codes.add(response.json()["customer"]["card_code"])
    assert len(codes) == 5  # cinco cartões, um por telefone

    # Mesmo telefone em OUTRA loja: cadastro independente.
    other = client.post(
        "/api/public/businesses/pizzaria-do-ze/signup",
        json={"name": "José da Silva", "phone": "(71) 99999-1234",
              "accept_terms": True})
    assert other.status_code == 201, other.text
    assert other.json()["customer"]["card_code"] != code

    # Cartão DESATIVADO: login com dados certos entra vendo o
    # aviso (card_active False) e continua sem pontuar.
    off = client.patch(f"/api/customers/{code}/active",
                       headers=admin, json={"active": False})
    assert off.status_code == 200, off.text
    logged = client.post(
        "/api/public/businesses/acai-do-cais/signup",
        json={"name": "José da Silva", "phone": "(71) 99999-1234",
              "accept_terms": True})
    assert logged.status_code == 200, logged.text
    assert logged.json()["customer"]["card_active"] is False
    assert logged.json()["customer"]["points"] == 5
    assert client.post("/api/points/add", headers=admin,
                       json={"card_code": code}).status_code == 403
    client.patch(f"/api/customers/{code}/active", headers=admin,
                 json={"active": True})

    # Edição de dados segue a mesma regra: nome repetido pode,
    # telefone duplicado na loja não — nem na proposta do ADM,
    # nem na aprovação do cliente.
    second = signup(client, name="Maria Clara",
                    phone="(71) 94444-0000")
    second_code = second["customer"]["card_code"]
    proposed = client.post(
        f"/api/customers/{second_code}/edit-request", headers=admin,
        json={"name": "José da Silva"})
    assert proposed.status_code == 201, proposed.text
    approved = client.post(
        f"/api/cards/{second_code}/edit-requests/"
        f"{proposed.json()['id']}/decision",
        json={"approve": True})
    assert approved.status_code == 200, approved.text
    assert approved.json()["customer"]["name"] == "José da Silva"
    clash = client.post(
        f"/api/customers/{second_code}/edit-request", headers=admin,
        json={"phone": "+55 71 99999-1234"})
    assert clash.status_code == 409, clash.text
    proposed2 = client.post(
        f"/api/customers/{second_code}/edit-request", headers=admin,
        json={"phone": "(71) 93333-0000"})
    assert proposed2.status_code == 201, proposed2.text
    signup(client, name="Terceira Pessoa", phone="(71) 93333-0000")
    decision = client.post(
        f"/api/cards/{second_code}/edit-requests/"
        f"{proposed2.json()['id']}/decision",
        json={"approve": True})
    assert decision.status_code == 409, decision.text

    # Tela da loja deixa claro que é entrar ou criar o cartão.
    page = client.get("/loja/acai-do-cais").text
    assert "Entrar ou pegar meu cartão" in page
    assert "Entrar / Criar meu cartão" in page


def test_login_cliente_limita_tentativas_de_nome(client):
    signup(client, name="Ana Souza", phone="(71) 99999-1234")
    # 10 nomes errados para o mesmo telefone: bloqueia temporário.
    for _ in range(10):
        response = client.post(
            "/api/public/businesses/acai-do-cais/signup",
            json={"name": "Nome Chutado", "phone": "(71) 99999-1234",
                  "accept_terms": True})
        assert response.status_code == 401, response.text
    blocked = client.post(
        "/api/public/businesses/acai-do-cais/signup",
        json={"name": "Ana Souza", "phone": "(71) 99999-1234",
              "accept_terms": True})
    assert blocked.status_code == 429, blocked.text
    # Outro telefone não é afetado pelo bloqueio.
    other = client.post(
        "/api/public/businesses/acai-do-cais/signup",
        json={"name": "Ana Souza", "phone": "(71) 98888-1111",
              "accept_terms": True})
    assert other.status_code == 201, other.text

def test_loja_nova_nasce_com_design_atual_completo(client, tmp_path):
    super_admin = login(client)
    created = create_store(client, super_admin).json()
    # Tema completo já na criação, sem logomarca.
    assert created["theme"]["primary"]
    assert created["theme"]["card_surface"]
    assert created["theme"]["background"]
    assert created["theme_source"] == "padrao"
    assert created["inactivity_months"] == 3
    public = client.get("/api/public/businesses/pizzaria-do-ze").json()
    assert public["theme"]["card_surface"]
    admin_b = login(client, "pizzariaze", "pizza12345")
    mine = client.get("/api/businesses", headers=admin_b).json()[0]
    assert mine["theme"]["primary"] == created["theme"]["primary"]
    # Loja antiga sem paleta gravada ganha o design atual na
    # subida, sem precisar mexer em nada.
    raw = sqlite3.connect(tmp_path / "fidelidade.db")
    raw.execute("UPDATE businesses SET theme_palette=NULL")
    raw.commit(); raw.close()
    client2 = TestClient(create_app(make_settings(tmp_path)))
    public2 = client2.get(
        "/api/public/businesses/pizzaria-do-ze").json()
    assert public2["theme"]["card_surface"]
    assert public2["theme"]["primary"]


def test_pontos_e_qr_centralizados_na_tela_do_cliente(client):
    card = signup(client)
    code = card["customer"]["card_code"]
    css = client.get(
        "/static/app.css?v=2026-12-25-login-cliente"
    ).text
    # Só os pontos/carimbos centralizados e justificados.
    assert ".stamps{display:flex;flex-wrap:wrap" in css
    assert "justify-content:center" in css
    assert "text-align:center" in css
    assert ".loyalty-card .points{" in css
    assert ".qr-img{display:block;margin-left:auto;margin-right:auto}" \
        in css
    page = client.get(f"/cartao/{code}").text
    assert 'class="card center"' in page  # seção do QR centralizada
    assert 'id="customerQr"' in page
    assert 'class="stamps" id="stamps"' in page


def test_localizacao_so_por_endereco_com_geocodificacao(
        client, tmp_path, monkeypatch):
    import app.main as main_module
    from app.geocoding import GeocodeNotFound, GeocodeUnavailable

    chamadas = []

    def fake_geocode(address, *, base_url, user_agent):
        chamadas.append(address)
        assert "cartao-fidelidade" in user_agent
        if "Inexistente" in address:
            raise GeocodeNotFound(address)
        if "Fora do Ar" in address:
            raise GeocodeUnavailable("mock")
        return {"latitude": -12.9711, "longitude": -38.5108,
                "display_name": "Rua das Flores, 123, Centro, "
                                "Salvador, Bahia, Brasil"}

    monkeypatch.setattr(main_module, "geocode_address", fake_geocode)
    admin = login(client)
    business = client.get("/api/businesses", headers=admin).json()[0]
    # Loja de demonstração já tinha coordenadas antigas, sem
    # endereço: continua com localização e a tela indica isso,
    # sem expor latitude/longitude como campo.
    assert business["has_location"] is True
    assert business["address"] == ""
    assert "latitude" not in business
    assert "longitude" not in business
    page = client.get("/admin").text
    assert "Endereço completo da loja" in page
    assert 'name="latitude"' not in page
    assert 'name="longitude"' not in page
    assert "Localização já configurada" in page

    # Salvar só o endereço gera coordenadas por baixo e confirma
    # o endereço reconhecido.
    saved = client.put(
        f"/api/businesses/{business['id']}/location", headers=admin,
        json={"address": "Rua das Flores, 123, Centro, "
                         "Salvador - BA, 40000-000",
              "max_distance_m": 250,
              "relevant_text": "Você tem pontos aqui perto!"})
    assert saved.status_code == 200, saved.text
    data = saved.json()
    assert data["has_location"] is True
    assert data["address_display"].startswith("Rua das Flores, 123")
    assert "reconhecido" in data["message"]
    assert "latitude" not in data and "longitude" not in data
    raw = sqlite3.connect(tmp_path / "fidelidade.db")
    lat, lon, address = raw.execute(
        "SELECT latitude, longitude, address FROM businesses "
        "WHERE id=?", (business["id"],)).fetchone()
    assert lat == pytest.approx(-12.9711)
    assert lon == pytest.approx(-38.5108)
    assert "Rua das Flores" in address
    # Cache no banco: salvar o mesmo endereço de novo não busca.
    again = client.put(
        f"/api/businesses/{business['id']}/location", headers=admin,
        json={"address": "rua das flores, 123, centro, "
                         "salvador - ba, 40000-000",
              "max_distance_m": 250,
              "relevant_text": "Você tem pontos aqui perto!"})
    assert again.status_code == 200, again.text
    assert len(chamadas) == 1

    # Endereço não encontrado: erro claro e anterior mantida.
    missing = client.put(
        f"/api/businesses/{business['id']}/location", headers=admin,
        json={"address": "Rua Inexistente, 9999, Bairro Longe, "
                         "Salvador - BA",
              "max_distance_m": 250, "relevant_text": "Oi"})
    assert missing.status_code == 422
    assert "não encontrei esse endereço" in missing.json()["detail"]
    assert "mantida" in missing.json()["detail"]
    # Busca fora do ar: idem, sem apagar nada.
    down = client.put(
        f"/api/businesses/{business['id']}/location", headers=admin,
        json={"address": "Rua Fora do Ar, 1, Centro, Salvador - BA",
              "max_distance_m": 250, "relevant_text": "Oi"})
    assert down.status_code == 502
    assert "mantida" in down.json()["detail"]
    lat2, address2 = raw.execute(
        "SELECT latitude, address FROM businesses WHERE id=?",
        (business["id"],)).fetchone()
    assert lat2 == pytest.approx(-12.9711)
    assert "rua das flores" in address2.lower()
    raw.close()

    # Proximidade na Carteira usa as coordenadas geradas.
    from types import SimpleNamespace
    from app.wallet import google_loyalty_class
    fake_business = SimpleNamespace(
        slug="acai-do-cais", name="Açaí do Cais",
        reward_label="um açaí grátis", goal_points=10,
        strip_symbol="★", background_color="#14532d",
        latitude=lat, longitude=lon, logo_image=None,
        logo_updated_at=None)
    from app.config import Settings as _Settings
    klass = google_loyalty_class(
        _Settings(google_issuer_id="1234567890123456789"),
        fake_business,
        SimpleNamespace(card_code="FID-TESTE", name="Ana",
                        points=1, card_active=True),
        "https://fidelidade.exemplo.com")
    assert klass["merchantLocations"][0]["latitude"] == \
        pytest.approx(-12.9711)

    # Termos com cláusula de proximidade, versão nova.
    public = client.get("/api/public/businesses/acai-do-cais").json()
    assert public["terms_version"] == "2026-12-26-v6"
    assert "perto do endereço da loja" in public["terms_text"]
    assert "não coletam" in public["terms_text"]

    # Reinicia: endereço e localização persistem.
    client2 = TestClient(create_app(make_settings(tmp_path)))
    admin2 = login(client2)
    mine = client2.get("/api/businesses", headers=admin2).json()[0]
    assert mine["has_location"] is True
    assert "Rua das Flores" in mine["address_display"]


def test_localizacao_endereco_permissoes_e_isolamento(
        client, monkeypatch):
    import app.main as main_module
    monkeypatch.setattr(
        main_module, "geocode_address",
        lambda address, *, base_url, user_agent: {
            "latitude": -12.9, "longitude": -38.5,
            "display_name": "Endereço reconhecido, Salvador, BA"})
    super_admin = login(client)
    created = create_store(client, super_admin).json()
    business = client.get(
        "/api/businesses", headers=super_admin).json()[0]
    body = {"address": "Av. Oceânica, 100, Barra, Salvador - BA",
            "max_distance_m": 200, "relevant_text": "Perto!"}
    # ADM geral não altera localização de loja gerenciada.
    assert client.put(
        f"/api/businesses/{created['id']}/location",
        headers=super_admin, json=body).status_code == 403
    # ADM da loja altera a dela.
    store_admin = login(client, "pizzariaze", "pizza12345")
    ok = client.put(f"/api/businesses/{created['id']}/location",
                    headers=store_admin, json=body)
    assert ok.status_code == 200, ok.text
    assert ok.json()["has_location"] is True
    # Caixa não altera nem a da própria loja.
    client.post("/api/users", headers=store_admin, json={
        "username": "caixapizza", "password": "caixa12345",
        "role": "caixa"})
    caixa = login(client, "caixapizza", "caixa12345")
    assert client.put(
        f"/api/businesses/{created['id']}/location",
        headers=caixa, json=body).status_code == 403
    # ADM de uma loja não altera a localização da outra.
    assert client.put(
        f"/api/businesses/{business['id']}/location",
        headers=store_admin, json=body).status_code == 403
    # Endereço vazio limpa a localização da própria loja.
    cleared = client.put(
        f"/api/businesses/{created['id']}/location",
        headers=store_admin,
        json={"address": "", "max_distance_m": 200,
              "relevant_text": "Perto!"})
    assert cleared.status_code == 200, cleared.text
    assert cleared.json()["has_location"] is False


def test_geocodificacao_nominatim_formato_e_erros():
    import httpx
    from app.geocoding import (GeocodeNotFound, GeocodeUnavailable,
                               geocode_address, normalize_address)

    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        seen["ua"] = request.headers.get("user-agent", "")
        if "inexistente" in str(request.url).lower():
            return httpx.Response(200, json=[])
        return httpx.Response(200, json=[{
            "lat": "-12.9711", "lon": "-38.5108",
            "display_name": "Rua das Flores, Salvador, BA"}])

    found = geocode_address(
        "Rua das Flores, 123, Salvador - BA",
        base_url="https://nominatim.exemplo.com",
        user_agent="cartao-fidelidade-wallet/1.0 (https://exemplo.com)",
        transport=httpx.MockTransport(handler))
    assert found["latitude"] == pytest.approx(-12.9711)
    assert "format=jsonv2" in seen["url"]
    assert "countrycodes=br" in seen["url"]
    assert "cartao-fidelidade" in seen["ua"]
    with pytest.raises(GeocodeNotFound):
        geocode_address(
            "Rua Inexistente, Salvador - BA",
            base_url="https://nominatim.exemplo.com",
            user_agent="cartao-fidelidade-wallet/1.0",
            transport=httpx.MockTransport(handler))
    with pytest.raises(GeocodeUnavailable):
        geocode_address(
            "Rua das Flores, Salvador - BA",
            base_url="https://nominatim.exemplo.com",
            user_agent="cartao-fidelidade-wallet/1.0",
            transport=httpx.MockTransport(
                lambda request: httpx.Response(503, text="fora")))
    assert normalize_address("  Rua  São José, 10 ") == \
        "rua sao jose, 10"


# ---------- recuperação de senha (código por e-mail + ADM geral) ----------

def _smtp_settings(tmp_path, **overrides):
    values = dict(smtp_host="smtp.exemplo.com", smtp_port=587,
                  smtp_username="sistema@exemplo.com",
                  smtp_password="senha-de-app-de-teste",
                  smtp_from="sistema@exemplo.com")
    values.update(overrides)
    return make_settings(tmp_path, **values)


def _capture_emails(monkeypatch):
    sent = []

    def fake_send(settings, to_email, code, store_name,
                  purpose="esqueci_senha", valid_minutes=10):
        sent.append({"to": to_email, "code": code,
                     "store": store_name, "purpose": purpose,
                     "valid_minutes": valid_minutes})

    monkeypatch.setattr("app.main.send_recovery_code_email", fake_send)
    return sent


def test_recuperacao_por_email_codigo_troca_senha(tmp_path, monkeypatch):
    sent = _capture_emails(monkeypatch)
    client = TestClient(create_app(_smtp_settings(tmp_path)))
    super_admin = login(client)
    created = create_store(
        client, super_admin,
        admin_email="Dono@Pizzaria.com.br").json()
    store_admin = login(client, "pizzariaze", "pizza12345")
    me = client.get("/api/auth/me", headers=store_admin).json()
    assert me["recovery_email"] == "dono@pizzaria.com.br"
    assert me["email_recovery_ready"] is True
    assert client.get("/health").json()["email_recovery_ready"] is True

    # Pedir pelo usuário e pelo e-mail: resposta sempre genérica.
    r = client.post("/api/auth/forgot-password",
                    json={"identifier": "pizzariaze"})
    assert r.status_code == 200 and r.json()["ok"] is True
    assert len(sent) == 1 and sent[0]["to"] == "dono@pizzaria.com.br"
    assert len(sent[0]["code"]) == 6 and sent[0]["code"].isdigit()
    ghost = client.post("/api/auth/forgot-password",
                        json={"identifier": "ninguem@exemplo.com"})
    assert ghost.json() == r.json()  # não revela se a conta existe
    assert len(sent) == 1

    # Código errado não troca; o certo troca e mata a sessão antiga.
    wrong = "000000" if sent[0]["code"] != "000000" else "111111"
    bad = client.post("/api/auth/reset-password", json={
        "identifier": "dono@pizzaria.com.br", "code": wrong,
        "new_password": "nova-senha-123",
        "confirm_password": "nova-senha-123"})
    assert bad.status_code == 422
    ok = client.post("/api/auth/reset-password", json={
        "identifier": "pizzariaze", "code": sent[0]["code"],
        "new_password": "nova-senha-123",
        "confirm_password": "nova-senha-123"})
    assert ok.status_code == 200, ok.text
    assert client.get("/api/auth/me",
                      headers=store_admin).status_code == 401
    assert client.post("/api/auth/login", json={
        "username": "pizzariaze",
        "password": "pizza12345"}).status_code == 401
    assert login(client, "pizzariaze", "nova-senha-123")
    # Código é de uso único: reusar não troca de novo.
    reuse = client.post("/api/auth/reset-password", json={
        "identifier": "pizzariaze", "code": sent[0]["code"],
        "new_password": "outra-senha-456",
        "confirm_password": "outra-senha-456"})
    assert reuse.status_code == 422
    # A tela de login tem o caminho e o painel pede o e-mail.
    assert "Esqueci minha senha" in client.get("/").text
    assert "E-mail de recuperação" in client.get("/admin").text
    assert created["admin_username"] == "pizzariaze"


def test_codigo_expirado_e_limite_de_tentativas(tmp_path, monkeypatch):
    sent = _capture_emails(monkeypatch)
    client = TestClient(create_app(_smtp_settings(tmp_path)))
    super_admin = login(client)
    create_store(client, super_admin, admin_email="dono@pizzaria.com.br")
    client.post("/api/auth/forgot-password",
                json={"identifier": "pizzariaze"})
    code = sent[-1]["code"]
    # Expira o código direto no banco: nem o certo funciona.
    raw = sqlite3.connect(tmp_path / "fidelidade.db")
    raw.execute("UPDATE password_reset_codes SET expires_at=?",
                ((datetime.now(timezone.utc)
                  - timedelta(minutes=1)).isoformat(),))
    raw.commit(); raw.close()
    expired = client.post("/api/auth/reset-password", json={
        "identifier": "pizzariaze", "code": code,
        "new_password": "nova-senha-123",
        "confirm_password": "nova-senha-123"})
    assert expired.status_code == 422
    # Código novo: 5 tentativas erradas queimam o código.
    client.post("/api/auth/forgot-password",
                json={"identifier": "pizzariaze"})
    code = sent[-1]["code"]
    wrong = "000000" if code != "000000" else "111111"
    for _ in range(5):
        assert client.post("/api/auth/reset-password", json={
            "identifier": "pizzariaze", "code": wrong,
            "new_password": "nova-senha-123",
            "confirm_password": "nova-senha-123"}).status_code == 422
    assert client.post("/api/auth/reset-password", json={
        "identifier": "pizzariaze", "code": code,
        "new_password": "nova-senha-123",
        "confirm_password": "nova-senha-123"}).status_code == 422
    # A senha original continua valendo.
    assert login(client, "pizzariaze", "pizza12345")


def test_sem_smtp_recuperacao_avisa_em_ativacao(client, monkeypatch):
    sent = _capture_emails(monkeypatch)
    super_admin = login(client)
    create_store(client, super_admin, admin_email="dono@pizzaria.com.br")
    r = client.post("/api/auth/forgot-password",
                    json={"identifier": "pizzariaze"})
    assert r.status_code == 200
    assert r.json()["ok"] is False
    assert "em ativação" in r.json()["message"]
    assert "suporte" in r.json()["message"]
    assert sent == []  # nada foi enviado
    assert client.get("/health").json()["email_recovery_ready"] is False


def test_adm_loja_altera_proprio_email_com_senha_atual(
        tmp_path, monkeypatch):
    _capture_emails(monkeypatch)
    client = TestClient(create_app(_smtp_settings(tmp_path)))
    super_admin = login(client)
    create_store(client, super_admin)  # loja antiga, sem e-mail
    store_admin = login(client, "pizzariaze", "pizza12345")
    me = client.get("/api/auth/me", headers=store_admin).json()
    assert me["recovery_email"] == ""
    # Senha atual errada não altera; e-mail inválido também não.
    assert client.put("/api/auth/recovery-email", headers=store_admin,
                      json={"email": "dono@pizzaria.com.br",
                            "current_password": "errada123"}
                      ).status_code == 422
    assert client.put("/api/auth/recovery-email", headers=store_admin,
                      json={"email": "nao-e-email",
                            "current_password": "pizza12345"}
                      ).status_code == 422
    ok = client.put("/api/auth/recovery-email", headers=store_admin,
                    json={"email": "Dono@Pizzaria.com.br",
                          "current_password": "pizza12345"})
    assert ok.status_code == 200
    assert ok.json()["recovery_email"] == "dono@pizzaria.com.br"
    # Outra loja não usa o mesmo e-mail de recuperação.
    create_store(client, super_admin, name="Barbearia X",
                 slug="barbearia-x", admin_username="barbeariax",
                 admin_password="barba12345")
    other = login(client, "barbeariax", "barba12345")
    assert client.put("/api/auth/recovery-email", headers=other,
                      json={"email": "dono@pizzaria.com.br",
                            "current_password": "barba12345"}
                      ).status_code == 409


def test_adm_geral_redefine_so_com_codigo_da_loja(tmp_path, monkeypatch):
    sent = _capture_emails(monkeypatch)
    client = TestClient(create_app(_smtp_settings(tmp_path)))
    super_admin = login(client)
    created = create_store(
        client, super_admin, admin_email="dono@pizzaria.com.br").json()
    store_admin = login(client, "pizzariaze", "pizza12345")
    base = f"/api/super/businesses/{created['id']}/reset-admin-password"

    # Sem pedir código, não redefine; ADM da loja e caixa levam 403.
    assert client.post(base, headers=super_admin,
                       json={"code": "123456"}).status_code == 422
    assert client.post(base + "/request-code", headers=store_admin,
                       json={}).status_code == 403
    assert client.post(base, headers=store_admin,
                       json={"code": "123456"}).status_code == 403

    # ADM geral inicia: código vai para o e-mail DA LOJA.
    r = client.post(base + "/request-code", headers=super_admin, json={})
    assert r.status_code == 200, r.text
    assert sent[-1]["to"] == "dono@pizzaria.com.br"
    assert sent[-1]["purpose"] == "adm_geral"
    code = sent[-1]["code"]

    # Código errado: nada muda, senha atual e sessão seguem válidas.
    wrong = "000000" if code != "000000" else "111111"
    assert client.post(base, headers=super_admin,
                       json={"code": wrong}).status_code == 422
    assert client.get("/api/auth/me",
                      headers=store_admin).status_code == 200
    assert login(client, "pizzariaze", "pizza12345")

    # Código certo (a loja passou para o ADM geral): gera a
    # temporária uma única vez e mata as sessões antigas.
    done = client.post(base, headers=super_admin, json={"code": code})
    assert done.status_code == 200, done.text
    temporary = done.json()["temporary_password"]
    assert len(temporary) >= 12
    assert client.get("/api/auth/me",
                      headers=store_admin).status_code == 401
    # Código consumido não gera outra temporária.
    assert client.post(base, headers=super_admin,
                       json={"code": code}).status_code == 422

    # Primeiro login com a temporária: obrigado a trocar.
    temp_login = client.post("/api/auth/login", json={
        "username": "pizzariaze", "password": temporary})
    assert temp_login.status_code == 200
    assert temp_login.json()["must_change_password"] is True
    temp_headers = {"Authorization":
                    f"Bearer {temp_login.json()['token']}"}
    assert client.get("/api/businesses",
                      headers=temp_headers).status_code == 403
    changed = client.post("/api/auth/change-password",
                          headers=temp_headers, json={
                              "current_password": temporary,
                              "new_password": "senha-so-minha-1",
                              "confirm_password": "senha-so-minha-1"})
    assert changed.status_code == 200, changed.text
    new_headers = {"Authorization":
                   f"Bearer {changed.json()['token']}"}
    assert client.get("/api/businesses",
                      headers=new_headers).status_code == 200
    assert login(client, "pizzariaze", "senha-so-minha-1")
    # Auditoria registrada sem código nem senha.
    raw = sqlite3.connect(tmp_path / "fidelidade.db")
    actions = [row[0] for row in raw.execute(
        "SELECT action FROM audit_logs")]
    assert "adm_geral_redefiniu_senha_loja" in actions
    dump = str(raw.execute("SELECT * FROM audit_logs").fetchall())
    assert temporary not in dump and code not in dump


def test_adm_geral_loja_sem_email_nao_redefine(tmp_path, monkeypatch):
    sent = _capture_emails(monkeypatch)
    client = TestClient(create_app(_smtp_settings(tmp_path)))
    super_admin = login(client)
    created = create_store(client, super_admin).json()  # sem e-mail
    base = f"/api/super/businesses/{created['id']}/reset-admin-password"
    r = client.post(base + "/request-code", headers=super_admin, json={})
    assert r.status_code == 422
    assert "e-mail de recuperação" in r.json()["detail"]
    assert sent == []
    # E sem SMTP, mesmo com e-mail, explica e não redefine.
    client2 = TestClient(create_app(make_settings(tmp_path)))
    super2 = login(client2)
    stores = client2.get("/api/super/businesses", headers=super2).json()
    store = next(b for b in stores if b["id"] == created["id"])
    assert store["admin_has_recovery_email"] is False


# ---------- e-mail por API HTTPS (Brevo) + falha visível ----------

def _brevo_settings(tmp_path, **overrides):
    values = dict(brevo_api_key="chave-brevo-de-teste",
                  email_from_env="sistema@exemplo.com",
                  email_from_name_env="Cartão Fidelidade")
    values.update(overrides)
    return make_settings(tmp_path, **values)


def _mock_brevo(monkeypatch, status=201):
    """Intercepta o POST HTTPS ao Brevo sem rede de verdade."""
    import httpx

    calls = []
    real_client = httpx.Client

    def handler(request):
        calls.append({
            "url": str(request.url),
            "api_key": request.headers.get("api-key"),
            "payload": json.loads(request.content),
        })
        return httpx.Response(status, json={"messageId": "teste"})

    def fake_client(**kwargs):
        kwargs.pop("trust_env", None)
        return real_client(
            transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr("httpx.Client", fake_client)
    return calls


def test_brevo_envia_codigo_e_health_mostra_canal(tmp_path, monkeypatch):
    from app import main as main_module
    main_module._reset_requests.clear()
    calls = _mock_brevo(monkeypatch)
    client = TestClient(create_app(_brevo_settings(tmp_path)))
    super_admin = login(client)
    create_store(client, super_admin, admin_email="dono@pizzaria.com.br")
    health = client.get("/health").json()
    assert health["email_recovery_ready"] is True
    assert health["email_provider"] == "brevo"

    r = client.post("/api/auth/forgot-password",
                    json={"identifier": "pizzariaze"})
    assert r.status_code == 200 and r.json()["ok"] is True
    assert len(calls) == 1
    call = calls[0]
    assert call["url"].endswith("/v3/smtp/email")
    assert call["api_key"] == "chave-brevo-de-teste"
    payload = call["payload"]
    assert payload["sender"]["email"] == "sistema@exemplo.com"
    assert payload["to"] == [{"email": "dono@pizzaria.com.br"}]
    code = payload["subject"].split()[0]
    # Regra do Eduardo intacta: código de 6 dígitos, válido
    # por só 10 minutos, uso único (provado nos testes de
    # recuperação), guardado só como hash.
    assert len(code) == 6 and code.isdigit()
    assert code in payload["textContent"]
    assert "vale por 10 minutos" in payload["textContent"]
    raw = sqlite3.connect(tmp_path / "fidelidade.db")
    stored = str(raw.execute(
        "SELECT code_hash FROM password_reset_codes").fetchall())
    raw.close()
    assert code not in stored

    health = client.get("/health").json()
    assert health["email_last_send_ok"] is True
    assert health["email_last_error"] is None
    assert health["email_last_send_at"]
    # Health não vaza código, chave nem destinatário.
    assert code not in str(health)
    assert "chave-brevo-de-teste" not in str(health)
    assert "dono@pizzaria.com.br" not in str(health)

    # O código recebido troca a senha de verdade.
    ok = client.post("/api/auth/reset-password", json={
        "identifier": "pizzariaze", "code": code,
        "new_password": "nova-senha-123",
        "confirm_password": "nova-senha-123"})
    assert ok.status_code == 200, ok.text

    # Botão de teste do ADM geral prova o canal sem loja.
    assert "Enviar e-mail de teste para mim" in \
        client.get("/admin").text
    test = client.post("/api/super/email-test", headers=super_admin)
    assert test.status_code == 200, test.text
    assert test.json()["provider"] == "brevo"
    assert calls[-1]["payload"]["to"] == \
        [{"email": "sistema@exemplo.com"}]


def test_brevo_recusa_fica_visivel_sem_vazar(tmp_path, monkeypatch):
    from app import main as main_module
    main_module._reset_requests.clear()
    calls = _mock_brevo(monkeypatch, status=401)
    client = TestClient(create_app(_brevo_settings(tmp_path)))
    super_admin = login(client)
    create_store(client, super_admin, admin_email="dono@pizzaria.com.br")

    # Resposta pública continua genérica, exista a conta ou não.
    r = client.post("/api/auth/forgot-password",
                    json={"identifier": "pizzariaze"})
    ghost = client.post("/api/auth/forgot-password",
                        json={"identifier": "ninguem@exemplo.com"})
    assert r.json() == ghost.json()
    assert len(calls) == 1

    # Mas o dono enxerga a falha no /health, com motivo seguro.
    health = client.get("/health").json()
    assert health["email_last_send_ok"] is False
    assert health["email_last_error"] == "autenticacao_recusada"
    assert "chave-brevo-de-teste" not in str(health)
    assert "dono@pizzaria.com.br" not in str(health)

    # E-mail de teste devolve o motivo; ADM de loja não pode.
    test = client.post("/api/super/email-test", headers=super_admin)
    assert test.status_code == 503
    assert "autenticacao_recusada" in test.json()["detail"]
    store_admin = login(client, "pizzariaze", "pizza12345")
    assert client.post("/api/super/email-test",
                       headers=store_admin).status_code == 403


def test_smtp_continua_e_timeout_e_conexao_bloqueada(
        tmp_path, monkeypatch):
    import smtplib

    from app.mailer import EmailSendFailed, send_email

    sent = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            sent.append(("connect", host, port))

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def starttls(self, context=None):
            sent.append(("starttls",))

        def login(self, username, password):
            sent.append(("login", username))

        def send_message(self, message):
            sent.append(("send", message["To"], message["Subject"]))

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    settings = _smtp_settings(tmp_path)
    assert settings.email_provider == "smtp"
    assert send_email(settings, "loja@exemplo.com",
                      "Assunto", "Corpo") == "smtp"
    assert sent[-1][0] == "send"

    # Porta bloqueada (Render gratuito) costuma dar timeout:
    # vira motivo seguro, não silêncio.
    def blocked(host, port, timeout=None):
        raise TimeoutError("timed out")

    monkeypatch.setattr(smtplib, "SMTP", blocked)
    with pytest.raises(EmailSendFailed) as excinfo:
        send_email(settings, "loja@exemplo.com", "Assunto", "Corpo")
    assert excinfo.value.reason == "conexao_bloqueada"


def test_exportar_clientes_so_adm_da_propria_loja(client, tmp_path):
    """Planilha de clientes é da loja: só o ADM dela baixa. ADM
    geral não baixa a das lojas gerenciadas (regra de Eduardo),
    caixa não baixa e nenhuma loja baixa a de outra."""
    import csv as csv_module

    super_admin = login(client)  # ADM geral, vinculado à demo
    created = create_store(client, super_admin).json()
    demo = client.get("/api/businesses", headers=super_admin).json()[0]
    store_admin = login(client, "pizzariaze", "pizza12345")

    def signup_loja(slug, name, phone):
        response = client.post(
            f"/api/public/businesses/{slug}/signup",
            json={"name": name, "phone": phone, "accept_terms": True})
        assert response.status_code == 201, response.text
        return response.json()["customer"]

    jose = signup_loja("pizzaria-do-ze", "José Açúcar",
                       "+55 71 98888-0001")
    ana = signup_loja("pizzaria-do-ze", "Ana Beatriz",
                      "(71) 97777-0002")
    signup(client, name="Cliente da Demo", phone="(71) 96666-0003")
    client.post("/api/points/add", headers=store_admin,
                json={"card_code": jose["card_code"], "points": 4})
    client.patch(f"/api/customers/{ana['card_code']}/active",
                 headers=store_admin, json={"active": False})

    url = f"/api/businesses/{created['id']}/customers/export.csv"
    response = client.get(url, headers=store_admin)
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("text/csv")
    disposition = response.headers["content-disposition"]
    assert "clientes-pizzaria-do-ze-" in disposition
    assert disposition.endswith('.csv"')
    # BOM UTF-8: Excel/Planilhas abrem com os acentos certos.
    assert response.content.startswith(b"\xef\xbb\xbf")
    text = response.content.decode("utf-8-sig")
    rows = list(csv_module.DictReader(io.StringIO(text),
                                      delimiter=";"))
    assert [r["Nome"] for r in rows] == ["José Açúcar", "Ana Beatriz"]
    assert rows[0]["Pontos atuais"] == "5"  # boas-vindas + 4
    assert rows[0]["Meta de pontos"] == "8"
    assert rows[0]["Prêmio"] == "uma pizza grátis"
    assert rows[0]["Faltam para o prêmio"] == "3"
    assert rows[0]["Situação"] == "Ativo"
    # Telefone com + não vira fórmula na planilha.
    assert rows[0]["Telefone"] == "'+55 71 98888-0001"
    assert rows[1]["Situação"] == "Cartão desativado"
    assert rows[0]["Data de cadastro"]
    assert rows[0]["Última compra/pontuação"]
    assert rows[0]["Validade (data limite)"]
    # Sem código do cartão, sem token, sem cliente de outra loja.
    assert jose["card_code"] not in text
    assert ana["card_code"] not in text
    assert "Cliente da Demo" not in text

    # ADM geral NÃO baixa a lista da loja gerenciada...
    assert client.get(url, headers=super_admin).status_code == 403
    # ...mas baixa a da loja vinculada ao login dele, como ADM dela.
    own = client.get(
        f"/api/businesses/{demo['id']}/customers/export.csv",
        headers=super_admin)
    assert own.status_code == 200, own.text
    own_text = own.content.decode("utf-8-sig")
    assert "Cliente da Demo" in own_text
    assert "José Açúcar" not in own_text
    # Caixa não baixa nem a da própria loja.
    client.post("/api/users", headers=store_admin, json={
        "username": "caixapizza", "password": "caixa12345",
        "role": "caixa"})
    caixa = login(client, "caixapizza", "caixa12345")
    assert client.get(url, headers=caixa).status_code == 403
    # ADM de uma loja não baixa a de outra; sem login, 401.
    assert client.get(
        f"/api/businesses/{demo['id']}/customers/export.csv",
        headers=store_admin).status_code == 403
    assert client.get(url).status_code == 401

    # Item no menu ☰ do painel, escondido até o JS liberar para o
    # ADM com loja vinculada (caixa e ADM geral sem loja não veem)
    # e fora da seção 👥 Clientes, sem duplicar.
    page = client.get("/admin").text
    assert "⬇ Baixar lista de clientes" in page
    assert 'id="exportCustomersBtn" class="hidden" role="menuitem"' \
        in page
    assert page.count('id="exportCustomersBtn"') == 1
    menu = page[page.index('id="menuPanel"'):]
    menu = menu[:menu.index('id="noStoreCard"')]
    assert "⬇ Baixar lista de clientes" in menu
    assert menu.index("⬇ Baixar lista de clientes") < \
        menu.index(">Sair<")

    # Auditoria registra quem baixou e quantos, sem dado de cliente.
    raw = sqlite3.connect(tmp_path / "fidelidade.db")
    audits = raw.execute(
        "SELECT action, detail FROM audit_logs "
        "WHERE action='exportar_clientes'").fetchall()
    assert len(audits) == 2
    dump = str(audits)
    assert "José" not in dump and "98888" not in dump


def test_exportar_clientes_loja_vazia_e_termos(client):
    super_admin = login(client)
    created = create_store(client, super_admin).json()
    store_admin = login(client, "pizzariaze", "pizza12345")
    response = client.get(
        f"/api/businesses/{created['id']}/customers/export.csv",
        headers=store_admin)
    assert response.status_code == 200, response.text
    lines = response.content.decode("utf-8-sig").strip().splitlines()
    assert len(lines) == 1  # só o cabeçalho
    assert lines[0].startswith("Nome;Telefone;Pontos atuais")
    # Termos avisam da lista da loja, sem compartilhar com o
    # administrador do sistema.
    public = client.get("/api/public/businesses/pizzaria-do-ze").json()
    assert public["terms_version"] == "2026-12-26-v6"
    assert "baixar a lista dos clientes dela" in public["terms_text"]
    assert "administrador do sistema" in public["terms_text"]


def test_logo_fideliza_e_a_marca_padrao_do_produto(client):
    """Logo aprovada por Eduardo em 2026-12-26: Fideliza é a marca
    padrão do produto (entrada, painel sem logo própria, ícone da
    aba), sem substituir a logomarca de nenhuma loja."""
    home = client.get("/").text
    assert "<title>Fideliza — Entrar</title>" in home
    assert "/static/fideliza-logo.png?v=2026-12-26-fideliza" in home
    # Logo e símbolo vêm do base64 embutido em app/brand.py (sem
    # arquivo binário no repositório) e são PNG válidos.
    logo = client.get("/static/fideliza-logo.png")
    assert logo.status_code == 200
    assert logo.headers["content-type"].startswith("image/png")
    assert logo.content == FIDELIZA_LOGO_PNG
    logo_img = Image.open(io.BytesIO(logo.content))
    assert logo_img.size == (680, 185)
    # Fundo transparente de verdade (pedido de Eduardo em
    # 2026-12-26): canal alfa e cantos transparentes, sem o
    # quadrado da foto sobre o fundo da tela de login.
    assert logo_img.mode == "RGBA"
    for canto in [(0, 0), (679, 0), (0, 184), (679, 184)]:
        assert logo_img.getpixel(canto)[3] == 0
    for rota in ("/static/favicon.png", "/favicon.ico"):
        simbolo = client.get(rota)
        assert simbolo.status_code == 200, rota
        assert simbolo.headers["content-type"].startswith("image/png")
        assert simbolo.content == FIDELIZA_SYMBOL_PNG
        simbolo_img = Image.open(io.BytesIO(simbolo.content))
        assert simbolo_img.size == (192, 192)
        assert simbolo_img.mode == "RGBA"
        for canto in [(0, 0), (191, 0), (0, 191), (191, 191)]:
            assert simbolo_img.getpixel(canto)[3] == 0
    admin = client.get("/admin").text
    assert "<title>Fideliza — Painel da Loja</title>" in admin
    assert 'alt="Fideliza"' in admin
    # Página do cliente: assinatura discreta do produto, identidade
    # da loja continua sendo a dela (nome/logo próprios).
    loja = client.get("/loja/acai-do-cais").text
    assert "Fideliza · cartão fidelidade" in loja

    # Loja recém-criada nasce com a Fideliza nas páginas do cliente;
    # ADM da loja troca pela própria e, ao remover, volta Fideliza.
    super_admin = login(client)
    store = create_store(client, super_admin).json()
    pagina = client.get("/loja/pizzaria-do-ze").text
    assert 'id="storeLogo" src="/static/favicon.png?v=2026-12-26-fideliza"' in pagina
    admin_b = login(client, "pizzariaze", "pizza12345")
    sent = client.put(f"/api/businesses/{store['id']}/logo",
                      headers=admin_b,
                      json={"image_base64": _logo_base64()})
    assert sent.status_code == 200, sent.text
    assert sent.json()["logo_url"] in client.get(
        "/loja/pizzaria-do-ze").text
    # ADM geral não troca logo de loja gerenciada.
    assert client.put(f"/api/businesses/{store['id']}/logo",
                      headers=super_admin,
                      json={"image_base64": _logo_base64()}
                      ).status_code == 403
    assert client.request(
        "DELETE", f"/api/businesses/{store['id']}/logo",
        headers=admin_b).status_code == 200
    pagina = client.get("/loja/pizzaria-do-ze").text
    assert 'id="storeLogo" src="/static/favicon.png?v=2026-12-26-fideliza"' in pagina
    assert f'rel="icon" type="image/png" href="/static/favicon.png?v=2026-12-26-fideliza"' in pagina


def test_novo_design_so_na_tela_de_login(client):
    """Design aprovado por Eduardo em 2026-12-26 só para a tela de
    login/página inicial; lojas novas e páginas do cliente não mudam."""
    home = client.get("/").text
    assert 'class="login-page"' in home
    assert "👋 Área da loja" in home
    assert "Dono e caixa entram aqui para lançar pontos, resgatar prêmios e ver os clientes." in home
    assert 'placeholder="Digite seu usuário"' in home
    assert 'placeholder="Digite sua senha"' in home
    assert 'id="togglePassword"' in home
    assert 'aria-label="Mostrar senha"' in home
    assert "Entrar →" in home
    assert "Esqueci minha senha" in home
    assert "Cliente? Leia o QR Code no caixa da loja para pegar seu cartão." in home
    assert "Fideliza · cartão fidelidade na carteira do celular" in home
    # O visual do login em si não vaza: painel claro e suave e
    # página da loja/cliente sem o cartão de login. Eduardo
    # aprovou o login escuro e decidiu em 2026-12-27 que esse
    # design fica somente na tela de login.
    for rota in ("/admin", "/loja/acai-do-cais"):
        pagina = client.get(rota).text
        assert "login-page" not in pagina, rota
        assert "👋 Área da loja" not in pagina, rota


def test_painel_claro_suave_design_escuro_so_no_login(client):
    """Eduardo achou o painel verde escuro/dourado (2026-12-27)
    pesado para os olhos e decidiu: "deixa esse design somente
    na tela de login". O painel volta ao visual claro e suave
    anterior, mantendo o sistema de cores pela logomarca da
    loja como já funcionava."""
    html = client.get("/admin").text
    assert "<body>" in html
    assert "panel-page" not in html
    assert "/static/app.css?v=2026-12-27-painel-claro-suave" in html
    assert "/static/app.js?v=2026-12-27-painel-claro-suave" in html
    assert "applyTheme(business?business.theme:null)" in html
    assert "applyPanelTheme" not in html
    # Menu e operações continuam todos no painel.
    for item in ("☰ Menu", "↻ Atualizar", "🖼 Logomarca",
                 "🎨 Design e cores", "⬇ Baixar lista de clientes",
                 ">Sair<", "➕ Lançar pontos da compra",
                 "📷 Ler QR do cliente", "👥 Clientes",
                 "🔔 Alertas", "⚙️ Regras da fidelidade",
                 "📍 Localização da loja",
                 "Endereço completo da loja"):
        assert item in html, item
    css = client.get(
        "/static/app.css?v=2026-12-27-painel-claro-suave").text
    # Visual claro anterior: fundo clarinho, cartões claros,
    # sem bloco escuro do painel nem brilho neon.
    assert "--bg:#f6f2e9" in css and "--surface:#fffdf8" in css
    assert "panel-page" not in css
    assert "#04240f" not in css and "#083d1b" not in css
    app_js = client.get(
        "/static/app.js?v=2026-12-27-painel-claro-suave").text
    assert "function applyTheme(theme)" in app_js
    assert "FIDELIZA_PANEL_THEME" not in app_js
    assert "applyPanelTheme" not in app_js
    # Login continua com o design escuro aprovado.
    home = client.get("/").text
    assert 'class="login-page"' in home
    assert "👋 Área da loja" in home
    assert "panel-page" not in client.get("/loja/acai-do-cais").text

    super_admin = login(client)
    store_b = create_store(client, super_admin).json()
    admin_b = login(client, "pizzariaze", "pizza12345")
    # Loja nova sem logomarca: tema padrão claro do sistema.
    mine = client.get("/api/businesses", headers=admin_b).json()[0]
    assert mine["has_logo"] is False
    assert mine["theme_source"] == "padrao"
    assert mine["theme"]["dark"] is False
    _assert_tema_legivel(mine["theme"])
    # Salvar design sem tocar nas cores não vira ajuste manual
    # (o formulário omite os campos de cor inalterados).
    assert "delete body.theme_primary" in html
    assert "delete body.theme_background" in html

    # Ao salvar a logomarca, as cores dela mandam nas telas,
    # como já funcionava antes do painel escuro.
    logo_escura = {"image_base64": _logo_duas_cores_base64(
        (20, 16, 12), (212, 160, 32))}
    sent = client.put(f"/api/businesses/{store_b['id']}/logo",
                      headers=admin_b, json=logo_escura)
    assert sent.status_code == 200, sent.text
    assert sent.json()["theme_source"] == "logomarca"
    _assert_tema_legivel(sent.json()["theme"])
    mine = client.get("/api/businesses", headers=admin_b).json()[0]
    assert mine["theme"] == sent.json()["theme"]
    # Isolamento: a loja do ADM geral segue no padrão claro,
    # sem herdar as cores da logomarca da vizinha.
    demo = client.get("/api/businesses", headers=super_admin).json()[0]
    assert demo["theme_source"] == "padrao"
    assert demo["theme"]["dark"] is False
    assert demo["theme"]["primary"] != mine["theme"]["primary"]

    # Ajuste manual continua prevalecendo sobre o automático.
    body = {**mine, "theme_primary": "#0057ff",
            "theme_background": "#eef4ff"}
    assert client.patch(f"/api/businesses/{store_b['id']}",
                        headers=admin_b, json=body).status_code == 200
    manual = client.get("/api/businesses", headers=admin_b).json()[0]
    assert manual["theme_source"] == "manual"
    _assert_tema_legivel(manual["theme"])

    # Remover a logomarca volta ao padrão claro.
    removed = client.request(
        "DELETE", f"/api/businesses/{store_b['id']}/logo",
        headers=admin_b)
    assert removed.status_code == 200, removed.text
    assert removed.json()["theme_source"] == "padrao"
    mine = client.get("/api/businesses", headers=admin_b).json()[0]
    assert mine["has_logo"] is False
    assert mine["theme_source"] == "padrao"
    assert mine["theme"]["dark"] is False

    # Permissões intactas: caixa não mexe em design/logomarca;
    # ADM geral não mexe na logomarca/cores da loja gerenciada.
    client.post("/api/users", headers=admin_b, json={
        "username": "caixapizza", "password": "caixa12345",
        "role": "caixa"})
    caixa_b = login(client, "caixapizza", "caixa12345")
    assert client.put(f"/api/businesses/{store_b['id']}/logo",
                      headers=caixa_b, json=logo_escura
                      ).status_code == 403
    assert client.put(f"/api/businesses/{store_b['id']}/logo",
                      headers=super_admin, json=logo_escura
                      ).status_code == 403
    assert 'id="designMenuBtn" class="hidden"' in html
    assert 'id="logoMenuBtn" class="hidden"' in html
    assert 'id="exportCustomersBtn" class="hidden"' in html
    # Caixa continua operando pontos no painel claro.
    card = client.post(
        "/api/public/businesses/pizzaria-do-ze/signup",
        json={"name": "Maria Pizza", "phone": "(71) 96666-3333",
              "accept_terms": True}).json()
    launched = client.post(
        "/api/points/add", headers=caixa_b,
        json={"card_code": card["customer"]["card_code"],
              "points": 1})
    assert launched.status_code == 200, launched.text
