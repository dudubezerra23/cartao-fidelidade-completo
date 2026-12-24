from __future__ import annotations

import base64
import io
import re
from datetime import datetime, timezone
from pathlib import Path

import qrcode
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session, sessionmaker

from .config import Settings
from .crypto import blind_index, configure_crypto
from .models import (AuditLog, Base, Business, Customer, PassDevice,
                     PointEvent, User)
from .push import notify_devices
from .security import (create_token, decode_token, hash_password,
                       hash_token, new_auth_token, new_card_code,
                       verify_password)
from .wallet import build_pkpass, google_save_url, progress_text

STATIC_DIR = Path(__file__).parent / "static"


class LoginIn(BaseModel):
    username: str
    password: str


class BusinessIn(BaseModel):
    name: str
    slug: str | None = None
    reward_label: str = "um prêmio grátis"
    goal_points: int = Field(default=10, ge=1)
    points_per_purchase: int = Field(default=1, ge=1)
    welcome_points: int = Field(default=1, ge=0)
    background_color: str = "#14532d"
    foreground_color: str = "#ffffff"
    label_color: str = "#bbf7d0"
    latitude: float | None = None
    longitude: float | None = None
    relevant_text: str = "Você tem pontos aqui! Passe para aproveitar."
    logo_text: str | None = None
    strip_symbol: str = "★"
    max_distance_m: int = Field(default=200, ge=10, le=5000)


class SignupIn(BaseModel):
    name: str
    phone: str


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


def _slugify(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug or "loja"


def _iso(value) -> str | None:
    return value.isoformat() if value else None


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
                                 ("max_distance_m", "INTEGER DEFAULT 200")]:
                if _name not in _existing:
                    _conn.execute(_text(
                        f"ALTER TABLE businesses ADD COLUMN {_name} {_type}"))
    session_factory = sessionmaker(bind=engine, autoflush=False,
                                   expire_on_commit=False)

    app = FastAPI(title="Cartão Fidelidade Wallet", version="1.0.0")
    app.state.settings = settings
    app.state.session_factory = session_factory

    # Loja de demonstração + admin inicial (primeira subida).
    with session_factory() as db:
        if db.scalar(select(func.count(Business.id))) == 0:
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
                        role="admin",
                        business_id=business.id if business else None))
            db.commit()

    def get_db():
        with session_factory() as db:
            yield db

    def current_user(authorization: str | None = Header(default=None),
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
        return user

    def require_admin(user: User = Depends(current_user)) -> User:
        if user.role != "admin":
            raise HTTPException(403, "somente o dono/ADM faz isso")
        return user

    def audit(db, actor, action, detail=None):
        db.add(AuditLog(actor=actor, action=action, detail=detail))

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
        return customer

    def card_payload(db, business, customer, request) -> dict:
        return {
            "business": {"name": business.name, "slug": business.slug,
                         "reward_label": business.reward_label,
                         "goal_points": business.goal_points,
                         "background_color": business.background_color,
                         "foreground_color": business.foreground_color},
            "customer": {"name": customer.name,
                         "card_code": customer.card_code,
                         "points": customer.points,
                         "progress": progress_text(business, customer),
                         "reward_ready": customer.points >= business.goal_points},
            "apple_wallet_ready": settings.apple_wallet_ready,
            "google_wallet_ready": settings.google_wallet_ready,
            "apple_pass_url": f"/api/cards/{customer.card_code}/apple.pkpass",
            "google_save_url": f"/api/cards/{customer.card_code}/google",
        }

    def bump_and_notify(db, customer: Customer) -> None:
        customer.pass_version += 1
        customer.updated_at = datetime.now(timezone.utc)
        db.flush()
        tokens = [d.push_token for d in db.scalars(select(PassDevice).where(
            PassDevice.serial_number == customer.card_code)).all()]
        notify_devices(settings, tokens)

    # ---------- páginas ----------
    @app.get("/")
    def home():
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/admin")
    def admin_page():
        return FileResponse(STATIC_DIR / "admin.html")

    @app.get("/loja/{slug}")
    def signup_page(slug: str):
        return FileResponse(STATIC_DIR / "cadastro.html")

    @app.get("/cartao/{card_code}")
    def card_page(card_code: str):
        return FileResponse(STATIC_DIR / "cartao.html")

    @app.get("/static/{filename}")
    def static_file(filename: str):
        path = (STATIC_DIR / filename).resolve()
        if STATIC_DIR.resolve() not in path.parents or not path.is_file():
            raise HTTPException(404, "arquivo não encontrado")
        return FileResponse(path)

    @app.get("/health")
    def health(db: Session = Depends(get_db)):
        return {"status": "ok",
                "database": str(settings.sqlite_path() or "externo"),
                "apple_wallet_ready": settings.apple_wallet_ready,
                "google_wallet_ready": settings.google_wallet_ready,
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
        return {"token": create_token(user.id, user.username, user.role,
                                      user.business_id, settings.secret_key),
                "username": user.username, "role": user.role,
                "business_id": user.business_id}

    @app.get("/api/auth/me")
    def me(user: User = Depends(current_user)):
        return {"id": user.id, "username": user.username, "role": user.role,
                "business_id": user.business_id}

    @app.post("/api/users", status_code=201)
    def create_user(data: UserIn, db: Session = Depends(get_db),
                    admin: User = Depends(require_admin)):
        if data.role not in {"admin", "caixa"}:
            raise HTTPException(422, "role deve ser admin ou caixa")
        if db.scalar(select(User).where(
                User.username_hash == blind_index(data.username, "username"))):
            raise HTTPException(409, "usuário já existe")
        user = User(username=data.username,
                    password_hash=hash_password(data.password),
                    role=data.role,
                    business_id=data.business_id or admin.business_id)
        db.add(user)
        audit(db, admin.username, "criar_usuario", data.username)
        db.commit()
        return {"id": user.id, "username": user.username, "role": user.role}

    @app.get("/api/businesses")
    def list_businesses(db: Session = Depends(get_db),
                        user: User = Depends(current_user)):
        rows = db.scalars(select(Business).order_by(Business.name)).all()
        return [{"id": b.id, "slug": b.slug, "name": b.name,
                 "reward_label": b.reward_label, "goal_points": b.goal_points,
                 "points_per_purchase": b.points_per_purchase,
                 "welcome_points": b.welcome_points,
                 "background_color": b.background_color,
                 "latitude": b.latitude, "longitude": b.longitude,
                 "relevant_text": b.relevant_text,
                 "foreground_color": b.foreground_color,
                 "label_color": b.label_color,
                 "logo_text": b.logo_text, "strip_symbol": b.strip_symbol,
                 "max_distance_m": b.max_distance_m, "active": b.active}
                for b in rows]

    @app.post("/api/businesses", status_code=201)
    def create_business(data: BusinessIn, db: Session = Depends(get_db),
                        admin: User = Depends(require_admin)):
        slug = _slugify(data.slug or data.name)
        if db.scalar(select(Business).where(Business.slug == slug)):
            raise HTTPException(409, "já existe loja com esse endereço (slug)")
        business = Business(**{**data.model_dump(), "slug": slug})
        db.add(business)
        audit(db, admin.username, "criar_loja", business.name)
        db.commit()
        return {"id": business.id, "slug": business.slug, "name": business.name}

    @app.patch("/api/businesses/{business_id}")
    def update_business(business_id: int, data: BusinessIn,
                        db: Session = Depends(get_db),
                        admin: User = Depends(require_admin)):
        business = db.get(Business, business_id)
        if business is None:
            raise HTTPException(404, "loja não encontrada")
        for field_name, value in data.model_dump(exclude={"slug"}).items():
            setattr(business, field_name, value)
        audit(db, admin.username, "editar_loja", business.name)
        db.commit()
        return {"id": business.id, "slug": business.slug, "name": business.name}

    @app.get("/api/businesses/{slug}/register-qr")
    def register_qr(slug: str, request: Request,
                    db: Session = Depends(get_db),
                    user: User = Depends(current_user)):
        """QR para imprimir e deixar no caixa (cliente lê e se cadastra)."""
        business = business_or_404(db, slug)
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
                "welcome_points": business.welcome_points,
                "background_color": business.background_color,
                "foreground_color": business.foreground_color}

    @app.post("/api/public/businesses/{slug}/signup", status_code=201)
    def signup(slug: str, data: SignupIn, request: Request,
               db: Session = Depends(get_db)):
        business = business_or_404(db, slug)
        if not data.name.strip() or len(re.sub(r"\D", "", data.phone)) < 10:
            raise HTTPException(422, "informe nome e telefone/WhatsApp válido")
        existing = db.scalar(select(Customer).where(
            Customer.business_id == business.id,
            Customer.phone_hash == blind_index(data.phone, "phone"),
            Customer.active.is_(True)))
        if existing is not None:
            # Já tem cartão: devolve o mesmo (não duplica pontos).
            return {**card_payload(db, business, existing, request),
                    "already_registered": True}
        auth_token = new_auth_token()
        customer = Customer(
            business_id=business.id, name=data.name.strip(),
            phone=data.phone.strip(), card_code=new_card_code(),
            auth_token_hash=hash_token(auth_token),
            points=business.welcome_points,
            total_earned=business.welcome_points)
        db.add(customer)
        db.flush()
        # Guarda o token puro só na sessão do cadastro via cookie-like:
        # ele é necessário para gerar o .pkpass; fica no navegador do
        # cliente (localStorage) e nunca em texto puro no banco.
        db.add(PointEvent(customer_id=customer.id, business_id=business.id,
                          delta=business.welcome_points,
                          balance_after=customer.points,
                          kind="boas_vindas", actor="cadastro_qr"))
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

    # ---------- botões da carteira ----------
    @app.get("/api/cards/{card_code}/apple.pkpass")
    def apple_pass(card_code: str, request: Request,
                   token: str = "", db: Session = Depends(get_db)):
        customer = customer_or_404(db, card_code)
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
        if not settings.google_wallet_ready:
            raise HTTPException(
                503, "Google Wallet ainda não configurada: falta a conta "
                     "de emissor (veja docs/GUIA_APPLE_E_GOOGLE_WALLET.md)")
        business = db.get(Business, customer.business_id)
        return {"save_url": google_save_url(settings, business, customer,
                                            base_url(request))}

    # ---------- operação da loja: pontos e resgate ----------
    def apply_points(db, user, customer, delta, kind, detail=None):
        business = db.get(Business, customer.business_id)
        if user.business_id and user.business_id != business.id \
                and user.role != "admin":
            raise HTTPException(403, "cartão de outra loja")
        new_balance = customer.points + delta
        if new_balance < 0:
            raise HTTPException(422, "pontos insuficientes para resgatar")
        customer.points = new_balance
        if delta > 0:
            customer.total_earned += delta
        else:
            customer.total_redeemed += -delta
        db.add(PointEvent(customer_id=customer.id, business_id=business.id,
                          delta=delta, balance_after=new_balance,
                          kind=kind, actor=user.username, detail=detail))
        bump_and_notify(db, customer)
        db.commit()
        return {"card_code": customer.card_code, "name": customer.name,
                "points": customer.points,
                "goal_points": business.goal_points,
                "progress": progress_text(business, customer),
                "reward_ready": customer.points >= business.goal_points}

    @app.post("/api/points/add")
    def add_points(data: PointsIn, db: Session = Depends(get_db),
                   user: User = Depends(current_user)):
        customer = customer_or_404(db, data.card_code)
        business = db.get(Business, customer.business_id)
        points = data.points or business.points_per_purchase
        if points <= 0:
            raise HTTPException(422, "pontos precisam ser positivos")
        return apply_points(db, user, customer, points, "compra", data.detail)

    @app.post("/api/points/redeem")
    def redeem(data: RedeemIn, db: Session = Depends(get_db),
               user: User = Depends(current_user)):
        customer = customer_or_404(db, data.card_code)
        business = db.get(Business, customer.business_id)
        if customer.points < business.goal_points:
            raise HTTPException(
                422, f"faltam {business.goal_points - customer.points} "
                     f"pontos para {business.reward_label}")
        return apply_points(db, user, customer, -business.goal_points,
                            "resgate", business.reward_label)

    @app.get("/api/customers")
    def list_customers(q: str = "", db: Session = Depends(get_db),
                       user: User = Depends(current_user)):
        query = select(Customer).order_by(Customer.updated_at.desc())
        if user.business_id and user.role != "admin":
            query = query.where(Customer.business_id == user.business_id)
        rows = db.scalars(query.limit(500)).all()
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
                "updated_at": _iso(c.updated_at)})
        return result

    @app.get("/api/reports/summary")
    def summary(db: Session = Depends(get_db),
                user: User = Depends(current_user)):
        customers = db.scalar(select(func.count(Customer.id))) or 0
        events = db.scalars(select(PointEvent)).all()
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
