"""Envio de e-mail transacional (código de recuperação e teste).

Dois canais, configurados SÓ por variáveis de ambiente (ver
Settings em app/config.py); nenhuma chave/senha mora no código,
no zip ou no GitHub:

1. **Brevo por API HTTPS** (preferido): POST em
   ``https://api.brevo.com/v3/smtp/email`` com a chave no
   cabeçalho ``api-key``. HTTPS (porta 443) funciona também no
   Render gratuito, que bloqueia a saída SMTP nas portas
   25/465/587 dos serviços web gratuitos.
2. **SMTP** (alternativa): para plano pago do Render ou outro
   servidor onde as portas 465/587 estejam abertas.

Se a chave do Brevo estiver configurada, ela é usada; senão,
cai para o SMTP. Sem nenhum canal, quem chama recebe
EmailNotConfigured e a tela explica que a recuperação por
e-mail está em ativação.

Toda tentativa registra o resultado (provedor, sucesso ou
motivo seguro, horário) para o /health mostrar honestamente
o último envio — sem código, sem senha/chave e sem e-mail
do destinatário.
"""
from __future__ import annotations

import logging
import smtplib
import ssl
import threading
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formataddr

logger = logging.getLogger(__name__)

# Motivos seguros de falha (vão para log e /health, nunca com
# segredo nem dado pessoal).
REASON_NOT_CONFIGURED = "nao_configurado"
REASON_CONNECTION = "conexao_bloqueada"
REASON_AUTH = "autenticacao_recusada"
REASON_PROVIDER = "provedor_recusou"


class EmailNotConfigured(Exception):
    """Nenhum canal de envio configurado nas variáveis de ambiente."""

    reason = REASON_NOT_CONFIGURED


class EmailSendFailed(Exception):
    """O provedor recusou ou a conexão não completou.

    ``reason`` é um código seguro para log/health; a mensagem
    nunca carrega chave, senha, código ou e-mail completo.
    """

    def __init__(self, reason: str = REASON_PROVIDER):
        super().__init__(reason)
        self.reason = reason


# Último resultado de envio (memória do processo; zera ao
# reiniciar). Só provedor, sucesso/motivo e horário.
_last_send: dict = {"provider": None, "ok": None,
                    "error": None, "at": None}
_last_send_lock = threading.Lock()


def _record(provider: str, ok: bool, error: str | None) -> None:
    with _last_send_lock:
        _last_send.update(
            provider=provider, ok=ok, error=error,
            at=datetime.now(timezone.utc).isoformat())
    if ok:
        logger.info("e-mail enviado via %s", provider)
    else:
        logger.warning("falha ao enviar e-mail via %s: %s",
                       provider, error)


def email_last_send() -> dict:
    """Cópia do último resultado, para o /health."""
    with _last_send_lock:
        return dict(_last_send)


def _send_brevo(settings, to_email: str, subject: str,
                body: str) -> None:
    import httpx

    payload = {
        "sender": {"name": settings.email_from_name,
                   "email": settings.email_from},
        "to": [{"email": to_email}],
        "subject": subject,
        "textContent": body,
    }
    try:
        with httpx.Client(timeout=15, trust_env=False) as client:
            response = client.post(
                f"{settings.brevo_api_base_url}/v3/smtp/email",
                headers={"api-key": settings.brevo_api_key,
                         "accept": "application/json",
                         "content-type": "application/json"},
                json=payload)
    except httpx.HTTPError:
        raise EmailSendFailed(REASON_CONNECTION) from None
    if response.status_code in (200, 201):
        return
    if response.status_code in (401, 403):
        raise EmailSendFailed(REASON_AUTH)
    raise EmailSendFailed(REASON_PROVIDER)


def _send_smtp(settings, to_email: str, subject: str,
               body: str) -> None:
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = formataddr(
        (settings.email_from_name or "Cartão Fidelidade",
         settings.email_from))
    message["To"] = to_email
    message.set_content(body)
    try:
        if settings.smtp_port == 465:
            server = smtplib.SMTP_SSL(
                settings.smtp_host, settings.smtp_port, timeout=15,
                context=ssl.create_default_context())
        else:
            server = smtplib.SMTP(
                settings.smtp_host, settings.smtp_port, timeout=15)
        with server:
            if settings.smtp_port != 465 and settings.smtp_use_tls:
                server.starttls(context=ssl.create_default_context())
            if settings.smtp_username:
                server.login(settings.smtp_username,
                             settings.smtp_password)
            server.send_message(message)
    except smtplib.SMTPAuthenticationError:
        raise EmailSendFailed(REASON_AUTH) from None
    except (TimeoutError, ConnectionError, OSError):
        # Inclui a porta SMTP bloqueada (ex.: Render gratuito
        # nas portas 25/465/587), que costuma dar timeout.
        raise EmailSendFailed(REASON_CONNECTION) from None
    except smtplib.SMTPException:
        raise EmailSendFailed(REASON_PROVIDER) from None


def send_email(settings, to_email: str, subject: str,
               body: str) -> str:
    """Envia pelo canal configurado e devolve o provedor usado.

    Brevo (API HTTPS) tem preferência sobre SMTP quando a chave
    está presente. Registra o resultado para o /health.
    """
    provider = settings.email_provider
    if provider is None:
        _record("nenhum", False, REASON_NOT_CONFIGURED)
        raise EmailNotConfigured("envio de e-mail não configurado")
    try:
        if provider == "brevo":
            _send_brevo(settings, to_email, subject, body)
        else:
            _send_smtp(settings, to_email, subject, body)
    except EmailSendFailed as exc:
        _record(provider, False, exc.reason)
        raise
    _record(provider, True, None)
    return provider


def send_recovery_code_email(settings, to_email: str, code: str,
                             store_name: str | None,
                             purpose: str = "esqueci_senha",
                             valid_minutes: int = 10) -> None:
    """Envia o código de 6 dígitos ao e-mail cadastrado da loja.

    Nunca envia a senha atual nem link com segredo reutilizável:
    só o código curto, com validade e o aviso para ignorar se
    não foi a pessoa quem pediu.
    """
    loja = f" da loja {store_name}" if store_name else ""
    if purpose == "adm_geral":
        abertura = (
            f"O administrador do sistema iniciou a redefinição da "
            f"senha do painel{loja} a seu pedido.")
        instrucao = (
            "Passe este código para o administrador do sistema "
            "(por exemplo, pelo WhatsApp) para ele gerar a sua "
            "senha temporária. Sem o código, nada muda: a senha "
            "atual continua valendo.")
    else:
        abertura = (
            f"Recebemos um pedido para redefinir a senha do "
            f"painel{loja}.")
        instrucao = (
            "Digite o código na tela \"Esqueci minha senha\" para "
            "criar uma senha nova.")
    body = (
        f"Olá!\n\n{abertura}\n\n"
        f"Seu código de recuperação é: {code}\n\n"
        f"Ele vale por {valid_minutes} minutos e só pode ser "
        f"usado uma vez. {instrucao}\n\n"
        "Se não foi você quem pediu, ignore este e-mail: sua "
        "senha continua a mesma e ninguém consegue trocar sem "
        "este código.\n\n"
        "Cartão Fidelidade — o cartão de pontos na Carteira do "
        "celular do cliente.\n")
    send_email(settings, to_email,
               f"{code} é o seu código de recuperação de senha",
               body)


def send_test_email(settings, to_email: str) -> str:
    """E-mail de teste do ADM geral: prova o canal sem loja."""
    body = (
        "Olá!\n\n"
        "Este é um e-mail de teste do Cartão Fidelidade. Se ele "
        "chegou, o envio de e-mail do sistema está funcionando "
        "e os códigos de recuperação de senha vão sair por "
        "este mesmo canal.\n\n"
        "Cartão Fidelidade — o cartão de pontos na Carteira do "
        "celular do cliente.\n")
    return send_email(
        settings, to_email,
        "Teste de envio de e-mail — Cartão Fidelidade", body)
