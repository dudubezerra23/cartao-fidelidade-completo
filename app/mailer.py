"""Envio do código de recuperação de senha por e-mail (SMTP).

O servidor de e-mail é configurado só por variáveis de ambiente
(ver Settings em app/config.py): nenhuma senha de e-mail mora no
código, no zip ou no GitHub. Sem SMTP configurado, quem chama
recebe EmailNotConfigured e a tela explica que a recuperação por
e-mail está em ativação, orientando falar com o suporte.
"""
from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr


class EmailNotConfigured(Exception):
    """SMTP ainda não configurado nas variáveis de ambiente."""


class EmailSendFailed(Exception):
    """O servidor SMTP recusou ou não respondeu."""


def send_recovery_code_email(settings, to_email: str, code: str,
                             store_name: str | None,
                             purpose: str = "esqueci_senha",
                             valid_minutes: int = 10) -> None:
    """Envia o código de 6 dígitos ao e-mail cadastrado da loja.

    Nunca envia a senha atual nem link com segredo reutilizável:
    só o código curto, com validade e o aviso para ignorar se
    não foi a pessoa quem pediu.
    """
    if not settings.smtp_ready:
        raise EmailNotConfigured("SMTP não configurado")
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
    message = EmailMessage()
    message["Subject"] = f"{code} é o seu código de recuperação de senha"
    message["From"] = formataddr(
        (settings.smtp_from_name or "Cartão Fidelidade",
         settings.smtp_from))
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
    except (OSError, smtplib.SMTPException) as exc:
        raise EmailSendFailed(str(exc)) from None
