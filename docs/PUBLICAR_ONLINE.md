# Publicar online para testar no iPhone (sem computador)

Com isso o sistema ganha um endereço **HTTPS público**
(ex.: `https://cartao-fidelidade.onrender.com`) e você abre direto
no Safari do iPhone, de qualquer lugar — sem computador ligado e
sem depender do mesmo Wi-Fi.

> **Plano gratuito = teste.** No Render gratuito o serviço dorme
> após ~15 minutos sem uso (a primeira abertura demora cerca de
> 1 minuto) e o banco Postgres gratuito expira em 30 dias. Serve
> para você testar tudo no celular; para uma loja de verdade,
> depois é só trocar para um plano pago no mesmo lugar.
>
> O botão **Adicionar à Carteira da Apple** continua precisando do
> certificado Apple Developer (US$ 99/ano) — publicar online resolve
> o HTTPS, não o certificado. Guia: `GUIA_APPLE_E_GOOGLE_WALLET.md`.

## Passo a passo (Render, gratuito)

1. Crie uma conta gratuita no **GitHub** e um repositório
   **privado** novo (ex.: `cartao-fidelidade`).
2. Envie **o conteúdo desta pasta** para o repositório — o arquivo
   `render.yaml` precisa ficar na raiz dele. Não envie `.env`,
   `data/` nem `certs/` (o `.gitignore` já bloqueia).
3. Crie uma conta gratuita no **Render** entrando com o GitHub.
4. No Render: **New → Blueprint**, escolha o repositório.
   Ele lê o `render.yaml` e já monta o serviço + o banco.
5. Quando pedir **`ADMIN_PASSWORD`**, invente uma senha forte, só
   sua — é a senha do painel. `PUBLIC_BASE_URL` pode deixar vazio
   nessa primeira vez.
6. Clique em **Apply / Deploy** e espere ficar verde (“Live”).
   O Render mostra o endereço, ex.:
   `https://cartao-fidelidade.onrender.com`
7. No iPhone, abra no Safari:
   - Cliente: `https://SEU-ENDERECO/loja/acai-do-cais`
   - Painel da loja: `https://SEU-ENDERECO/admin`
     (usuário `admin` + a senha que você criou no passo 5)
8. (Opcional, recomendado) Volte no Render → serviço →
   **Environment** → `PUBLIC_BASE_URL` = o endereço do passo 6,
   sem barra no final, e salve. Isso deixa os links do cartão e o
   QR apontando para o endereço certo.

## Conferir se subiu

Abra `https://SEU-ENDERECO/health` — tem que responder com
`"status": "ok"` e a contagem de lojas/clientes. Se demorar na
primeira vez, é o serviço acordando do plano gratuito; recarregue.

## Cuidados

- **Não troque** `SECRET_KEY` nem `DATA_ENCRYPTION_KEY` depois de
  ter clientes cadastrados: os dados pessoais são criptografados
  com elas e não abrem com outra chave.
- A senha do painel é só sua; a conta **caixa** continua sem ver
  nem alterar design e localização da loja (só você, ADM).
- Antes de vender para uma loja, saia do plano gratuito (banco que
  expira em 30 dias não serve para cliente de verdade) e ative o
  certificado da Apple Wallet.
