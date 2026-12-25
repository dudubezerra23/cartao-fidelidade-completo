# Guia: ativar Apple Wallet e Google Wallet

O sistema já gera os cartões, assina os passes e atualiza os pontos.
Faltam só as **credenciais das plataformas**, que só o dono do negócio
pode criar nas contas dele. Sem elas, os botões aparecem na tela do
cliente, mas avisam que a loja ainda está ativando a carteira — o
cadastro e os pontos funcionam normalmente.

## Apple Wallet (iPhone)

Pré-requisito: conta **Apple Developer Program** ativa (US$ 99/ano),
em nome da pessoa/empresa dona do negócio.

1. Gere a chave e o CSR neste projeto:
   ```bash
   python -m scripts.gerar_csr_apple "Nome da Sua Empresa"
   ```
   Isso cria `certs/pass-key.pem` (secreta, nunca compartilhe) e
   `certs/pass.csr`.
2. Em [developer.apple.com](https://developer.apple.com) →
   **Certificates, Identifiers & Profiles** → **Identifiers** →
   **+** → **Pass Type IDs** → crie um identificador, ex.:
   `pass.com.sualoja.fidelidade`. Anote também seu **Team ID**
   (fica no topo da conta).
3. Ainda no portal → **Certificates** → **+** → **Pass Type ID
   Certificate** → escolha o identificador criado → envie o
   `certs/pass.csr` → baixe o certificado e salve como
   `certs/pass-cert.pem` (se baixar `.cer`, converta:
   `openssl x509 -inform DER -in pass.cer -out certs/pass-cert.pem`).
4. Baixe o certificado intermediário **Apple WWDR** (Worldwide
   Developer Relations) no portal da Apple e salve como
   `certs/wwdr.pem` (converta de `.cer` do mesmo jeito, se preciso).
5. Preencha no `.env`:
   ```ini
   APPLE_PASS_TYPE_ID=pass.com.sualoja.fidelidade
   APPLE_TEAM_ID=SEU_TEAM_ID
   APPLE_CERT_PATH=certs/pass-cert.pem
   APPLE_KEY_PATH=certs/pass-key.pem
   APPLE_WWDR_PATH=certs/wwdr.pem
   PUBLIC_BASE_URL=https://fidelidade.sualoja.com
   ```
6. Publique o sistema num endereço **HTTPS público** (o iPhone precisa
   alcançar o servidor para registrar o aparelho e buscar o cartão
   atualizado quando os pontos mudam) e reinicie. Confira em
   `/health`: `"apple_wallet_ready": true`.
7. Teste com um iPhone real: cadastre-se pelo QR, toque em
   **Adicionar à Carteira da Apple**, lance um ponto no painel e veja
   o cartão atualizar sozinho. Passe perto da localização cadastrada
   e confira o cartão aparecendo na tela de bloqueio.

> A localização e o texto que aparece perto da loja são editáveis
> **somente pelo ADM** no painel (seção 📍 Localização da loja),
> assim como o design do cartão (seção 🎨).

## Google Wallet (Android)

Pré-requisito: conta de emissor no
[Google Pay & Wallet Console](https://pay.google.com/business/console).

1. No console, crie a conta de emissor e anote o **Issuer ID**.
2. Em **Google Cloud Console**, crie uma conta de serviço, gere a
   chave JSON e salve como `certs/google-service-account.json`.
3. No Wallet Console, autorize o e-mail da conta de serviço a criar
   passes do seu emissor.
4. Preencha no `.env`:
   ```ini
   GOOGLE_ISSUER_ID=3388000000000000000
   GOOGLE_SERVICE_ACCOUNT_PATH=certs/google-service-account.json
   PUBLIC_BASE_URL=https://fidelidade.sualoja.com
   ```
5. Reinicie e confira em `/health`: `"google_wallet_ready": true`.
   O sistema valida o arquivo de verdade (JSON, `client_email`,
   `private_key` carregável); se algo estiver errado,
   `google_wallet_ready` vem `false` e `google_wallet_reason` diz o
   motivo seguro (ex.: `arquivo_invalido`, `sem_private_key`,
   `chave_invalida`) sem expor a chave. Nesse caso, reenvie o arquivo
   JSON original baixado do Google Cloud, sem editar o conteúdo.
   Teste com um Android real pelo botão **Salvar no Google Wallet**.

6. **Atualização dos pontos:** depois de salvo, o cartão não se
   atualiza sozinho; o sistema avisa o Google a cada lançamento,
   resgate ou mudança de meta/prêmio da loja (PATCH no
   LoyaltyObject via API REST, OAuth2 com a mesma conta de serviço
   e a mesma Google Wallet API já ativada — nada novo para ligar).
   Se o Google estiver fora do ar ou o cliente nunca tiver salvo o
   cartão, a venda conclui normalmente e a falha fica só no log.
   No aparelho, a mudança pode levar alguns instantes para
   aparecer depois de lançar o ponto no painel.

## Segurança das credenciais

- `certs/` e `.env` **nunca** vão para o Git nem para o cliente final.
- Backup = banco (`data/fidelidade.db`) + `.env` + `certs/` juntos,
  guardados em local seguro e separado.
- Se a chave do passe vazar, revogue o certificado no portal Apple e
  gere outro; os cartões antigos param de atualizar até serem
  readicionados.
