# Fideliza — cartão fidelidade na carteira do celular

Cartão fidelidade digital que mora na **Carteira do iPhone (Apple
Wallet)** e no **Google Wallet (Android)** — sem baixar app e sem
cartão de papel. O cliente lê o QR Code no caixa, se cadastra em
segundos e salva o cartão; a cada compra os pontos atualizam
sozinhos; e quando ele passa perto da loja, o cartão aparece na tela
mostrando quantos pontos faltam para o prêmio.

## Como funciona

1. **QR no caixa** — a loja imprime o QR (painel → QR Code do caixa).
   O cliente lê, informa nome e WhatsApp e já ganha o ponto de
   boas-vindas.
2. **Botão "Adicionar à Carteira da Apple"** (e "Salvar no Google
   Wallet") — o passe é gerado e assinado pelo servidor, com pontos,
   progresso, código do cliente e a **localização da loja**.
3. **Pontos automáticos** — o caixa lê o QR do cartão do cliente (ou
   digita o código) no painel; o servidor avisa o iPhone via APNs e o
   cartão na Carteira atualiza sozinho.
4. **Perto da loja, o cartão acende** — a localização cadastrada faz o
   passe aparecer na tela de bloqueio com o texto que você definir.
5. **Resgate** — ao completar a meta, o caixa resgata o prêmio no
   painel e o saldo volta a acumular.
6. **QR Code do cliente** — na página do cartão, o cliente tem o QR
   próprio para mostrar no caixa; a loja lê (câmera do painel ou
   câmera do celular) e o cliente já vem selecionado para lançar os
   pontos, sem digitar código.
7. **Editar dados com autorização** — o ADM propõe a alteração de
   nome/telefone no painel; o cliente vê o antes → depois na página
   do cartão dele e aprova ou recusa. Sem aprovação, nada muda.
8. **Alerta de quase-prêmio** — quando um cliente fica a exatamente
   2 pontos do prêmio, aparece um alerta no painel do ADM **daquela
   loja** com nome e telefone dele (dá para marcar como visto). O
   alerta não aparece no login de outra loja nem no do ADM geral.
9. **LGPD no cadastro** — o cliente lê o aviso de privacidade e os
   termos de responsabilidade e precisa aceitar para criar o cartão;
   o aceite fica registrado com data/hora e versão do texto.
10. **ADM geral (dono do sistema)** — cadastra lojas novas pelo
    painel, cada uma separada (nome, prêmio, regras, design,
    localização, clientes e pontos próprios, endereço
    `/loja/<slug>` próprio), já criando o usuário ADM daquela loja.
    Também pode desativar/reativar uma loja sem apagar nada e
    **excluir** uma loja para sempre (clientes, pontos, usuários e
    histórico dela), só digitando o nome ou o endereço da loja
    como confirmação. Se excluir a própria loja, continua logando
    como ADM geral e pode cadastrar outra.
11. **Trocar minha senha** — qualquer usuário logado no painel
    (ADM geral, ADM da loja ou caixa) troca a própria senha
    informando a atual; é assim que o dono da loja troca a senha
    inicial entregue pelo ADM geral. Ao trocar, as outras sessões
    abertas com a senha antiga param de valer.
12. **Validade sem comprar, definida por cada loja** — em
    ⚙️ Regras da fidelidade o ADM escolhe o prazo (1 a 24 meses;
    padrão 3). Cliente que ficar esse tempo sem pontuar (contado do
    cadastro ou da última compra/resgate, o que for mais recente)
    tem cadastro e pontos excluídos automaticamente e precisa se
    cadastrar de novo, do zero. A regra é avisada em faixa visível
    na página de cadastro, está nos termos (versão `2026-12-26-v6`,
    com o prazo da loja) e a data limite aparece no cartão do
    cliente e na lista de clientes do painel; cada compra renova o
    prazo. Se a loja encurtar o prazo, ninguém é apagado de
    surpresa: o prazo novo só conta da próxima compra de cada
    cliente; se alongar, o prazo maior já vale na hora. A limpeza
    roda na subida do servidor e
    depois no máximo a cada 6 horas, aproveitando as visitas — no
    Render gratuito, ao acordar ele limpa quem venceu.
13. **Leitor de QR do cliente pela câmera** — no painel, **📷 Ler QR
    do cliente** pede permissão de câmera (traseira de preferência)
    e lê o QR Code do cartão em qualquer aparelho logado: usa o
    `BarcodeDetector` onde ele existe (Chrome/Edge/Android) e, onde
    não existe (Safari/iPhone, Firefox), decodifica no próprio
    navegador com a biblioteca jsQR embutida no projeto
    (`app/static/jsQR.js`, Apache-2.0, sem CDN). A imagem da câmera
    é processada só no aparelho — não é gravada nem enviada ao
    servidor — e a câmera desliga ao ler, ao fechar ou ao sair da
    tela. Sem permissão ou sem câmera, o painel explica e o código
    pode ser digitado. A cláusula da câmera está no aviso de
    LGPD/termos (versão `2026-12-26-v6`).
14. **Baixar lista de clientes** — no menu ☰ do topo do painel, o
    item **⬇ Baixar lista de clientes** gera na hora uma planilha
    (CSV que abre no Excel e no Google Planilhas, com acentos
    certos) com todos os clientes da loja: nome, telefone, pontos
    atuais, meta, prêmio, quanto falta, situação (ativo, prêmio
    liberado ou cartão desativado), data de cadastro, última
    compra/pontuação e data limite de validade — ordenada por mais
    pontos primeiro, depois nome. Sem código do cartão nem token.
    **Só o ADM da própria loja baixa**: o caixa não vê o item e o
    servidor recusa (403); o **ADM geral não baixa nem vê a lista
    das lojas que gerencia** — só a da loja vinculada ao login
    dele, como ADM daquela loja. O arquivo não fica salvo em
    endereço nenhum e a exportação fica registrada em auditoria
    (quem baixou e quantos clientes, sem os dados no log). A
    cláusula está no aviso de LGPD/termos (versão `2026-12-26-v6`).

## Papéis: ADM geral, ADM da loja e caixa

- **ADM geral** (dono do sistema): vê a seção **🏪 ADM geral — suas
  lojas** no painel, cadastra lojas novas com o ADM de cada uma e
  ativa/desativa/exclui lojas. No painel operacional (clientes,
  alertas, resumo, pontos, regras/design/localização, QR do caixa)
  ele só enxerga a loja vinculada ao próprio login, igual a
  qualquer ADM de loja — dados das lojas dos outros não aparecem
  para ele. Se ele não tiver loja vinculada, o operacional fica
  oculto com um aviso, restando só a seção ADM geral. É o usuário
  de `ADMIN_USERNAME` (ou de `SUPER_ADMIN_USERNAME`, se você definir):
  na subida do sistema ele é promovido automaticamente, **sem trocar
  a senha e sem passo manual** — o login continua o mesmo. A
  promoção não diferencia maiúsculas/minúsculas (usuário `ADMIN`
  com `ADMIN_USERNAME=admin` funciona, mesmo com papel antigo de
  caixa) e, se ainda não houver ADM geral e nenhum nome casar,
  promove o usuário mais antigo do sistema. Depois que existe um
  ADM geral, nenhum ADM de loja é promovido.
- **ADM da loja** (dono da loja cliente): regras, design, localização,
  alertas, edição de dados com autorização, criação de caixas e
  baixar a lista de clientes da própria loja (o ADM geral não tem
  acesso a essa lista nas lojas gerenciadas; o caixa também não) —
  **somente da própria loja**. Não vê nem altera clientes, pontos,
  design, localização ou alertas de outra loja.
- **Caixa**: só lança pontos e resgata prêmio na própria loja.

Loja **desativada** pelo ADM geral não aceita cadastro novo e a
equipe dela perde o login até ser reativada; clientes e pontos ficam
guardados. Loja **excluída** pelo ADM geral some de vez, com clientes,
pontos, usuários e histórico dela — as outras lojas não são tocadas,
e a loja de demonstração excluída não volta ao reiniciar o servidor.
Para pausa (ex.: mensalidade atrasada), prefira **Desativar**.

## Esqueceu a senha? Recuperação pelo e-mail da loja

Ao cadastrar uma loja nova, o ADM geral informa o **e-mail do
dono/ADM da loja**. É para esse e-mail que vai o código de
recuperação. Lojas antigas sem e-mail cadastrado veem um aviso no
painel (seção **📧 E-mail de recuperação de senha**) para cadastrar
— sem travar o uso. O ADM da loja pode ver/alterar o próprio
e-mail no painel, confirmando a senha atual.

Dois caminhos, sempre com **código de 6 dígitos** enviado ao
e-mail cadastrado da loja (vale 10 minutos, uso único, poucas
tentativas erradas, guardado só como hash):

1. **Esqueci minha senha** (tela de login): a loja informa o
   usuário ou o e-mail, recebe o código e cria uma senha nova.
   A resposta é sempre genérica, sem revelar se a conta existe.
   Ao trocar, as sessões antigas param de valer.
2. **Redefinição pelo ADM geral**: na lista de lojas, botão
   **🔑 Redefinir senha**. O código vai para o e-mail da loja e a
   senha temporária **só é gerada depois que a loja informa o
   código** (ex.: pelo WhatsApp, provando que é ela). Sem o código
   certo, nada muda. A temporária aparece uma única vez, e no
   primeiro login o ADM da loja é obrigado a trocar por uma senha
   só dele.

### Ativar o envio de e-mail (uma vez, pelo dono do sistema)

Sem o envio configurado, as telas avisam que a recuperação por
e-mail está em ativação. Há dois canais; o sistema usa o
**Brevo por API HTTPS** se a chave estiver presente, senão o
**SMTP**. Chave/senha vão **só** nas variáveis de ambiente do
servidor (no Render: serviço → **Environment**) — nunca no
GitHub nem em chat.

> **Render gratuito:** serviços web gratuitos do Render
> bloqueiam a saída SMTP nas portas 25/465/587, então Gmail
> por SMTP **não envia** no plano gratuito (a conexão fica
> pendurada e nenhum e-mail sai). Use o Brevo por API HTTPS
> (porta 443, liberada) ou faça upgrade para um plano pago
> para usar SMTP nas portas 465/587.

#### Opção recomendada: Brevo (gratuito, sem domínio próprio)

Plano gratuito do Brevo: **300 e-mails/dia**, sem cartão e sem
precisar de domínio próprio — basta validar o e-mail
remetente. Limites honestos: remetente de e-mail gratuito
(ex.: Gmail) pode ser trocado pelo Brevo por um endereço
`@brevosend.com` ao enviar, e e-mail pode cair no spam nas
primeiras vezes; com domínio próprio autenticado depois, a
entrega melhora.

1. Crie a conta gratuita em brevo.com (pode ser com o seu
   Gmail) e confirme o e-mail da conta.
2. Valide o remetente: **Settings → Senders, Domains, IPs →
   Senders → Add a sender**, informe o e-mail que vai enviar
   (o seu Gmail serve) e clique no link de validação que o
   Brevo mandar para ele.
3. Gere a chave de API: **Settings → SMTP & API → API Keys →
   Generate a new API key**, nomeie `cartao-fidelidade` e
   copie a chave (ela aparece uma vez).
4. No Render (serviço → **Environment**), crie as variáveis:

| Variável | Valor |
| --- | --- |
| `BREVO_API_KEY` | a chave de API gerada no Brevo |
| `EMAIL_FROM` | o e-mail remetente validado no Brevo |
| `EMAIL_FROM_NAME` | nome do remetente (padrão: Cartão Fidelidade) |

5. Salve (**Save, rebuild, and deploy**) e confira em
   `/health`: `email_recovery_ready: true` e
   `email_provider: "brevo"`.
6. No painel, como ADM geral, toque em **📧 Enviar e-mail de
   teste para mim** (seção ADM geral) e confira a caixa de
   entrada e o spam. Se falhar, a tela e o `/health` mostram
   o motivo seguro (`email_last_error`:
   `autenticacao_recusada`, `provedor_recusou` ou
   `conexao_bloqueada`), sem expor a chave.

#### Alternativa: SMTP (plano pago ou outro servidor)

| Variável | Valor |
| --- | --- |
| `SMTP_HOST` | servidor de envio (ex.: `smtp.gmail.com`) |
| `SMTP_PORT` | `587` (padrão) ou `465` |
| `SMTP_USERNAME` | usuário/conta de envio |
| `SMTP_PASSWORD` | senha de app ou chave do provedor |
| `SMTP_FROM` | e-mail remetente que a loja vai ver |
| `SMTP_FROM_NAME` | nome do remetente (padrão: Cartão Fidelidade) |

Gmail com senha de app: ative a verificação em duas etapas e
crie uma *senha de app* (Conta Google → Segurança → Senhas de
app); use `SMTP_HOST=smtp.gmail.com`, `SMTP_PORT=587`,
`SMTP_USERNAME`/`SMTP_FROM` = o Gmail e `SMTP_PASSWORD` = a
senha de app (não é a senha normal). Lembre: no Render
gratuito isso não envia (portas bloqueadas, ver acima).

Depois de configurar, o `/health` mostra o canal
(`email_provider`) e o resultado do último envio
(`email_last_send_ok`, `email_last_error`,
`email_last_send_at`). A resposta pública do **Esqueci minha
senha** continua genérica, exista a conta ou não.

## Rodar agora (demonstração)

Pré-requisito: Python 3.11+.

- Windows: clique duas vezes em **`iniciar.bat`**
- Linux/macOS: `./iniciar.sh`

Abra **http://localhost:8000**:

- **Loja (ADM):** `admin` / senha do `.env` (`ADMIN_PASSWORD`,
  padrão de demonstração: `troque-esta-senha`) → painel com lançamento
  de pontos, resgate, clientes, QR do caixa e configurações.
- **Cliente:** `http://localhost:8000/loja/acai-do-cais` (loja de
  demonstração) → cadastro → cartão com os botões da carteira.

> Não abra os arquivos `.html` direto do zip: sem o servidor rodando,
> nada é salvo no banco.

## Testar no iPhone (ou qualquer celular)

O servidor roda num **computador**; o celular acessa pela mesma rede
Wi-Fi:

1. No computador, extraia o zip e inicie (`iniciar.bat` no Windows ou
   `./iniciar.sh` no Linux/macOS).
2. O terminal mostra o endereço do celular, ex.:
   `📱 No celular (mesmo Wi-Fi): http://192.168.0.10:8000`
3. No iPhone, conectado no **mesmo Wi-Fi**, abra no Safari:
   `http://192.168.0.10:8000/loja/acai-do-cais` para testar como
   cliente, e `/admin` para o painel da loja.
4. Se não abrir, libere o Python no firewall do Windows quando ele
   perguntar (rede privada) e confira se o IP é o que o terminal
   mostrou.

> Nesse teste local você vê cadastro, cartão, pontos e painel no
> iPhone. Para o botão **Adicionar à Carteira da Apple** concluir de
> verdade, o sistema precisa estar publicado em **HTTPS público** e
> com o certificado Apple Developer configurado (guia em `docs/`).

## Publicar online (testar no iPhone sem computador)

O pacote já vai pronto para publicar: `Dockerfile` + `render.yaml`
(serviço + banco Postgres, plano gratuito para teste). Passo a
passo em [docs/PUBLICAR_ONLINE.md](docs/PUBLICAR_ONLINE.md).
Publicar resolve o endereço HTTPS público; o botão da Carteira da
Apple continua precisando do certificado Apple Developer.

## Design e localização — editáveis somente pelo ADM

No painel, **somente a conta ADM (dono)** vê e altera:

- **🖼 Logomarca da loja** — cartão próprio no começo do painel e
  opção "🖼 Logomarca" no **☰ Menu** único do topo do painel (a
  estrela também é clicável). O menu reúne **↻ Atualizar**,
  **🖼 Logomarca**, **🎨 Design e cores**, **⬇ Baixar lista de
  clientes** e **Sair** (por último) no mesmo lugar; o caixa vê
  só Atualizar e Sair. A seção da logomarca tem
  botão **Minimizar/Expandir** para recolher a seção (o estado fica
  lembrado no navegador do aparelho). Só o ADM da própria loja
  troca a marca dela: o ADM geral não altera a logomarca das lojas
  que gerencia, apenas a da loja vinculada ao login dele; o caixa
  não altera. Aceita PNG, JPG, WEBP e foto da galeria do
  celular (reduzida no navegador e conferida/redimensionada pelo
  servidor); SVG é recusado por segurança. A logomarca aparece no
  topo do painel da loja, no lugar da estrela, no **ícone da aba do
  navegador** (favicon do painel e das páginas do cliente daquela
  loja — cadastro e cartão, com o nome da loja no título da aba) e
  nas páginas do cliente; remover volta para a estrela padrão, e
  loja sem logomarca usa o ícone padrão do sistema (estrela em
  fundo verde), nunca o globo genérico do navegador. Trocar ou
  remover a logo atualiza o ícone da aba sem limpar cache (a URL da
  imagem muda a cada troca); se a aba antiga insistir no ícone
  velho, fechar e reabrir a aba resolve. Fica guardada no banco de dados, não em arquivo do
  servidor, então sobrevive a deploys e reinícios. As páginas do
  painel são servidas sem cache, para atualização aparecer no celular
  sem precisar limpar o cache do navegador.
- **🎨 Design e cores** — ao salvar a logomarca, o sistema reconhece
  as cores dela e monta a paleta das telas (cor principal dos
  botões/destaques, fundo, superfície e texto sempre legível, com
  contraste garantido mesmo em logo muito clara ou muito escura),
  valendo para o painel da loja e para as páginas do cliente
  (cadastro e cartão), além das cores do cartão de pontos. Logo
  escura gera telas escuras no tom dela; logo clara, fundo clarinho
  no tom da cor principal. O ADM pode ajustar manualmente (cor
  principal e fundo das telas, cores do cartão, texto do logo e
  símbolo dos carimbos, com prévia ao vivo) e voltar às cores da
  logomarca com o botão **🖼 Usar cores da logomarca**; remover a
  logomarca volta ao tema padrão do sistema. A paleta fica guardada
  no banco e sobrevive a deploys/reinícios; cada loja tem a sua. A
  caixa do cartão do cliente (nome da loja, pontos, carimbos e
  "Faltam X para...") usa uma superfície visivelmente mais clara
  que o fundo da página, com borda e sombra, para não se misturar
  com ele — vale também para loja que já tinha paleta salva, sem
  reenviar a logomarca. A seção tem botão **Minimizar/Expandir**
  igual ao da logomarca, com o estado lembrado no aparelho; o item
  **🎨 Design e cores** do menu expande a seção e rola até ela.
- **📍 Localização da loja** — só o **endereço completo** (rua,
  número, bairro, cidade, UF e CEP se tiver), o raio de aviso em
  metros e o texto que aparece quando o cliente está perto. Nada de
  latitude/longitude para digitar: o servidor converte o endereço em
  coordenadas por baixo, com o Nominatim (buscador gratuito do
  OpenStreetMap, sem chave nem cadastro), guarda o resultado em cache
  no banco e mostra o endereço reconhecido para conferir se achou o
  lugar certo. Se não encontrar, avisa em português e mantém a
  localização anterior. Loja antiga que só tinha coordenadas continua
  funcionando e pode trocar pelo endereço quando quiser. A cláusula
  do aviso de proximidade está nos termos (versão `2026-12-26-v6`):
  quem percebe a proximidade é a Carteira do celular do cliente; o
  sistema não coleta a localização dele.
- **⚙️ Regras da fidelidade** — nome, prêmio, meta, pontos por compra
  e de boas-vindas.

A conta **caixa** só lança pontos e resgata prêmio; não vê nem altera
design/localização (o servidor recusa com 403).

## Ativar as carteiras de verdade

O código está pronto e testado; faltam só as credenciais das
plataformas, que só o dono do negócio pode criar:

- **Apple Wallet:** conta Apple Developer (US$ 99/ano) + certificado
  Pass Type ID. Gere a chave/CSR com
  `python -m scripts.gerar_csr_apple "Sua Empresa"`.
- **Google Wallet:** conta de emissor no Google Pay & Wallet Console
  + chave JSON da conta de serviço. O `/health` só diz
  `google_wallet_ready: true` quando o arquivo é JSON válido com
  `client_email` e chave carregável; senão `google_wallet_reason`
  mostra o motivo seguro, sem expor a chave.

Passo a passo completo: [docs/GUIA_APPLE_E_GOOGLE_WALLET.md](docs/GUIA_APPLE_E_GOOGLE_WALLET.md).
Para o iPhone atualizar o cartão, o sistema precisa estar publicado
num endereço HTTPS público (`PUBLIC_BASE_URL` no `.env`).

## Dados e segurança

- Banco SQLite em `data/fidelidade.db` dentro do projeto (PostgreSQL
  trocando `DATABASE_URL`), independente da pasta de onde você inicia.
- Nome e telefone dos clientes **criptografados (AES-256-GCM)**;
  senhas com PBKDF2; token do passe só como hash no banco.
- Backup = `data/` + `.env` + `certs/` juntos, em local seguro.
  Não troque as chaves depois de já ter clientes cadastrados.

## Testes

```bash
pip install pytest httpx
pytest -q
```

Cobrem: cadastro pelo QR, pontos, resgate, persistência após
reiniciar, banco cifrado, `.pkpass` assinado com localização e
pontos, registro/atualização do passe no protocolo da Apple, link do
Google Wallet, botões da carteira, design/localização só do ADM,
QR do cliente, edição com autorização, alerta a 2 pontos, LGPD,
promoção do ADM geral sem trocar a senha, cadastro de loja nova com
ADM próprio, isolamento entre lojas, desativação de loja, expiração
por inatividade no prazo de cada loja, desativar/reativar cartão
com validade pausada, cadastro duplicado bloqueado, logomarca editável por loja e leitura do
QR do cliente pela câmera (decodificação com o jsQR embutido).

## Estrutura

```text
app/            API, telas, geração/assinatura dos passes, push APNs
scripts/        iniciar, gerar chaves, gerar CSR da Apple
docs/           guia Apple/Google Wallet
tests/          testes automatizados
```

Atualização 2026-12-25 (cartão Google): o payload do Google Wallet
passou a incluir o `programLogo` obrigatório da LoyaltyClass (logo
pública da loja ou ícone padrão público do sistema), localização em
`merchantLocations` e demais campos conferidos contra a
documentação oficial. Sem o programLogo o Google recusava o cartão
com erro genérico no Android.

Atualização 2026-12-25 (pontos no Google Wallet): salvar o cartão é
só a foto do momento, então o sistema passou a atualizar o cartão
já salvo a cada mudança de saldo/progresso (lançar ponto, resgatar,
mudar meta/prêmio/nome/logo/cor/localização da loja, edição de dados
aprovada pelo cliente), com PATCH no LoyaltyObject/LoyaltyClass via
API REST do Google Wallet e OAuth2 da mesma conta de serviço já
configurada (escopo wallet_object.issuer; nada novo para ativar além
da Google Wallet API já ligada). A sincronização roda depois do
commit, em thread separada com timeout curto: Google fora do ar, sem
aprovação ou cliente que nunca salvou o cartão (404) viram só log e
nunca travam nem quebram a venda no painel.

Atualização 2026-12-25 (símbolo dos carimbos): o símbolo/emoji dos
pontos configurado no design da loja (ex.: 🍔) agora aparece também
nas páginas do cliente — cadastro e cartão — e no texto de progresso
do cartão salvo na carteira, igual à prévia do painel. Antes a API
pública não expunha o símbolo e o desenho do cliente era estrela
fixa. A fileira de carimbos quebra em linhas (conquistado cheio,
faltando apagado), então metas 5/10/15/20 não estouram a largura do
cartão no celular.

Atualização 2026-12-25 (contagem duplicada): na página do cartão do
cliente, o texto de progresso ficou só "Faltam X para <prêmio>!", sem
a fileira pequena de símbolos que duplicava os carimbos grandes logo
acima. A fileira continua no cartão salvo na carteira (Google/Apple
Wallet), onde não há desenho grande.

Atualização 2026-12-25 (cores da logomarca + menu único): ao salvar
a logomarca, o sistema reconhece as cores dominantes dela e gera a
paleta das telas — painel da loja e páginas do cliente (cadastro e
cartão) com a mesma identidade, texto sempre legível com contraste
garantido. O ADM da loja ajusta manualmente em 🎨 Design e cores e
volta ao automático com 🖼 Usar cores da logomarca; remover a logo
volta ao tema padrão. Loja que já tinha logomarca ganha a paleta na
subida, sem reenviar a imagem. No topo do painel, os botões soltos
viraram um ☰ Menu único com ↻ Atualizar, 🖼 Logomarca, 🎨 Design e
cores e Sair (caixa vê só Atualizar e Sair).

Atualização 2026-12-25 (caixa do cliente + minimizar design): a caixa
do cartão do cliente (nome da loja, pontos, carimbos e "Faltam X
para...") ganhou superfície visivelmente mais clara que o fundo da
página, com borda e sombra, nos temas escuro e claro e também para
loja que já tinha paleta salva, sem reenviar a logomarca. A seção
🎨 Design e cores ganhou botão Minimizar/Expandir igual ao da
logomarca, com estado lembrado no aparelho; o item do ☰ Menu expande
a seção e rola até ela.

Atualização 2026-12-25 (validade por loja, desativar cartão,
duplicados e centralização): cada loja define a validade sem
comprar (1 a 24 meses, padrão 3) nas regras do painel, refletida no
cadastro, nos termos v4 e no cartão; encurtar não apaga ninguém de
surpresa (o prazo novo conta da próxima compra) e alongar já vale.
O ADM da loja desativa/reativa o cartão de um cliente na lista de
clientes: desativado não pontua, não resgata, a página avisa para
falar com o proprietário e o relógio de validade DELE pausa (os
outros seguem contando), retomando de onde parou ao reativar;
caixa não desativa. Cadastro com nome ou telefone já existente
NAQUELA loja (comparados normalizados, sem acento/caixa/+55) é
bloqueado com aviso para falar com o proprietário, sem revelar o
cadastro existente; em outra loja cadastra normal. Loja nova (e
loja antiga sem tema) nasce com o design atual completo do painel
e das páginas do cliente, não com o visual primário. Na tela do
cliente, os pontos/carimbos ficam centralizados e justificados e o
QR Code fica centralizado.

Atualização 2026-12-25 (login do cliente + duplicado só pelo
telefone): a tela da loja virou login E cadastro. O cliente
informa nome e WhatsApp e aceita os termos: se o telefone já
existe NAQUELA loja e o nome confere com o cadastro (sem
acento/caixa/espaço extra), ele entra no cartão existente, com
os pontos que já tem, sem cadastro novo e sem ponto de
boas-vindas de novo. Se o telefone existe mas o nome não
confere, não entra e não cria: a tela pede para conferir os
dados ou falar com o proprietário, sem revelar nome cadastrado,
código nem pontos. Telefone novo cria o cadastro normalmente,
mesmo que o nome já exista com outro telefone — nome repetido
nunca bloqueia, pode haver vários clientes com o mesmo nome;
o identificador é o telefone. Cartão desativado entra vendo o
aviso de desativado (não pontua/resgata/salva na carteira) e
cartão vencido continua sendo excluído, recadastrando do zero.
Para dificultar chute de nome, no máximo 10 nomes errados para
o mesmo telefone na mesma loja em 15 minutos; depois a tela
pede para aguardar ou falar com a loja (limite na memória do
servidor, zera ao reiniciar). Edição de dados segue a mesma
regra: nome repetido permitido, telefone duplicado bloqueado.

Atualização 2026-12-26 (logo Fideliza em texto): a logomarca
aprovada do produto é a marca padrão — página inicial/login com a
logo completa, loja recém-criada nasce exibindo Fideliza no
painel, nas páginas do cliente e no ícone da aba, e o ADM da loja
troca pela própria logomarca quando quiser (remover volta à
Fideliza; ADM geral não troca logo de loja gerenciada). A logo
completa (680 px) e o símbolo (192 px) ficam embutidos como texto
base64 em `app/brand.py` e são servidos como PNG nas URLs
`/static/fideliza-logo.png`, `/static/favicon.png` e
`/favicon.ico`, sem arquivo binário no repositório. Os PNGs têm
fundo transparente (canal alfa), para a logo não mostrar o
quadrado da foto sobre o fundo da tela de login; como as letras
são brancas, a logo completa deve ficar sobre fundo escuro.

Atualização 2026-12-26 (design da tela de login): a página
inicial/login da loja ganhou o visual verde escuro e dourado da
Fideliza aprovado por Eduardo — logo completa grande, frase do
produto, cartão central "👋 Área da loja", campos Usuário/Senha
com ícones, olho para mostrar/ocultar a senha, botão dourado
"Entrar →", "Esqueci minha senha" e rodapé para o cliente. O
design vale só para a tela de login: painel, páginas do cliente,
temas e lojas novas não mudam (loja nova continua nascendo com a
logo Fideliza como logomarca inicial, trocável pelo ADM da loja).

Atualização 2026-12-27 (design do painel): o painel da loja
(`/admin` logado) ganhou o mesmo design da tela de login
Fideliza — fundo verde escuro com brilhos suaves, cartões
arredondados com borda luminosa, botões de destaque dourados e
campos grandes tocáveis no celular. Loja sem logomarca própria
(nascendo Fideliza), loja que removeu a logomarca e ADM geral
sem loja vinculada usam o tema Fideliza verde/dourado no
painel. Ao salvar a logomarca, o painel inteiro passa às cores
predominantes dela pelo tema automático que já existia, no
mesmo layout; ajuste manual de cores continua prevalecendo e
salvar o design sem tocar nas cores não vira ajuste manual.
Menu, pontos, QR pela câmera, clientes, alertas, regras,
localização por endereço, exportação, ADM geral, permissões e
isolamento entre lojas não mudam. Cadastro e cartão do cliente
seguem como estavam.
