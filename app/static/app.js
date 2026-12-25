const $=(s)=>document.querySelector(s),$$=(s)=>[...document.querySelectorAll(s)];
function getToken(){return localStorage.getItem("fidelidade_token")||""}
function setToken(t){t?localStorage.setItem("fidelidade_token",t):localStorage.removeItem("fidelidade_token")}
async function api(path,options={}){const res=await fetch(path,{...options,headers:{"Content-Type":"application/json",...(getToken()?{Authorization:"Bearer "+getToken()}:{}),...(options.headers||{})}});const data=await res.json().catch(()=>({}));if(!res.ok)throw new Error(data.detail||("Erro "+res.status));return data}
function esc(v){return String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
function toast(text){let el=$("#toast");if(!el){el=document.createElement("div");el.id="toast";document.body.appendChild(el)}el.textContent=text;el.classList.add("show");clearTimeout(el._t);el._t=setTimeout(()=>el.classList.remove("show"),3400)}
function logout(){setToken("");location.href="/"}
// Carimbos com o símbolo configurado pela loja (ex.: 🍔): conquistado
// cheio, faltando apagado. Cada carimbo é um elemento próprio e a
// fileira quebra em linhas (flex-wrap no CSS), então meta 5/10/15/20
// nunca estoura a largura do cartão no celular.
function renderStamps(el,points,goal,symbol){
  if(!el)return;
  const sym=(symbol||"★").trim()||"★";
  el.textContent="";
  el.setAttribute("aria-label",points+" de "+goal+" pontos");
  for(let i=0;i<goal;i++){
    const span=document.createElement("span");
    span.className="stamp"+(i<points?"":" empty");
    span.textContent=sym;
    span.setAttribute("aria-hidden","true");
    el.appendChild(span);
  }
}
// Ícone da aba do navegador (favicon): logomarca da loja quando ela
// tem uma; sem logo, o ícone padrão do sistema (estrela em fundo
// verde). A URL da logo já vem com ?v= que muda a cada troca, então
// o navegador busca o ícone novo sem limpar cache.
// Tema de cores da loja: paleta reconhecida da logomarca (ou
// ajustada manualmente pelo ADM) aplicada às telas — painel,
// cadastro e cartão do cliente com a mesma identidade. Sem tema
// (loja sem logomarca), volta às cores padrão do sistema.
const THEME_VARS={background:"--bg",surface:"--surface",text:"--ink",
  muted:"--muted",line:"--line",primary:"--green",
  primary_dark:"--green-dark",on_primary:"--on-primary"};
function applyTheme(theme){
  const root=document.documentElement;
  for(const key in THEME_VARS){
    if(theme&&theme[key])root.style.setProperty(THEME_VARS[key],theme[key]);
    else root.style.removeProperty(THEME_VARS[key]);
  }
  root.style.colorScheme=theme?(theme.dark?"dark":"light"):"";
}
// Caixa do cartão do cliente (nome da loja, pontos, carimbos e
// "Faltam X para..."): com tema da loja, usa a superfície clara da
// paleta, visivelmente mais clara que o fundo da página para não
// se misturar com ele, com texto legível. Sem tema, vale a cor do
// cartão configurada no design (a mesma da Carteira do celular).
function paintLoyaltyCard(el,business){
  if(!el||!business)return;
  const theme=business.theme;
  if(theme&&theme.card_surface){
    el.style.background=
      `linear-gradient(150deg, ${theme.card_surface}, ${theme.card_surface}dd)`;
    el.style.color=theme.card_surface_text||theme.text||"";
  }else if(business.background_color){
    el.style.background=
      `linear-gradient(150deg, ${business.background_color}, ${business.background_color}dd)`;
    if(business.foreground_color)el.style.color=business.foreground_color;
  }
}
const DEFAULT_FAVICON="/static/favicon.svg?v=2026-12-25-icone-aba";
const DEFAULT_TOUCH_ICON="/static/favicon.png?v=2026-12-25-icone-aba";
function setFavicon(url){
  let link=document.querySelector('link[rel~="icon"]');
  if(!link){link=document.createElement("link");link.rel="icon";
    document.head.appendChild(link)}
  if(url){link.removeAttribute("type");link.href=url}
  else{link.type="image/svg+xml";link.href=DEFAULT_FAVICON}
  let touch=document.querySelector('link[rel="apple-touch-icon"]');
  if(!touch){touch=document.createElement("link");
    touch.rel="apple-touch-icon";document.head.appendChild(touch)}
  touch.href=url||DEFAULT_TOUCH_ICON;
}
