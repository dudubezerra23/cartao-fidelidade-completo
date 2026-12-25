const $=(s)=>document.querySelector(s),$$=(s)=>[...document.querySelectorAll(s)];
function getToken(){return localStorage.getItem("fidelidade_token")||""}
function setToken(t){t?localStorage.setItem("fidelidade_token",t):localStorage.removeItem("fidelidade_token")}
async function api(path,options={}){const res=await fetch(path,{...options,headers:{"Content-Type":"application/json",...(getToken()?{Authorization:"Bearer "+getToken()}:{}),...(options.headers||{})}});const data=await res.json().catch(()=>({}));if(!res.ok)throw new Error(data.detail||("Erro "+res.status));return data}
function esc(v){return String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
function toast(text){let el=$("#toast");if(!el){el=document.createElement("div");el.id="toast";document.body.appendChild(el)}el.textContent=text;el.classList.add("show");clearTimeout(el._t);el._t=setTimeout(()=>el.classList.remove("show"),3400)}
function logout(){setToken("");location.href="/"}
function stamps(points,goal){let s="";for(let i=0;i<goal;i++)s+=i<points?"★":"☆";return s}
// Ícone da aba do navegador (favicon): logomarca da loja quando ela
// tem uma; sem logo, o ícone padrão do sistema (estrela em fundo
// verde). A URL da logo já vem com ?v= que muda a cada troca, então
// o navegador busca o ícone novo sem limpar cache.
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
