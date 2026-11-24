(() => {
  const encode = bytes => btoa(String.fromCharCode(...bytes)).replaceAll("+","-").replaceAll("/","_").replaceAll("=","");
  async function start() {
    const cfg = await (await fetch("/api/v1/sso")).json();
    document.getElementById("sso-config-status").textContent=cfg.client?"Configurado":"Pendiente de configuración";
    if (!cfg.client) return;
    const base = "https://login.microsoftonline.com/"+cfg.tenant+"/oauth2/v2.0/";
    const button = document.getElementById("entra-login");
    button.hidden=false;
    button.onclick=async () => {
      const verifier=encode(crypto.getRandomValues(new Uint8Array(48)));
      const state=encode(crypto.getRandomValues(new Uint8Array(32)));
      const challenge=encode(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(verifier))));
      sessionStorage.setItem("argus-pkce",JSON.stringify({verifier,state,at:Date.now()}));
      const params=new URLSearchParams({client_id:cfg.client,redirect_uri:cfg.redirect,scope:cfg.scope,
        response_type:"code",response_mode:"query",code_challenge_method:"S256",code_challenge:challenge,state});
      location.assign(base+"authorize?"+params);
    };
    const params = new URLSearchParams(location.search);
    if (!params.has("code") && !params.has("error")) return;
    const saved=JSON.parse(sessionStorage.getItem("argus-pkce")||"null");
    sessionStorage.removeItem("argus-pkce");
    history.replaceState(null,"",location.pathname);
    if (!saved || saved.state!==params.get("state") || Date.now()-saved.at>600000 || !params.has("code"))
      throw Error("Solicitud SSO vencida o rechazada.");
    const response=await fetch(base+"token",{method:"POST",credentials:"omit",redirect:"error",
      body:new URLSearchParams({grant_type:"authorization_code",client_id:cfg.client,scope:cfg.scope,
        redirect_uri:cfg.redirect,code:params.get("code"),code_verifier:saved.verifier})});
    if (!response.ok) throw Error("Entra ID rechazó el intercambio de código.");
    const value=await response.json();
    document.getElementById("access-token").value=value.access_token;
    // Login directo del Core, sin el adaptador de credenciales del túnel de laboratorio.
    await login({preventDefault(){}});
  }
  start().catch(() => { const e=document.getElementById("login-error");
    e.textContent="No se pudo completar el acceso con Entra ID."; e.classList.remove("hidden"); });
})();
