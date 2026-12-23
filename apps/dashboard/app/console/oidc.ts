export type BrowserOIDC = {enabled:boolean;client_id?:string;authorization_url?:string;redirect_uri?:string;scope?:string};
const key="argus.oidc.pending";
const b64url=(bytes:Uint8Array)=>btoa(String.fromCharCode(...bytes)).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/g,"");
const random=()=>b64url(crypto.getRandomValues(new Uint8Array(32)));
export async function beginOIDC(config:BrowserOIDC){
 if(!config.enabled||!config.client_id||!config.authorization_url||!config.redirect_uri||!config.scope)throw new Error("Organization sign-in is not configured");
 const target=new URL(config.redirect_uri),auth=new URL(config.authorization_url);
 if(target.origin!==location.origin||target.pathname!=="/console"||target.search||target.hash||auth.protocol!=="https:")throw new Error("Organization sign-in configuration does not match this console");
 const verifier=random(),state=random();
 const challenge=b64url(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(verifier))));
 sessionStorage.setItem(key,JSON.stringify({verifier,state,created:Date.now(),redirect:target.href}));
 for(const [k,v] of Object.entries({response_type:"code",client_id:config.client_id,redirect_uri:target.href,scope:config.scope,state,code_challenge:challenge,code_challenge_method:"S256"}))auth.searchParams.set(k,v);
 location.assign(auth.href);
}
export function consumeOIDC(config:BrowserOIDC):{code:string;verifier:string}|null{
 const current=new URL(location.href),code=current.searchParams.get("code"),state=current.searchParams.get("state");
 if(!code&&!current.searchParams.has("error"))return null;
 const stored=sessionStorage.getItem(key);sessionStorage.removeItem(key);
 // Do not retain transient authorization codes in the address bar or application state.
 history.replaceState(null,"",current.pathname);
 if(!config.enabled||!stored||!code||!state||current.searchParams.has("error"))throw new Error("Organization sign-in did not complete. Start again.");
 let pending:{verifier?:string;state?:string;created?:number;redirect?:string};
 try{pending=JSON.parse(stored)}catch{throw new Error("Invalid sign-in session. Start again.")}
 if(pending.state!==state||typeof pending.verifier!=="string"||typeof pending.created!=="number"||Date.now()-pending.created>600000||pending.created>Date.now()||pending.redirect!==config.redirect_uri)throw new Error("Invalid or expired sign-in session. Start again.");
 return {code,verifier:pending.verifier};
}
