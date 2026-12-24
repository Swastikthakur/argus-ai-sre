export class SessionExpiredError extends Error {
 constructor(){super("Session expired, sign in again.");this.name="SessionExpiredError";}
}
type SessionWatch={expire:()=>void;controller:AbortController};
const sessions=new Map<string,SessionWatch>();
// Only a successfully authenticated enterprise console registers its in-memory token.
export function watchSession(token:string,onExpired:()=>void){
 const watch={expire:onExpired,controller:new AbortController()};sessions.set(token,watch);
 return ()=>{if(sessions.get(token)===watch){sessions.delete(token);watch.controller.abort();}};
}
export async function request<T>(path:string,token?:string,body?:unknown,workspace?:string,method?:string,signal?:AbortSignal):Promise<T>{
 const watch=token?sessions.get(token):undefined;
 // A view may cancel its own reads without replacing the authentication boundary.
 const local=watch&&signal?new AbortController():undefined;
 const abort=()=>local?.abort();
 if(local&&watch&&signal){if(watch.controller.signal.aborted||signal.aborted)abort();else{watch.controller.signal.addEventListener("abort",abort,{once:true});signal.addEventListener("abort",abort,{once:true});}}
 const requestSignal=local?.signal??watch?.controller.signal??signal;
 try{
 if(watch?.controller.signal.aborted)throw new SessionExpiredError();
 if(requestSignal?.aborted)throw new DOMException("Request canceled","AbortError");
 let response:Response;
 try{response=await fetch("/backend"+path,{method:method??(body===undefined?"GET":"POST"),headers:{...(workspace?{"X-Argus-Workspace":workspace}:{}),...(token?{Authorization:"Bearer "+token}:{}),...(body===undefined?{}:{"Content-Type":"application/json"})},body:body===undefined?undefined:JSON.stringify(body),...(requestSignal?{signal:requestSignal}:{})});}catch(e){if(watch?.controller.signal.aborted)throw new SessionExpiredError();throw e;}
 if(watch?.controller.signal.aborted)throw new SessionExpiredError();
 if(response.status===401&&token){const current=sessions.get(token);if(current&&(!watch||watch===current)){sessions.delete(token);current.controller.abort();current.expire();throw new SessionExpiredError();}}
 if(requestSignal?.aborted)throw new DOMException("Request canceled","AbortError");
 if(!response.ok){const text=await response.text();let message=text.slice(0,200);try{const data=JSON.parse(text);if(typeof data.detail==="string")message=data.detail}catch{}throw new Error(message||"Request failed: "+response.status)}
 if(response.status===204)return undefined as T;
 const data=await response.json();
 if(watch?.controller.signal.aborted)throw new SessionExpiredError();
 if(requestSignal?.aborted)throw new DOMException("Request canceled","AbortError");
 return data;
 }finally{if(local&&watch&&signal){watch.controller.signal.removeEventListener("abort",abort);signal.removeEventListener("abort",abort);}}
}
export function formatTime(ts:number|null|undefined){return ts?new Date(ts*1000).toLocaleTimeString(): "—"}
export function statusClass(s:string){return ["resolved","verified","healthy","completed","approved","ok"].includes(s)?"good":s.includes("fail")||s==="P1"?"bad":s==="open"||s==="P2"||s==="pending"||s==="awaiting_approval"?"warn":"neutral"}
