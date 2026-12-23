export async function request<T>(path:string,token?:string,body?:unknown,workspace?:string,method?:string):Promise<T>{
 const response=await fetch("/backend"+path,{method:method??(body===undefined?"GET":"POST"),headers:{...(workspace?{"X-Argus-Workspace":workspace}:{}),...(token?{Authorization:"Bearer "+token}:{}),...(body===undefined?{}:{"Content-Type":"application/json"})},body:body===undefined?undefined:JSON.stringify(body)});
 if(!response.ok){const text=await response.text();let message=text.slice(0,200);try{const data=JSON.parse(text);if(typeof data.detail==="string")message=data.detail}catch{}throw new Error(message||"Request failed: "+response.status)}
 if(response.status===204)return undefined as T;
 return response.json();
}
export function formatTime(ts:number|null|undefined){return ts?new Date(ts*1000).toLocaleTimeString(): "—"}
export function statusClass(s:string){return ["resolved","verified","healthy","completed","approved","ok"].includes(s)?"good":s.includes("fail")||s==="P1"?"bad":s==="open"||s==="P2"||s==="pending"||s==="awaiting_approval"?"warn":"neutral"}
