"use client";
import {useEffect,useState} from "react";
import {request} from "../api";
type Retention={raw_signal_days:number;scope:string};
type Anchor={status:string;valid:boolean|null;sequence?:number;local_head_sequence?:number};
export default function Security({token,workspace,operator}:{token:string;workspace:string;operator:boolean}){
 const [policy,setPolicy]=useState<Retention|null>(null),[days,setDays]=useState(30),[anchor,setAnchor]=useState<Anchor|null>(null),[error,setError]=useState(""),[busy,setBusy]=useState(false);
 const api=<T,>(path:string,body?:unknown)=>request<T>(path,token,body,workspace);
 const load=async()=>{setError("");setBusy(true);try{const p=await api<Retention>("/v1/security/retention");setPolicy(p);setDays(p.raw_signal_days);setAnchor(await api<Anchor>("/v1/security/audit-anchor"))}catch(e){setError(e instanceof Error?e.message:"Security data unavailable")}finally{setBusy(false)}};
 useEffect(()=>{load()},[workspace]);
 return <section><h2>Security &amp; retention</h2>{error&&<div className="enterprise-alert" role="alert">{error}</div>}<div className="enterprise-grid"><article><h3>Raw signal retention</h3>{policy?<><p>{policy.scope}</p><strong>{policy.raw_signal_days} days</strong>{operator&&<form className="enterprise-form" onSubmit={async e=>{e.preventDefault();if(!window.confirm("Update raw telemetry retention? The background worker will prune older observations."))return;setBusy(true);try{await api("/v1/security/retention",{raw_signal_days:days});await load()}catch(e){setError(e instanceof Error?e.message:"Retention update failed")}finally{setBusy(false)}}}><label>Retention days<input required type="number" min="1" max="365" value={days} onChange={e=>setDays(Number(e.target.value))}/></label><button disabled={busy}>Save retention policy</button></form>}</>:<p>Retention policy not loaded.</p>}</article><article><h3>Independent audit anchor</h3>{anchor?<><span className="enterprise-badge" data-state={anchor.status}>{anchor.status.replaceAll("_"," ")}</span><p>Verification: {anchor.valid===null?"Not verified":anchor.valid?"Valid":"Invalid"}</p>{anchor.sequence!==undefined&&<p>Anchored sequence: {anchor.sequence} · Local head: {anchor.local_head_sequence??"Unknown"}</p>}</>:<p>Anchor result not loaded.</p>}<button disabled={busy} className="secondary" onClick={load}>Check anchor status</button></article></div></section>
}
