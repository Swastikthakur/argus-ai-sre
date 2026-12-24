"use client";
import {useEffect,useRef,useState,type ComponentType} from "react";
import {ArrowRight,Check,Cloud,ShieldCheck,Cable,ChartNoAxesCombined} from "lucide-react";
import {request} from "../api";
import {Skeleton} from "../../components/brand";
import styles from "./guided-onboarding.module.css";

type Connector={id:string;name:string;status:string;expires_at:number;last_seen:number|null;heartbeat_timeout_seconds:number;integrations:Record<string,string>;token?:string};
type Resource={namespace:string;service:string;last_seen:number;metadata:Record<string,unknown>};
const reviewGuide="https://github.com/Swastikthakur/argus-ai-sre/blob/main/docs/aws-oam-review.md";
const time=(n:number|null|undefined)=>typeof n==="number"&&Number.isFinite(n)&&n>0?new Date(n*1000).toLocaleString():"Not yet";
const positiveTime=(n:unknown):n is number=>typeof n==="number"&&Number.isFinite(n)&&n>0;
type Props={token:string;workspace:string;operator:boolean;refreshEpoch:number;openMetrics:()=>void;openTopology:()=>void;Credential:ComponentType<{value:string;close:()=>void}>};

export default function GuidedOnboarding({token,workspace,operator,refreshEpoch,openMetrics,openTopology,Credential}:Props){
 const [connector,setConnector]=useState<Connector|null>(null),[resources,setResources]=useState<Resource[]>([]);
 const [loading,setLoading]=useState(true),[error,setError]=useState(""),[busy,setBusy]=useState(false);
 const [scope,setScope]=useState(false),[grant,setGrant]=useState(false),[credential,setCredential]=useState("");
 const [refresh,setRefresh]=useState(0),[now,setNow]=useState(()=>Date.now()/1000);
 const pending=useRef(false),mounted=useRef(true);
 useEffect(()=>{mounted.current=true;return()=>{mounted.current=false}},[]);
 useEffect(()=>{const timer=setInterval(()=>setNow(Date.now()/1000),1000);return()=>clearInterval(timer)},[]);
 useEffect(()=>{
  let active=true;
  setLoading(true);setError("");
  Promise.all([request<Connector[]>("/v1/infrastructure/connectors",token,undefined,workspace),request<Resource[]>("/v1/monitor/services",token,undefined,workspace)]).then(([list,inventory])=>{
   if(!active)return;
   if(list.length>1)throw new Error("Unexpected connector configuration. Ask the installation administrator.");
   setConnector(list[0]??null);setResources(inventory);setNow(Date.now()/1000);
  }).catch(()=>{if(active){setConnector(null);setResources([]);setError("Connection records could not be verified. Refresh and try again.");}}).finally(()=>{if(active)setLoading(false)});
  return()=>{active=false};
 },[token,workspace,refresh,refreshEpoch]);

 // A healthy reported heartbeat only establishes recent connector contact.
 // Never infer approval, live monitoring, cost, or fresh resource metrics from it.
 const recent=connector&&positiveTime(connector.last_seen)&&positiveTime(connector.heartbeat_timeout_seconds)&&connector.last_seen<=now&&now-connector.last_seen<=connector.heartbeat_timeout_seconds&&positiveTime(connector.expires_at)&&connector.expires_at>now;
 const connected=!!recent&&connector?.status==="online"&&connector.integrations?.cloudwatch==="healthy"&&connector.integrations?.ingest==="healthy";
 const recorded=resources.filter(r=>positiveTime(r.last_seen)&&r.metadata?.metrics&&typeof r.metadata.metrics==="object"&&Object.values(r.metadata.metrics).some(v=>typeof v==="number"&&Number.isFinite(v)));
 const historical=resources.length>0;
 const status=loading?"Checking records":error?"Verification unavailable":!connector?"Awaiting setup":connector.status==="expired"||connector.expires_at<=now?"Credential expired":connector.status==="revoked"?"Credential revoked":!positiveTime(connector.last_seen)?"Awaiting first check":!recent||connector.status==="offline"?"Stale · last check only":connected?"Connected · recent check": "Check incomplete";
 const blocked=loading||busy||!!error;
 const register=async()=>{
  if(!operator||!scope||!grant||connector||blocked||pending.current)return;
  pending.current=true;setBusy(true);setError("");
  try{
   const {token:secret,...safe}=await request<Connector>("/v1/infrastructure/connectors",token,{name:"metrics-collector",environment:"metrics-pilot"},workspace);
   if(!mounted.current)return;
   setConnector(safe);setCredential(secret||"");
  }catch{if(mounted.current){setError("Registration could not be verified. Refresh to check whether a connector was created.");}}
  finally{pending.current=false;if(mounted.current)setBusy(false)}
 };
 const manage=async(action:"rotate"|"revoke")=>{
  if(!operator||!connector||blocked||pending.current)return;
  if(!window.confirm(action==="rotate"?"Rotate the connector credential? Its existing credential will cease working.":"Revoke this connector credential?"))return;
  pending.current=true;setBusy(true);setCredential("");setError("");
  try{
   const {token:secret,...safe}=await request<Connector>("/v1/infrastructure/connectors/"+encodeURIComponent(connector.id)+"/"+action,token,{},workspace);
   if(!mounted.current)return;
   setConnector(safe);if(action==="rotate")setCredential(secret||"");
  }catch{if(mounted.current)setError("Connector update could not be verified. Refresh before retrying.")}
  finally{pending.current=false;if(mounted.current)setBusy(false)}
 };
 const steps=[
  {title:"Confirm what to share",icon:Cloud,done:scope,description:"Only the metrics your AWS administrator has approved."},
  {title:"Authorize the connection",icon:ShieldCheck,done:grant,description:"Your administrator controls access and costs."},
  {title:"Register the connector",icon:Cable,done:!!connector,description:"Create the private intake connection."},
  {title:"Review the first check",icon:ChartNoAxesCombined,done:connected&&recorded.length>0,description:"See the observations actually received."}
 ];
 return <section className={styles.panel} aria-labelledby="guided-connection-heading">
  <div className={styles.hero}><span className="product-kicker">PRIVATE AWS CONNECTION</span><h2 id="guided-connection-heading">Connect your company</h2><p>Four guided steps from approved scope to your first recorded observations. No changes to your application are needed for this metrics-only workflow.</p><div className={styles.status} role="status"><span className="enterprise-badge" data-state={connected&&!blocked?"online":undefined}>{status}</span><button className="secondary" disabled={loading||busy} onClick={()=>setRefresh(n=>n+1)}>Check connection records</button></div></div>
  {error&&<div role="alert" className="enterprise-alert">{error}</div>}
  {loading?<Skeleton label="Checking connection records" kind="metrics"/>:<>
   <ol className={styles.steps}>
    {steps.map((step,index)=><li key={step.title} className={styles.step}><span className={styles.stepIcon} aria-hidden="true">{!error&&step.done?<Check size={19}/>:<step.icon size={19}/>}</span><div><small>STEP {index+1}{!error&&step.done?" · "+(index<2?"Confirmed for this session":"Recorded"):""}</small><h3>{step.title}</h3><p>{step.description}</p>
    {index===0&&<><div className={styles.option}><strong>CloudWatch · approved numeric metrics</strong><p>Existing allowlisted measurements only; no logs, traces, student/customer records, application access or AWS write permissions. Existing alarm states are allowed by the workspace, but cross-account OAM currently supports metrics only.</p></div>{operator?<label className={styles.check}><input type="checkbox" checked={scope} disabled={blocked} onChange={e=>{setScope(e.target.checked);if(!e.target.checked)setGrant(false)}}/>I have reviewed the existing owner-approved metric scope.</label>:<p>Ask a workspace operator to review the approved scope.</p>}</>}
    {index===1&&<><p>The AWS administrator makes the one-time, metrics-only link approval outside ARGUS. The installation operator must verify the exact approved scope, monitoring-account billing, and cost/stop protocol before any separately authorized check. No new paid infrastructure is ordered by this wizard; AWS requests and audit activity can incur charges.</p><a className="enterprise-link" href={reviewGuide} target="_blank" rel="noreferrer">Administrator setup and approval guide</a>{operator&&<label className={styles.check}><input type="checkbox" checked={grant} disabled={!scope||blocked} onChange={e=>setGrant(e.target.checked)}/>I confirm the administrator has reviewed and authorized the approved connection prerequisites.</label>}<p className="enterprise-meta">This acknowledgement is local to this visit. ARGUS cannot provide or verify AWS permission from this screen.</p></>}
    {index===2&&<>{connector?<><p>Private connector registered. Credential management is handled separately below.</p><p>Last authenticated check: {time(connector.last_seen)}</p></>:operator?<><p>Register the single permitted connector after confirming the first two steps. Registration creates an intake credential only, never an AWS permission or poll.</p><button disabled={blocked||!scope||!grant} onClick={register}>Register connector <ArrowRight size={16}/></button></>:<p>Registration is restricted to authorized workspace operators.</p>}{credential&&<Credential value={credential} close={()=>setCredential("")}/>}</>}
    {index===3&&<><p>An authorized administrator must run the separately approved, bounded collector check outside this screen. Checking records here only reads stored ARGUS data; no AWS call or polling is started.</p>{historical?<p><strong>{recorded.length}</strong> of {resources.length} recorded resources contain numeric measurements. The values are historical, not necessarily fresh or healthy.</p>:<p>No resource observations received.</p>}{connector&&<p>Last authenticated check: {time(connector.last_seen)}. {connected?"Recent contact confirms the connector reported healthy CloudWatch and intake integrations, not ongoing monitoring.":"Current connection health is not verified."}</p>}<div className="enterprise-actions"><button className="secondary" disabled={blocked||!historical} onClick={openMetrics}>View recorded metrics</button><button className="secondary" disabled={blocked||!historical} onClick={openTopology}>View observed topology</button></div><p className="enterprise-meta">Topology reflects recorded resource observations; it is not a dependency map. No continuous monitoring is activated.</p></>}
    </div></li>)}
   </ol>
   {connector&&<details className={styles.advanced}><summary>Advanced connector management</summary><p>Credential expiry: {time(connector.expires_at)}. Connector status: {connector.status}.</p>{operator&&<div className="enterprise-actions"><button className="secondary" disabled={blocked} onClick={()=>manage("rotate")}>Rotate credential</button>{connector.status!=="revoked"&&<button className="secondary" disabled={blocked} onClick={()=>manage("revoke")}>Revoke connector</button>}</div>}</details>}
  </>}
 </section>
}
