"use client";
import {useEffect,useState,type FormEvent} from "react";
import {request} from "../api";
import {ArgusLoading,Skeleton} from "../../components/brand";

type ServiceRef={namespace:string;service:string};
type ServiceContext=ServiceRef&{purpose:string;criticality:string};
type KPI={key:string;name:string;service?:ServiceRef|null;priority:string;comparator:"at_least"|"at_most";target:number;unit:string;currency?:string|null;metric_ref?:{source:string;metric:string;window:string;max_age_seconds:number;minimum_requests:number}|null};
type Profile={business_purpose:string|null;analysis_policy:"disabled"|"local_only";services:ServiceContext[];kpis:KPI[]};
type Result={revision:number;profile:Profile|null;provenance:string|null;updated:number|null};
type Props={token:string;workspace:string;organization:string;owner:boolean};

export default function BusinessContext(props:Props) {
 return <WorkspaceBusinessContext key={JSON.stringify([props.token,props.organization,props.workspace])} {...props}/>;
}

function WorkspaceBusinessContext({token,workspace,organization,owner}:Props) {
 const path="/v1/enterprise/organizations/"+encodeURIComponent(organization)+"/workspaces/"+encodeURIComponent(workspace)+"/business-context";
 const [result,setResult]=useState<Result|null>(null);
 const [purpose,setPurpose]=useState(""),[policy,setPolicy]=useState<Profile["analysis_policy"]>("disabled");
 const [services,setServices]=useState("[]"),[kpis,setKpis]=useState("[]");
 const [error,setError]=useState(""),[busy,setBusy]=useState(false),[reload,setReload]=useState(0),[notice,setNotice]=useState("");
 function apply(value:Result) {
  setResult(value);
  setPurpose(value.profile?.business_purpose??"");
  setPolicy(value.profile?.analysis_policy??"disabled");
  setServices(JSON.stringify(value.profile?.services??[],null,2));
  setKpis(JSON.stringify(value.profile?.kpis??[],null,2));
 }
 useEffect(()=>{
  let active=true;
  setError("");setResult(null);setNotice("");
  request<Result>(path,token,undefined,workspace).then(value=>{if(active)apply(value)}).catch(e=>{if(active)setError(e instanceof Error?e.message:"Could not load context")});
  return ()=>{active=false};
 },[path,token,workspace,reload]);
 async function save(e:FormEvent) {
  e.preventDefault();
  if(!owner||!result||busy)return;
  setBusy(true);setError("");setNotice("");
  try {
   const serviceList=JSON.parse(services),kpiList=JSON.parse(kpis);
   if(!Array.isArray(serviceList)||!Array.isArray(kpiList))throw new Error("Services and KPIs must be JSON arrays.");
   const data={expected_revision:result.revision,profile:{business_purpose:purpose.trim()||null,analysis_policy:policy,services:serviceList,kpis:kpiList}};
   const value=await request<Result>(path,token,data,workspace,"PUT");
   apply(value);setNotice("Owner-declared context saved.");
  }catch(e){setError(e instanceof Error?e.message:"Could not save context")}
  finally{setBusy(false)}
 }
 return <section>
  <span className="product-kicker">Organization intelligence</span>
  <h2>Business context</h2>
  <p>Declare this workspace’s business purpose and priorities. Objectives are configured targets, not measured values or confirmed incident causes. Unknown evidence stays unknown.</p>
  <button className="secondary" disabled={busy} onClick={()=>setReload(n=>n+1)}>Reload context</button>
  {error&&<p role="alert" className="enterprise-alert">{error}</p>}{notice&&<p role="status">{notice}</p>}
  {!result?(error?null:<Skeleton label="Loading business context" kind="form"/>):<>
   <div className="enterprise-info"><strong>{result.profile?.analysis_policy==="local_only"?"Local-only context enabled":result.profile?"Context disabled":"No context configured"}</strong>
   <p>{result.profile?.business_purpose??"Business purpose unknown."}</p>
   {result.revision>0&&<p className="enterprise-meta">Owner-declared · Revision {result.revision} · {result.updated?new Date(result.updated*1000).toLocaleString():"Unknown time"}</p>}</div>
   <h3>Service criticality</h3><div className="enterprise-list">{result.profile?.services.map(s=><article key={s.namespace+"/"+s.service}><strong>{s.namespace} / {s.service}</strong><p>{s.criticality} · {s.purpose}</p></article>)}</div>
   {!result.profile?.services.length&&<p>No service priorities declared.</p>}
   <h3>Configured KPI objectives</h3><div className="enterprise-list">{result.profile?.kpis.map(k=><article key={k.key}><strong>{k.name}</strong><p>{k.priority} · {k.comparator==="at_least"?"At least":"At most"} {k.target} {k.currency??k.unit}</p><p>{k.service?k.service.namespace+" / "+k.service.service:"Workspace objective"} · {k.metric_ref?k.metric_ref.source+" / "+k.metric_ref.metric+" / "+k.metric_ref.window:"Observation unknown; no approved metric mapping"}</p></article>)}</div>
   {!result.profile?.kpis.length&&<p>No KPI objectives configured.</p>}
   {owner&&<form className="enterprise-form" onSubmit={save}><h3>Owner configuration</h3><p>Use approved, non-identifying information only. Do not include secrets, personal records or instructions. Service aliases must already exist in this workspace’s inventory. Saving does not enable additional telemetry.</p>
    <label>Business purpose<textarea maxLength={400} rows={3} value={purpose} disabled={busy} onChange={e=>setPurpose(e.target.value)}/></label>
    <label>Analysis policy<select value={policy} disabled={busy} onChange={e=>setPolicy(e.target.value as Profile["analysis_policy"])}><option value="disabled">Disabled</option><option value="local_only">Private local analysis only</option></select></label>
    <label>Service declarations (JSON array)<textarea rows={8} value={services} disabled={busy} onChange={e=>setServices(e.target.value)}/></label>
    <label>KPI definitions (JSON array)<textarea rows={12} value={kpis} disabled={busy} onChange={e=>setKpis(e.target.value)}/></label>
    <details><summary>Configuration fields</summary><p>Services: namespace, service, purpose, criticality. KPI: key, name, optional service object, priority, comparator (at_least or at_most), target, unit, optional currency and metric_ref.</p><p>Priorities: low, normal, high, critical. Units: count, percent, ratio, milliseconds, seconds, bytes, currency (three-letter code). A metric reference needs source (prometheus or cloudwatch), window (5m, 30m, 1h or 6h), metric (request_count, error_count, request_success_rate or request_error_rate), optional max_age_seconds and minimum_requests. Rates require percent; counts require count. Without a mapping, actual performance is unknown.</p></details>
    <button disabled={busy}>Save context</button>{busy&&<ArgusLoading inline label="Saving business context"/>}
   </form>}
  </>}
 </section>
}
