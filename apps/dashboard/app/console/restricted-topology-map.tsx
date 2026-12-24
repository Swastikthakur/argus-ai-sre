"use client";
import {useEffect,useMemo,useState} from "react";
import {ReactFlow,Background,Controls,MarkerType,Position,type Node,type Edge} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {Activity,Cloud,Database,Layers,Network,Server,Workflow,RefreshCw,ShieldCheck} from "lucide-react";
import {Skeleton} from "../../components/brand";
import {request} from "../api";
import GraphMap from "../graph-map";
import styles from "./restricted-topology-map.module.css";

type Evidence={source:string;kind:string;last_seen:number};
type Resource={namespace:string;service:string;last_seen:number|null;resource_type:string|null;evidence:Evidence[];configured_resource_type?:string;configuration_approved_at?:number};
type Relationship={source:string;target:string;relation:string;provenance:"owner-verified-configuration"|"owner-declared";approved_at:number;expires_at:number};
type Snapshot={as_of:number;since:number;nodes:Resource[];edges?:Relationship[];dependencies:"unknown"|"owner-supplied";provenance:"restricted-numeric-observations";manifest_status?:"not-configured"|"unavailable"|"approved";manifest_valid_until?:number|null;local_deadline_ms?:number};
const key=(n:Resource)=>n.namespace+"/"+n.service;
const time=(t:number)=>new Date(t*1000).toLocaleString();
const kind=(n:Resource)=>n.resource_type??n.configured_resource_type??"unknown";
const types:Record<string,{name:string;icon:typeof Cloud}>={alb:{name:"Load balancers",icon:Network},ecs:{name:"Containers",icon:Layers},ec2:{name:"Compute",icon:Server},rds:{name:"Databases",icon:Database},sqs:{name:"Queues",icon:Workflow},unknown:{name:"Unclassified",icon:Cloud}};

function stripManifest(s:Snapshot,status:Snapshot["manifest_status"]="unavailable"):Snapshot{
 return {...s,manifest_status:status,manifest_valid_until:null,local_deadline_ms:undefined,dependencies:"unknown",edges:[],nodes:s.nodes.filter(n=>n.evidence.length).map(n=>{
  const observed={...n};delete observed.configured_resource_type;delete observed.configuration_approved_at;return observed;
 })};
}
function boundManifest(s:Snapshot,started:number):Snapshot{
 if(s.manifest_status!=="approved")return stripManifest(s,s.manifest_status??"not-configured");
 const expires=s.manifest_valid_until;
 if(typeof expires!=="number"||!Number.isFinite(expires)||!Number.isFinite(s.as_of)||document.hidden)return stripManifest(s);
 // Use both real wall time and conservative server-relative monotonic time.
 // Count request latency against expiry and never extend the approval on clock rollback.
 const now=performance.now(),remaining=Math.min(expires-Date.now()/1000,expires-s.as_of-(now-started)/1000,7*86400);
 return remaining>0?{...s,local_deadline_ms:now+remaining*1000}:stripManifest(s);
}
export default function NumericTopology({token,workspace}:{token:string;workspace:string}){
 const [snapshot,setSnapshot]=useState<Snapshot|null>(null),[error,setError]=useState(""),[loading,setLoading]=useState(true),[refresh,setRefresh]=useState(0),[selected,setSelected]=useState("");
 useEffect(()=>{
  let cancelled=false,busy=false;
  async function load(){
   if(busy)return;busy=true;setLoading(true);
   try{
    const started=performance.now();
    const response=await request<Snapshot>("/v1/monitor/topology/observed",token,undefined,workspace);
    if(response.provenance!=="restricted-numeric-observations"||!["unknown","owner-supplied"].includes(response.dependencies))throw new Error("Unexpected evidence profile");
    if(!cancelled){const next=boundManifest(response,started);setSnapshot(next);setError("");setSelected(s=>next.nodes.some(n=>key(n)===s)?s:"")}
   }catch{if(!cancelled){setSnapshot(null);setSelected("");setError("Topology unavailable. Refresh to retrieve authorized observations.")}}
   finally{busy=false;if(!cancelled)setLoading(false)}
  }
  void load();
  const timer=setInterval(()=>{if(!document.hidden)void load()},30000);
  const visible=()=>{if(!document.hidden)void load()};
  document.addEventListener("visibilitychange",visible);
  window.addEventListener("pageshow",visible);
  return()=>{cancelled=true;clearInterval(timer);document.removeEventListener("visibilitychange",visible);window.removeEventListener("pageshow",visible)}
 },[token,workspace,refresh]);
 // Independent of polling: expiry clears configured-only data and edges,
 // even when the next request hangs. Hide architecture before tab freezing.
 useEffect(()=>{
  if(snapshot?.manifest_status!=="approved")return;
  const deadline=snapshot.local_deadline_ms,expires=snapshot.manifest_valid_until;
  const clear=()=>setSnapshot(current=>current?.manifest_status==="approved"?stripManifest(current):current);
  const check=()=>{
   if(document.hidden||typeof deadline!=="number"||typeof expires!=="number"||performance.now()>=deadline||Date.now()/1000>=expires)clear();
  };
  check();
  const timer=window.setTimeout(clear,Math.max(0,Math.min((deadline??0)-performance.now(),((expires??0)-Date.now()/1000)*1000)));
  // Periodic check detects forward wall-clock changes without depending on fetch.
  const wallClock=window.setInterval(check,1000);
  document.addEventListener("visibilitychange",check);
  document.addEventListener("freeze",clear);
  window.addEventListener("pagehide",clear);
  window.addEventListener("focus",check);
  return()=>{window.clearTimeout(timer);window.clearInterval(wallClock);document.removeEventListener("visibilitychange",check);document.removeEventListener("freeze",clear);window.removeEventListener("pagehide",clear);window.removeEventListener("focus",check)};
 },[snapshot]);
 const resources=snapshot?.nodes??[];
 const grouped=useMemo(()=>{
  const groups=new Map<string,Resource[]>();
  for(const n of resources){const t=kind(n);groups.set(t,[...(groups.get(t)??[]),n])}
  return [...groups.entries()].sort(([a],[b])=>Object.keys(types).indexOf(a)-Object.keys(types).indexOf(b));
 },[resources]);
 const chosen=resources.find(n=>key(n)===selected);
 const indexed=new Set(resources.map(key));
 // A second fail-closed check: only explicit, recognized owner provenance and exact returned endpoints.
 const relations=(snapshot?.manifest_status==="approved"&&snapshot.dependencies==="owner-supplied"?snapshot.edges??[]:[]).filter(e=>indexed.has(e.source)&&indexed.has(e.target)&&e.source!==e.target&&["owner-verified-configuration","owner-declared"].includes(e.provenance)&&e.approved_at<=snapshot!.as_of&&e.expires_at>snapshot!.as_of);
 const nodes:Node[]=grouped.flatMap(([t,members],col)=>members.sort((a,b)=>a.service.localeCompare(b.service)).map((n,row)=>{
  const Icon=(types[t]??types.unknown).icon;
  return {id:key(n),selected:key(n)===selected,width:235,height:120,position:{x:col*286,y:row*153},sourcePosition:Position.Right,targetPosition:Position.Left,
   className:"service-node "+styles.node+(!n.evidence.length?" "+styles.configured:""),ariaLabel:n.service+" · "+(types[t]??types.unknown).name,
   data:{label:<div className={styles.nodeLabel}><small><Icon size={14} aria-hidden="true"/> {t.toUpperCase()} · {n.namespace}</small><strong>{n.service}</strong><span>{n.evidence.length?"Observed evidence":"Configured · not observed"}</span><span>Health unknown</span></div>}};
 }));
 const edges:Edge[]=relations.map(e=>({id:e.source+"→"+e.target+":"+e.relation,source:e.source,target:e.target,label:e.relation,type:"smoothstep",animated:false,markerEnd:{type:MarkerType.ArrowClosed,color:e.provenance==="owner-verified-configuration"?"#D79ABF":"#858585"},style:{stroke:e.provenance==="owner-verified-configuration"?"#D79ABF":"#858585",strokeWidth:selected===e.source||selected===e.target?3:1.5,strokeDasharray:e.provenance==="owner-declared"?"4 5":"9 4"},labelStyle:{fill:"#E6DCE3",fontSize:12},labelBgStyle:{fill:"#161116"}}));
 const observed=resources.filter(n=>n.evidence.length).length,configured=resources.filter(n=>n.configuration_approved_at!==undefined).length;
 return <section className={styles.surface}>
  <div className={styles.header}><div><span className="product-kicker"><ShieldCheck size={14} aria-hidden="true"/> Restricted numeric evidence · Read-only</span><h2>Infrastructure topology</h2><p>Anonymous resources appear automatically when approved inventory or request-window observations arrive. Dependencies are unknown unless supplied through separately approved architecture evidence. Observations do not establish current health.</p></div><button className="secondary" disabled={loading} onClick={()=>setRefresh(v=>v+1)}><RefreshCw size={15} aria-hidden="true"/> Refresh topology</button></div>
  <div className={styles.stats}><article><span>Observed resources</span><strong>{snapshot?observed:"—"}</strong><small>Recorded numeric evidence</small></article><article><span>Approved configuration</span><strong>{snapshot?configured:"—"}</strong><small>Not a health or discovery claim</small></article><article><span>Owner-supplied relationships</span><strong>{snapshot?relations.length:"—"}</strong><small>Runtime dependencies unknown</small></article></div>
  {error&&<div className="enterprise-alert" role="alert">{error}</div>}
  {snapshot&&<p className="enterprise-meta">Snapshot {time(snapshot.as_of)} · observations since {time(snapshot.since)} · refreshes every 30 seconds while visible</p>}
  {snapshot?.manifest_status==="unavailable"&&<p className={styles.warning}>Architecture evidence unavailable or expired. No configured resources or relationships are shown.</p>}
  {loading&&!snapshot?<Skeleton label="Loading numeric topology" kind="graph"/>:!nodes.length?<div className={styles.empty}><Network size={44} aria-hidden="true"/><h3>No observed architecture yet</h3><p>{error?"No current snapshot.":"No authorized observations in the current evidence window."}</p><p>Resources will appear after approved numeric observations arrive, or an independently approved anonymized architecture manifest is supplied. ARGUS will not guess what is connected.</p></div>:<>
   <div className={styles.groupBar} aria-label="Resource groups">{grouped.map(([t,members])=>{const Icon=(types[t]??types.unknown).icon;return <span key={t}><Icon size={15} aria-hidden="true"/>{(types[t]??types.unknown).name}<b>{members.length}</b></span>})}</div>
   <div className={styles.mapShell}>
    <div className={"graph external-graph "+styles.graph}><ReactFlow key={nodes.map(n=>n.id).join(",")} nodes={nodes} edges={edges} colorMode="dark" fitView fitViewOptions={{padding:.16}} minZoom={.1} maxZoom={2} nodesConnectable={false} nodesDraggable={false} onNodeClick={(_,node)=>setSelected(node.id)}><Background color="#39303A" gap={24}/><GraphMap nodes={nodes} edges={edges}/><Controls showInteractive={false}/></ReactFlow></div>
    <aside className={styles.inspector} aria-label="Resource evidence inspector"><div className={styles.eyebrow}><Activity size={16} aria-hidden="true"/> EVIDENCE INSPECTOR</div><label>Inspect resource<select aria-label="Inspect resource" value={selected} onChange={e=>setSelected(e.target.value)}><option value="">Select resource</option>{resources.map(n=><option key={key(n)} value={key(n)}>{n.service} · {kind(n).toUpperCase()}</option>)}</select></label>
     {chosen?<><h3>{chosen.service}</h3><dl><dt>Resource type</dt><dd>{kind(chosen).toUpperCase()}{!chosen.resource_type&&chosen.configured_resource_type?" (configured)":""}</dd><dt>Evidence state</dt><dd>{chosen.evidence.length?"Observed":"Configured · not observed"}</dd><dt>Last observed</dt><dd>{chosen.last_seen!==null?time(chosen.last_seen):"Never observed"}</dd><dt>Current health</dt><dd>Unknown</dd></dl>{chosen.configuration_approved_at!==undefined&&<p>Architecture approved {time(chosen.configuration_approved_at)}</p>}<h4>Numeric observations</h4>{chosen.evidence.length?chosen.evidence.map(e=><p className={styles.evidence} key={e.kind}>{e.source} · {e.kind}<br/>{time(e.last_seen)}</p>):<p>No numeric observation returned.</p>}<h4>Owner-supplied relationships</h4>{relations.filter(e=>e.source===selected||e.target===selected).map(e=><p className={styles.evidence} key={e.source+e.target+e.relation}>{e.source.split("/").at(-1)} → {e.target.split("/").at(-1)} · {e.relation}<br/>{e.provenance==="owner-verified-configuration"?"Owner-verified configuration":"Owner-declared (unverified)"}<br/>Valid until {time(e.expires_at)}</p>)}<p>Unlisted and runtime relationships remain unknown.</p></>:<><h3>Select a resource</h3><p>Inspect its evidence timestamps, approved configuration and any owner-supplied relationships. Unknown is not healthy.</p></>}
    </aside>
   </div><div className={styles.legend}><span><i className={styles.verified}/> Owner-verified configuration</span><span><i className={styles.declared}/> Owner-declared, unverified</span><span><i className={styles.noLink}/> Missing/runtime links unknown</span></div>
  </>}
 </section>
}
