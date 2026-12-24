"use client";
import {useEffect,useState} from "react";
import {ReactFlow,Background,Controls,MarkerType,Position,type Node,type Edge} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import GraphMap from "../graph-map";
import {ArgusLoading,Skeleton} from "../../components/brand";
import {request} from "../api";

type Evidence={source:string;kind:string;last_seen:number};
type Service={namespace:string;service:string;last_seen:number;evidence:Evidence[];trace_count:number;error_count:number;business_context?:{criticality:string|null;configured_kpis:number;provenance:string}};
type Declared={provenance:string;updated:number|null;nodes:{namespace:string;service:string;kind:string}[];edges:{source:string;target:string;relation:string}[]};
type Snapshot={as_of:number;since:number;nodes:Service[];edges:{source:string;target:string;last_seen:number;linked_spans:number;error_links:number}[];trace_count:number;unmatched_parents:number;invalid_spans:number;ambiguous_span_ids:number;nodes_truncated:boolean;traces_truncated:boolean};
const key=(x:{namespace:string;service:string})=>x.namespace+"/"+x.service;
const emptyDeclared:Declared={provenance:"operator-declared",updated:null,nodes:[],edges:[]};
const format=(ts:number)=>new Date(ts*1000).toLocaleString();

export default function Topology(props:{token:string;workspace:string;operator:boolean;restricted?:boolean}){
 // A new workspace or identity must never show the previous workspace's graph.
 return props.restricted?<NumericTopology key={props.workspace+":"+props.token} {...props}/>:<WorkspaceTopology key={props.workspace+":"+props.token} {...props}/>;
}
function WorkspaceTopology({token,workspace,operator}:{token:string;workspace:string;operator:boolean}){
 const [declared,setDeclared]=useState<Declared>(emptyDeclared),[draft,setDraft]=useState(""),[importError,setImportError]=useState("");
 const [snapshot,setSnapshot]=useState<Snapshot|null>(null),[selected,setSelected]=useState(""),[loadError,setLoadError]=useState(""),[loading,setLoading]=useState(true),[refresh,setRefresh]=useState(0);
 useEffect(()=>{
  let cancelled=false,busy=false;
  const load=async(initial=false)=>{
   if(busy)return;
   busy=true;
   if(initial)setLoading(true);
   try {
    const [s,d]=await Promise.all([request<Snapshot>("/v1/monitor/topology/observed",token,undefined,workspace),request<Declared>("/v1/monitor/topology/declared",token,undefined,workspace)]);
    if(cancelled)return;
    setSnapshot(s);setDeclared(d);setLoadError("");
    // Polling must not overwrite a map the operator is editing.
    setDraft(previous=>previous||JSON.stringify({nodes:d.nodes,edges:d.edges},null,2));
   }catch(e){if(!cancelled)setLoadError(e instanceof Error?e.message:"Unable to load topology")}
   finally{busy=false;if(!cancelled)setLoading(false)}
  };
  void load(true);
  const timer=setInterval(()=>{if(!document.hidden)void load()},30000);
  return ()=>{cancelled=true;clearInterval(timer)};
 },[token,workspace,refresh]);
 const groups=new Map<string,Service>();
 for(const n of snapshot?.nodes??[])groups.set(key(n),n);
 for(const n of declared.nodes){if(!groups.has(key(n)))groups.set(key(n),{namespace:n.namespace,service:n.service,last_seen:0,evidence:[],trace_count:0,error_count:0})}
 const entries=[...groups.values()].sort((a,b)=>key(a).localeCompare(key(b)));
 const nodes:Node[]=entries.map((s,i)=>{
  const declaration=declared.nodes.find(n=>key(n)===key(s));
  return {id:key(s),selected:key(s)===selected,position:{x:(i%3)*270,y:Math.floor(i/3)*145},sourcePosition:Position.Right,targetPosition:Position.Left,className:"service-node"+(s.error_count?" node-error":"")+(!s.last_seen?" declared-node":""),data:{label:<div><small>{s.namespace}</small><strong>{s.service}</strong><span>{declaration?.kind??"Observed service"} · {s.evidence.length?"observed in window":s.last_seen?"historical":"declared only"}</span><span>{s.trace_count? s.trace_count+" spans · "+s.error_count+" errors":"Trace evidence unknown"}</span></div>}}
 });
 const edges:Edge[]=[];const seen=new Set<string>();
 for(const link of snapshot?.edges??[]){
  const id=link.source+"→"+link.target,bad=link.error_links>0,selectedEdge=link.source===selected||link.target===selected,color=bad?"#FF625D":selectedEdge?"#FF3DAA":"#888888";
  seen.add(id);
  edges.push({id,source:link.source,target:link.target,animated:false,type:"smoothstep",markerEnd:{type:MarkerType.ArrowClosed,color},style:{stroke:color,strokeWidth:bad?3:selectedEdge?2:1.5}})
 }
 for(const e of declared.edges){
  const id=e.source+"→"+e.target;if(seen.has(id))continue;
  edges.push({id:"declared:"+id,source:e.source,target:e.target,type:"smoothstep",label:e.relation,markerEnd:{type:MarkerType.ArrowClosed,color:"#888888"},style:{stroke:"#888888",strokeWidth:1.5,strokeDasharray:"5 5"}})
 }
 const importGraph=async(e:React.FormEvent)=>{
  e.preventDefault();setImportError("");
  try{const graph=JSON.parse(draft);const response=await request<Declared>("/v1/monitor/topology/declared",token,graph,workspace);setDeclared(response);setDraft(JSON.stringify({nodes:response.nodes,edges:response.edges},null,2))}
  catch(e){setImportError(e instanceof Error?e.message:"Graph import failed")}
 };
 const chosen=groups.get(selected);
 const metricServices=(snapshot?.nodes??[]).filter(n=>n.evidence.some(e=>e.kind==="window")).length;
 const traceServices=(snapshot?.nodes??[]).filter(n=>n.trace_count>0).length;
 return <section>
  <span className="product-kicker">Observed topology</span><h2>Infrastructure topology</h2>
  <p>Services appear automatically from approved telemetry. Solid links require matched OpenTelemetry parent spans; dashed links are operator declarations, not runtime evidence. Missing links are unknown, not evidence of isolation.</p>
  <button className="secondary" disabled={loading} onClick={()=>setRefresh(v=>v+1)}>Refresh topology</button>{loading&&snapshot&&<ArgusLoading inline label="Refreshing topology"/>}
  {snapshot&&<p className="enterprise-meta">Snapshot {format(snapshot.as_of)} · 24-hour evidence window · refreshes every 30 seconds while visible</p>}
  {loadError&&<div className="enterprise-alert" role="alert">{loadError}{snapshot?" · Showing the last successful snapshot.":""}</div>}
  {snapshot&&(snapshot.nodes_truncated||snapshot.traces_truncated)&&<div className="enterprise-alert">Evidence limit reached; the topology shows a partial view.</div>}
  {operator&&<details><summary>Import declared dependency map</summary><p>Use approved, non-identifying service aliases only. No credentials, hosts, customer records or code. Import changes only the ARGUS workspace map, never the monitored infrastructure.</p><form className="enterprise-form" onSubmit={importGraph}><label>Declared topology JSON<textarea rows={12} value={draft} onChange={e=>setDraft(e.target.value)}/></label><button>Save declared map</button>{importError&&<div role="alert">{importError}</div>}</form></details>}
  {loading&&!snapshot?<Skeleton label="Loading observed inventory" kind="graph"/>:!nodes.length?<p>{loadError?"Topology unavailable. Retry the observations.":"No services observed; connect approved infrastructure and send telemetry first."}</p>:<>
   <div className="graph-command"><div className="graph external-graph"><ReactFlow nodes={nodes} edges={edges} colorMode="dark" fitView fitViewOptions={{padding:{top:"100px",bottom:"24px",left:"26px",right:"26px"}}} minZoom={.12} nodesConnectable={false} nodesDraggable={false} onNodeClick={(_,node)=>setSelected(node.id)}><Background color="#454545" gap={24}/><GraphMap nodes={nodes} edges={edges}/><Controls showInteractive={false}/></ReactFlow></div>
   <aside className="graph-inspector"><span className="product-kicker">OBSERVED EVIDENCE</span>{chosen?<><h3>{chosen.service}</h3><p>Namespace: {chosen.namespace}</p><p>Last seen: {chosen.last_seen?format(chosen.last_seen):"Unknown; declared only"}</p><p>Returned spans: {chosen.trace_count}</p><p>Returned error spans: {chosen.error_count}</p>{chosen.business_context&&<><h4>Owner-declared operational priority</h4><p>{chosen.business_context.criticality??"Criticality unknown"} · {chosen.business_context.configured_kpis} configured KPI objectives (not observed values)</p></>}<h4>Evidence sources in window</h4>{chosen.evidence.length?chosen.evidence.map(e=><p className="enterprise-meta" key={e.source+":"+e.kind}>{e.source} · {e.kind}<br/>{format(e.last_seen)}</p>):<p>No recent evidence returned.</p>}<h4>Observed links</h4>{(snapshot?.edges??[]).filter(e=>e.source===selected||e.target===selected).map(e=><p className="enterprise-meta" key={e.source+":"+e.target}>{e.source} → {e.target}<br/>{e.linked_spans} matched spans · {format(e.last_seen)}</p>)}<p>Missing links remain unknown.</p></>:<p>Select a service for its sources, timestamps and matched relationships. No spans means trace coverage is unknown.</p>}</aside></div>
   <div className="graph-legend"><span><i/>Observed parent-span relationship</span><span><i className="selected-edge"/>Selected service connection</span><span><i className="error-edge"/>Error observed in linked span</span><span><i className="declared-edge"/>Declared dependency (unverified)</span></div>
   <div className="graph-layer-stats"><article><small>DISCOVERY</small><strong>{snapshot?.nodes.length??0}</strong><span>Inventory services returned</span></article><article><small>TRACES</small><strong>{snapshot?.trace_count??0}</strong><span>Spans sampled · {snapshot?.unmatched_parents??0} unmatched parent references</span></article><article><small>DEPENDENCIES</small><strong>{seen.size} / {declared.edges.length}</strong><span>Observed links / declared links</span></article></div>
   {snapshot&&(snapshot.invalid_spans>0||snapshot.ambiguous_span_ids>0)&&<p className="enterprise-meta">{snapshot.invalid_spans} invalid spans · {snapshot.ambiguous_span_ids} ambiguous span identities excluded from link inference.</p>}
   <h3>Evidence-guided next steps</h3>
   <p>{metricServices} services have recent window metrics; review suitable request/error and freshness monitors against their actual metric coverage and expected connector interval. No policies are created automatically.</p>
   <p>{traceServices} services have sampled trace evidence. For missing dependencies, review existing approved trace coverage before proposing more collection.</p>
  </>}
 </section>
}

type NumericNode={namespace:string;service:string;last_seen:number;resource_type:string|null;evidence:Evidence[]};
type NumericSnapshot={as_of:number;since:number;nodes:NumericNode[];dependencies:"unknown";provenance:"restricted-numeric-observations"};
function NumericTopology({token,workspace}:{token:string;workspace:string}){
 const [snapshot,setSnapshot]=useState<NumericSnapshot|null>(null),[error,setError]=useState(""),[loading,setLoading]=useState(true),[refresh,setRefresh]=useState(0);
 useEffect(()=>{
  let cancelled=false,busy=false;
  async function load(){
   if(busy)return;
   busy=true;setLoading(true);
   try{
    const next=await request<NumericSnapshot>("/v1/monitor/topology/observed",token,undefined,workspace);
    if(next.provenance!=="restricted-numeric-observations"||next.dependencies!=="unknown")throw new Error("Unexpected evidence profile");
    if(!cancelled){setSnapshot(next);setError("")}
   }catch{
    if(!cancelled){setSnapshot(null);setError("Topology unavailable. Refresh to retrieve authorized observations.")}
   }finally{busy=false;if(!cancelled)setLoading(false)}
  }
  void load();
  const timer=setInterval(()=>{if(!document.hidden)void load()},30000);
  return()=>{cancelled=true;clearInterval(timer)}
 },[token,workspace,refresh]);
 const nodes:Node[]=(snapshot?.nodes??[]).map((n,i)=>({
  id:key(n),position:{x:(i%3)*270,y:Math.floor(i/3)*145},sourcePosition:Position.Right,targetPosition:Position.Left,className:"service-node",
  data:{label:<div><small>CloudWatch · {n.resource_type??"Resource type unknown"}</small><strong>{n.service}</strong><span>{n.evidence.map(e=>e.kind).join(" · ")} observation</span><span>Health unknown</span></div>}
 }));
 return <section>
  <span className="product-kicker">Restricted numeric evidence · Read-only</span><h2>Infrastructure topology</h2>
  <p>Anonymous resources appear automatically when approved inventory or request-window observations arrive. Dependencies are unknown; numeric metrics cannot establish service relationships. Observations do not establish current health.</p>
  <button className="secondary" disabled={loading} onClick={()=>setRefresh(v=>v+1)}>Refresh topology</button>
  {error&&<div className="enterprise-alert" role="alert">{error}</div>}
  {snapshot&&<p className="enterprise-meta">Snapshot {format(snapshot.as_of)} · observations since {format(snapshot.since)} · refreshes every 30 seconds while visible</p>}
  {loading&&!snapshot?<Skeleton label="Loading numeric topology" kind="graph"/>:!nodes.length?<p>{error?"No current snapshot.":"No authorized observations in the current evidence window."}</p>:<>
   <div className="graph-command"><div className="graph external-graph"><ReactFlow key={nodes.map(n=>n.id).join(",")} nodes={nodes} edges={[]} colorMode="dark" fitView minZoom={.12} nodesConnectable={false} nodesDraggable={false}><Background color="#454545" gap={24}/><GraphMap nodes={nodes} edges={[]}/><Controls showInteractive={false}/></ReactFlow></div></div>
   <div className="enterprise-list">{snapshot?.nodes.map(n=><article key={key(n)}><strong>{n.service}</strong><p>{n.resource_type??"Resource type unknown"} · Last recorded: {format(n.last_seen)}</p>{n.evidence.map(e=><p className="enterprise-meta" key={e.kind}>{e.source} · {e.kind} · {format(e.last_seen)}</p>)}</article>)}</div>
  </>}
 </section>
}
