"use client";
import {useEffect,useMemo,useState} from "react";
import {ArrowRight,Cloud,Database,Activity,Layers,Server,Clock3,ChartNoAxesCombined,ShieldCheck} from "lucide-react";
import {request} from "../api";
import {Skeleton} from "../../components/brand";
import styles from "./restricted-overview.module.css";
import OperationalEvidencePanel from "./operational-evidence-panel";

type Resource={namespace:string;service:string;last_seen:number;metadata:Record<string,unknown>};
type Signal={source:string;kind:string;namespace:string;service:string;observed:number;payload:Record<string,unknown>};
type Props={token:string;workspace:string;workspaceName:string;operator:boolean;refreshEpoch:number;openInfrastructure:()=>void;openMetrics:()=>void;openTopology:()=>void};
const key=(r:{namespace:string;service:string})=>r.namespace+"/"+r.service;
const numerical=(v:unknown):v is number=>typeof v==="number"&&Number.isFinite(v)&&v>=0;
const validTime=(v:unknown):v is number=>numerical(v)&&v>0;
const timestamp=(v:number)=>new Date(v*1000).toLocaleString();
const names:Record<string,string>={alb:"Load balancers",ecs:"Container services",rds:"Databases",sqs:"Queue services",ec2:"Virtual servers"};
const metricInfo:Record<string,[string,string]>={CPUUtilization:["CPU usage","%"],MemoryUtilization:["Memory usage","%"],RequestCount:["Requests (recorded statistic)",""],HTTPCode_Target_5XX_Count:["Target server errors",""],HealthyHostCount:["Healthy target count",""],UnHealthyHostCount:["Unhealthy target count",""],TargetResponseTime:["Target response time (p95)","s"],DatabaseConnections:["Database connections",""],FreeableMemory:["Available database memory","bytes"],FreeStorageSpace:["Available database storage","bytes"],ReadLatency:["Read latency","s"],WriteLatency:["Write latency","s"],ApproximateNumberOfMessagesVisible:["Messages waiting",""],ApproximateAgeOfOldestMessage:["Oldest waiting message","s"],StatusCheckFailed:["Failed status checks",""]};
const metrics=(r:Resource)=>r.metadata?.metrics&&typeof r.metadata.metrics==="object"&&!Array.isArray(r.metadata.metrics)?Object.fromEntries(Object.entries(r.metadata.metrics).filter(([,v])=>numerical(v))) as Record<string,number>:{};
const missing=(r:Resource)=>Array.isArray(r.metadata?.missing)?r.metadata.missing.filter((v):v is string=>typeof v==="string"):[];
const resourceType=(r:Resource)=>typeof r.metadata?.resource_type==="string"?r.metadata.resource_type:"Unknown";
const number=(v:number,unit="")=>unit==="bytes"?(v/1024**3).toLocaleString(undefined,{maximumFractionDigits:2})+" GiB":v.toLocaleString(undefined,{maximumFractionDigits:3})+(unit==="%"?"%":unit?" "+unit:"");
const age=(v:number)=>Math.max(0,Date.now()/1000-v);
const ageLabel=(v:number)=>!validTime(v)?"Unknown":v>Date.now()/1000?"Timestamp ahead of local clock":age(v)<60?"Less than a minute ago":age(v)<3600?Math.floor(age(v)/60)+" min ago":age(v)<86400?Math.floor(age(v)/3600)+" hr ago":Math.floor(age(v)/86400)+" days ago";
type Sample={at:number,value:number|null};
function Trend({name,samples}:{name:string;samples:Sample[]}){
 const [label,unit]=metricInfo[name]??[name,""],values=samples.filter((p):p is {at:number;value:number}=>p.value!==null);
 if(!values.length)return <article className={styles.metric}><small>{label}</small><h3>Unknown</h3><p>No numeric samples in the returned history.</p></article>;
 const min=Math.min(...values.map(p=>p.value)),max=Math.max(...values.map(p=>p.value)),low=min===max?Math.max(0,min-1):min,high=min===max?max+1:max;
 const start=samples[0].at,end=samples[samples.length-1].at, x=(at:number)=>end===start?160:16+288*(at-start)/(end-start),y=(v:number)=>94-78*(v-low)/(high-low);
 const paths:string[]=[];let path="";
 for(const point of samples){if(point.value===null){if(path)paths.push(path);path="";continue;}path+=(path?" L":"M")+x(point.at).toFixed(2)+" "+y(point.value).toFixed(2);}
 if(path)paths.push(path);
 const latest=samples[samples.length-1];
 return <article className={styles.metric}><small>{label}</small><h3>{latest.value!==null?number(latest.value,unit):"Unknown"}</h3><p>{latest.value!==null?"Last recorded sample":"Missing from latest sample"} · {timestamp(latest.at)}</p>
 <svg className={styles.chart} role="img" aria-label={label+" historical plot; "+values.length+" recorded samples, "+(samples.length-values.length)+" missing, minimum "+number(min,unit)+", maximum "+number(max,unit)} viewBox="0 0 320 110" preserveAspectRatio="none">
 {[16,55,94].map(v=><line key={v} x1="16" x2="304" y1={v} y2={v} stroke="#3a3037" strokeDasharray="3 5"/>)}
 {paths.map((d,i)=><path key={i} d={d} fill="none" stroke="#ff73c1" strokeWidth="2" vectorEffect="non-scaling-stroke"/>)}
 {values.map(p=><circle key={p.at} cx={x(p.at)} cy={y(p.value)} r="3" fill="#ff9bd2"><title>{timestamp(p.at)}: {number(p.value,unit)}</title></circle>)}
 </svg><div className={styles.chartCaption}><span>{values.length} samples · {samples.length-values.length} missing</span><span>{number(min,unit)} – {number(max,unit)}</span></div>
 <details><summary>Recorded values</summary><div className={styles.table}>{samples.slice().reverse().map(p=><div key={p.at}><span>{timestamp(p.at)}</span><strong>{p.value===null?"Unknown":number(p.value,unit)}</strong></div>)}</div></details></article>
}
function Composition({groups,total}:{groups:[string,Resource[]][];total:number}){
 if(!total)return null;
 const palette=["#ff73c1","#ad8cff","#75c9ff","#74e0c1","#f9c97a","#c4b4c8"];
 let offset=0;
 return <div className={styles.composition}><div><h3>Resource composition</h3><p>Distribution of actual recorded resources, not usage or health.</p><svg viewBox="0 0 130 130" role="img" aria-label={"Recorded resource composition: "+groups.map(([type,rows])=>(names[type]??type)+" "+rows.length).join(", ")} className={styles.donut}><circle cx="65" cy="65" r="49" fill="none" stroke="#392b36" strokeWidth="15"/>{groups.map(([type,rows],i)=>{const portion=100*rows.length/total,start=offset;offset+=portion;return <circle key={type} cx="65" cy="65" r="49" pathLength="100" fill="none" stroke={palette[i%palette.length]} strokeWidth="15" strokeDasharray={portion+" "+(100-portion)} strokeDashoffset={-start} transform="rotate(-90 65 65)"><title>{names[type]??type}: {rows.length} of {total}</title></circle>})}<text x="65" y="62" textAnchor="middle" fill="#f5edf3" fontSize="24" fontWeight="650">{total}</text><text x="65" y="77" textAnchor="middle" fill="#c4b8c0" fontSize="8">RECORDED</text></svg></div><div className={styles.legend}>{groups.map(([type,rows],i)=><div key={type}><span><i style={{backgroundColor:palette[i%palette.length]}} aria-hidden="true"/>{names[type]??type}</span><strong>{rows.length} / {total}</strong><div className={styles.bar} aria-hidden="true"><span style={{width:100*rows.length/total+"%",backgroundColor:palette[i%palette.length]}}/></div></div>)}</div></div>
}
export default function RestrictedOverview({token,workspace,workspaceName,operator,refreshEpoch,openInfrastructure,openMetrics,openTopology}:Props){
 const [resources,setResources]=useState<Resource[]>([]),[history,setHistory]=useState<Signal[]>([]),[selected,setSelected]=useState("");
 const [historyFor,setHistoryFor]=useState("");
 const [loading,setLoading]=useState(true),[historyLoading,setHistoryLoading]=useState(false),[error,setError]=useState(""),[historyError,setHistoryError]=useState("");
 const [now,setNow]=useState(()=>Date.now()/1000);
 useEffect(()=>{const timer=setInterval(()=>setNow(Date.now()/1000),30_000);return()=>clearInterval(timer)},[]);
 useEffect(()=>{let active=true,pending=false;
 const refresh=async(initial=false)=>{
  if(pending||!active)return;
  pending=true;if(initial){setLoading(true);setError("");setResources([]);setHistory([]);}
  try{
   const rows=await request<Resource[]>("/v1/monitor/services",token,undefined,workspace);
   if(!active)return;
   const sorted=rows.filter(r=>validTime(r.last_seen)&&r.last_seen<=Date.now()/1000&&r.metadata&&typeof r.metadata==="object").sort((a,b)=>key(a).localeCompare(key(b)));
   setResources(previous=>JSON.stringify(previous)===JSON.stringify(sorted)?previous:sorted);
   setSelected(previous=>sorted.some(r=>key(r)===previous)?previous:sorted[0]?key(sorted[0]):"");setError("");
  }catch{if(active){setResources([]);setSelected("");setError("Resource observations could not be loaded. Refresh this view.");}}
  finally{pending=false;if(active)setLoading(false);}
 };
 void refresh(true);const timer=setInterval(()=>{if(!document.hidden)void refresh()},30000);
 return()=>{active=false;clearInterval(timer)};
 },[token,workspace,refreshEpoch]);
 const chosen=resources.find(r=>key(r)===selected);
 useEffect(()=>{let active=true;setHistory([]);setHistoryFor("");setHistoryError("");if(!chosen){setHistoryLoading(false);return;}setHistoryLoading(true);
  const query="/v1/monitor/signals?namespace="+encodeURIComponent(chosen.namespace)+"&service="+encodeURIComponent(chosen.service);
  request<Signal[]>(query,token,undefined,workspace).then(rows=>{if(active)setHistory(rows.filter(r=>r.source==="cloudwatch"&&r.kind==="inventory"&&key(r)===key(chosen)&&validTime(r.observed)&&r.observed<=Date.now()/1000&&r.payload?.resource_type===resourceType(chosen)))})
  .catch(()=>{if(active)setHistoryError("Recorded history is unavailable. Refresh and try again.");}).finally(()=>{if(active){setHistoryFor(key(chosen));setHistoryLoading(false)}});return()=>{active=false};
 },[token,workspace,selected,refreshEpoch,chosen]);
 const grouped=useMemo(()=>Object.entries(resources.reduce<Record<string,Resource[]>>((groups,row)=>{(groups[resourceType(row)]??=[]).push(row);return groups;},{})).sort(([a],[b])=>a.localeCompare(b)),[resources]);
 const recorded=resources.filter(r=>Object.keys(metrics(r)).length>0),incomplete=resources.filter(r=>missing(r).length||!Object.keys(metrics(r)).length);
 const latest=resources.length?Math.max(...resources.map(r=>r.last_seen)):null;
 // One-shot collection does not define a live freshness SLA. Age is descriptive, not a health threshold.
 const older=resources.filter(r=>now-r.last_seen>=3600).length;
 const timeline=useMemo(()=>{
  const rows=new Map<number,Record<string,unknown>|null>();
  for(const r of history){if(key(r)!==selected)continue;const v=r.payload.metrics;const snapshot=v&&typeof v==="object"&&!Array.isArray(v)?v as Record<string,unknown>:{};if(rows.has(r.observed)){rows.set(r.observed,null);continue;}rows.set(r.observed,snapshot);}
  if(chosen&&!rows.has(chosen.last_seen))rows.set(chosen.last_seen,metrics(chosen));
  return Array.from(rows.entries()).sort(([a],[b])=>a-b);
 },[history,selected,chosen]);
 const metricNames=chosen?Array.from(new Set([...Object.keys(metrics(chosen)),...missing(chosen),...timeline.flatMap(([,v])=>v?Object.keys(v):[])])):[];

 return <section className={styles.overview} aria-labelledby="overview-heading">
 <div className={styles.hero}><div><span className="product-kicker">PRIVATE WORKSPACE · METRICS ONLY</span><h2 id="overview-heading">{workspaceName} overview</h2><p>Understand the infrastructure measurements your company has shared. No live health claim, business transactions, or customer records.</p></div><span className={styles.mode}><ShieldCheck size={16}/> Read-only</span></div>
 {loading?<Skeleton label="Loading workspace overview" kind="metrics"/>:error?<div role="alert" className="enterprise-alert">{error}</div>:<>
 <div className={styles.kpis} aria-label="Recorded coverage">
 {[{icon:Layers,label:"Observed resources",value:String(resources.length),description:"Previously recorded, not active count"},{icon:Cloud,label:"With numeric values",value:String(recorded.length),description:"From last resource measurements"},{icon:Activity,label:"Incomplete observations",value:String(incomplete.length),description:"Missing one or more measurements"},{icon:Clock3,label:"Latest recorded sample",value:latest?ageLabel(latest):"Not yet",description:latest?timestamp(latest):"No observations received"}].map(card=><article key={card.label}><card.icon size={18} aria-hidden="true"/><small>{card.label}</small><h3>{card.value}</h3><p>{card.description}</p></article>)}
 </div>
 <div className={styles.summary}><div className={styles.summaryTitle}><ChartNoAxesCombined size={20}/><h3>What the evidence tells us</h3></div>{resources.length?<><p>ARGUS has recorded {resources.length} infrastructure {resources.length===1?"resource":"resources"} across {grouped.length} {grouped.length===1?"type":"types"}. {recorded.length} have numeric values and {incomplete.length} have incomplete measurements. {older>0?older+(older===1?" resource observation is":" resource observations are")+" at least an hour old. ":""}Current service health is unknown; these snapshots do not prove the application is working or failing.</p><p>Business outcomes such as sign-ups, payments, admissions or customer satisfaction are not available from this restricted metric scope. No business KPI or root cause can be inferred.</p></>:<><p>No recorded measurements are available. There is no evidence to assess current health, usage, or business outcomes.</p><button className="secondary" onClick={openInfrastructure}>{operator?"Set up or check connection":"View connection details"} <ArrowRight size={16}/></button></>}</div>
 {resources.length>0&&<><div className={styles.sectionHeading}><div><h3>Resource inventory</h3><p>Grouped by the actual recorded resource type. Current health is unknown.</p></div><button className="secondary" onClick={openTopology}>Observed topology <ArrowRight size={16}/></button></div><Composition groups={grouped} total={resources.length}/><div className={styles.groups}>{grouped.map(([type,rows])=><article key={type}><div className={styles.groupHead}>{type==="rds"?<Database size={20}/>:type==="ecs"||type==="ec2"?<Server size={20}/>:<Cloud size={20}/>}<strong>{names[type]??type}</strong><span>{rows.length}</span></div>{rows.map(r=><button key={key(r)} className={styles.resource} aria-pressed={selected===key(r)} onClick={()=>setSelected(key(r))}><span>{r.service}<small>{ageLabel(r.last_seen)} · {missing(r).length?missing(r).length+" missing":"Recorded"}</small></span><ArrowRight size={15}/></button>)}</article>)}</div>
 <div className={styles.sectionHeading}><div><h3>Recorded metric trends</h3><p>Actual observations ordered by time. Missing values remain unknown; no interpolated samples.</p></div><button className="secondary" onClick={openMetrics}>Detailed metrics <ArrowRight size={16}/></button></div>
 <label>Choose resource<select value={selected} onChange={e=>setSelected(e.target.value)}>{resources.map(r=><option key={key(r)} value={key(r)}>{r.service} · {names[resourceType(r)]??resourceType(r)}</option>)}</select></label>
 {chosen&&<OperationalEvidencePanel key={workspace+":"+chosen.service} token={token} workspace={workspace} resource={chosen.service}/>}
 {(historyLoading||historyFor!==selected)?<Skeleton label="Loading resource observation history" kind="metrics"/>:!timeline.length?<p>No historical inventory samples were returned for this resource. Last inventory snapshot is available in Detailed metrics.</p>:<>{historyError&&<div className="enterprise-alert" role="alert">{historyError} Showing the last available inventory snapshot only.</div>}<p className="enterprise-meta">{timeline.length} recorded {timeline.length===1?"timestamp":"timestamps"} from the latest inventory and up to 100 stored signals. {timestamp(timeline[0][0])} to {timestamp(timeline[timeline.length-1][0])}. History is bounded by retention; gaps are not zeroes.</p><div className={styles.trends}>{metricNames.map(name=><Trend key={name} name={name} samples={timeline.map(([at,v])=>({at,value:numerical(v?.[name])?v![name] as number:null}))}/>)}</div></>}
 </>}
 </>}
 <div className={styles.footer}><span>Read-only records · Rechecks saved observations every 30 seconds while visible; no AWS request.</span><button className="secondary" onClick={openInfrastructure}>Connection details <ArrowRight size={15}/></button></div>
 </section>
}
