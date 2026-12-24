"use client";
import {useEffect,useRef,useState} from "react";
import {Activity,BarChart3,Clock3,Info} from "lucide-react";
import {request,SessionExpiredError} from "../api";
import {Skeleton} from "../../components/brand";
import styles from "./operational-evidence-panel.module.css";

type Coverage={observed_snapshots:number;occupied_hours:number;possible_hour_buckets:number};
type Hour={hour_start:number;samples:number;median:number;minimum:number;maximum:number;complete_hour:boolean};
type Trend={status:"descriptive";earlier_hour_median:number;later_hour_median:number;difference:number;earlier_hours:number;later_hours:number}|{status:"unknown";reason:string};
type Baseline={status:"outside_observed_band"|"within_observed_band";reference_hour:number;reference_median:number;baseline_hours:number;baseline_median:number;baseline_mad:number;robust_score:number}|{status:"unknown";reason:string;baseline_hours?:number};
type Metric={latest_valid_snapshot_value:number|null;last_numeric_at:number|null;last_numeric_value:number|null;last_numeric_age_seconds:number|null;coverage:Coverage;missing_snapshots:number;hourly_history:Hour[];trend:Trend;baseline:Baseline};
type Report={resource:string;window_start:number;window_end:number;latest_valid_snapshot_at:number|null;latest_valid_snapshot_age_seconds:number|null;coverage:Coverage;scan_truncated:boolean;invalid_rows:number;conflicting_timestamps:number;resource_type:string|null;status:"observed"|"unknown";reason:string|null;metrics:Record<string,Metric>};
type MetricDescription={label:string;unit:string;explanation:string};
const definitions:Record<string,MetricDescription>={
 CPUUtilization:{label:"CPU usage",unit:"%",explanation:"Recorded compute utilization; a high or low value alone does not establish saturation or application health."},
 MemoryUtilization:{label:"Memory usage",unit:"%",explanation:"Recorded memory utilization, not a diagnosis of memory pressure."},
 RequestCount:{label:"Request count",unit:"",explanation:"The recorded CloudWatch request statistic for this target; not unique customers, transactions or end-to-end traffic."},
 HTTPCode_Target_5XX_Count:{label:"Target server errors",unit:"",explanation:"Recorded target-generated server errors. Zero is a recorded value, not proof of zero user-facing failures."},
 HealthyHostCount:{label:"Healthy target count",unit:"",explanation:"The load balancer's recorded healthy-target measurement, not application availability."},
 UnHealthyHostCount:{label:"Unhealthy target count",unit:"",explanation:"The load balancer's recorded unhealthy-target measurement; not proof of a particular fault or business impact."},
 TargetResponseTime:{label:"Target response time (p95)",unit:"ms",explanation:"Recorded target response-time percentile. Median of hourly samples is not the percentile of all requests."},
 DatabaseConnections:{label:"Database connections",unit:"",explanation:"Recorded database connections, not the number of users or successful transactions."},
 FreeableMemory:{label:"Available database memory",unit:"GiB",explanation:"Recorded available memory, without a configured capacity threshold."},
 FreeStorageSpace:{label:"Available database storage",unit:"GiB",explanation:"Recorded free storage, without a configured capacity threshold."},
 ReadLatency:{label:"Read latency",unit:"ms",explanation:"Recorded database read latency, not end-to-end request time."},
 WriteLatency:{label:"Write latency",unit:"ms",explanation:"Recorded database write latency, not end-to-end request time."},
 ApproximateNumberOfMessagesVisible:{label:"Messages waiting",unit:"",explanation:"Approximate visible queue messages; no inference about customers or processing causes."},
 ApproximateAgeOfOldestMessage:{label:"Oldest waiting message",unit:"s",explanation:"Approximate recorded age of the oldest available message, not the latency of every message."},
 StatusCheckFailed:{label:"Failed status checks",unit:"",explanation:"Recorded infrastructure status-check statistic, not a service-level health verdict."},
};
const reasons:Record<string,string>={
 incomplete_scan:"Incomplete or conflicting evidence prevents a defensible comparison.",
 insufficient_hourly_observations:"Not enough complete hourly buckets with multiple numeric observations in both halves.",
 no_recent_completed_hour:"No sufficiently recent completed hour is available for comparison.",
 insufficient_recent_baseline:"Not enough well-distributed recent baseline hours.",
 zero_baseline_dispersion:"The baseline has zero measured variation; a robust comparison is not defined.",
 unstable_baseline_dispersion:"The baseline variation could not support a stable comparison.",
 conflicting_resource_types:"Conflicting resource types prevent a reliable analysis.",
 no_valid_observations:"No valid numeric snapshots were found in this effective window.",
};
const finite=(v:unknown):v is number=>typeof v==="number"&&Number.isFinite(v);
const nonnegative=(v:unknown):v is number=>finite(v)&&v>=0;
const utcTime=(n:unknown):n is number=>finite(n)&&n>=0&&n*1000<=8.64e15;
const timestamp=(n:number|null)=>utcTime(n)&&n>0?new Date(n*1000).toLocaleString():"Unknown";
const hourText=(n:number)=>new Date(n*1000).toISOString().slice(0,16).replace("T"," ")+" UTC";
const age=(n:number|null)=>!nonnegative(n)?"Unknown":n<60?"Less than a minute":n<3600?Math.floor(n/60)+" min":n<86400?Math.floor(n/3600)+" hr":Math.floor(n/86400)+" days";
function value(n:unknown,unit:string){
 if(!finite(n))return "Unknown";
 const scaled=unit==="ms"?n*1000:unit==="GiB"?n/1024**3:n;
 if(!finite(scaled))return "Unknown";
 const formatted=scaled!==0&&Math.abs(scaled)<0.001?scaled.toPrecision(3):scaled.toLocaleString(undefined,{maximumFractionDigits:3});
 return formatted+(unit==="%"?"%":unit?" "+unit:"");
}
function coverageText(coverage:Coverage){return coverage&&nonnegative(coverage.occupied_hours)&&nonnegative(coverage.possible_hour_buckets)?coverage.occupied_hours+" / "+coverage.possible_hour_buckets+" occupied hour buckets":"Unknown coverage"}
function reasonText(reason:unknown){return typeof reason==="string"?reasons[reason]??"Evidence does not support this comparison.":"Evidence does not support this comparison."}
function alignedHour(n:unknown):n is number{return utcTime(n)&&Number.isInteger(n)&&n%3600===0}
function validHours(rows:Hour[],start:number,end:number){
 if(!Array.isArray(rows)||rows.length>169)return {points:[] as Hour[],invalid:true};
 const counts=new Map<number,number>();
 for(const h of rows)if(h&&alignedHour(h.hour_start))counts.set(h.hour_start,(counts.get(h.hour_start)??0)+1);
 const points=rows.filter(row=>row&&alignedHour(row.hour_start)&&counts.get(row.hour_start)===1&&row.hour_start<end&&row.hour_start+3600>start&&Number.isSafeInteger(row.samples)&&row.samples>0&&typeof row.complete_hour==="boolean"&&row.complete_hour===(row.hour_start>=start&&row.hour_start+3600<=end)&&nonnegative(row.minimum)&&nonnegative(row.median)&&nonnegative(row.maximum)&&row.minimum<=row.median&&row.median<=row.maximum).sort((a,b)=>a.hour_start-b.hour_start).slice(0,169);
 return {points,invalid:rows.length!==points.length};
}
function HourlyChart({hours,start,end,description}:{hours:Hour[];start:number;end:number;description:MetricDescription}){
 if(!hours.length)return <p className={styles.empty}>No numeric hourly observations for this metric.</p>;
 const low=Math.min(...hours.map(h=>h.minimum)),high=Math.max(...hours.map(h=>h.maximum));
 const bottom=low===high?Math.max(0,low-1):low,top=low===high?high+1:high;
 const first=Math.floor(start/3600)*3600,last=Math.max(first+3600,Math.ceil(end/3600)*3600);
 const x=(t:number)=>20+300*(t+1800-first)/(last-first),y=(n:number)=>100-80*(n-bottom)/(top-bottom);
 const paths:string[]=[];let current="",prior:number|null=null;
 for(const h of hours){if(!h.complete_hour||prior===null||h.hour_start-prior!==3600){if(current)paths.push(current);current="";}if(h.complete_hour)current+=(current?" L":"M")+x(h.hour_start).toFixed(2)+" "+y(h.median).toFixed(2);if(!h.complete_hour&&current){paths.push(current);current="";}prior=h.complete_hour?h.hour_start:null;}
 if(current)paths.push(current);
 return <><div className={styles.chartLabel}><span>{value(high,description.unit)}</span><span>Hourly median · observed min–max</span></div><svg className={styles.chart} role="img" aria-label={description.label+" hourly median and observed minimum to maximum; "+hours.length+" occupied numeric hour buckets; missing hours are gaps"} viewBox="0 0 340 118" preserveAspectRatio="none">
 {[20,60,100].map(v=><line key={v} x1="20" x2="320" y1={v} y2={v} stroke="#403440" strokeDasharray="3 5"/>)}
 {hours.map(h=><line key={h.hour_start} x1={x(h.hour_start)} x2={x(h.hour_start)} y1={y(h.minimum)} y2={y(h.maximum)} stroke={h.complete_hour?"#a983d8":"#8c8190"} strokeOpacity=".7" strokeWidth="4" strokeLinecap="round" strokeDasharray={h.complete_hour?undefined:"2 3"}><title>{hourText(h.hour_start)}: {value(h.minimum,description.unit)} to {value(h.maximum,description.unit)}</title></line>)}
 {paths.map((d,i)=><path key={i} d={d} fill="none" stroke="#ff77c5" strokeWidth="2" vectorEffect="non-scaling-stroke"/>)}
 {hours.map(h=><circle key={h.hour_start} cx={x(h.hour_start)} cy={y(h.median)} r={h.complete_hour?2.6:2} fill={h.complete_hour?"#ffa3d7":"#151017"} stroke="#ffa3d7"><title>{hourText(h.hour_start)}: median {value(h.median,description.unit)}, {h.samples} samples{h.complete_hour?"":"; partial hour"}</title></circle>)}
 </svg><div className={styles.chartLabel}><span>{value(low,description.unit)}</span><span>{hourText(first)} to {hourText(last)}</span></div><div className={styles.chartLegend}><span><i/> Median</span><span><i/> Observed min–max</span><span>Hollow marker = partial hour</span><span>Gaps = no numeric observations</span></div></>
}
function MetricCard({id,metric,report}:{id:string;metric:Metric;report:Report}){
 const description=definitions[id],validated=validHours(metric.hourly_history,report.window_start,report.window_end),hours=validated.points;
 const trend=metric.trend,baseline=metric.baseline,incomplete=report.scan_truncated||report.invalid_rows>0||report.conflicting_timestamps>0||validated.invalid;
 const compared=!incomplete&&trend?.status==="descriptive"&&finite(trend.earlier_hour_median)&&finite(trend.later_hour_median)&&finite(trend.difference)&&trend.earlier_hours>=4&&trend.later_hours>=4;
 const robust=!incomplete&&(baseline?.status==="outside_observed_band"||baseline?.status==="within_observed_band")&&finite(baseline.reference_median)&&finite(baseline.baseline_median)&&finite(baseline.robust_score)&&baseline.baseline_hours>=12&&alignedHour(baseline.reference_hour)&&hours.some(h=>h.complete_hour&&h.samples>=2&&h.hour_start===baseline.reference_hour&&h.median===baseline.reference_median);
 return <article className={styles.metric}><div className={styles.metricHeader}><div><small>{description.label}</small><h4>{value(metric.latest_valid_snapshot_value,description.unit)}</h4><p>{nonnegative(metric.latest_valid_snapshot_value)?"Latest valid snapshot value":"No numeric value in latest valid snapshot"}</p></div><span className={styles.badge}>{coverageText(metric.coverage)}</span></div>
 <p>{description.explanation}</p>
 <div className={styles.meta}><div><small>Last available numeric value</small><strong>{value(metric.last_numeric_value,description.unit)}</strong><span>{timestamp(metric.last_numeric_at)} · {age(metric.last_numeric_age_seconds)} old at report time</span></div><div><small>Missing snapshots</small><strong>{nonnegative(metric.missing_snapshots)?metric.missing_snapshots:"Unknown"}</strong><span>{nonnegative(metric.coverage?.observed_snapshots)?metric.coverage.observed_snapshots:"Unknown"} numeric snapshots</span></div></div>
 {validated.invalid&&<p className={styles.warning} role="status">Some hourly observations could not be validated and were omitted. Comparisons are unknown.</p>}
 <HourlyChart hours={hours} start={report.window_start} end={report.window_end} description={description}/>
 <div className={styles.comparison}><strong>Change over the window</strong>{compared?<p>Earlier-hour median {value(trend.earlier_hour_median,description.unit)}; later-hour median {value(trend.later_hour_median,description.unit)}; difference {value(trend.difference,description.unit)}. Descriptive, not a forecast or significance test.</p>:<p>{incomplete?"Incomplete evidence; comparison unknown.":reasonText(trend?.status==="unknown"?trend.reason:null)}</p>}
 <strong>Comparison with recent baseline</strong>{robust?<p><span className={styles.band} data-outside={baseline.status==="outside_observed_band"}>{baseline.status==="outside_observed_band"?"Deviation candidate":"Within observed band"}</span> Reference hour {hourText(baseline.reference_hour)} median {value(baseline.reference_median,description.unit)} versus baseline median {value(baseline.baseline_median,description.unit)} from {baseline.baseline_hours} eligible hours. This is a nonseasonal descriptive comparison, not a health or cause assessment.</p>:<p>{incomplete?"Incomplete evidence; comparison unknown.":reasonText(baseline?.status==="unknown"?baseline.reason:null)}</p>}</div>
 {hours.length>0&&<details><summary>Hourly numeric table</summary><div className={styles.tableWrap}><table><caption>{description.label}, UTC hours</caption><thead><tr><th scope="col">UTC hour</th><th scope="col">Samples</th><th scope="col">Median</th><th scope="col">Min</th><th scope="col">Max</th></tr></thead><tbody>{hours.map(h=><tr key={h.hour_start}><th scope="row">{hourText(h.hour_start)}{h.complete_hour?"":" (partial)"}</th><td>{h.samples}</td><td>{value(h.median,description.unit)}</td><td>{value(h.minimum,description.unit)}</td><td>{value(h.maximum,description.unit)}</td></tr>)}</tbody></table></div></details>}</article>
}
export default function OperationalEvidencePanel({token,workspace,resource}:{token:string;workspace:string;resource:string}){
 const [range,setRange]=useState(24),[report,setReport]=useState<Report|null>(null),[loading,setLoading]=useState(false),[error,setError]=useState("");
 const active=useRef(true),pending=useRef(false),controller=useRef<AbortController|null>(null);
 useEffect(()=>{active.current=true;return()=>{active.current=false;controller.current?.abort();}},[]);
 const load=async()=>{
  if(pending.current)return;pending.current=true;const read=new AbortController();controller.current=read;setLoading(true);setReport(null);setError("");
  try{
   const result=await request<Report>("/v1/monitor/evidence/"+encodeURIComponent(resource)+"?hours="+range,token,undefined,workspace,undefined,read.signal);
   if(!active.current||read.signal.aborted)return;
   if(result?.resource!==resource||!utcTime(result.window_start)||!utcTime(result.window_end)||result.window_end<result.window_start||result.window_end-result.window_start>range*3600+1||!result.coverage||!result.metrics||!["observed","unknown"].includes(result.status))throw new Error("Unexpected evidence schema");
   setReport(result);
  }catch(e){if(active.current&&!read.signal.aborted&&!(e instanceof SessionExpiredError))setError("Operational evidence is unavailable. Retry this selected resource.");}
  finally{if(controller.current===read){controller.current=null;pending.current=false;if(active.current)setLoading(false);}}
 };
 const shown=report?.status==="observed"?Object.entries(report.metrics).filter(([name,m])=>Object.hasOwn(definitions,name)&&m&&typeof m==="object"):[];
 return <section className={styles.panel} aria-label="Operational evidence">
 <div className={styles.heading}><div><span className="product-kicker">ON-DEMAND LOCAL ANALYTICS</span><h3><BarChart3 size={20} aria-hidden="true"/> Operational evidence</h3><p>Review the selected resource's recorded values, coverage and comparisons. No cloud query or AI inference is made.</p></div><span className={styles.badge}><Info size={14} aria-hidden="true"/> Read-only · {resource}</span></div>
 <div className={styles.controls}><label>Evidence lookback<select value={range} disabled={loading} onChange={e=>{setRange(Number(e.target.value));setReport(null);setError("");}}><option value="6">Last 6 hours</option><option value="24">Last 24 hours</option><option value="72">Last 3 days</option><option value="168">Last 7 days</option></select></label><button className="secondary" onClick={load} disabled={loading}>{report?"Refresh evidence":"Analyze selected resource"} <Activity size={16} aria-hidden="true"/></button></div>
 {loading?<Skeleton label="Loading operational evidence" kind="metrics"/>:error?<div className="enterprise-alert" role="alert">{error}</div>:!report?<p className={styles.empty}>Choose a window and analyze when you need more detail. Only the selected resource is requested.</p>:<>
 <div className={styles.coverage}><div><Clock3 size={17} aria-hidden="true"/><small>Latest valid observation</small><strong>{timestamp(report.latest_valid_snapshot_at)}</strong><span>{age(report.latest_valid_snapshot_age_seconds)} old at report time</span></div><div><Activity size={17} aria-hidden="true"/><small>Observed time coverage</small><strong>{coverageText(report.coverage)}</strong><span>{nonnegative(report.coverage.observed_snapshots)?report.coverage.observed_snapshots:"Unknown"} valid snapshots · not expected poll coverage</span></div></div>
 <p className={styles.note}>Effective window: {timestamp(report.window_start)} to {timestamp(report.window_end)}. A recent observation is evidence of collection, not a health verdict. Business outcomes and causes are not observable in this restricted scope.</p>
 {(report.scan_truncated||report.invalid_rows>0||report.conflicting_timestamps>0)&&<div className={styles.warning} role="status">Some evidence was incomplete or ambiguous. {report.scan_truncated?"The scan was bounded and truncated. ":""}{report.invalid_rows>0?report.invalid_rows+" invalid rows excluded. ":""}{report.conflicting_timestamps>0?report.conflicting_timestamps+" conflicting timestamps excluded. ":""}Comparisons are unknown.</div>}
 {shown.length?<div className={styles.metrics}>{shown.map(([id,m])=><MetricCard key={id} id={id} metric={m} report={report}/>)}</div>:<p className={styles.empty}>{reasonText(report.reason)}</p>}
 </>}
 </section>
}
