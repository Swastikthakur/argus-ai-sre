import type {SVGProps} from "react";

/** Routed iris: an original ARGUS mark. Branches suggest multiple observations converging. */
export function ArgusMark({size=32,className="",...props}:SVGProps<SVGSVGElement>&{size?:number}){
 return <svg width={size} height={size} viewBox="0 0 40 40" fill="none" className={"argus-mark "+className} aria-hidden="true" focusable="false" {...props}>
  <path d="M3 20C8.8 11.5 14.2 8 20 8s11.2 3.5 17 12c-5.8 8.5-11.2 12-17 12S8.8 28.5 3 20Z" stroke="currentColor" strokeWidth="2.05" strokeLinejoin="round"/>
  <path d="M20 13.4a6.6 6.6 0 1 1 0 13.2 6.6 6.6 0 0 1 0-13.2Z" stroke="currentColor" strokeWidth="2" className="iris-ring"/>
  <path d="M20 17.4v5.2M17.4 20h5.2" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round"/>
  <path d="M4.2 7.3V4h7.2M35.8 32.7V36h-7.2" stroke="currentColor" strokeWidth="2" strokeLinecap="round"/>
 </svg>
}
export function ArgusLoading({label="Loading ARGUS",inline=false}:{label?:string;inline?:boolean}){
 return <div className={"argus-loading"+(inline?" inline":"")} role="status" aria-live="polite"><ArgusMark size={inline?22:41} className="mark-active"/><span>{label}</span></div>
}
export function Skeleton({label="Loading observations",kind="list"}:{label?:string;kind?:"list"|"metrics"|"graph"|"form"}){
 return <div className="argus-skeleton" data-kind={kind} aria-busy="true"><ArgusLoading label={label} inline/><div className="skeleton-layout" aria-hidden="true">{kind==="graph"?<><div className="skeleton-graph"><i/><i/><i/><i/></div><div className="skeleton-inspector"><i/><i/><i/><i/></div></>:kind==="metrics"?<>{[1,2,3].map(n=><div className="skeleton-metric" key={n}><i/><i/></div>)}<div className="skeleton-wide"><i/><i/><i/></div></>:kind==="form"?<>{[1,2,3].map(n=><div className="skeleton-field" key={n}><i/><i/></div>)}</>:<>{[1,2,3,4].map(n=><div className="skeleton-row" key={n}><i/><i/><i/></div>)}</>}</div></div>
}
