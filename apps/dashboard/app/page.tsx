import Link from "next/link";
import {ArgusMark} from "../components/brand";
import {Activity,ArrowRight,GitBranch,ShieldCheck,Terminal,Network} from "lucide-react";

const docs="https://github.com/Swastikthakur/argus-ai-sre/blob/main/docs/self-hosted.md";
const lifecycle=[
  {step:"01",title:"Observe",body:"Connect scoped telemetry. See what the system actually reported."},
  {step:"02",title:"Investigate",body:"Compare hypotheses against traces, signals, and deployment evidence."},
  {step:"03",title:"Approve",body:"Review the scope, risk, preconditions, and rollback of proposed actions."},
  {step:"04",title:"Verify",body:"Measure the outcome against fresh observations and retain the audit trail."},
];

function TopologyPreview(){
  return <figure className="product-preview" aria-labelledby="preview-title">
    <div className="preview-header"><div><Network size={16}/><strong id="preview-title">Service topology</strong></div><span><span className="preview-dot"/> Synthetic commerce</span></div>
    <div className="preview-main"><svg className="preview-map" viewBox="0 0 600 336" role="img" aria-labelledby="map-title map-desc">
      <title id="map-title">Declared demo service dependencies</title><desc id="map-desc">The gateway connects to users and orders. Orders connects to inventory, payments and notifications. No live status or customer data is shown.</desc>
      <defs><pattern id="grid" width="20" height="20" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r=".9" fill="#292929" opacity=".65"/></pattern></defs>
      <rect width="600" height="336" fill="url(#grid)"/>
      <g className="preview-connections" fill="none" stroke="#888888" strokeWidth="1.6" strokeLinejoin="round"><path d="M166 168H204Q214 168 214 158V70Q214 60 224 60H252"/><path className="preview-route" d="M166 168H252"/><path d="M380 168H410Q420 168 420 158V70Q420 60 430 60H458"/><path className="preview-route" d="M380 168H458"/><path d="M380 168H410Q420 168 420 178V268Q420 278 430 278H458"/></g>
      {[[38,137,"Gateway","ENTRY"],[252,29,"Users","SERVICE"],[252,137,"Orders","SERVICE"],[458,29,"Inventory","SERVICE"],[458,137,"Payments","SERVICE"],[458,247,"Notifications","SERVICE"]].map(([x,y,name,kind])=><g key={name} className={name==="Orders"?"preview-selected-service":undefined}><rect x={x} y={y} width="128" height="62" rx="6" fill={name==="Orders"?"#1A1A1A":"#121212"} stroke={name==="Orders"?"#FF3DAA":"#454545"}/><text x={Number(x)+12} y={Number(y)+19} fill="#A3A3A3" fontSize="9" letterSpacing="1">{kind}</text><text x={Number(x)+12} y={Number(y)+42} fill="#F5F5F5" fontSize="14" fontWeight="600">{name}</text></g>)}
    </svg><aside className="preview-inspector"><span>SELECTED SERVICE</span><h3>Orders</h3><p>Dependencies</p><ul><li>Inventory</li><li>Payments</li><li>Notifications</li></ul><div className="preview-rule"/><p>Evidence</p><div className="preview-unknown">No live observations in this illustration.</div></aside></div>
    <figcaption><span><i className="preview-edge"/> Declared dependency <i className="preview-edge selected"/> Selected service path</span><span>Architecture illustration · not live telemetry</span></figcaption>
  </figure>
}
export default function Home(){
 return <main className="product">
  <header className="product-nav"><Link href="/" className="product-brand"><ArgusMark size={30}/><span>ARGUS<small>Site reliability</small></span></Link><nav aria-label="Product navigation"><a href="#capabilities">Capabilities</a><a href="#deployment">Deployment</a><a href={docs}>Documentation</a></nav><Link className="product-button outline" href="/console">Enterprise console <ArrowRight size={16}/></Link></header>
  <section className="product-hero"><div className="product-hero-copy"><span className="product-kicker">Incident response for your infrastructure</span><h1>Operate with evidence.<br/>Recover with control.</h1><p>See how a failure spreads. Investigate against observed telemetry, then approve and verify recovery in an isolated, auditable workflow.</p><div className="product-actions"><Link href="/demo" className="product-button">Try Demo <ArrowRight size={18}/></Link><Link href="/console" className="product-text-link">Open enterprise console <ArrowRight size={16}/></Link></div><p className="product-note">No credentials required for the synthetic laboratory.</p></div><TopologyPreview/></section>
  <section id="capabilities" className="product-section"><div className="section-intro"><span className="product-kicker">The incident lifecycle</span><h2>Every decision has an evidence trail.</h2><p>One deliberate workflow, from detection to verified outcomes.</p></div><ol className="product-lifecycle">{lifecycle.map(item=><li key={item.step}><span className="lifecycle-step">{item.step}</span><div><h3>{item.title}</h3><p>{item.body}</p></div></li>)}</ol></section>
  <section className="product-proof" aria-label="Core controls"><div><ShieldCheck size={19}/><strong>Scoped identities</strong><span>Workspace isolation and explicit approvals</span></div><div><Activity size={19}/><strong>Observed evidence</strong><span>Missing observations remain unknown</span></div><div><GitBranch size={19}/><strong>Audit trail</strong><span>Review operational actions and outcomes</span></div></section>
  <section id="deployment" className="product-deployment"><div className="section-intro"><span className="product-kicker">Deployment</span><h2>Explore a lab. Deploy your own console.</h2><p>The public laboratory contains synthetic traffic. Enterprise infrastructure and identity credentials remain in your authorized installation.</p></div><div className="deployment-options"><article><span className="deployment-icon"><Activity size={24}/></span><h3>Interactive laboratory</h3><p>Generate real demo requests, inject controlled faults, and explore the resulting incident investigation and recovery.</p><Link href="/demo" className="product-text-link">Try the laboratory <ArrowRight size={16}/></Link></article><article><span className="deployment-icon"><Terminal size={24}/></span><h3>Self-hosted enterprise</h3><p>Connect approved data sources, manage workspaces and access, and investigate real operational signals on your own infrastructure.</p><Link href="/console" className="product-text-link">Open enterprise console <ArrowRight size={16}/></Link><a href={docs} className="product-text-link">Installation guide <ArrowRight size={16}/></a></article></div></section>
  <footer className="product-footer"><span>ARGUS · Reliability operations</span><a href="https://github.com/Swastikthakur/argus-ai-sre">Source repository <ArrowRight size={14}/></a></footer>
 </main>
}
