import Link from "next/link";
import {Activity,ArrowRight,CheckCircle2,ChevronRight,GitBranch,LockKeyhole,Network,ShieldCheck,Terminal} from "lucide-react";

const docs="https://github.com/Swastikthakur/argus-ai-sre/blob/main/docs/self-hosted.md";
export default function Home(){
 return <main className="product">
  <header className="product-nav"><Link href="/" className="product-brand"><ShieldCheck size={28}/><span>ARGUS<small>AI SITE RELIABILITY</small></span></Link><nav aria-label="Product navigation"><a href="#capabilities">Capabilities</a><a href="#deployment">Deployment</a><a href={docs}>Documentation</a></nav><Link className="product-button outline" href="/console">Enterprise console <ArrowRight size={16}/></Link></header>
  <section className="product-hero">
   <div className="product-hero-copy"><span className="product-kicker"><span/> INCIDENT RESPONSE &amp; CONTROL PLANE</span><h1>Operate with evidence.<br/>Recover with control.</h1><p>Connect your monitoring infrastructure, investigate incidents against observed evidence, and govern remediation through explicit approvals and verification.</p><div className="product-actions"><Link href="/console" className="product-button">Open enterprise console <ArrowRight size={18}/></Link><Link href="/demo" className="product-button outline">Try Demo <ChevronRight size={18}/></Link></div><p className="product-note">Self-hosted enterprise deployment. Public demo uses isolated synthetic commerce traffic.</p></div>
   <div className="product-diagram" aria-label="Incident response process">
    <div className="product-diagram-head"><span><Activity size={18}/> Incident lifecycle</span><span>PRODUCT WORKFLOW</span></div>
    {[[Network,"01","Observe","Connect external telemetry and discover services."],[GitBranch,"02","Investigate","Link signals, evidence and hypotheses."],[LockKeyhole,"03","Approve","Review the action, scope and safeguards."],[CheckCircle2,"04","Verify","Confirm outcomes against observed signals."]].map(([Icon,number,title,body])=>{const I=Icon as typeof Network;return <div className="product-flow" key={String(number)}><div className="product-flow-icon"><I size={21}/></div><div><small>STEP {String(number)}</small><h3>{String(title)}</h3><p>{String(body)}</p></div><ChevronRight size={17}/></div>})}
    <div className="product-diagram-foot"><ShieldCheck size={16}/> Workspace isolation · Policy enforcement · Audit trail</div>
   </div>
  </section>
  <section id="capabilities" className="product-section"><span className="product-kicker">RELIABILITY OPERATIONS</span><h2>From signals to decisions.</h2><div className="product-feature-grid">
   <article><Network/><h3>Infrastructure visibility</h3><p>Register scoped connectors, monitor their heartbeat status, and see discovered services in your workspace.</p></article>
   <article><Activity/><h3>Incident command</h3><p>Inspect externally observed incidents, supporting evidence, and competing hypotheses before taking action.</p></article>
   <article><ShieldCheck/><h3>Governed recovery</h3><p>Keep identities, workspace access, approvals and operational audit records within your deployment.</p></article>
  </div></section>
  <section id="deployment" className="product-deployment"><div><span className="product-kicker">CHOOSE AN ENVIRONMENT</span><h2>One platform. Two distinct experiences.</h2></div><div className="product-feature-grid two"><article><Terminal/><h3>Enterprise installation</h3><p>Deploy ARGUS with your own infrastructure, database, identity provider and credentials. Company telemetry remains in your authorized installation.</p><a href={docs}>Read installation documentation <ArrowRight size={16}/></a><Link href="/console">Open enterprise console <ArrowRight size={16}/></Link></article><article><Activity/><h3>Interactive laboratory</h3><p>Explore an isolated environment with synthetic traffic and controlled faults. Observe actual demo request traces and reversible recovery. No company credentials required.</p><Link href="/demo">Try the laboratory <ArrowRight size={16}/></Link></article></div></section>
  <footer className="product-footer"><span>ARGUS · Reliability operations</span><a href="https://github.com/Swastikthakur/argus-ai-sre">Source repository</a></footer>
 </main>
}
