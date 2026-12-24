export type CausalAssessment={
 status:"leading_candidate"|"insufficient_evidence"|"observed_origin";
 service:string|null;
 reason:string;
 evidence_ids:string[];
};

export default function CausalAssessmentSummary({assessment,root}:{assessment?:CausalAssessment|null;root?:string|null}){
 if(!assessment)return <><h3>{root?"Previously recorded root cause: "+root:"Root cause not established"}</h3><p>No causal assessment recorded for this investigation.</p></>;
 const heading=assessment.status==="leading_candidate"&&assessment.service
  ?"Leading candidate: "+assessment.service
  :assessment.status==="observed_origin"&&assessment.service
  ?"Observed demo origin: "+assessment.service
  :"Insufficient evidence";
 return <div aria-label="Causal assessment">
  <h3>{heading}</h3>
  {assessment.status!=="observed_origin"&&<p>Root cause not confirmed.</p>}
  <p>{assessment.reason}</p>
  {assessment.evidence_ids.length>0&&<details><summary>Causal assessment citations</summary><ul>{assessment.evidence_ids.map(id=><li key={id}><code>{id}</code></li>)}</ul></details>}
 </div>;
}
