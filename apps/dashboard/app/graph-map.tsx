"use client";
import {Panel,type Node,type Edge} from "@xyflow/react";

/** A compact overview from the same actual graph nodes and edges, not a separate fixture. */
export default function GraphMap({nodes,edges}:{nodes:Node[];edges:Edge[]}){
 if(!nodes.length)return null;
 const width=215,height=115,margin=20;
 const minX=Math.min(...nodes.map(n=>n.position.x))-margin,minY=Math.min(...nodes.map(n=>n.position.y))-margin;
 const maxX=Math.max(...nodes.map(n=>n.position.x+width))+margin,maxY=Math.max(...nodes.map(n=>n.position.y+height))+margin;
 const index=new Map(nodes.map(n=>[n.id,n]));
 return <Panel position="top-left"><svg className="graph-minimap" role="img" aria-label="Graph overview" viewBox={`${minX} ${minY} ${maxX-minX} ${maxY-minY}`}>
  {edges.map(e=>{const a=index.get(e.source),b=index.get(e.target);if(!a||!b)return null;return <line key={e.id} x1={a.position.x+width/2} y1={a.position.y+height/2} x2={b.position.x+width/2} y2={b.position.y+height/2} stroke={typeof e.style?.stroke==="string"?e.style.stroke:"#888888"} strokeWidth={8} strokeOpacity={.8}/>})}
  {nodes.map(n=><rect key={n.id} x={n.position.x} y={n.position.y} width={width} height={height} rx={12} fill={n.className?.includes("node-error")?"#382020":"#333333"} stroke={n.className?.includes("node-error")?"#FF625D":n.selected?"#FF3DAA":"#868686"} strokeWidth={7}/>)}
 </svg></Panel>
}
