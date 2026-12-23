import type {ButtonHTMLAttributes,ReactNode} from "react";
import {statusClass} from "../app/api";
export function Button({children,kind="primary",className="",...props}:ButtonHTMLAttributes<HTMLButtonElement>&{kind?:"primary"|"secondary"|"danger"}){return <button {...props} className={"button "+kind+" "+className}>{children}</button>}
export function Badge({value}:{value:string}){return <span className={"badge "+statusClass(value)}>{value.replaceAll("_"," ")}</span>}
export function Panel({title,description,children}:{title:string;description?:string;children:ReactNode}){return <section className="panel"><div className="panel-heading"><h2>{title}</h2>{description&&<p>{description}</p>}</div>{children}</section>}
export function Empty({children}:{children:ReactNode}){return <div className="empty">{children}</div>}
