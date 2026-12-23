import "./globals.css";
import "./product.css";
import type {Metadata} from "next";
export const metadata:Metadata={title:"ARGUS | Incident command",description:"Telemetry-backed AI incident response and safe self-healing"};
export default function Layout({children}:{children:React.ReactNode}){return <html lang="en"><body>{children}</body></html>}
