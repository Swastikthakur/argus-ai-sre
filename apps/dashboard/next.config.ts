import type {NextConfig} from "next";
const config:NextConfig={output:"standalone",async rewrites(){return [{source:"/backend/:path*",destination:(process.env.ARGUS_API_URL||"http://127.0.0.1:8000")+"/:path*"}]}};
export default config;
