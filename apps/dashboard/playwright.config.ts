import {defineConfig} from "@playwright/test";
export default defineConfig({testDir:"./e2e",timeout:120000,use:{baseURL:process.env.ARGUS_WEB_URL||"http://127.0.0.1:3000",headless:true,video:"on",launchOptions:process.env.ARGUS_CHROMIUM?{executablePath:process.env.ARGUS_CHROMIUM,args:["--no-sandbox","--disable-dev-shm-usage"]}:{}}});
