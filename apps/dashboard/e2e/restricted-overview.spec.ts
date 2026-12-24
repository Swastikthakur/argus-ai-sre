import {test,expect,type Page} from "@playwright/test";
async function enter(page:Page,role:"operator"|"viewer"){
 await page.route("**/backend/v1/config",r=>r.fulfill({json:{production:true,public:false,mode:"private",restricted_metrics_only:true}}));
 await page.route("**/backend/v1/auth/browser/config",r=>r.fulfill({json:{enabled:false}}));
 await page.route("**/backend/v1/enterprise/me",r=>r.fulfill({json:{subject:"fixture",organizations:[{id:"org",name:"Test",role:"owner",workspaces:[{id:"ws-a",name:"Fixture A",environment:"production",role},{id:"ws-b",name:"Fixture B",environment:"production",role}]}]}}));
 await page.goto("/console");await page.getByLabel("OIDC access token").fill("synthetic-overview-token");await page.getByRole("button",{name:"Verify identity"}).click();
 await expect(page.getByRole("heading",{name:"Fixture A overview"})).toBeVisible();
}
test("restricted viewer opens evidence overview, real trends, and isolated workspace selection",async({page})=>{
 const now=Math.floor(Date.now()/1000)-30;
 const fixture=[{namespace:"metrics-pilot",service:"resource-01",last_seen:now,metadata:{resource_type:"ecs",metrics:{CPUUtilization:42},missing:["MemoryUtilization"]}},{namespace:"metrics-pilot",service:"resource-02",last_seen:now-7200,metadata:{resource_type:"rds",metrics:{DatabaseConnections:5},missing:[]}}];
 let requested:string[]=[];
 await page.route("**/backend/v1/monitor/services",route=>{const ws=route.request().headers()["x-argus-workspace"];requested.push(ws);return route.fulfill({json:ws==="ws-a"?fixture:[]});});
 await page.route("**/backend/v1/monitor/signals?*",route=>{
  expect(route.request().method()).toBe("GET");expect(route.request().headers()["x-argus-workspace"]).toBe("ws-a");
  const id=new URL(route.request().url()).searchParams.get("service");
  const type=id==="resource-01"?"ecs":"rds",samples=id==="resource-01"?[25,null,42]:[3,4,5];
  return route.fulfill({json:samples.map((v,i)=>({source:"cloudwatch",kind:"inventory",namespace:"metrics-pilot",service:id,observed:now-(2-i)*600,payload:{resource_type:type,metrics:v===null?{}:{[type==="ecs"?"CPUUtilization":"DatabaseConnections"]:v}}}))});
 });
 await enter(page,"viewer");
 await expect(page.getByRole("button",{name:"Overview",exact:true})).toHaveAttribute("aria-current","page");
 await expect(page.getByText("Current service health is unknown",{exact:false}).first()).toBeVisible();
 await expect(page.getByText("Business outcomes such as sign-ups",{exact:false})).toBeVisible();
 await expect(page.getByText("1 resource observation is at least an hour old.",{exact:false})).toBeVisible();
 await expect(page.getByRole("img",{name:/CPU usage historical plot; 2 recorded samples, 1 missing/})).toBeVisible();
 await expect(page.getByRole("heading",{name:"42%",exact:true})).toBeVisible();
 await expect(page.getByRole("button",{name:"Register connector",exact:true})).toHaveCount(0);
 await page.getByLabel("Choose resource").selectOption("metrics-pilot/resource-02");
 await expect(page.getByRole("img",{name:/Database connections historical plot; 3 recorded samples, 0 missing/})).toBeVisible();
 await expect(page.getByRole("heading",{name:"42%",exact:true})).toHaveCount(0);
 await page.setViewportSize({width:390,height:844});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
 await page.getByLabel("Workspace",{exact:true}).selectOption("ws-b");
 await expect(page.getByRole("heading",{name:"Fixture B overview"})).toBeVisible();
 await expect(page.getByText("No recorded measurements are available.",{exact:false})).toBeVisible();
 await expect(page.getByText("resource-02",{exact:true})).toHaveCount(0);
 await expect(page.getByRole("img",{name:/historical plot/})).toHaveCount(0);
 expect(requested).toContain("ws-b");
});
test("operator overview empty-state opens existing guided setup, without making writes",async({page})=>{
 let writes=0;await page.route("**/backend/v1/monitor/services",r=>r.fulfill({json:[]}));
 await page.route("**/backend/v1/infrastructure/connectors",r=>{if(r.request().method()!=="GET")writes++;return r.fulfill({json:[]})});
 await enter(page,"operator");await expect(page.getByText("No recorded measurements are available.",{exact:false})).toBeVisible();
 await page.getByRole("button",{name:"Set up or check connection"}).click();
 await expect(page.getByRole("heading",{name:"Connect your company"})).toBeVisible();
 await expect(page.getByRole("button",{name:"Register connector"})).toBeDisabled();expect(writes).toBe(0);
});
