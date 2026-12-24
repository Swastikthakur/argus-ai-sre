import {test,expect,type Page} from "@playwright/test";
async function enter(page:Page,role:"operator"|"viewer"){
 await page.route("**/backend/v1/config",r=>r.fulfill({json:{production:true,public:false,mode:"private",restricted_metrics_only:true}}));
 await page.route("**/backend/v1/auth/browser/config",r=>r.fulfill({json:{enabled:false}}));
 await page.route("**/backend/v1/enterprise/me",r=>r.fulfill({json:{subject:"fixture",organizations:[{id:"org",name:"Fixture",role:"owner",workspaces:[{id:"ws",name:"Metrics",environment:"production",role}]}]}}));
 await page.goto("/console");
 await page.getByLabel("OIDC access token").fill("synthetic-token");
 await page.getByRole("button",{name:"Verify identity"}).click();
 await page.getByRole("button",{name:"Infrastructure",exact:true}).click();
 await expect(page.getByRole("heading",{name:"Connect your company"})).toBeVisible();
}
test("operator confirms guidance, registers only local connector, then verifies recorded observations",async({page})=>{
 let connector:Record<string,unknown>|null=null,inventory:unknown[]=[];
 const writes:string[]=[];
 const now=Math.floor(Date.now()/1000);
 await page.route("**/backend/v1/infrastructure/connectors",r=>{
  expect(r.request().headers()["x-argus-workspace"]).toBe("ws");
  if(r.request().method()==="POST"){
   writes.push(r.request().url());
   expect(r.request().postDataJSON()).toEqual({name:"metrics-collector",environment:"metrics-pilot"});
   connector={id:"fixture-connector",name:"metrics-collector",status:"pending",last_seen:null,expires_at:now+86400,heartbeat_timeout_seconds:180,integrations:{}};
   return r.fulfill({json:{...connector,token:"synthetic-intake-secret"}});
  }
  return r.fulfill({json:connector?[connector]:[]});
 });
 await page.route("**/backend/v1/monitor/services",r=>r.fulfill({json:inventory}));
 await page.route("**/backend/v1/monitor/policies",r=>r.fulfill({json:[]}));
 await page.route("**/backend/v1/monitor/signals?*",r=>r.fulfill({json:[]}));
 await page.route("**/backend/v1/monitor/topology/observed",r=>r.fulfill({json:{provenance:"restricted-numeric-observations",as_of:now,since:now-3600,nodes:[],edges:[],dependencies:"unknown"}}));
 await enter(page,"operator");
 await expect(page.getByText("Awaiting setup",{exact:true})).toBeVisible();
 const register=page.getByRole("button",{name:"Register connector",exact:true});
 const scope=page.getByLabel("I have reviewed the existing owner-approved metric scope.");
 const grant=page.getByLabel("I confirm the administrator has reviewed and authorized the approved connection prerequisites.");
 await expect(register).toBeDisabled();await expect(grant).toBeDisabled();
 await scope.check();await expect(register).toBeDisabled();await grant.check();await expect(register).toBeEnabled();
 await scope.uncheck();await expect(grant).not.toBeChecked();await expect(register).toBeDisabled();
 await scope.check();await grant.check();await register.click();
 await expect(page.getByText("Awaiting first check",{exact:true})).toBeVisible();
 await expect(page.getByLabel("One-time credential")).toHaveAttribute("type","password");
 await page.getByRole("button",{name:"Dismiss credential"}).click();
 await expect(page.getByLabel("One-time credential")).toHaveCount(0);
 expect(await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage]))).not.toContain("synthetic-intake-secret");
 await expect(page.getByRole("button",{name:"View recorded metrics"})).toBeDisabled();
 connector={...connector!,status:"online",last_seen:Math.floor(Date.now()/1000),integrations:{cloudwatch:"healthy",ingest:"healthy"}};
 inventory=[{namespace:"metrics-pilot",service:"resource-01",last_seen:now,metadata:{resource_type:"ecs",metrics:{CPUUtilization:42}}}];
 await page.getByRole("button",{name:"Check connection records"}).click();
 await expect(page.getByText("Connected · recent check",{exact:true})).toBeVisible();
 await expect(page.getByText("1 of 1 recorded resources contain numeric measurements.",{exact:false})).toBeVisible();
 await page.setViewportSize({width:390,height:844});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
 await page.getByRole("button",{name:"View recorded metrics"}).click();
 await expect(page.getByRole("heading",{name:"Numeric resource monitoring"})).toBeVisible();
 await page.getByRole("button",{name:"Infrastructure",exact:true}).click();
 await expect(page.getByRole("button",{name:"View observed topology"})).toBeEnabled();
 connector={...connector!,status:"offline",last_seen:now-3600};
 await page.getByRole("button",{name:"Check connection records"}).click();
 await expect(page.getByText("Stale · last check only",{exact:true})).toBeVisible();
 await expect(page.getByText("Current connection health is not verified.",{exact:false})).toBeVisible();
 await page.getByRole("button",{name:"View observed topology"}).click();
 await expect(page.getByRole("button",{name:"Topology",exact:true})).toHaveAttribute("aria-current","page");
 expect(writes).toHaveLength(1);
});
test("viewer cannot register, and failed reads never assert a connection",async({page})=>{
 await page.route("**/backend/v1/infrastructure/connectors",r=>r.fulfill({status:503,body:"unavailable"}));
 await page.route("**/backend/v1/monitor/services",r=>r.fulfill({json:[]}));
 await enter(page,"viewer");
 await expect(page.getByText("Verification unavailable",{exact:true})).toBeVisible();
 await expect(page.getByRole("button",{name:"Register connector",exact:true})).toHaveCount(0);
 await expect(page.getByRole("button",{name:"View recorded metrics"})).toBeDisabled();
 await expect(page.getByRole("button",{name:"View observed topology"})).toBeDisabled();
});
