import {test,expect,type Page} from "@playwright/test";

async function expectNoHorizontalOverflow(page:Page){
 const dimensions=await page.evaluate(()=>({width:document.documentElement.scrollWidth,viewport:window.innerWidth,contentWidth:document.documentElement.clientWidth,offenders:Array.from(document.querySelectorAll("body *")).map(el=>({tag:el.tagName,className:el.getAttribute("class"),right:Math.round(el.getBoundingClientRect().right),left:Math.round(el.getBoundingClientRect().left)})).filter(el=>el.right>window.innerWidth+1||el.left< -1).slice(0,12)}));
 expect(dimensions.width,`Horizontal overflow: ${JSON.stringify(dimensions)}`).toBeLessThanOrEqual(dimensions.viewport);
}

test("landing separates product and public laboratory; public console never asks for credentials", async ({page})=>{
 await page.goto("/");
 await expect(page.getByRole("heading",{name:"Operate with evidence. Recover with control."})).toBeVisible();
 await expect(page.getByRole("link",{name:"Try Demo"})).toHaveAttribute("href","/demo");
 await page.route("**/backend/v1/config",route=>route.fulfill({json:{public:true,production:false,mode:"public-demo"}}));
 await page.getByRole("link",{name:"Open enterprise console"}).last().click();
 await expect(page.getByRole("heading",{name:"Connect your own infrastructure"})).toBeVisible();
 await expect(page.getByLabel("OIDC access token")).toHaveCount(0);
 await page.setViewportSize({width:390,height:844});
 await expectNoHorizontalOverflow(page);
});

test("enterprise console verifies identity and attaches selected workspace to inventory requests",async({page})=>{
 const seen:string[]=[];
 await page.route("**/backend/v1/config",r=>r.fulfill({json:{public:false,production:true,mode:"production"}}));
 await page.route("**/backend/v1/auth/browser/config",r=>r.fulfill({json:{enabled:false}}));
 await page.route("**/backend/v1/enterprise/me",r=>{
   expect(r.request().headers().authorization).toBe("Bearer fake-playwright-token");
   return r.fulfill({json:{subject:"test-user",can_create_organization:false,organizations:[{id:"o1",name:"Test organization",role:"owner",workspaces:[{id:"w1",name:"First",environment:"staging",role:"operator"},{id:"w2",name:"Second",environment:"production",role:"operator"}]}]}})
 });
 await page.route("**/backend/v1/infrastructure/connectors",r=>{seen.push(r.request().headers()["x-argus-workspace"]);return r.fulfill({json:[]})});
 await page.route("**/backend/v1/monitor/services",r=>r.fulfill({json:[]}));
 await page.goto("/console");
 await page.getByLabel("OIDC access token").fill("fake-playwright-token");
 await page.getByRole("button",{name:"Verify identity"}).click();
 await expect(page.getByText("No registered connectors.",{exact:true})).toBeVisible();
 expect(seen).toContain("w1");
 await page.getByLabel("Workspace",{exact:true}).selectOption("w2");
 await expect.poll(()=>seen).toContain("w2");
 expect(await page.evaluate(()=>JSON.stringify(localStorage))).not.toContain("fake-playwright-token");
 await page.getByRole("button",{name:"Sign out"}).click();
 await expect(page.getByLabel("OIDC access token")).toHaveValue("");
});

test("staging action ledger only offers exact-plan approval to approver",async({page})=>{
 const digest="a".repeat(64),calls:{path:string;body:unknown}[]=[];
 await page.route("**/backend/v1/config",r=>r.fulfill({json:{public:false,production:true,mode:"production"}}));
 await page.route("**/backend/v1/auth/browser/config",r=>r.fulfill({json:{enabled:false}}));
 await page.route("**/backend/v1/enterprise/me",r=>r.fulfill({json:{subject:"approver",can_create_organization:false,organizations:[{id:"o1",name:"Stage team",role:"approver",workspaces:[{id:"stage",name:"Stage",environment:"staging",role:"approver"}]}]}}));
 await page.route("**/backend/v1/infrastructure/connectors",r=>r.fulfill({json:[]}));
 await page.route("**/backend/v1/monitor/services",r=>r.fulfill({json:[]}));
 await page.route("**/backend/v1/incidents",r=>r.fulfill({json:[]}));
 await page.route("**/backend/v1/staging/targets",r=>r.fulfill({json:[{id:"target",namespace:"stage",deployment:"checkout",container:"app",enabled:true,policy:{min_replicas:1,max_replicas:3,allowed_images:[]}}]}));
 await page.route("**/backend/v1/staging/actions",r=>r.fulfill({json:[{id:"action",target_id:"target",request:{action:"restart"},status:"awaiting_approval",plan:{before:{replicas:2},proposed:{replicas:2}},plan_hash:digest,result:null}]}));
 await page.route("**/backend/v1/staging/actions/action/approve",r=>{calls.push({path:r.request().url(),body:r.request().postDataJSON()});return r.fulfill({json:{status:"approved"}})});
 await page.goto("/console");await page.getByLabel("OIDC access token").fill("mock-approver");await page.getByRole("button",{name:"Verify identity"}).click();
 await page.getByRole("button",{name:"Staging actions",exact:true}).click();
 await expect(page.getByText(digest,{exact:true})).toBeVisible();
 await expect(page.getByText("Enroll authorized target")).toHaveCount(0);
 await expect(page.getByRole("button",{name:"Request dry-run"})).toHaveCount(0);
 page.on("dialog",d=>d.accept());
 await page.getByRole("button",{name:"Approve exact plan"}).click();
 await expect.poll(()=>calls.length).toBe(1);
 expect(calls[0].body).toEqual({plan_hash:digest,approve:true});
});

test("private AWS inventory distinguishes observations and missing data",async({page})=>{
 await page.route("**/backend/v1/config",r=>r.fulfill({json:{public:false,production:true,mode:"production"}}));
 await page.route("**/backend/v1/auth/browser/config",r=>r.fulfill({json:{enabled:false}}));
 await page.route("**/backend/v1/enterprise/me",r=>r.fulfill({json:{subject:"test-owner",can_create_organization:true,organizations:[{id:"org-test",name:"Synthetic education pilot",role:"owner",workspaces:[{id:"workspace-test",name:"Production-shaped pilot",environment:"development",role:"operator"}]}]}}));
 await page.route("**/backend/v1/infrastructure/connectors",r=>r.fulfill({json:[{id:"connector-test",name:"aws-readonly",environment:"development",status:"degraded",expires_at:2000000000,last_seen:1800000000,integrations:{cloudwatch:"degraded"},discovered_services:1}]}));
 await page.route("**/backend/v1/monitor/services",r=>{expect(r.request().headers()["x-argus-workspace"]).toBe("workspace-test");return r.fulfill({json:[{namespace:"pilot",service:"application",last_seen:1800000000,metadata:{resource_type:"ecs",metrics:{CPUUtilization:51.2},missing:["MemoryUtilization"]}}]})});
 await page.goto("/console");await page.getByLabel("OIDC access token").fill("fixture-only-token");await page.getByRole("button",{name:"Verify identity"}).click();
 await expect(page.getByText("CloudWatch · ecs",{exact:true})).toBeVisible();
 await expect(page.getByText("CPUUtilization",{exact:true})).toBeVisible();
 await expect(page.getByText("Missing observations: MemoryUtilization. Unknown is not healthy.",{exact:true})).toBeVisible();
 await expect(page.getByRole("button",{name:"Staging actions",exact:true})).toHaveCount(0);
});

test("declared dependency graph stays visibly distinct from observed traces",async({page})=>{
 const map={provenance:"operator-declared",updated:1800000000,nodes:[{namespace:"pilot",service:"gateway",kind:"application"},{namespace:"pilot",service:"storage",kind:"database"}],edges:[{source:"pilot/gateway",target:"pilot/storage",relation:"stores"}]};
 await page.route("**/backend/v1/config",r=>r.fulfill({json:{public:false,production:true,mode:"production"}}));await page.route("**/backend/v1/auth/browser/config",r=>r.fulfill({json:{enabled:false}}));
 await page.route("**/backend/v1/enterprise/me",r=>r.fulfill({json:{subject:"fixture-owner",can_create_organization:true,organizations:[{id:"org",name:"Fixture",role:"owner",workspaces:[{id:"ws",name:"Private",environment:"production",role:"operator"}]}]}}));
 await page.route("**/backend/v1/infrastructure/connectors",r=>r.fulfill({json:[]}));await page.route("**/backend/v1/monitor/services",r=>r.fulfill({json:[]}));await page.route("**/backend/v1/monitor/topology/observed",r=>{ expect(r.request().headers()["x-argus-workspace"]).toBe("ws"); return r.fulfill({json:{as_of:1800000000,since:1799913600,nodes:[],edges:[],trace_count:0,unmatched_parents:0,invalid_spans:0,ambiguous_span_ids:0,nodes_truncated:false,traces_truncated:false}}) });
 await page.route("**/backend/v1/monitor/topology/declared",r=>r.fulfill({json:map}));
 await page.goto("/console");await page.getByLabel("OIDC access token").fill("fixture-token");await page.getByRole("button",{name:"Verify identity"}).click();await page.getByRole("button",{name:"Topology",exact:true}).click();
 await expect(page.getByText("Declared dependency (unverified)",{exact:true})).toBeVisible();await expect(page.locator(".declared-node")).toHaveCount(2);
 await expect(page.getByText("0 / 1",{exact:true})).toBeVisible();
});

test("incident console distinguishes an evidence-backed candidate from insufficient evidence",async({page})=>{
 const base={id:"incident",title:"Synthetic degradation",namespace:"test",service:"application",source:"external",status:"uncertain",severity:"P1",detected:1800000000,root_cause:null,evidence:[],hypotheses:[],timeline:[]};
 let insufficient=true;
 await page.route("**/backend/v1/config",r=>r.fulfill({json:{public:false,production:true,mode:"production"}}));
 await page.route("**/backend/v1/auth/browser/config",r=>r.fulfill({json:{enabled:false}}));
 await page.route("**/backend/v1/enterprise/me",r=>r.fulfill({json:{subject:"fixture-user",can_create_organization:false,organizations:[{id:"org",name:"Synthetic",role:"viewer",workspaces:[{id:"ws",name:"Test",environment:"production",role:"viewer"}]}]}}));
 await page.route("**/backend/v1/infrastructure/connectors",r=>r.fulfill({json:[]}));
 await page.route("**/backend/v1/monitor/services",r=>r.fulfill({json:[]}));
 await page.route("**/backend/v1/incidents",r=>r.fulfill({json:[base]}));
 await page.route("**/backend/v1/approvals",r=>r.fulfill({json:[]}));
 await page.route("**/backend/v1/incidents/incident",r=>r.fulfill({json:{...base,
  causal_assessment:insufficient?{status:"insufficient_evidence",service:null,reason:"No corroborating failure observations",evidence_ids:[]}:
   {status:"leading_candidate",service:"storage",reason:"Corroborated failure observations",evidence_ids:["a","b"]}}}));
 await page.goto("/console");await page.getByLabel("OIDC access token").fill("synthetic-token");await page.getByRole("button",{name:"Verify identity"}).click();
 await page.getByRole("button",{name:"Incidents",exact:true}).click();
 await page.getByRole("button",{name:"Inspect incident"}).click();
 await expect(page.getByRole("heading",{name:"Insufficient evidence"})).toBeVisible();
 await expect(page.getByText("Root cause not confirmed.",{exact:true})).toBeVisible();
 insufficient=false;
 await page.getByRole("button",{name:"Inspect incident"}).click();
 await expect(page.getByRole("heading",{name:"Leading candidate: storage"})).toBeVisible();
 await expect(page.getByText("Root cause not confirmed.",{exact:true})).toBeVisible();
 await page.getByText("Causal assessment citations",{exact:true}).click();
 await expect(page.locator("code").filter({hasText:/^a$/})).toBeVisible();
 await expect(page.getByRole("button",{name:"approve",exact:true})).toHaveCount(0);
});

test("restricted metric values clearly retain recorded observation time and unknown freshness",async({page})=>{
 const last=Math.floor(Date.now()/1000)-7200;
 await page.route("**/backend/v1/config",r=>r.fulfill({json:{public:false,production:true,mode:"production",restricted_metrics_only:true}}));
 await page.route("**/backend/v1/auth/browser/config",r=>r.fulfill({json:{enabled:false}}));
 await page.route("**/backend/v1/enterprise/me",r=>r.fulfill({json:{subject:"test-viewer",can_create_organization:false,organizations:[{id:"org",name:"Fixture",role:"viewer",workspaces:[{id:"ws",name:"Fixture",environment:"production",role:"viewer"}]}]}}));
 await page.route("**/backend/v1/infrastructure/connectors",r=>r.fulfill({json:[]}));
 await page.route("**/backend/v1/monitor/services",r=>r.fulfill({json:[{namespace:"metrics-pilot",service:"resource-01",last_seen:last,metadata:{resource_type:"ecs",metrics:{CPUUtilization:12},missing:["MemoryUtilization"]}}]}));
 await page.route("**/backend/v1/monitor/policies",r=>r.fulfill({json:[]}));
 await page.route("**/backend/v1/monitor/signals?**",r=>r.fulfill({json:[]}));
 await page.goto("/console");await page.getByLabel("OIDC access token").fill("fixture-token");await page.getByRole("button",{name:"Verify identity"}).click();await page.getByRole("button",{name:"Metrics",exact:true}).click();
 await expect(page.getByRole("heading",{name:"Last recorded resource metrics"})).toBeVisible();
 await expect(page.getByText("Historical observation · freshness not evaluated",{exact:true})).toBeVisible();
 await expect(page.getByText(/Last observed:.*2 hr ago/)).toBeVisible();
 await expect(page.getByText("Unknown (missing from recorded sample): MemoryUtilization",{exact:true})).toBeVisible();
 await expect(page.getByText("Recorded value",{exact:true})).toBeVisible();
});

test("restricted numeric topology is automatically populated, read-only and clears unavailable evidence",async({page})=>{
 const now=Math.floor(Date.now()/1000);
 let state:"empty"|"data"|"denied"="empty",declared=0;
 await page.route("**/backend/v1/config",r=>r.fulfill({json:{public:false,production:true,mode:"production",restricted_metrics_only:true}}));
 await page.route("**/backend/v1/auth/browser/config",r=>r.fulfill({json:{enabled:false}}));
 await page.route("**/backend/v1/enterprise/me",r=>r.fulfill({json:{subject:"test-operator",can_create_organization:false,organizations:[{id:"org",name:"Fixture",role:"operator",workspaces:[{id:"ws",name:"Fixture",environment:"production",role:"operator"}]}]}}));
 await page.route("**/backend/v1/infrastructure/connectors",r=>r.fulfill({json:[]}));
 await page.route("**/backend/v1/monitor/services",r=>r.fulfill({json:[]}));
 await page.route("**/backend/v1/monitor/topology/declared",r=>{declared++;return r.fulfill({status:403})});
 await page.route("**/backend/v1/monitor/topology/observed",r=>{
  expect(r.request().headers()["x-argus-workspace"]).toBe("ws");
  expect(r.request().method()).toBe("GET");
  if(state==="denied")return r.fulfill({status:403});
  return r.fulfill({json:{provenance:"restricted-numeric-observations",as_of:now,since:now-86400,dependencies:"unknown",edges:[],nodes:state==="empty"?[]:[{namespace:"metrics-pilot",service:"resource-01",resource_type:"ecs",last_seen:now-120,evidence:[{source:"cloudwatch",kind:"inventory",last_seen:now-120}]}]}});
 });
 await page.goto("/console");await page.getByLabel("OIDC access token").fill("fixture-token");await page.getByRole("button",{name:"Verify identity"}).click();await page.getByRole("button",{name:"Topology",exact:true}).click();
 await expect(page.getByText("No authorized observations in the current evidence window.")).toBeVisible();
 state="data";await page.getByRole("button",{name:"Refresh topology"}).click();
 await expect(page.getByText("Health unknown",{exact:true})).toBeVisible();
 await expect(page.locator(".react-flow__node")).toHaveCount(1);
 await expect(page.locator(".react-flow__edge")).toHaveCount(0);
 await expect(page.getByText(/Dependencies are unknown/)).toBeVisible();
 await expect(page.getByText("Import declared dependency map",{exact:true})).toHaveCount(0);
 await expect(page.getByText(/Returned spans:/)).toHaveCount(0);
 expect(declared).toBe(0);
 state="denied";await page.getByRole("button",{name:"Refresh topology"}).click();
 await expect(page.getByRole("alert").filter({hasText:"Topology unavailable. Refresh to retrieve authorized observations."})).toBeVisible();
 await expect(page.getByText("resource-01",{exact:true})).toHaveCount(0);
});

test("restricted topology shows only approved configured relationships and inspected observations",async({page})=>{
 let now=Math.floor(Date.now()/1000);
 let approved=true,hung=false,showEdges=true;
 await page.clock.install({time:new Date(now*1000)});
 await page.route("**/backend/v1/config",r=>r.fulfill({json:{public:false,production:true,mode:"production",restricted_metrics_only:true}}));
 await page.route("**/backend/v1/auth/browser/config",r=>r.fulfill({json:{enabled:false}}));
 await page.route("**/backend/v1/enterprise/me",r=>r.fulfill({json:{subject:"fixture-viewer",can_create_organization:false,organizations:[{id:"org",name:"Fixture",role:"viewer",workspaces:[{id:"ws",name:"Fixture",environment:"production",role:"viewer"}]}]}}));
 await page.route("**/backend/v1/infrastructure/connectors",r=>r.fulfill({json:[]}));
 await page.route("**/backend/v1/monitor/services",r=>r.fulfill({json:[]}));
 const observed={namespace:"metrics-pilot",service:"resource-01",resource_type:"ecs",last_seen:now-120,evidence:[{source:"cloudwatch",kind:"inventory",last_seen:now-120}]};
 await page.route("**/backend/v1/monitor/topology/observed",async r=>{if(hung)return;return r.fulfill({json:{provenance:"restricted-numeric-observations",as_of:now,since:now-86400,dependencies:approved&&showEdges?"owner-supplied":"unknown",manifest_status:approved?"approved":"unavailable",manifest_valid_until:approved?now+3600:null,nodes:approved?[{...observed,configured_resource_type:"ecs",configuration_approved_at:now-60},{namespace:"metrics-pilot",service:"resource-02",resource_type:null,last_seen:null,configured_resource_type:"rds",configuration_approved_at:now-60,evidence:[]}]:[observed],edges:approved&&showEdges?[{source:"metrics-pilot/resource-01",target:"metrics-pilot/resource-02",relation:"stores",provenance:"owner-verified-configuration",approved_at:now-60,expires_at:now+3600}]:[]}})});
 await page.goto("/console");await page.getByLabel("OIDC access token").fill("fixture-token");await page.getByRole("button",{name:"Verify identity"}).click();await page.getByRole("button",{name:"Topology",exact:true}).click();
 await expect(page.locator(".react-flow__node")).toHaveCount(2);
 await expect(page.locator(".react-flow__edge")).toHaveCount(1);
 await page.getByLabel("Inspect resource").selectOption("metrics-pilot/resource-02");
 const inspector=page.getByRole("complementary",{name:"Resource evidence inspector"});
 await expect(inspector.getByText("Configured · not observed",{exact:true})).toBeVisible();
 await expect(inspector.getByText("Never observed",{exact:true})).toBeVisible();
 await expect(inspector.getByText("Owner-verified configuration",{exact:false})).toBeVisible();
 await page.setViewportSize({width:390,height:844});
 await expectNoHorizontalOverflow(page);
 approved=false;await page.getByRole("button",{name:"Refresh topology"}).click();
 await expect(page.locator(".react-flow__edge")).toHaveCount(0);
 await expect(page.locator(".react-flow__node")).toHaveCount(1);
 await expect(page.getByText(/Architecture evidence unavailable or expired/)).toBeVisible();
 approved=true;await page.getByRole("button",{name:"Refresh topology"}).click();
 await expect(page.locator(".react-flow__edge")).toHaveCount(1);
 // Hidden or frozen tabs discard configured data before the next render.
 await page.evaluate(()=>document.dispatchEvent(new Event("freeze")));
 await expect(page.locator(".react-flow__edge")).toHaveCount(0);
 await expect(page.locator(".react-flow__node")).toHaveCount(1);
 await page.getByRole("button",{name:"Refresh topology"}).click();
 await expect(page.locator(".react-flow__edge")).toHaveCount(1);
 await page.evaluate(()=>{Object.defineProperty(document,"hidden",{configurable:true,value:true});document.dispatchEvent(new Event("visibilitychange"))});
 await expect(page.locator(".react-flow__edge")).toHaveCount(0);
 await page.evaluate(()=>{Object.defineProperty(document,"hidden",{configurable:true,value:false});document.dispatchEvent(new Event("visibilitychange"))});
 await expect(page.locator(".react-flow__edge")).toHaveCount(1);
 hung=true;await page.getByRole("button",{name:"Refresh topology"}).click();
 // Independent timer must expire configured inventory/edges despite a hung refresh.
 await page.clock.fastForward(3601*1000);
 await expect(page.locator(".react-flow__edge")).toHaveCount(0);
 await expect(page.locator(".react-flow__node")).toHaveCount(1);
 await expect(page.getByText(/Architecture evidence unavailable or expired/)).toBeVisible();
 // A manifest with configured resources but no edges must expire as well.
 hung=false;showEdges=false;now+=3601;
 await page.reload();await page.getByLabel("OIDC access token").fill("fixture-token");await page.getByRole("button",{name:"Verify identity"}).click();await page.getByRole("button",{name:"Topology",exact:true}).click();
 await expect(page.locator(".react-flow__node")).toHaveCount(2);
 await expect(page.locator(".react-flow__edge")).toHaveCount(0);
 hung=true;await page.getByRole("button",{name:"Refresh topology"}).click();
 await page.clock.fastForward(3601*1000);
 await expect(page.locator(".react-flow__node")).toHaveCount(1);
});

test("public marketing and demo entry fit mobile and preserve keyboard controls",async({page})=>{
 await page.setViewportSize({width:390,height:844});await page.goto("/");
 await expect(page.getByRole("heading",{name:"Operate with evidence. Recover with control."})).toBeVisible();
 await expect(page.getByText("Architecture illustration · not live telemetry",{exact:true})).toBeVisible();
 await expectNoHorizontalOverflow(page);
 await page.route("**/backend/v1/config",r=>r.fulfill({json:{public:true,production:false,mode:"embedded",provider:"deterministic"}}));
 await page.getByRole("link",{name:"Try Demo"}).first().click();
 await expect(page.getByRole("button",{name:"Launch laboratory"})).toBeEnabled();
 await expectNoHorizontalOverflow(page);
});

test("loading is request-driven, branded, and never offers public credentials while awaiting config",async({page})=>{
 let finish!:()=>void;const gate=new Promise<void>(resolve=>{finish=resolve});
 await page.route("**/backend/v1/config",async r=>{await gate;return r.fulfill({json:{public:true,production:false,mode:"public-demo"}})});
 await page.goto("/console");
 await expect(page.getByRole("status").filter({hasText:"Verifying installation mode"})).toBeVisible();
 await expect(page.locator(".argus-skeleton[aria-busy=true]")).toBeVisible();
 await expect(page.getByLabel("OIDC access token")).toHaveCount(0);
 finish();await expect(page.getByRole("heading",{name:"Connect your own infrastructure"})).toBeVisible();
 await expect(page.locator(".argus-skeleton")).toHaveCount(0);
});

test("black and pink ARGUS identity is consistent and respects reduced motion",async({page})=>{
 await page.emulateMedia({reducedMotion:"reduce"});await page.goto("/");
 await expect(page.locator(".product-brand .argus-mark")).toBeVisible();
 await expect(page.getByText("Architecture illustration · not live telemetry",{exact:true})).toBeVisible();
 await expect(page.locator(".preview-route")).toHaveCount(2);
 await expect(page.locator(".hero-light")).toHaveAttribute("aria-hidden","true");
 expect(await page.locator(".hero-light").evaluate(el=>getComputedStyle(el).overflowX)).toBe("hidden");
 const style=await page.evaluate(()=>{const root=document.querySelector(".product")!,button=document.querySelector(".product-actions .product-button")!;return {canvas:getComputedStyle(root).backgroundColor,accent:getComputedStyle(button).backgroundColor,ink:getComputedStyle(button).color,motion:getComputedStyle(document.querySelector(".product-preview")!).animationName}});
 expect(style).toEqual({canvas:"rgb(0, 0, 0)",accent:"rgb(255, 61, 170)",ink:"rgb(0, 0, 0)",motion:"none"});
 for(const width of [1024,768,390]){await page.setViewportSize({width,height:844});await expectNoHorizontalOverflow(page)}
});

async function recoveryFixture(page:import("@playwright/test").Page,role:"operator"|"viewer"|"owner"|"approver",status:string,source:string,restricted=false){
 const incident={id:"recovery",title:"Monitoring recovery fixture",namespace:"test",service:"application",source,status,severity:"P1",detected:1800000000,root_cause:null,evidence:[],hypotheses:[],timeline:[]};
 await page.route("**/backend/v1/config",r=>r.fulfill({json:{public:false,production:true,mode:"production",restricted_metrics_only:restricted}}));
 await page.route("**/backend/v1/auth/browser/config",r=>r.fulfill({json:{enabled:false}}));
 await page.route("**/backend/v1/enterprise/me",r=>r.fulfill({json:{subject:"fixture-user",can_create_organization:false,organizations:[{id:"org",name:"Fixture",role,workspaces:[{id:"ws",name:"Fixture",environment:"production",role}]}]}}));
 await page.route("**/backend/v1/infrastructure/connectors",r=>r.fulfill({json:[]}));
 await page.route("**/backend/v1/monitor/services",r=>r.fulfill({json:[]}));
 await page.route("**/backend/v1/incidents",r=>r.fulfill({json:[incident]}));
 await page.route("**/backend/v1/approvals",r=>r.fulfill({json:[]}));
 await page.route("**/backend/v1/incidents/recovery",r=>r.fulfill({json:incident}));
 await page.goto("/console");await page.getByLabel("OIDC access token").fill("fixture-token");await page.getByRole("button",{name:"Verify identity"}).click();
 if(!restricted){await page.getByRole("button",{name:"Incidents",exact:true}).click();await page.getByRole("button",{name:"Inspect incident"}).click();await expect(page.getByRole("heading",{name:"Monitoring recovery fixture"})).toBeVisible()}
 return incident;
}

test("operator explicitly confirms monitoring recovery, handles rejection, and refreshes the list and detail",async({page})=>{
 const incident=await recoveryFixture(page,"operator","monitor_recovered","external");
 const calls:unknown[]=[];let reject=true,release!:()=>void;const gate=new Promise<void>(resolve=>{release=resolve});
 await page.route("**/backend/v1/incidents/recovery/close",async r=>{
   expect(r.request().method()).toBe("POST");expect(r.request().headers()["x-argus-workspace"]).toBe("ws");calls.push(r.request().postDataJSON());
   if(reject)return r.fulfill({status:409,json:{detail:"Monitoring recovery no longer eligible"}});
   await gate;incident.status="resolved";
   return r.fulfill({json:{status:"resolved",confirmed_at:1800000100}});
 });
 const button=page.getByRole("button",{name:"Confirm monitoring recovery"});
 await expect(button).toBeVisible();await expect(page.getByText(/not independent application health verification/)).toBeVisible();
 page.once("dialog",d=>d.dismiss());await button.click();expect(calls).toHaveLength(0);
 page.once("dialog",d=>d.accept());await button.click();await expect(page.getByRole("alert").filter({hasText:"Monitoring recovery no longer eligible"})).toBeVisible();expect(calls).toEqual([{confirmed:true}]);
 reject=false;
 page.once("dialog",d=>d.accept());await button.click();await expect(button).toBeDisabled();await expect.poll(()=>calls.length).toBe(2);release();await expect(page.getByRole("heading",{name:"resolved",exact:true})).toBeVisible();
 await expect(page.locator(".enterprise-list").getByText("resolved",{exact:true})).toBeVisible();await expect(button).toHaveCount(0);expect(calls).toEqual([{confirmed:true},{confirmed:true}]);
});

for(const f of [{role:"viewer",status:"monitor_recovered",source:"external"},{role:"owner",status:"monitor_recovered",source:"external"},{role:"approver",status:"monitor_recovered",source:"external"},{role:"operator",status:"open",source:"external"},{role:"operator",status:"monitor_recovered",source:"demo"},{role:"operator",status:"monitor_recovered",source:"external",restricted:true}] as const){
 test(`recovery confirm hidden for ${f.role} ${f.status} ${f.source}${"restricted" in f?" restricted":""}`,async({page})=>{
  await recoveryFixture(page,f.role,f.status,f.source,"restricted" in f&&f.restricted);
  if("restricted" in f)await expect(page.getByText("Restricted metrics workspace",{exact:true})).toBeVisible();
  await expect(page.getByRole("button",{name:"Confirm monitoring recovery"})).toHaveCount(0);
 });
}
