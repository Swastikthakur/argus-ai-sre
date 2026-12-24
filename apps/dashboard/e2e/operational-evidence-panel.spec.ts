import {test,expect,type Page} from "@playwright/test";

const fixtureHour=Math.floor(Date.now()/1000/3600)*3600;
// Keep the partial-hour fixture in the past, even in the first minute of the real UTC hour.
const now=fixtureHour-3600+120;
const latest=now-10;
const coverage={observed_snapshots:27,occupied_hours:14,possible_hour_buckets:25};
const hours=[
 ...[21,19,17,15,13,11,9,7,5,4,3,2].map((offset,i)=>({hour_start:now-120-offset*3600,samples:2,median:17+i%7,minimum:16+i%7,maximum:18+i%7,complete_hour:true})),
 {hour_start:now-3720,samples:2,median:40,minimum:35,maximum:45,complete_hour:true},
 {hour_start:now-120,samples:1,median:0,minimum:0,maximum:0,complete_hour:false},
];
const report=(resource:string,h=24)=>({
 resource,window_start:now-h*3600,window_end:now,latest_valid_snapshot_at:latest,latest_valid_snapshot_age_seconds:10,coverage:{...coverage,possible_hour_buckets:h+1},
 scan_truncated:false,invalid_rows:0,conflicting_timestamps:0,resource_type:"ecs",status:"observed",reason:null,
 metrics:{
  CPUUtilization:{latest_valid_snapshot_value:0,last_numeric_at:latest,last_numeric_value:0,last_numeric_age_seconds:10,coverage:{...coverage,possible_hour_buckets:h+1},missing_snapshots:0,hourly_history:hours,trend:{status:"unknown",reason:"insufficient_hourly_observations"},baseline:{status:"outside_observed_band",reference_hour:now-3720,reference_median:40,baseline_hours:12,baseline_median:20,baseline_mad:3,robust_score:4.49}},
  MemoryUtilization:{latest_valid_snapshot_value:null,last_numeric_at:now-7300,last_numeric_value:31,last_numeric_age_seconds:7300,coverage:{observed_snapshots:1,occupied_hours:1,possible_hour_buckets:h+1},missing_snapshots:26,hourly_history:[{hour_start:now-7320,samples:1,median:31,minimum:31,maximum:31,complete_hour:true}],trend:{status:"unknown",reason:"insufficient_hourly_observations"},baseline:{status:"unknown",reason:"zero_baseline_dispersion"}}
 }
});
async function enter(page:Page){
 // Exercise the exact hour-boundary failure without changing production freshness validation.
 await page.clock.install({time:new Date((fixtureHour+60)*1000)});
 await page.route("**/backend/v1/config",r=>r.fulfill({json:{production:true,public:false,mode:"private",restricted_metrics_only:true}}));
 await page.route("**/backend/v1/auth/browser/config",r=>r.fulfill({json:{enabled:false}}));
 await page.route("**/backend/v1/enterprise/me",r=>r.fulfill({json:{subject:"fixture-viewer",organizations:[{id:"org",name:"Fixture",role:"viewer",workspaces:[{id:"ws-a",name:"First",environment:"production",role:"viewer"},{id:"ws-b",name:"Second",environment:"production",role:"viewer"}]}]}}));
 await page.route("**/backend/v1/monitor/services",r=>r.fulfill({json:[{namespace:"metrics-pilot",service:"resource-01",last_seen:latest,metadata:{resource_type:"ecs",metrics:{CPUUtilization:0},missing:["MemoryUtilization"]}},{namespace:"metrics-pilot",service:"resource-02",last_seen:latest,metadata:{resource_type:"ecs",metrics:{CPUUtilization:20},missing:[]}},{namespace:"metrics-pilot",service:"resource-30",last_seen:fixtureHour+3600,metadata:{resource_type:"ecs",metrics:{CPUUtilization:99},missing:[]}}]}));
 await page.route("**/backend/v1/monitor/signals?*",r=>r.fulfill({json:[]}));
 await page.goto("/console");await page.getByLabel("OIDC access token").fill("synthetic-evidence-token");await page.getByRole("button",{name:"Verify identity"}).click();
 await expect(page.getByRole("region",{name:"Operational evidence"})).toBeVisible();
 await expect(page.getByRole("option",{name:/resource-30/})).toHaveCount(0);
}
test("operational evidence is requested only for chosen resource on demand, and handles zero, missing, deviation and isolation",async({page})=>{
 let calls: {resource:string;hours:string|null;workspace:string|undefined;method:string}[]=[];
 await page.route("**/backend/v1/monitor/evidence/*",r=>{
  const u=new URL(r.request().url()),resource=u.pathname.split("/").pop()!,hours=u.searchParams.get("hours");
  calls.push({resource,hours,workspace:r.request().headers()["x-argus-workspace"],method:r.request().method()});
  return r.fulfill({json:report(resource,Number(hours))});
 });
 await enter(page);let panel=page.getByRole("region",{name:"Operational evidence"});
 expect(calls).toHaveLength(0);
 await panel.getByLabel("Evidence lookback").selectOption("72");expect(calls).toHaveLength(0);
 await panel.getByRole("button",{name:"Analyze selected resource"}).click();
 await expect(panel.getByRole("heading",{name:"0%",exact:true})).toBeVisible();
 await expect(panel.getByRole("img",{name:/CPU usage hourly median and observed minimum to maximum/})).toBeVisible();
 await expect(panel.getByText("Deviation candidate",{exact:true})).toBeVisible();
 await expect(panel.getByText(/Reference hour .* UTC median/)).toBeVisible();
 await expect(panel.getByText("No numeric value in latest valid snapshot",{exact:true})).toBeVisible();
 await expect(panel.getByText("The baseline has zero measured variation; a robust comparison is not defined.")).toBeVisible();
 await expect(panel.getByText("Business outcomes and causes are not observable",{exact:false})).toBeVisible();
 expect(calls).toEqual([{resource:"resource-01",hours:"72",workspace:"ws-a",method:"GET"}]);
 await panel.getByText("Hourly numeric table",{exact:true}).first().click();
 await expect(panel.getByRole("table",{name:"CPU usage, UTC hours"})).toBeVisible();
 await expect(panel.getByText("(partial)",{exact:false}).first()).toBeVisible();
 await page.setViewportSize({width:390,height:844});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
 await page.getByLabel("Choose resource").selectOption("metrics-pilot/resource-02");
 await expect(panel.getByText("Deviation candidate",{exact:true})).toHaveCount(0);expect(calls).toHaveLength(1);
 await panel.getByRole("button",{name:"Analyze selected resource"}).click();
 await expect(panel.getByText("Deviation candidate",{exact:true})).toBeVisible();
 expect(calls[1]).toEqual({resource:"resource-02",hours:"24",workspace:"ws-a",method:"GET"});
 await page.getByLabel("Workspace",{exact:true}).selectOption("ws-b");
 await expect(page.getByRole("heading",{name:"Second overview"})).toBeVisible();
 await expect(panel.getByText("Deviation candidate",{exact:true})).toHaveCount(0);
 expect(calls).toHaveLength(2);
});
test("incomplete scans suppress comparisons even if fields included; failed reads clear evidence",async({page})=>{
 let mode:"incomplete"|"unknown"|"error"="incomplete";
 await page.route("**/backend/v1/monitor/evidence/*",r=>{
  if(mode==="error")return r.fulfill({status:503,json:{detail:"Unavailable"}});
  if(mode==="unknown")return r.fulfill({json:{...report("resource-01"),status:"unknown",reason:"no_valid_observations",latest_valid_snapshot_at:null,latest_valid_snapshot_age_seconds:null,coverage:{observed_snapshots:0,occupied_hours:0,possible_hour_buckets:25},metrics:{}}});
  return r.fulfill({json:{...report("resource-01"),scan_truncated:true,invalid_rows:1}});
 });
 await enter(page);const panel=page.getByRole("region",{name:"Operational evidence"});
 await panel.getByRole("button",{name:"Analyze selected resource"}).click();
 await expect(panel.getByText("Comparisons are unknown.",{exact:false})).toBeVisible();
 await expect(panel.getByText("Deviation candidate",{exact:true})).toHaveCount(0);
 mode="unknown";await panel.getByRole("button",{name:"Refresh evidence"}).click();
 await expect(panel.getByText("No valid numeric snapshots were found in this effective window.")).toBeVisible();
 await expect(panel.getByRole("img")).toHaveCount(0);
 mode="error";await panel.getByRole("button",{name:"Refresh evidence"}).click();
 await expect(panel.getByText("Operational evidence is unavailable. Retry this selected resource.")).toBeVisible();
 await expect(panel.getByRole("img")).toHaveCount(0);
});

test("malformed or duplicate UTC-hour rows stay off the chart and comparisons become unknown",async({page})=>{
 await page.route("**/backend/v1/monitor/evidence/*",r=>{
  const result=report("resource-01");
  result.metrics.CPUUtilization.hourly_history=[
   ...result.metrics.CPUUtilization.hourly_history,
   {hour_start:now-120+3600,samples:3,median:999,minimum:999,maximum:999,complete_hour:true},
   {hour_start:now-121,samples:1,median:888,minimum:888,maximum:888,complete_hour:true},
   {...hours[0],median:777,minimum:777,maximum:777},
  ];
  return r.fulfill({json:result});
 });
 await enter(page);const panel=page.getByRole("region",{name:"Operational evidence"});
 await panel.getByRole("button",{name:"Analyze selected resource"}).click();
 await expect(panel.getByText("Some hourly observations could not be validated and were omitted.",{exact:false})).toBeVisible();
 await expect(panel.getByText("Deviation candidate",{exact:true})).toHaveCount(0);
 await panel.getByText("Hourly numeric table",{exact:true}).first().click();
 const table=panel.getByRole("table",{name:"CPU usage, UTC hours"});
 await expect(table.getByText("999%")).toHaveCount(0);
 await expect(table.getByText("888%")).toHaveCount(0);
 await expect(table.getByText("777%")).toHaveCount(0);
 await expect(table.getByRole("row")).toHaveCount(hours.length);
});

test("changing selected resource during evidence request cancels stale read and does not show old evidence",async({page})=>{
 let requested=0,canceled=0;
 page.on("requestfailed",r=>{if(r.url().includes("/monitor/evidence/resource-01"))canceled++});
 await page.route("**/backend/v1/monitor/evidence/*",async r=>{
  requested++;
  const resource=new URL(r.request().url()).pathname.split("/").pop()!;
  if(resource==="resource-01"){await new Promise(resolve=>setTimeout(resolve,1000));try{await r.fulfill({json:report(resource)})}catch{}return;}
  return r.fulfill({json:report(resource)});
 });
 await enter(page);const panel=page.getByRole("region",{name:"Operational evidence"});
 await panel.getByRole("button",{name:"Analyze selected resource"}).click();
 await expect.poll(()=>requested).toBe(1);
 await page.getByLabel("Choose resource").selectOption("metrics-pilot/resource-02");
 await expect.poll(()=>canceled).toBe(1);
 await expect(panel.getByRole("button",{name:"Analyze selected resource"})).toBeEnabled();
 await expect(panel.getByText("Deviation candidate",{exact:true})).toHaveCount(0);
 await panel.getByRole("button",{name:"Analyze selected resource"}).click();
 await expect(panel.getByText("Deviation candidate",{exact:true})).toBeVisible();
 expect(requested).toBe(2);
});
