import {test,expect} from "@playwright/test";

test("landing separates product and public laboratory; public console never asks for credentials", async ({page})=>{
 await page.goto("/");
 await expect(page.getByRole("heading",{name:"Operate with evidence. Recover with control."})).toBeVisible();
 await expect(page.getByRole("link",{name:"Try Demo"})).toHaveAttribute("href","/demo");
 await page.route("**/backend/v1/config",route=>route.fulfill({json:{public:true,production:false,mode:"public-demo"}}));
 await page.getByRole("link",{name:"Open enterprise console"}).last().click();
 await expect(page.getByRole("heading",{name:"Connect your own infrastructure"})).toBeVisible();
 await expect(page.getByLabel("OIDC access token")).toHaveCount(0);
 await page.setViewportSize({width:390,height:844});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth)).toBeTruthy();
});

test("enterprise console verifies identity and attaches selected workspace to inventory requests",async({page})=>{
 const seen:string[]=[];
 await page.route("**/backend/v1/config",r=>r.fulfill({json:{public:false,production:true,mode:"production"}}));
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
