import {describe,it,expect} from "vitest";
import {formatTime,statusClass} from "./api";
describe("display helpers",()=>{
 it("uses truthful state categories",()=>{expect(statusClass("resolved")).toBe("good");expect(statusClass("awaiting_approval")).toBe("warn");expect(statusClass("verification_failed")).toBe("bad")});
 it("shows missing telemetry as unknown",()=>expect(formatTime(null)).toBe("—"));
});
import {request} from "./api";
import {vi,afterEach} from "vitest";
afterEach(()=>vi.unstubAllGlobals());
describe("workspace-scoped API",()=>{
 it("sends the bearer token and selected workspace only to the local backend path",async()=>{
   const fetchMock=vi.fn().mockResolvedValue(new Response(JSON.stringify({ok:true}),{status:200,headers:{"Content-Type":"application/json"}}));
   vi.stubGlobal("fetch",fetchMock);
   await expect(request("/v1/enterprise/workspaces","token",{name:"new"},"workspace-A","PATCH")).resolves.toEqual({ok:true});
   expect(fetchMock).toHaveBeenCalledWith("/backend/v1/enterprise/workspaces",{method:"PATCH",headers:{"X-Argus-Workspace":"workspace-A",Authorization:"Bearer token","Content-Type":"application/json"},body:'{"name":"new"}'});
 });
 it("allows successful empty delete responses",async()=>{
   const fetchMock=vi.fn().mockResolvedValue(new Response(null,{status:204}));
   vi.stubGlobal("fetch",fetchMock);
   await expect(request("/v1/enterprise/member","token",undefined,"workspace-A","DELETE")).resolves.toBeUndefined();
 });
});
