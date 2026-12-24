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

describe("enterprise session expiry",()=>{
 it("expires only the watched session on 401, without retrying or affecting other sessions",async()=>{
  const {watchSession,SessionExpiredError}=await import("./api");
  const expired=vi.fn(),other=vi.fn();const stop=watchSession("session-A",expired),stopOther=watchSession("session-B",other);
  const fetchMock=vi.fn().mockResolvedValue(new Response("Unauthorized",{status:401}));
  vi.stubGlobal("fetch",fetchMock);
  await expect(request("/v1/monitor/services","session-A",undefined,"ws-A")).rejects.toBeInstanceOf(SessionExpiredError);
  expect(expired).toHaveBeenCalledTimes(1);expect(other).not.toHaveBeenCalled();expect(fetchMock).toHaveBeenCalledTimes(1);
  stop();stopOther();
 });
 it("does not clear an authenticated session for a different or unauthenticated request",async()=>{
  const {watchSession}=await import("./api");const expired=vi.fn(),stop=watchSession("session-A",expired);
  vi.stubGlobal("fetch",vi.fn().mockResolvedValue(new Response("Unauthorized",{status:401})));
  await expect(request("/v1/config")).rejects.toThrow("Unauthorized");expect(expired).not.toHaveBeenCalled();stop();
 });
});

describe("local view cancellation",()=>{
 it("aborts the selected view request without expiring the authenticated session",async()=>{
  const {watchSession}=await import("./api");const expired=vi.fn(),stop=watchSession("view-test-token",expired);
  const local=new AbortController();
  vi.stubGlobal("fetch",vi.fn((_url,options:RequestInit)=>new Promise<Response>((_resolve,reject)=>{options.signal?.addEventListener("abort",()=>reject(new DOMException("Aborted","AbortError")),{once:true});})));
  const result=request("/v1/monitor/evidence/resource-01","view-test-token",undefined,"ws",undefined,local.signal);
  local.abort();await expect(result).rejects.toHaveProperty("name","AbortError");
  expect(expired).not.toHaveBeenCalled();stop();
 });
 it("keeps the session abort and 401 expiry behavior when a local signal is supplied",async()=>{
  const {watchSession,SessionExpiredError}=await import("./api");const expired=vi.fn(),stop=watchSession("view-test-401",expired);
  const local=new AbortController(),fetchMock=vi.fn().mockResolvedValue(new Response("Unauthorized",{status:401}));vi.stubGlobal("fetch",fetchMock);
  await expect(request("/v1/monitor/evidence/resource-01","view-test-401",undefined,"ws",undefined,local.signal)).rejects.toBeInstanceOf(SessionExpiredError);
  expect(expired).toHaveBeenCalledTimes(1);expect(fetchMock).toHaveBeenCalledTimes(1);
  expect(fetchMock.mock.calls[0][1].signal.aborted).toBe(true);expect(local.signal.aborted).toBe(false);stop();
 });
});
