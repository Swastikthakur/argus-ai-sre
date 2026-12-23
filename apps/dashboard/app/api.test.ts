import {describe,it,expect} from "vitest";
import {formatTime,statusClass} from "./api";
describe("display helpers",()=>{
 it("uses truthful state categories",()=>{expect(statusClass("resolved")).toBe("good");expect(statusClass("awaiting_approval")).toBe("warn");expect(statusClass("verification_failed")).toBe("bad")});
 it("shows missing telemetry as unknown",()=>expect(formatTime(null)).toBe("—"));
});
