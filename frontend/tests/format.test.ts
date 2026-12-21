import { describe, expect, it } from "vitest";
import { compactNumber, parseFeatureInputs, pct, predictionClass } from "@/lib/format";

describe("format helpers", () => {
  it("formats percentages", () => {
    expect(pct(0.9566, 2)).toBe("95.66%");
    expect(pct(0)).toBe("0.0%");
  });

  it("maps predictions to css classes", () => {
    expect(predictionClass("ATTACK")).toBe("attack");
    expect(predictionClass("BENIGN")).toBe("benign");
    expect(predictionClass("INVALID")).toBe("invalid");
  });

  it("parses feature inputs, skipping blanks and flagging bad numbers", () => {
    const { features, errors } = parseFeatureInputs({
      "Flow Duration": " 45 ",
      "Total Fwd Packets": "",
      "Bwd Packet Length Max": "abc",
      "Flow Bytes/s": "Infinity",
    });
    expect(features).toEqual({ "Flow Duration": 45 });
    expect(errors).toEqual(["Bwd Packet Length Max must be a number", "Flow Bytes/s must be a number"]);
  });

  it("compacts long floats", () => {
    expect(compactNumber(4733.638912)).toBe("4733.6389");
    expect(compactNumber(98000)).toBe("98000");
  });
});
