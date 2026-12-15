import test from "node:test";
import assert from "node:assert/strict";
import {
  evaluateCalculation,
  formatTimeInZone,
  inspectJsonString,
  isSafePublicUrl,
  jsonToTypeScript,
  parseCronSummary,
  testRegex
} from "../src/helpers.ts";

test("isSafePublicUrl blocks loopback, private, and cloud metadata endpoints", () => {
  assert.equal(isSafePublicUrl("http://127.0.0.1:8080").ok, false);
  assert.equal(
    isSafePublicUrl("http://169.254.169.254/latest/meta-data/").ok,
    false
  );
  assert.equal(isSafePublicUrl("http://10.0.0.5/api").ok, false);
  assert.equal(isSafePublicUrl("http://metadata.google.internal/").ok, false);
  assert.equal(isSafePublicUrl("file:///etc/passwd").ok, false);
  assert.equal(isSafePublicUrl("https://example.com/docs").ok, true);
});

test("evaluateCalculation prevents division by zero and computes operators", () => {
  assert.deepEqual(evaluateCalculation(10, 0, "/"), {
    error: "Division by zero"
  });
  assert.deepEqual(evaluateCalculation(10, 0, "%"), {
    error: "Division by zero"
  });
  assert.deepEqual(evaluateCalculation(12, 8, "*"), {
    expression: "12 * 8",
    result: 96
  });
});

test("formatTimeInZone validates IANA timezone names", () => {
  assert.ok("formatted" in formatTimeInZone("Asia/Kolkata"));
  assert.ok("error" in formatTimeInZone("Invalid/Zone_Name"));
});

test("inspectJsonString reports structure and catches invalid JSON", () => {
  const valid = inspectJsonString('{"name":"ratan","tools":10}');
  assert.equal(valid.valid, true);
  assert.equal(valid.type, "object");
  assert.deepEqual(valid.keys, ["name", "tools"]);

  const invalid = inspectJsonString("{bad");
  assert.equal(invalid.valid, false);
});

test("jsonToTypeScript, testRegex, and parseCronSummary work cleanly", () => {
  const tsRes = jsonToTypeScript(
    '{"id":1,"name":"vajra","tags":["sec"]}',
    "AgentItem"
  );
  assert.ok("typescript" in tsRes);
  assert.ok(tsRes.typescript.includes("export interface AgentItem"));
  assert.ok(tsRes.typescript.includes("tags: string[];"));

  const rxRes = testRegex("v(\\d+\\.\\d+)", "VAJRA v2.5 and RATAN v2.2");
  assert.ok("count" in rxRes);
  assert.equal(rxRes.count, 2);

  const cronRes = parseCronSummary("0 */6 * * *");
  assert.ok("summary" in cronRes);
  assert.equal(cronRes.hour, "*/6");
});
