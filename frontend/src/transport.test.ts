import { expect, test } from "vitest";
import { action } from "./transport";
import { clock } from "./ui";

test("deduplicate events and refetch on changed run, gaps or heartbeat mismatch", () => {
  const last = { run_id: "a", seq: 7 };
  expect(action(last, { ...last, type: "traffic" })).toBe("ignore");
  expect(action(last, { ...last, seq: 8, type: "finding" })).toBe("apply");
  expect(action(last, { ...last, seq: 9, type: "finding" })).toBe("refresh");
  expect(action(last, { ...last, seq: 1, run_id: "b", type: "reset" })).toBe(
    "refresh",
  );
  expect(action(last, { ...last, seq: 8, type: "heartbeat" })).toBe("refresh");
  expect(action(last, { ...last, type: "heartbeat" })).toBe("ignore");
  expect(action(undefined, { ...last, type: "ready" })).toBe("refresh");
});
test("timer does not wrap at midnight or show negative values", () => {
  expect(clock(599000)).toBe("00:09:59");
  expect(clock(86400000)).toBe("24:00:00");
  expect(clock(-100)).toBe("00:00:00");
});
