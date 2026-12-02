import { expect, test } from "vitest";
import * as entry from "./index.js";

// Local workerd refuses to start when the entry module exports a value that is neither a handler nor a class.
test("the Worker entry module exports only the default handler, classes and functions", () => {
  const values = Object.entries(entry).filter(([name, value]) => name !== "default" && typeof value !== "function").map(([name]) => name);
  expect(values).toEqual([]);
});
