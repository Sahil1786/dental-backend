import assert from "node:assert/strict";
import test from "node:test";
import { isFdiToothNumber } from "./dental.js";

test("FDI tooth numbers accept permanent and primary teeth", () => {
  for (const toothNumber of [11, 18, 21, 28, 31, 38, 41, 48, 51, 55, 61, 65, 71, 75, 81, 85]) {
    assert.equal(isFdiToothNumber(toothNumber), true, `${toothNumber} should be valid`);
  }
});

test("FDI tooth numbers reject positions outside supported quadrants", () => {
  for (const toothNumber of [10, 19, 20, 29, 30, 39, 40, 49, 50, 56, 60, 66, 70, 76, 80, 86]) {
    assert.equal(isFdiToothNumber(toothNumber), false, `${toothNumber} should be invalid`);
  }
});
