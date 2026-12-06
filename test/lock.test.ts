import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { runLocked, type LockChain, type RefreshLock } from "../src/lock.js";

describe("runLocked", () => {
  it("runs overlapping tasks one at a time across two chains that share a lock", async () => {
    const lock = queueLock();
    const left: LockChain = { current: Promise.resolve() };
    const right: LockChain = { current: Promise.resolve() };
    let active = 0;
    let max = 0;
    const work = async () => {
      active += 1;
      max = Math.max(max, active);
      await delay(20);
      active -= 1;
    };
    await Promise.all([
      runLocked(left, lock, "verifyx:tracker", work),
      runLocked(right, lock, "verifyx:tracker", work),
    ]);
    assert.equal(max, 1);
  });
});

function queueLock(): RefreshLock {
  let held = false;
  const waiters: Array<() => void> = [];
  return {
    async request(_name, callback) {
      while (held) {
        await new Promise<void>((resolve) => {
          waiters.push(resolve);
        });
      }
      held = true;
      try {
        return await callback();
      } finally {
        held = false;
        waiters.shift()?.();
      }
    },
  };
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}
