/** Cross-tab mutex. The Web Locks API is the browser implementation. */
export interface RefreshLock {
  request<T>(name: string, callback: () => Promise<T> | T): Promise<T>;
}

export interface LockChain {
  current: Promise<unknown>;
}

export function browserRefreshLock(): RefreshLock | undefined {
  const locks = globalThis.navigator?.locks;
  if (locks === undefined) return undefined;
  return {
    request<T>(name: string, callback: () => Promise<T> | T): Promise<T> {
      // The DOM type says the callback returns T. The browser holds the lock until a returned promise settles.
      return locks.request<Promise<T>>(name, () => Promise.resolve(callback())).then((value) => value);
    },
  };
}

/**
 * One task at a time in this process, and one task at a time across tabs when
 * `lock` is set. A public refresh token is single-use, so two tabs must not
 * present it together.
 */
export function runLocked<T>(chain: LockChain, lock: RefreshLock | undefined, name: string, task: () => Promise<T>): Promise<T> {
  const run = chain.current.then(
    () => hold(lock, name, task),
    () => hold(lock, name, task),
  );
  chain.current = run.then(
    () => undefined,
    () => undefined,
  );
  return run;
}

function hold<T>(lock: RefreshLock | undefined, name: string, task: () => Promise<T>): Promise<T> {
  if (lock === undefined) return task();
  return lock.request(name, task);
}

const chains = new Map<string, { readonly chain: LockChain; tasks: number }>();

/** One task at a time for each name, in this process, whichever client asks. */
export function processRefreshLock(): RefreshLock {
  return {
    async request<T>(name: string, callback: () => Promise<T> | T): Promise<T> {
      const entry = chains.get(name) ?? { chain: { current: Promise.resolve() }, tasks: 0 };
      chains.set(name, entry);
      entry.tasks += 1;
      try {
        return await runLocked(entry.chain, undefined, name, async () => callback());
      } finally {
        entry.tasks -= 1;
        if (entry.tasks === 0) chains.delete(name);
      }
    },
  };
}
