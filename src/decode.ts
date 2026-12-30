import { AuthError } from "./errors.js";

/** Reads one JSON value, or throws. `at` names the place in the answer, never the value. */
export type Decoder<T> = (value: unknown, at: string) => T;

export interface Field<T> {
  readonly key: string;
  readonly decode: Decoder<T>;
}

export const field = <T>(key: string, decode: Decoder<T>): Field<T> => ({ key, decode });

function unusable(at: string): AuthError {
  return new AuthError("invalid_request", `The answer was not usable at ${at}.`);
}

export const text: Decoder<string> = (value, at) => {
  if (typeof value !== "string") throw unusable(at);
  return value;
};

export const number: Decoder<number> = (value, at) => {
  if (typeof value !== "number" || !Number.isFinite(value)) throw unusable(at);
  return value;
};

export const flag: Decoder<boolean> = (value, at) => {
  if (typeof value !== "boolean") throw unusable(at);
  return value;
};

/** Absent and null are the same. */
export const nullable =
  <T>(decode: Decoder<T>): Decoder<T | null> =>
  (value, at) =>
    value === null || value === undefined ? null : decode(value, at);

export const listOf =
  <T>(decode: Decoder<T>): Decoder<readonly T[]> =>
  (value, at) => {
    if (!Array.isArray(value)) throw unusable(at);
    return value.map((item: unknown, index) => decode(item, `${at}[${index}]`));
  };

export const oneOf =
  <const T extends string>(...allowed: readonly T[]): Decoder<T> =>
  (value, at) => {
    const known = allowed.find((item) => item === value);
    if (known === undefined) throw unusable(at);
    return known;
  };

/** Fields the shape does not name are dropped: a value the server adds later never reaches the page by itself. */
export const shape =
  <T extends object>(fields: { readonly [K in keyof T]-?: Field<T[K]> }): Decoder<T> =>
  (value, at) => {
    if (!isRecord(value)) throw unusable(at);
    const read: Partial<T> = {};
    for (const name in fields) read[name] = fields[name].decode(value[fields[name].key], `${at}.${fields[name].key}`);
    return read as T;
  };

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
