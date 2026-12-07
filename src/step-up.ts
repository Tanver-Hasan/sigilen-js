import { cleanDescription } from "./errors.js";

const MAX_HEADER_LENGTH = 4096;

/**
 * Parsed RFC 9470 `WWW-Authenticate` challenge requesting fresh or stronger
 * user authentication (`error="insufficient_user_authentication"`).
 */
export interface StepUpChallenge {
  readonly scheme: "Bearer" | "DPoP";
  readonly error: "insufficient_user_authentication";
  /** Space-separated authentication context class references requested by the server. */
  readonly acrValues?: string;
  /** Maximum elapsed seconds since user authentication requested by the server. */
  readonly maxAge?: number;
  /** Optional space-separated scope string requested by the server. */
  readonly scope?: string;
  /** Sanitized server `error_description`, never a token. */
  readonly description?: string;
}

interface ParsedChallenge {
  readonly scheme: string;
  readonly params: ReadonlyMap<string, string>;
}

/**
 * Parses an HTTP `WWW-Authenticate` header (RFC 9110 §11.6.1, RFC 6750, RFC 9449,
 * RFC 9470 §3) and returns the first `Bearer` or `DPoP` challenge whose `error`
 * parameter is `insufficient_user_authentication`.
 *
 * Returns `null` when the header is missing, exceeds 4096 characters, or does not
 * contain an RFC 9470 step-up challenge.
 */
export function parseStepUpChallenge(wwwAuthenticate: string | null): StepUpChallenge | null {
  if (wwwAuthenticate === null || wwwAuthenticate.length === 0 || wwwAuthenticate.length > MAX_HEADER_LENGTH) {
    return null;
  }
  const challenges = parseAuthChallenges(wwwAuthenticate);
  for (const entry of challenges) {
    const scheme = normalizeScheme(entry.scheme);
    if (scheme === null) continue;
    if (entry.params.get("error") !== "insufficient_user_authentication") continue;
    const acrValues = cleanTokenList(entry.params.get("acr_values"));
    const maxAge = parseMaxAge(entry.params.get("max_age"));
    const scope = cleanTokenList(entry.params.get("scope"));
    const description = cleanDescription(entry.params.get("error_description"));
    return {
      scheme,
      error: "insufficient_user_authentication",
      ...(acrValues !== undefined ? { acrValues } : {}),
      ...(maxAge !== undefined ? { maxAge } : {}),
      ...(scope !== undefined ? { scope } : {}),
      ...(description !== undefined ? { description } : {}),
    };
  }
  return null;
}

function normalizeScheme(value: string): "Bearer" | "DPoP" | null {
  const lower = value.toLowerCase();
  if (lower === "bearer") return "Bearer";
  if (lower === "dpop") return "DPoP";
  return null;
}

function cleanTokenList(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const trimmed = value.replace(/[\u0000-\u001f\u007f]/g, "").trim();
  return trimmed.length > 0 && trimmed.length <= 512 ? trimmed : undefined;
}

function parseMaxAge(value: string | undefined): number | undefined {
  if (value === undefined) return undefined;
  const trimmed = value.trim();
  if (!/^\d{1,12}$/.test(trimmed)) return undefined;
  const parsed = Number.parseInt(trimmed, 10);
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : undefined;
}

/**
 * Scanner for RFC 9110 `WWW-Authenticate` challenge lists. Handles multiple
 * comma-separated challenges in a single header, quoted strings containing commas
 * or escaped characters, and unquoted token values without regex backtracking.
 */
function parseAuthChallenges(header: string): readonly ParsedChallenge[] {
  const results: ParsedChallenge[] = [];
  let index = 0;
  const len = header.length;

  const skipSeparators = (): void => {
    while (index < len) {
      const ch = header[index];
      if (ch === " " || ch === "\t" || ch === ",") index += 1;
      else break;
    }
  };

  const skipWhitespace = (): void => {
    while (index < len) {
      const ch = header[index];
      if (ch === " " || ch === "\t") index += 1;
      else break;
    }
  };

  const readToken = (): string => {
    const start = index;
    while (index < len && isTokenChar(header.charCodeAt(index))) {
      index += 1;
    }
    return header.slice(start, index);
  };

  const readQuotedString = (): string | null => {
    if (header[index] !== '"') return null;
    index += 1;
    let out = "";
    while (index < len) {
      const ch = header[index];
      if (ch === "\\") {
        index += 1;
        if (index >= len) return null;
        out += header[index];
        index += 1;
        continue;
      }
      if (ch === '"') {
        index += 1;
        return out;
      }
      out += ch;
      index += 1;
    }
    return null;
  };

  const peekIsParamStart = (): boolean => {
    let cursor = index;
    while (cursor < len && isTokenChar(header.charCodeAt(cursor))) cursor += 1;
    if (cursor === index) return false;
    while (cursor < len && (header[cursor] === " " || header[cursor] === "\t")) cursor += 1;
    return cursor < len && header[cursor] === "=";
  };

  while (index < len) {
    skipSeparators();
    if (index >= len) break;
    const scheme = readToken();
    if (scheme.length === 0) {
      index += 1;
      continue;
    }
    const params = new Map<string, string>();
    skipWhitespace();

    // Challenge without parameters followed directly by `,` or end-of-header.
    if (index >= len || header[index] === ",") {
      results.push({ scheme, params });
      continue;
    }

    // Parse auth-params until the next challenge starts or header ends.
    while (index < len) {
      skipWhitespace();
      if (index >= len) break;
      if (header[index] === ",") {
        index += 1;
        skipWhitespace();
        if (index >= len) break;
        if (!peekIsParamStart()) {
          // Next token is a new auth-scheme, not `key=value`.
          break;
        }
        continue;
      }
      if (!peekIsParamStart()) {
        // Skip token68 or unrecognized chunk until next comma.
        while (index < len && header[index] !== ",") index += 1;
        if (index < len && header[index] === ",") {
          index += 1;
          skipWhitespace();
          if (!peekIsParamStart()) break;
        }
        continue;
      }
      const key = readToken().toLowerCase();
      skipWhitespace();
      if (header[index] !== "=") break;
      index += 1;
      skipWhitespace();
      let value: string | null;
      if (header[index] === '"') {
        value = readQuotedString();
      } else {
        value = readToken();
      }
      if (value === null) break;
      if (!params.has(key)) params.set(key, value);
      skipWhitespace();
      if (index < len && header[index] !== ",") {
        // Malformed separator; advance to next comma to keep scanning safely.
        while (index < len && header[index] !== ",") index += 1;
      }
    }

    results.push({ scheme, params });
  }

  return results;
}

function isTokenChar(code: number): boolean {
  if (code >= 0x30 && code <= 0x39) return true; // 0-9
  if (code >= 0x41 && code <= 0x5a) return true; // A-Z
  if (code >= 0x61 && code <= 0x7a) return true; // a-z
  switch (code) {
    case 0x21: // !
    case 0x23: // #
    case 0x24: // $
    case 0x25: // %
    case 0x26: // &
    case 0x27: // '
    case 0x2a: // *
    case 0x2b: // +
    case 0x2d: // -
    case 0x2e: // .
    case 0x5e: // ^
    case 0x5f: // _
    case 0x60: // `
    case 0x7c: // |
    case 0x7e: // ~
      return true;
    default:
      return false;
  }
}
