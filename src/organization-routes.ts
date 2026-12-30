/** The sections of organization administration. A person sees the ones their roles and the tenant's rules allow. */
export const ORGANIZATION_SECTIONS = [
  "profile",
  "members",
  "roles",
  "sso",
  "scim",
  "domains",
  "security",
  "audit",
  "log_streams",
  "branding",
  "agents",
] as const;
export type OrganizationSection = (typeof ORGANIZATION_SECTIONS)[number];
export type OrganizationAccess = "view" | "manage";

export type OrganizationScope = `org:${OrganizationSection}:${"read" | "manage"}` | "org:members:support" | "org:approvals:decide";

export interface OrganizationRoute {
  readonly method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  /** Below `/org/v1`. A part in braces is one path segment. */
  readonly path: string;
  /** Checked before the call. Absent when the server decides by what is asked for. */
  readonly scope?: OrganizationScope;
  readonly query?: readonly string[];
  /** Fields of the answer that work as a credential. Neither the client nor the proxy hands them on. */
  readonly secrets?: readonly string[];
}

const DAYS = ["from", "to", "event_type"] as const;

/** Every call of the client, and everything the proxy forwards. */
export const ORGANIZATION_ROUTES = {
  overview: { method: "GET", path: "", scope: "org:profile:read" },
  updateProfile: { method: "PATCH", path: "/profile", scope: "org:profile:manage" },

  listMembers: { method: "GET", path: "/members", scope: "org:members:read", query: ["search", "status", "cursor", "limit"] },
  getMember: { method: "GET", path: "/members/{userId}", scope: "org:members:read" },
  setMemberStatus: { method: "PATCH", path: "/members/{userId}", scope: "org:members:manage" },
  removeMember: { method: "DELETE", path: "/members/{userId}", scope: "org:members:manage" },
  grantRole: { method: "PUT", path: "/members/{userId}/roles/{roleId}", scope: "org:members:manage" },
  removeRole: { method: "DELETE", path: "/members/{userId}/roles/{roleId}", scope: "org:members:manage" },
  sendPasswordReset: { method: "POST", path: "/members/{userId}/password-reset", scope: "org:members:support" },
  endSessions: { method: "POST", path: "/members/{userId}/sessions/end", scope: "org:members:support" },
  listAssignableRoles: { method: "GET", path: "/assignable-roles", scope: "org:members:read" },

  listInvitations: { method: "GET", path: "/invitations", scope: "org:members:read", query: ["cursor", "limit"] },
  invite: { method: "POST", path: "/invitations", scope: "org:members:manage", secrets: ["accept_url"] },
  revokeInvitation: { method: "DELETE", path: "/invitations/{invitationId}", scope: "org:members:manage" },

  listRoles: { method: "GET", path: "/roles", scope: "org:roles:read" },
  createRole: { method: "POST", path: "/roles", scope: "org:roles:manage" },
  updateRole: { method: "PATCH", path: "/roles/{roleId}", scope: "org:roles:manage" },
  deleteRole: { method: "DELETE", path: "/roles/{roleId}", scope: "org:roles:manage" },

  listDomains: { method: "GET", path: "/domains", scope: "org:domains:read" },
  claimDomain: { method: "POST", path: "/domains", scope: "org:domains:manage" },
  verifyDomain: { method: "POST", path: "/domains/{domainId}/verify", scope: "org:domains:manage" },
  removeDomain: { method: "DELETE", path: "/domains/{domainId}", scope: "org:domains:manage" },

  listConnections: { method: "GET", path: "/sso/connections", scope: "org:sso:read" },
  getConnection: { method: "GET", path: "/sso/connections/{connectionId}", scope: "org:sso:read" },
  getConnectionChange: { method: "GET", path: "/sso/connections/{connectionId}/change", scope: "org:sso:read" },

  getProvisioning: { method: "GET", path: "/provisioning", scope: "org:scim:read" },
  revokeProvisioningToken: { method: "DELETE", path: "/provisioning/tokens/{tokenId}", scope: "org:scim:manage" },

  listProvisioningGroups: { method: "GET", path: "/provisioning/groups", scope: "org:scim:read", query: ["directory_id", "cursor"] },
  setGroupRole: { method: "PUT", path: "/provisioning/groups/{groupId}/roles", scope: "org:scim:manage" },

  getSecurityPolicy: { method: "GET", path: "/security-policy", scope: "org:security:read" },
  updateSecurityPolicy: { method: "PUT", path: "/security-policy", scope: "org:security:manage" },

  listLogStreams: { method: "GET", path: "/log-streams", scope: "org:log_streams:read" },
  createLogStream: { method: "POST", path: "/log-streams", scope: "org:log_streams:manage" },
  deleteLogStream: { method: "DELETE", path: "/log-streams/{streamId}", scope: "org:log_streams:manage" },

  getBranding: { method: "GET", path: "/branding", scope: "org:branding:read" },

  listAgentGrants: { method: "GET", path: "/agent-grants", scope: "org:agents:read", query: ["cursor"] },
  stopAgentGrant: { method: "DELETE", path: "/agent-grants/{grantId}", scope: "org:agents:manage" },

  listAuditEvents: { method: "GET", path: "/audit-events", scope: "org:audit:read", query: [...DAYS, "cursor", "limit"] },
  exportAuditEvents: { method: "GET", path: "/audit-events/export", scope: "org:audit:read", query: DAYS },

  listApprovals: { method: "GET", path: "/approvals", query: ["state", "cursor"] },
  approve: { method: "POST", path: "/approvals/{approvalId}/approve", scope: "org:approvals:decide" },
  reject: { method: "POST", path: "/approvals/{approvalId}/reject", scope: "org:approvals:decide" },

  handoff: { method: "POST", path: "/handoffs" },
} as const satisfies Readonly<Record<string, OrganizationRoute>>;

export type OrganizationCall = keyof typeof ORGANIZATION_ROUTES;

/** What only the hosted portal does: it shows a one-time secret, changes sign-in or its look for everyone, or weakens an account. */
export const HOSTED_ROUTES: readonly { readonly method: OrganizationRoute["method"]; readonly path: string; readonly section: OrganizationSection }[] = [
  { method: "POST", path: "/members/{userId}/second-factor/reset", section: "members" },
  { method: "POST", path: "/provisioning/tokens", section: "scim" },
  { method: "POST", path: "/sso/connections", section: "sso" },
  { method: "PATCH", path: "/sso/connections/{connectionId}", section: "sso" },
  { method: "DELETE", path: "/sso/connections/{connectionId}", section: "sso" },
  { method: "POST", path: "/sso/connections/{connectionId}/enable", section: "sso" },
  { method: "POST", path: "/sso/connections/{connectionId}/disable", section: "sso" },
  { method: "PUT", path: "/sso/connections/{connectionId}/change", section: "sso" },
  { method: "DELETE", path: "/sso/connections/{connectionId}/change", section: "sso" },
  { method: "POST", path: "/sso/connections/{connectionId}/change/{step}", section: "sso" },
  { method: "PUT", path: "/sso/connections/{connectionId}/change/{step}", section: "sso" },
  { method: "PUT", path: "/branding", section: "branding" },
  { method: "DELETE", path: "/branding", section: "branding" },
];

/** The segments of an address below `/org/v1`, decoded, or null when one of them could mean another address. */
export function pathSegments(path: string): readonly string[] | null {
  if (path === "") return [];
  if (!path.startsWith("/") || path.length > 2048) return null;
  const segments: string[] = [];
  for (const raw of path.slice(1).split("/")) {
    let decoded: string;
    try {
      decoded = decodeURIComponent(raw);
    } catch {
      return null;
    }
    if (!isSegment(decoded)) return null;
    segments.push(decoded);
  }
  return segments;
}

/** No separator, no dot segment, nothing that a second decoding could turn into one. */
export function isSegment(value: string): boolean {
  return value.length > 0 && value.length <= 512 && value.trim() === value && value !== "." && value !== ".." && !/[/\\%?#\u0000-\u001f\u007f]/.test(value);
}

export function matchesRoute(route: Pick<OrganizationRoute, "method" | "path">, method: string, segments: readonly string[]): boolean {
  const pattern = route.path === "" ? [] : route.path.slice(1).split("/");
  return (
    route.method === method && pattern.length === segments.length && pattern.every((part, index) => part.startsWith("{") || part === segments[index])
  );
}

export function encodedPath(segments: readonly string[]): string {
  return segments.map((segment) => `/${encodeURIComponent(segment)}`).join("");
}
