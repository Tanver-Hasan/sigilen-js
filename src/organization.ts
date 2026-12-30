import { stepUpChallenge, type StepUpChallenge } from "./account.js";
import { field, flag, isRecord, listOf, nullable, number, oneOf, shape, text, type Decoder } from "./decode.js";
import { normalizeIssuer } from "./discovery.js";
import { AuthError, cleanDescription } from "./errors.js";
import {
  encodedPath,
  isSegment,
  ORGANIZATION_ROUTES,
  ORGANIZATION_SECTIONS,
  type OrganizationAccess,
  type OrganizationCall,
  type OrganizationRoute,
  type OrganizationScope,
  type OrganizationSection,
} from "./organization-routes.js";
import type { Grant, GrantRequest } from "./types.js";

/** The page sends this header with every call. A page of another site cannot, so the proxy refuses a call without it. */
export const ORGANIZATION_PROXY_HEADER = "sigilen-organization-request";
/** Names the organization that the page shows. The proxy refuses the call when the session is for another one by now. */
export const ORGANIZATION_ID_HEADER = "sigilen-organization";
const REQUEST_TIMEOUT_MS = 20_000;
const DECIDE_SCOPE: OrganizationScope = "org:approvals:decide";

/** `{issuer}/org/`: the audience of the Organization API. Sigilen does not combine it with another one in a token. */
export function organizationApiAudience(issuer: string): string {
  return `${normalizeIssuer(issuer)}/org/`;
}

export function organizationApiUrl(issuer: string, path: string): string {
  return `${new URL(normalizeIssuer(issuer)).origin}/org/v1${path}`;
}

/** A refusal of the Organization API. `code` is the server's. */
export class OrganizationApiError extends AuthError {
  readonly status: number;
  /** Which rule refused it, when the code alone does not say. */
  readonly reason?: string;
  readonly requestId?: string;
  /** For `insufficient_user_authentication`: the sign-in to ask for before the person repeats the action. */
  readonly challenge?: StepUpChallenge;
  /** For `hosted_handoff_required`: the section of the hosted portal that does it. */
  readonly handoffSection?: OrganizationPortalSection;

  constructor(
    code: string,
    init: {
      readonly status: number;
      readonly description?: string;
      readonly reason?: string;
      readonly requestId?: string;
      readonly challenge?: StepUpChallenge;
      readonly handoffSection?: OrganizationPortalSection;
      readonly cause?: unknown;
    },
  ) {
    super(code, "The organization request was refused.", {
      ...(init.description !== undefined ? { description: init.description } : {}),
      ...(init.cause !== undefined ? { cause: init.cause } : {}),
    });
    this.name = "OrganizationApiError";
    this.status = init.status;
    if (init.reason !== undefined) this.reason = init.reason;
    if (init.requestId !== undefined) this.requestId = init.requestId;
    if (init.challenge !== undefined) this.challenge = init.challenge;
    if (init.handoffSection !== undefined) this.handoffSection = init.handoffSection;
  }
}

/** A change either happened, or waits for a second administrator and has changed nothing. */
export type OrganizationChange<T = void> =
  | { readonly status: "done"; readonly value: T }
  | { readonly status: "approval_required"; readonly approvalId: string | null };

export interface OrganizationContact {
  readonly kind: "technical" | "security";
  readonly email: string;
  readonly name: string | null;
}

export interface OrganizationOverview {
  readonly id: string;
  /** What applications send as `organization`. It cannot be changed here. */
  readonly name: string;
  readonly displayName: string;
  readonly contacts: readonly OrganizationContact[];
  /** What the signed-in person may open. A section that is not here is refused by the server. */
  readonly sections: Readonly<Partial<Record<OrganizationSection, OrganizationAccess>>>;
  /** May change other administrators. False when the sign-in left out a scope of a section that they may open. */
  readonly fullAdmin: boolean;
  /** Holds what approving and rejecting needs. Nobody decides their own request, and the server checks every decision. */
  readonly mayDecideApprovals: boolean;
}

export interface OrganizationRoleRef {
  readonly id: string;
  readonly name: string;
}

export interface OrganizationMember {
  readonly userId: string;
  readonly username: string | null;
  readonly email: string | null;
  /** `pending`: the account has not been used yet. */
  readonly status: "pending" | "active" | "inactive";
  readonly source: string;
  readonly joinedAt: number;
  readonly roles: readonly OrganizationRoleRef[];
}

export interface OrganizationMemberPage {
  readonly members: readonly OrganizationMember[];
  readonly nextCursor: string | null;
  /** The search stopped at its limit. More may match on the next page, also when this one is empty. */
  readonly unfinished: boolean;
  /** Members whose account could not be read, so that only their id was compared. */
  readonly unread: number;
}

export interface OrganizationMemberFilter {
  readonly search?: string;
  readonly status?: "active" | "inactive";
  readonly cursor?: string;
  readonly limit?: number;
}

export interface OrganizationInvitation {
  readonly id: string;
  readonly email: string;
  readonly expiresAt: number;
}

export interface OrganizationInvitationCreated extends OrganizationInvitation {
  /** False: the tenant could not send it. The hosted portal can make a link to hand over. */
  readonly emailSent: boolean;
}

export interface OrganizationRole extends OrganizationRoleRef {
  readonly slug: string;
  readonly description: string | null;
  readonly isDefault: boolean;
  /** Gives access to organization administration. */
  readonly isAdminRole: boolean;
}

export interface OrganizationDomain {
  readonly id: string;
  readonly domain: string;
  readonly status: string;
  readonly txtRecord: { readonly name: string; readonly value: string };
  readonly verifiedAt: number | null;
}

export type OrganizationDomainCheck = "verified" | "not_verified" | "taken" | "dns_unavailable";

export interface OrganizationConnection {
  readonly id: string;
  readonly kind: "oidc" | "saml";
  readonly name: string;
  readonly enabled: boolean;
  /** The last test sign-in with the current settings. */
  readonly test: { readonly passed: boolean; readonly testedAt: number | null } | null;
}

interface OrganizationConnectionSettings extends OrganizationConnection {
  readonly createdAt: number;
  /** What the identity provider sends people back to. */
  readonly callbackUrl: string;
}

export interface OrganizationOidcConnection extends OrganizationConnectionSettings {
  readonly kind: "oidc";
  readonly clientId: string;
  readonly discoveryUrl: string | null;
  readonly clientSecretExpiresAt: number | null;
}

export interface OrganizationSamlConnection extends OrganizationConnectionSettings {
  readonly kind: "saml";
  readonly idpEntityId: string;
  readonly ssoUrl: string;
  readonly metadataUrl: string | null;
  readonly spMetadataUrl: string;
  readonly certificates: readonly { readonly fingerprint: string; readonly validUntil: number }[];
}

export type OrganizationConnectionDetail = OrganizationOidcConnection | OrganizationSamlConnection;

export interface OrganizationConnectionChange {
  readonly id: string;
  readonly state: string;
  readonly createdAt: number;
}

export interface OrganizationProvisioningToken {
  readonly id: string;
  readonly description: string | null;
  readonly status: "active" | "expired" | "revoked";
  readonly createdAt: number;
  readonly expiresAt: number | null;
  readonly lastUsedAt: number | null;
}

export interface OrganizationDirectory {
  readonly id: string;
  readonly name: string;
  readonly enabled: boolean;
  readonly baseUrl: string;
  readonly tokens: readonly OrganizationProvisioningToken[];
  readonly lastActivityAt: number | null;
}

export interface OrganizationProvisioning {
  readonly directories: readonly OrganizationDirectory[];
  /** The roles that this person may give to a group. Null when they may not manage members. */
  readonly groupRoles: readonly OrganizationRoleRef[] | null;
}

export interface OrganizationProvisioningGroup {
  readonly id: string;
  readonly name: string;
  readonly externalId: string | null;
  readonly memberCount: number;
  /** What the members of the group get. */
  readonly roles: readonly OrganizationRoleRef[];
  readonly updatedAt: number;
}

export interface OrganizationProvisioningGroupPage {
  readonly groups: readonly OrganizationProvisioningGroup[];
  /** Of the directory, on all pages. */
  readonly groupCount: number;
  readonly nextCursor: string | null;
}

export interface OrganizationTheme {
  readonly primaryColor: string;
  readonly secondaryColor: string;
  readonly backgroundColor: string;
  readonly textColor: string;
  readonly logoUrl: string | null;
  readonly faviconUrl: string | null;
  readonly fontFamily: string;
  readonly colorScheme: string;
}

export interface OrganizationBranding {
  /** What people see on the hosted pages now. */
  readonly effective: OrganizationTheme;
  /** What is set for the organization itself. Null: inherited. */
  readonly own: { readonly [K in keyof OrganizationTheme]: OrganizationTheme[K] | null };
}

/** What one member let an agent do. */
export interface OrganizationAgentGrant {
  readonly id: string;
  readonly agent: { readonly id: string; readonly purpose: string | null; readonly platform: string };
  readonly member: { readonly userId: string; readonly email: string | null };
  readonly scopes: readonly string[];
  readonly createdAt: number;
  readonly expiresAt: number | null;
  /** False: the member named no organization when they gave it. */
  readonly givenForOrganization: boolean;
}

export interface OrganizationAgentGrantPage {
  readonly grants: readonly OrganizationAgentGrant[];
  /** A page may be empty while there is a next one. */
  readonly nextCursor: string | null;
}

export interface OrganizationSecurityPolicy {
  /** Null: every method. */
  readonly allowedMethods: readonly string[] | null;
  readonly mfaRequired: boolean;
  readonly ssoEnforced: boolean;
  readonly excludedUserIds: readonly string[];
  /** Who could keep another way to sign in while SSO is required. */
  readonly exclusionCandidates: readonly { readonly userId: string; readonly username: string | null; readonly email: string | null }[];
  /** What the tenant leaves open. */
  readonly limits: { readonly allowedMethods: readonly string[]; readonly mfaRequired: boolean; readonly mayEnforceSso: boolean };
}

/** A field that is absent stays as it is. */
export interface OrganizationSecurityUpdate {
  readonly allowedMethods?: readonly string[] | null;
  readonly mfaRequired?: boolean;
  readonly ssoEnforced?: boolean;
  readonly excludedUserIds?: readonly string[];
  /** Needed to require SSO with nobody excluded: when the identity provider fails, nobody can sign in. */
  readonly withoutExclusions?: true;
}

export type OrganizationLogStreamKind = "webhook" | "datadog" | "splunk_hec";

export interface OrganizationLogStream {
  readonly id: string;
  readonly kind: string;
  readonly endpoint: string;
  readonly enabled: boolean;
  readonly lastStatus: string | null;
  readonly lastError: string | null;
  readonly lastAttemptAt: number | null;
}

export interface OrganizationAuditFilter {
  /** Days as `YYYY-MM-DD` in UTC, both included. The last 30 days when absent. */
  readonly from?: string;
  readonly to?: string;
  readonly eventType?: string;
}

export interface OrganizationAuditEvent {
  readonly id: string;
  /** ISO 8601. */
  readonly timestamp: string;
  readonly type: string;
  readonly outcome: string;
  readonly category: string | null;
  /** The name of the same event in webhooks. */
  readonly webhookEvent: string | null;
  readonly actorType: string | null;
  readonly actorId: string | null;
  readonly userId: string | null;
  readonly targetId: string | null;
  readonly reason: string | null;
}

export interface OrganizationAuditPage {
  readonly events: readonly OrganizationAuditEvent[];
  readonly nextCursor: string | null;
}

export interface OrganizationAuditExport {
  readonly from: string;
  readonly to: string;
  readonly events: readonly OrganizationAuditEvent[];
  /** It stopped at its limit, and older events are missing. */
  readonly truncated: boolean;
}

export interface OrganizationApproval {
  readonly id: string;
  /** The change, for example `domains.claim`. */
  readonly action: string;
  /** What it changes: ids and settings, never a secret or an email address. */
  readonly summary: Readonly<Record<string, string | number | boolean>>;
  readonly status: "pending" | "approved" | "rejected" | "used" | "expired" | "withdrawn";
  readonly requestedBy: string;
  readonly requestedAt: number;
  readonly expiresAt: number;
}

export interface OrganizationApprovalPage {
  readonly approvals: readonly OrganizationApproval[];
  readonly nextCursor: string | null;
}

export type OrganizationPortalSection = OrganizationSection | "overview";

export interface OrganizationHandoffRequest {
  readonly section: OrganizationPortalSection;
  /** Must equal an address that the organization's policy names, on a web origin of this application. */
  readonly returnUrl: string;
  /** Comes back unchanged as `state`. At most 512 characters. It proves nothing: read the API again after the return. */
  readonly state?: string;
}

/** Finds out which organization the person signed in to. */
export interface OrganizationApiClient {
  /**
   * What may the person do, and where? When the tenant hides the profile, the name comes from the sign-in, the sections come
   * from its scopes, and there are no contacts.
   */
  getOverview(): Promise<OrganizationOverview>;
  /**
   * The calls for the organization that the page shows: `id` of the overview. When the person has signed in to another one
   * since, for example in another tab, every call fails with `organization_changed` and nothing is done.
   */
  forOrganization(id: string): OrganizationApi;
}

/** The calls for one organization. */
export interface OrganizationApi {
  getOverview(): Promise<OrganizationOverview>;
  updateProfile(profile: { readonly displayName: string }): Promise<OrganizationChange>;

  listMembers(filter?: OrganizationMemberFilter): Promise<OrganizationMemberPage>;
  getMember(userId: string): Promise<OrganizationMember>;
  setMemberStatus(userId: string, status: "active" | "inactive"): Promise<OrganizationChange>;
  removeMember(userId: string): Promise<OrganizationChange>;
  grantRole(userId: string, roleId: string): Promise<OrganizationChange>;
  removeRole(userId: string, roleId: string): Promise<OrganizationChange>;
  /** The roles this person may give to a member. */
  listAssignableRoles(): Promise<readonly OrganizationRoleRef[]>;
  /** The tenant decides whether administrators may do this. A refusal says so. */
  sendPasswordReset(userId: string): Promise<OrganizationChange>;
  /** `organization_only`: the account is shared, and its other sessions stay. */
  endSessions(userId: string): Promise<OrganizationChange<{ readonly scope: "everything" | "organization_only" }>>;

  listInvitations(page?: { readonly cursor?: string; readonly limit?: number }): Promise<{ readonly invitations: readonly OrganizationInvitation[]; readonly nextCursor: string | null }>;
  /** The link in the invitation is a credential. It goes to the person by email and is not part of the answer here. */
  invite(invitation: { readonly email: string; readonly roleIds?: readonly string[]; readonly ttlDays?: number }): Promise<OrganizationChange<OrganizationInvitationCreated>>;
  revokeInvitation(invitationId: string): Promise<OrganizationChange>;

  listRoles(): Promise<readonly OrganizationRole[]>;
  createRole(role: { readonly slug: string; readonly name: string; readonly description?: string }): Promise<OrganizationChange<OrganizationRole>>;
  updateRole(roleId: string, role: { readonly name?: string; readonly description?: string | null }): Promise<OrganizationChange>;
  deleteRole(roleId: string): Promise<OrganizationChange>;

  listDomains(): Promise<readonly OrganizationDomain[]>;
  claimDomain(domain: string): Promise<OrganizationChange<OrganizationDomain>>;
  verifyDomain(domainId: string): Promise<OrganizationChange<OrganizationDomainCheck>>;
  removeDomain(domainId: string): Promise<OrganizationChange>;

  listConnections(): Promise<readonly OrganizationConnection[]>;
  getConnection(connectionId: string): Promise<OrganizationConnectionDetail>;
  /** The staged change of a connection, or null. */
  getConnectionChange(connection: Pick<OrganizationConnection, "id">): Promise<OrganizationConnectionChange | null>;

  getProvisioning(): Promise<OrganizationProvisioning>;
  revokeProvisioningToken(tokenId: string): Promise<OrganizationChange>;

  listProvisioningGroups(filter: { readonly directoryId: string; readonly cursor?: string }): Promise<OrganizationProvisioningGroupPage>;
  /** Gives one role to the members of a group, or takes it from them. The person must also be allowed to manage members. */
  setGroupRole(groupId: string, role: { readonly roleId: string; readonly mapped: boolean }): Promise<OrganizationChange<{ readonly changed: boolean }>>;

  getSecurityPolicy(): Promise<OrganizationSecurityPolicy>;
  updateSecurityPolicy(update: OrganizationSecurityUpdate): Promise<OrganizationChange>;

  listLogStreams(): Promise<readonly OrganizationLogStream[]>;
  createLogStream(stream: { readonly kind: OrganizationLogStreamKind; readonly endpoint: string; readonly secret: string }): Promise<OrganizationChange<OrganizationLogStream>>;
  deleteLogStream(streamId: string): Promise<OrganizationChange>;

  /** To read only: the look of the hosted pages is changed in the hosted portal. */
  getBranding(): Promise<OrganizationBranding>;

  listAgentGrants(page?: { readonly cursor?: string }): Promise<OrganizationAgentGrantPage>;
  /** Ends one grant, not the agent. */
  stopAgentGrant(grantId: string): Promise<OrganizationChange>;

  listAuditEvents(filter?: OrganizationAuditFilter & { readonly cursor?: string; readonly limit?: number }): Promise<OrganizationAuditPage>;
  exportAuditEvents(filter?: OrganizationAuditFilter): Promise<OrganizationAuditExport>;

  listApprovals(filter?: { readonly state?: "open" | "finished"; readonly cursor?: string }): Promise<OrganizationApprovalPage>;
  approve(approvalId: string): Promise<OrganizationChange>;
  reject(approvalId: string): Promise<OrganizationChange>;

  /** The address of the hosted portal that goes on from here. It works once, for a short time: open it at once. */
  createHandoff(request: OrganizationHandoffRequest): Promise<{ readonly url: string; readonly expiresIn: number }>;
}

export type OrganizationApiOptions =
  /** Through `createOrganizationApiProxy` on this application's own server. The page holds no token. */
  | {
      /** The path of the proxy on this page's origin, for example `/api/organization`. */
      readonly apiBase: string;
      readonly fetch?: typeof fetch;
    }
  /** Straight to Sigilen with this page's own DPoP-bound token. `auth` signed in with the Organization API as its only resource. */
  | { readonly issuer: string; readonly auth: OrganizationTokens };

interface CallInput {
  readonly path?: Readonly<Record<string, string>>;
  readonly query?: Readonly<Record<string, string | number | undefined>>;
  readonly body?: Readonly<Record<string, unknown>>;
}

type Send = (route: OrganizationRoute, address: string, init: RequestInit, organization: string | undefined) => Promise<Response>;

/** The Organization API. Ask for the overview first, then call `forOrganization` with its `id`. */
export function createOrganizationApi(options: OrganizationApiOptions): OrganizationApiClient {
  const send = "apiBase" in options ? proxySender(options.apiBase, options.fetch) : tokenSender(options);
  const issuer = "issuer" in options ? options.issuer : undefined;
  return {
    getOverview: () => callsFor(send, issuer, undefined).getOverview(),
    forOrganization(id) {
      if (!isOrganizationId(id)) throw new AuthError("invalid_request", "That organization id is not valid.");
      return callsFor(send, issuer, id);
    },
  };
}

export function isOrganizationId(value: string): boolean {
  return /^[\x21-\x7e]{1,256}$/.test(value);
}

function callsFor(send: Send, issuer: string | undefined, organization: string | undefined): OrganizationApi {
  async function call(name: OrganizationCall, input: CallInput = {}): Promise<Response> {
    const route: OrganizationRoute = ORGANIZATION_ROUTES[name];
    const init: RequestInit = {
      method: route.method,
      headers: { accept: "application/json", ...(input.body !== undefined ? { "content-type": "application/json" } : {}) },
      ...(input.body !== undefined ? { body: JSON.stringify(input.body) } : {}),
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    };
    let response: Response;
    try {
      response = await send(route, routeAddress(route, input), init, organization);
    } catch (error) {
      if (error instanceof AuthError) throw error;
      throw new AuthError("network_error", "The organization request got no answer.", { cause: error });
    }
    if (response.ok) return response;
    throw await refusalFrom(response);
  }

  async function read<T>(name: OrganizationCall, decode: Decoder<T>, input?: CallInput): Promise<T> {
    const response = await call(name, input);
    if (response.status !== 200 && response.status !== 201) throw new AuthError("invalid_request", "The organization answer had an unexpected status.");
    return decode(await jsonOf(response), "answer");
  }

  async function change<T>(name: OrganizationCall, value: (response: Response) => Promise<T>, input?: CallInput): Promise<OrganizationChange<T>> {
    const response = await call(name, input);
    if (response.status !== 202) return { status: "done", value: await value(response) };
    const body = await jsonOf(response);
    const id = isRecord(body) ? body["approval_id"] : undefined;
    return { status: "approval_required", approvalId: typeof id === "string" ? id : null };
  }

  const act = (name: OrganizationCall, input?: CallInput): Promise<OrganizationChange> => change(name, async () => undefined, input);
  const make = <T>(name: OrganizationCall, decode: Decoder<T>, input?: CallInput): Promise<OrganizationChange<T>> =>
    change(name, async (response) => decode(await jsonOf(response), "answer"), input);

  return {
    getOverview: () => read("overview", overview),
    updateProfile: ({ displayName }) => act("updateProfile", { body: { display_name: displayName } }),

    listMembers: ({ search, status, cursor, limit } = {}) => read("listMembers", memberPage, { query: { search, status, cursor, limit } }),
    getMember: (userId) => read("getMember", member, { path: { userId } }),
    setMemberStatus: (userId, status) => act("setMemberStatus", { path: { userId }, body: { status } }),
    removeMember: (userId) => act("removeMember", { path: { userId } }),
    grantRole: (userId, roleId) => act("grantRole", { path: { userId, roleId } }),
    removeRole: (userId, roleId) => act("removeRole", { path: { userId, roleId } }),
    listAssignableRoles: async () => (await read("listAssignableRoles", assignableRoles)).roles,
    sendPasswordReset: (userId) => act("sendPasswordReset", { path: { userId } }),
    endSessions: (userId) => make("endSessions", sessionsEnded, { path: { userId } }),

    listInvitations: ({ cursor, limit } = {}) => read("listInvitations", invitationPage, { query: { cursor, limit } }),
    invite: ({ email, roleIds, ttlDays }) =>
      make("invite", invitationCreated, {
        body: { email, ...(roleIds !== undefined ? { role_ids: roleIds } : {}), ...(ttlDays !== undefined ? { ttl_days: ttlDays } : {}) },
      }),
    revokeInvitation: (invitationId) => act("revokeInvitation", { path: { invitationId } }),

    listRoles: async () => (await read("listRoles", roles)).roles,
    createRole: ({ slug, name, description }) => make("createRole", role, { body: { slug, name, ...(description ? { description } : {}) } }),
    updateRole: (roleId, { name, description }) =>
      act("updateRole", {
        path: { roleId },
        body: { ...(name !== undefined ? { name } : {}), ...(description !== undefined ? { description } : {}) },
      }),
    deleteRole: (roleId) => act("deleteRole", { path: { roleId } }),

    listDomains: async () => (await read("listDomains", domains)).domains,
    claimDomain: (name) => make("claimDomain", domain, { body: { domain: name } }),
    verifyDomain: async (domainId) => {
      const checked = await make("verifyDomain", domainCheck, { path: { domainId } });
      return checked.status === "done" ? { status: "done", value: checked.value.outcome } : checked;
    },
    removeDomain: (domainId) => act("removeDomain", { path: { domainId } }),

    listConnections: async () => (await read("listConnections", connections)).connections,
    getConnection: (connectionId) => read("getConnection", connectionDetail, { path: { connectionId } }),
    getConnectionChange: async ({ id }) => {
      try {
        return await read("getConnectionChange", connectionChange, { path: { connectionId: id } });
      } catch (error) {
        if (error instanceof OrganizationApiError && error.status === 404) return null;
        throw error;
      }
    },

    getProvisioning: () => read("getProvisioning", provisioning),
    revokeProvisioningToken: (tokenId) => act("revokeProvisioningToken", { path: { tokenId } }),

    listProvisioningGroups: ({ directoryId, cursor }) =>
      read("listProvisioningGroups", groupPage, { query: { directory_id: directoryId, cursor } }),
    setGroupRole: (groupId, { roleId, mapped }) => make("setGroupRole", groupRoleSet, { path: { groupId }, body: { role_id: roleId, mapped } }),

    getSecurityPolicy: () => read("getSecurityPolicy", securityPolicy),
    updateSecurityPolicy: ({ allowedMethods, mfaRequired, ssoEnforced, excludedUserIds, withoutExclusions }) =>
      act("updateSecurityPolicy", {
        body: {
          ...(allowedMethods !== undefined ? { allowed_methods: allowedMethods } : {}),
          ...(mfaRequired !== undefined ? { mfa_required: mfaRequired } : {}),
          ...(ssoEnforced !== undefined ? { sso_enforced: ssoEnforced } : {}),
          ...(excludedUserIds !== undefined ? { excluded_user_ids: excludedUserIds } : {}),
          ...(withoutExclusions === true ? { without_exclusions: true } : {}),
        },
      }),

    listLogStreams: async () => (await read("listLogStreams", logStreams)).streams,
    createLogStream: ({ kind, endpoint, secret }) => make("createLogStream", logStream, { body: { kind, endpoint, secret } }),
    deleteLogStream: (streamId) => act("deleteLogStream", { path: { streamId } }),

    getBranding: () => read("getBranding", branding),

    listAgentGrants: ({ cursor } = {}) => read("listAgentGrants", agentGrantPage, { query: { cursor } }),
    stopAgentGrant: (grantId) => act("stopAgentGrant", { path: { grantId } }),

    listAuditEvents: ({ from, to, eventType, cursor, limit } = {}) =>
      read("listAuditEvents", auditPage, { query: { from, to, event_type: eventType, cursor, limit } }),
    exportAuditEvents: ({ from, to, eventType } = {}) => read("exportAuditEvents", auditExport, { query: { from, to, event_type: eventType } }),

    listApprovals: ({ state = "open", cursor } = {}) => read("listApprovals", approvalPage, { query: { state, cursor } }),
    approve: (approvalId) => act("approve", { path: { approvalId } }),
    reject: (approvalId) => act("reject", { path: { approvalId } }),

    createHandoff: async ({ section, returnUrl, state }) => {
      const answer = await read("handoff", handoff, { body: { section, return_url: returnUrl, ...(state !== undefined ? { state } : {}) } });
      if (!isPortalAddress(answer.url, issuer)) throw new AuthError("invalid_request", "The hand-off address is not one of the hosted portal.");
      return answer;
    },
  };
}

/** Whether `url` is a page of the hosted portal, on `issuer` when that is known. */
export function isPortalAddress(url: string, issuer?: string): boolean {
  if (!URL.canParse(url)) return false;
  const { protocol, hostname, origin, pathname, username, password } = new URL(url);
  const secure = protocol === "https:" || (protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(hostname));
  return secure && username === "" && password === "" && pathname === "/org-portal/go" && (issuer === undefined || origin === new URL(issuer).origin);
}

function routeAddress(route: OrganizationRoute, { path = {}, query = {} }: CallInput): string {
  const segments = route.path === "" ? [] : route.path.slice(1).split("/");
  const filled = segments.map((part) => {
    if (!part.startsWith("{")) return part;
    const value = path[part.slice(1, -1)] ?? "";
    if (isSegment(value)) return value;
    const section = ORGANIZATION_SECTIONS.find((name) => route.scope?.startsWith(`org:${name}:`));
    // A real id with a separator in it. It is never put in an address, and the hosted portal can go on with it.
    if (section !== undefined && /[/\\%?#]/.test(value)) throw new OrganizationApiError("hosted_handoff_required", { status: 403, handoffSection: section });
    throw new AuthError("invalid_request", "That id is not valid.");
  });
  const search = new URLSearchParams();
  for (const [name, value] of Object.entries(query)) if (value !== undefined && value !== "") search.set(name, String(value));
  return `${encodedPath(filled)}${search.size > 0 ? `?${search}` : ""}`;
}

function proxySender(apiBase: string, fetchImpl: typeof fetch = globalThis.fetch.bind(globalThis)): Send {
  const base = apiBase.replace(/\/+$/, "");
  if (!/^(?:\/[A-Za-z0-9._~-]+)+$/.test(base) || /\/\.{1,2}(?:\/|$)/.test(base)) {
    throw new AuthError("invalid_request", "apiBase must be a path on this page's origin, such as /api/organization.");
  }
  return (_route, address, init, organization) => {
    const headers = new Headers(init.headers);
    headers.set(ORGANIZATION_PROXY_HEADER, "1");
    if (organization !== undefined) headers.set(ORGANIZATION_ID_HEADER, organization);
    return fetchImpl(`${base}${address}`, { ...init, headers, credentials: "same-origin", redirect: "error", cache: "no-store" });
  };
}

function tokenSender({ issuer, auth }: { readonly issuer: string; readonly auth: OrganizationTokens }): Send {
  return async (route, address, init, organization) => {
    const call = { issuer, address, organization, ...(route.scope !== undefined ? { scope: route.scope } : {}) };
    if (route !== ORGANIZATION_ROUTES.overview) return (await sendWithGrant(auth, call, init)).response;
    const { response, addition } = await sendForOverview(auth, call, init);
    if (!response.ok) return response;
    const body = await jsonOf(response);
    return Response.json(isRecord(body) ? { ...addition, ...body } : body);
  };
}

/** Whatever holds the tokens of one person. */
export interface OrganizationTokens {
  getGrant(request?: GrantRequest): Promise<Grant>;
}

export interface OrganizationApiCall {
  readonly issuer: string;
  readonly address: string;
  readonly scope?: string;
  /** The organization that the page shows. Absent only when the page asks which one it is. */
  readonly organization: string | undefined;
}

/**
 * Sends one call with the session's own token. A 401 that asks for no stronger sign-in is a token the server no longer
 * takes: it is refreshed once, and the call, which did nothing, is sent once more.
 */
export async function sendWithGrant(
  session: OrganizationTokens,
  { issuer, address, scope, organization }: OrganizationApiCall,
  init: RequestInit,
): Promise<{ readonly response: Response; readonly grant: Grant }> {
  const request: GrantRequest = {
    resource: organizationApiAudience(issuer),
    ...(scope !== undefined ? { scope } : {}),
    ...(organization !== undefined ? { organization } : {}),
  };
  const send = async (grant: Grant) => {
    // The handle compares too. A session of the application's own making may not.
    if (organization !== undefined && grant.organization?.id !== organization) {
      throw new AuthError("organization_changed", "This session is for another organization.");
    }
    return { response: await grant.fetch(organizationApiUrl(issuer, address), { ...init, redirect: "manual" }), grant };
  };
  const first = await send(await session.getGrant(request));
  if (first.response.status !== 401 || stepUpChallenge(first.response) !== null) return first;
  await first.response.body?.cancel();
  return send(await session.getGrant({ ...request, forceRefresh: true, replaces: first.grant }));
}

/**
 * The overview, and what the token says next to it. The route needs the scope of the profile section, which Sigilen leaves
 * out when the tenant hides that section. The page then gets what the token alone tells.
 */
export async function sendForOverview(
  session: OrganizationTokens,
  call: OrganizationApiCall,
  init: RequestInit,
): Promise<{ readonly response: Response; readonly addition: Readonly<Record<string, unknown>> }> {
  try {
    const { response, grant } = await sendWithGrant(session, call, init);
    return { response, addition: { may_decide_approvals: scopesOf(grant).has(DECIDE_SCOPE) } };
  } catch (error) {
    if (!(error instanceof AuthError) || error.code !== "insufficient_scope") throw error;
    const { organization } = call;
    const grant = await session.getGrant({ resource: organizationApiAudience(call.issuer), ...(organization !== undefined ? { organization } : {}) });
    if (grant.organization === undefined) throw error;
    if (organization !== undefined && grant.organization.id !== organization) {
      throw new AuthError("organization_changed", "This session is for another organization.");
    }
    return { response: Response.json(overviewFromToken(grant.organization, scopesOf(grant))), addition: {} };
  }
}

const scopesOf = (grant: Grant): ReadonlySet<string> => new Set(grant.scope.split(" "));

/** Sigilen puts only the scopes in a token that the person's role and the tenant's rules allow. */
function overviewFromToken({ id, name = id }: NonNullable<Grant["organization"]>, scopes: ReadonlySet<string>): Record<string, unknown> {
  const access = ORGANIZATION_SECTIONS.flatMap((section) => {
    if (scopes.has(`org:${section}:manage`)) return [[section, "manage"]];
    return scopes.has(`org:${section}:read`) ? [[section, "view"]] : [];
  });
  return {
    id,
    name,
    display_name: name,
    contacts: [],
    access: Object.fromEntries(access),
    full_admin: false,
    may_decide_approvals: scopes.has(DECIDE_SCOPE),
  };
}

async function jsonOf(response: Response): Promise<unknown> {
  try {
    return await response.json();
  } catch (error) {
    throw new AuthError("invalid_request", "The organization answer was not JSON.", { cause: error });
  }
}

async function refusalFrom(response: Response): Promise<OrganizationApiError> {
  const { status } = response;
  const challenge = stepUpChallenge(response);
  const parsed: unknown = await response.json().catch(() => null);
  const body = isRecord(parsed) ? parsed : {};
  const word = (value: unknown): string | undefined => (typeof value === "string" && /^[a-z0-9_]{1,64}$/.test(value) ? value : undefined);
  const detail = isRecord(body["detail"]) ? body["detail"] : {};
  const handoffBody = isRecord(body["handoff"]) ? body["handoff"] : {};
  const section = handoffBody["section"];
  const handoffSection = section === "overview" ? section : ORGANIZATION_SECTIONS.find((item) => item === section);
  const reason = word(detail["reason"]) ?? word(body["reason"]);
  const requestId = body["request_id"];
  return new OrganizationApiError(challenge !== null ? "insufficient_user_authentication" : (word(body["error"]) ?? closestCode(status)), {
    status,
    ...(typeof body["error_description"] === "string" ? { description: cleanDescription(body["error_description"]) ?? "" } : {}),
    ...(reason !== undefined ? { reason } : {}),
    ...(typeof requestId === "string" && /^[\w.:-]{1,128}$/.test(requestId) ? { requestId } : {}),
    ...(challenge !== null ? { challenge } : {}),
    ...(handoffSection !== undefined ? { handoffSection } : {}),
  });
}

function closestCode(status: number): string {
  if (status === 401) return "login_required";
  if (status === 403) return "access_denied";
  return status >= 500 ? "network_error" : "invalid_request";
}

const contact = shape<OrganizationContact>({
  kind: field("kind", oneOf("technical", "security")),
  email: field("email", text),
  name: field("name", nullable(text)),
});

/** A section this version does not know has no component, so it is left out. */
const sectionAccess: Decoder<OrganizationOverview["sections"]> = (value, at) => {
  const read: Partial<Record<OrganizationSection, OrganizationAccess>> = {};
  if (!isRecord(value)) throw new AuthError("invalid_request", `The answer was not usable at ${at}.`);
  for (const section of ORGANIZATION_SECTIONS) {
    const access = nullable(oneOf("view", "manage"))(value[section], `${at}.${section}`);
    if (access !== null) read[section] = access;
  }
  return read;
};

const overview = shape<OrganizationOverview>({
  id: field("id", text),
  name: field("name", text),
  displayName: field("display_name", text),
  contacts: field("contacts", listOf(contact)),
  sections: field("access", sectionAccess),
  fullAdmin: field("full_admin", flag),
  mayDecideApprovals: field("may_decide_approvals", (value) => value === true),
});

const roleRef = shape<OrganizationRoleRef>({ id: field("id", text), name: field("name", text) });

const member = shape<OrganizationMember>({
  userId: field("user_id", text),
  username: field("username", nullable(text)),
  email: field("email", nullable(text)),
  status: field("status", oneOf("pending", "active", "inactive")),
  source: field("source", text),
  joinedAt: field("joined_at", number),
  roles: field("roles", listOf(roleRef)),
});

const cursor = field("next_cursor", nullable(text));
const memberPage = shape<OrganizationMemberPage>({
  members: field("members", listOf(member)),
  nextCursor: cursor,
  unfinished: field("unfinished", flag),
  unread: field("unread", number),
});

const assignableRoles = shape<{ roles: readonly OrganizationRoleRef[] }>({ roles: field("roles", listOf(roleRef)) });

const sessionsEnded = shape<{ scope: "everything" | "organization_only" }>({ scope: field("scope", oneOf("everything", "organization_only")) });

const invitationFields = { id: field("id", text), email: field("email", text), expiresAt: field("expires_at", number) };
const invitationPage = shape<{ invitations: readonly OrganizationInvitation[]; nextCursor: string | null }>({
  invitations: field("invitations", listOf(shape<OrganizationInvitation>(invitationFields))),
  nextCursor: cursor,
});
const invitationCreated = shape<OrganizationInvitationCreated>({ ...invitationFields, emailSent: field("email_sent", flag) });

const role = shape<OrganizationRole>({
  id: field("id", text),
  name: field("name", text),
  slug: field("slug", text),
  description: field("description", nullable(text)),
  isDefault: field("is_default", flag),
  isAdminRole: field("is_admin_role", flag),
});
const roles = shape<{ roles: readonly OrganizationRole[] }>({ roles: field("roles", listOf(role)) });

const domain = shape<OrganizationDomain>({
  id: field("id", text),
  domain: field("domain", text),
  status: field("status", text),
  txtRecord: field("txt_record", shape<OrganizationDomain["txtRecord"]>({ name: field("name", text), value: field("value", text) })),
  verifiedAt: field("verified_at", nullable(number)),
});
const domains = shape<{ domains: readonly OrganizationDomain[] }>({ domains: field("domains", listOf(domain)) });
const domainCheck = shape<{ outcome: OrganizationDomainCheck }>({
  outcome: field("outcome", oneOf("verified", "not_verified", "taken", "dns_unavailable")),
});

const connectionFields = {
  id: field("id", text),
  name: field("name", text),
  enabled: field("enabled", flag),
  test: field(
    "test",
    nullable(shape<NonNullable<OrganizationConnection["test"]>>({ passed: field("passed", flag), testedAt: field("tested_at", nullable(number)) })),
  ),
};
const connection = shape<OrganizationConnection>({ ...connectionFields, kind: field("kind", oneOf("oidc", "saml")) });
const settingsFields = { ...connectionFields, createdAt: field("created_at", number), callbackUrl: field("callback_url", text) };
const oidcConnection = shape<OrganizationOidcConnection>({
  ...settingsFields,
  kind: field("kind", oneOf("oidc")),
  clientId: field("client_id", text),
  discoveryUrl: field("discovery_url", nullable(text)),
  clientSecretExpiresAt: field("client_secret_expires_at", nullable(number)),
});
const samlConnection = shape<OrganizationSamlConnection>({
  ...settingsFields,
  kind: field("kind", oneOf("saml")),
  idpEntityId: field("idp_entity_id", text),
  ssoUrl: field("sso_url", text),
  metadataUrl: field("metadata_url", nullable(text)),
  spMetadataUrl: field("sp_metadata_url", text),
  certificates: field(
    "certificates",
    listOf(
      shape<OrganizationSamlConnection["certificates"][number]>({
        fingerprint: field("fingerprint_sha256", text),
        validUntil: field("valid_until", number),
      }),
    ),
  ),
});
const connectionDetail: Decoder<OrganizationConnectionDetail> = (value, at) =>
  isRecord(value) && value["kind"] === "saml" ? samlConnection(value, at) : oidcConnection(value, at);
const connections = shape<{ connections: readonly OrganizationConnection[] }>({ connections: field("connections", listOf(connection)) });
const connectionChange = shape<OrganizationConnectionChange>({
  id: field("id", text),
  state: field("state", text),
  createdAt: field("created_at", number),
});

const provisioningToken = shape<OrganizationProvisioningToken>({
  id: field("id", text),
  description: field("description", nullable(text)),
  status: field("status", oneOf("active", "expired", "revoked")),
  createdAt: field("created_at", number),
  expiresAt: field("expires_at", nullable(number)),
  lastUsedAt: field("last_used_at", nullable(number)),
});
const provisioning = shape<OrganizationProvisioning>({
  directories: field(
    "directories",
    listOf(
      shape<OrganizationDirectory>({
        id: field("id", text),
        name: field("name", text),
        enabled: field("enabled", flag),
        baseUrl: field("base_url", text),
        tokens: field("tokens", listOf(provisioningToken)),
        lastActivityAt: field("last_activity_at", nullable(number)),
      }),
    ),
  ),
  groupRoles: field("group_roles", nullable(listOf(roleRef))),
});
const groupPage = shape<OrganizationProvisioningGroupPage>({
  groups: field(
    "groups",
    listOf(
      shape<OrganizationProvisioningGroup>({
        id: field("id", text),
        name: field("name", text),
        externalId: field("external_id", nullable(text)),
        memberCount: field("member_count", number),
        roles: field("roles", listOf(roleRef)),
        updatedAt: field("updated_at", number),
      }),
    ),
  ),
  groupCount: field("group_count", number),
  nextCursor: cursor,
});
const groupRoleSet = shape<{ readonly changed: boolean }>({ changed: field("changed", flag) });

const branding = shape<OrganizationBranding>({
  effective: field(
    "effective",
    shape<OrganizationTheme>({
      primaryColor: field("primary_color", text),
      secondaryColor: field("secondary_color", text),
      backgroundColor: field("background_color", text),
      textColor: field("text_color", text),
      logoUrl: field("logo_url", nullable(text)),
      faviconUrl: field("favicon_url", nullable(text)),
      fontFamily: field("font_family", text),
      colorScheme: field("color_scheme", text),
    }),
  ),
  own: field(
    "own",
    shape<OrganizationBranding["own"]>({
      primaryColor: field("primary_color", nullable(text)),
      secondaryColor: field("secondary_color", nullable(text)),
      backgroundColor: field("background_color", nullable(text)),
      textColor: field("text_color", nullable(text)),
      logoUrl: field("logo_url", nullable(text)),
      faviconUrl: field("favicon_url", nullable(text)),
      fontFamily: field("font_family", nullable(text)),
      colorScheme: field("color_scheme", nullable(text)),
    }),
  ),
});

const agentGrant = shape<OrganizationAgentGrant>({
  id: field("id", text),
  agent: field(
    "agent",
    shape<OrganizationAgentGrant["agent"]>({ id: field("id", text), purpose: field("purpose", nullable(text)), platform: field("platform", text) }),
  ),
  member: field(
    "member",
    shape<OrganizationAgentGrant["member"]>({ userId: field("user_id", text), email: field("email", nullable(text)) }),
  ),
  scopes: field("scopes", listOf(text)),
  createdAt: field("created_at", number),
  expiresAt: field("expires_at", nullable(number)),
  givenForOrganization: field("given_for_organization", flag),
});
const agentGrantPage = shape<OrganizationAgentGrantPage>({ grants: field("agent_grants", listOf(agentGrant)), nextCursor: cursor });

const candidate = shape<OrganizationSecurityPolicy["exclusionCandidates"][number]>({
  userId: field("user_id", text),
  username: field("username", nullable(text)),
  email: field("email", nullable(text)),
});
const securityPolicy = shape<OrganizationSecurityPolicy>({
  allowedMethods: field("allowed_methods", nullable(listOf(text))),
  mfaRequired: field("mfa_required", flag),
  ssoEnforced: field("sso_enforced", flag),
  excludedUserIds: field("excluded_user_ids", listOf(text)),
  exclusionCandidates: field("exclusion_candidates", listOf(candidate)),
  limits: field(
    "limits",
    shape<OrganizationSecurityPolicy["limits"]>({
      allowedMethods: field("allowed_methods", listOf(text)),
      mfaRequired: field("mfa_required", flag),
      mayEnforceSso: field("may_enforce_sso", flag),
    }),
  ),
});

const logStream = shape<OrganizationLogStream>({
  id: field("id", text),
  kind: field("kind", text),
  endpoint: field("endpoint", text),
  enabled: field("enabled", flag),
  lastStatus: field("last_status", nullable(text)),
  lastError: field("last_error", nullable(text)),
  lastAttemptAt: field("last_attempt_at", nullable(number)),
});
const logStreams = shape<{ streams: readonly OrganizationLogStream[] }>({ streams: field("log_streams", listOf(logStream)) });

const auditEvent = shape<OrganizationAuditEvent>({
  id: field("event_id", text),
  timestamp: field("timestamp", text),
  type: field("event_type", text),
  outcome: field("outcome", text),
  category: field("category", nullable(text)),
  webhookEvent: field("webhook_event", nullable(text)),
  actorType: field("actor_type", nullable(text)),
  actorId: field("actor_id", nullable(text)),
  userId: field("user_id", nullable(text)),
  targetId: field("target_id", nullable(text)),
  reason: field("reason", nullable(text)),
});
const auditPage = shape<OrganizationAuditPage>({ events: field("events", listOf(auditEvent)), nextCursor: cursor });
const auditExport = shape<OrganizationAuditExport>({
  from: field("from", text),
  to: field("to", text),
  events: field("events", listOf(auditEvent)),
  truncated: field("truncated", flag),
});

const summary: Decoder<OrganizationApproval["summary"]> = (value, at) => {
  if (!isRecord(value)) throw new AuthError("invalid_request", `The answer was not usable at ${at}.`);
  const read: Record<string, string | number | boolean> = {};
  for (const [key, item] of Object.entries(value)) {
    if (typeof item === "string" || typeof item === "number" || typeof item === "boolean") read[key] = item;
  }
  return read;
};
const approval = shape<OrganizationApproval>({
  id: field("id", text),
  action: field("action", text),
  summary: field("summary", summary),
  status: field("status", oneOf("pending", "approved", "rejected", "used", "expired", "withdrawn")),
  requestedBy: field("requested_by", text),
  requestedAt: field("requested_at", number),
  expiresAt: field("expires_at", number),
});
const approvalPage = shape<OrganizationApprovalPage>({ approvals: field("approvals", listOf(approval)), nextCursor: cursor });

const handoff = shape<{ url: string; expiresIn: number }>({ url: field("url", text), expiresIn: field("expires_in", number) });
