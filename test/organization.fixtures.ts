import type { OrganizationCall } from "../src/organization-routes.js";
import type { OrganizationApi } from "../src/organization.js";
import { ISSUER } from "./issuer.js";

/** One answer per call, in the shape the server documents. */
export const contact = { kind: "technical", email: "it@acme.example", name: null };
export const overview = {
  id: "org_1",
  name: "acme",
  display_name: "Acme",
  contacts: [contact],
  access: { profile: "manage", members: "manage", audit: "view", rockets: "view" },
  full_admin: false,
};
export const member = {
  user_id: "user|1",
  username: "ada",
  email: "ada@acme.example",
  status: "active",
  source: "scim",
  joined_at: 1_700_000_000,
  roles: [{ id: "role_1", name: "Editor", slug: "org-editor" }],
};
export const invitation = { id: "inv_1", email: "bo@acme.example", role_ids: [], expires_at: 1_700_600_000 };
export const role = { id: "role_1", slug: "org-editor", name: "Editor", description: null, is_default: false, is_admin_role: false };
export const domain = {
  id: "dom_1",
  organization_id: "org_1",
  domain: "acme.example",
  status: "pending",
  txt_record: { type: "TXT", name: "_sigilen.acme.example", value: "sigilen-verify=abc" },
  verified_at: null,
};
export const connection = {
  id: "con_1",
  kind: "oidc",
  name: "Entra",
  enabled: true,
  created_at: 1_700_000_000,
  callback_url: `${ISSUER}/federation/callback`,
  test: { passed: true, tested_at: 1_700_000_000 },
  client_id: "abc",
  discovery_url: "https://idp.acme.example/.well-known/openid-configuration",
  client_secret_expires_at: null,
};
export const samlConnection = {
  id: "con_2",
  kind: "saml",
  name: "Okta",
  enabled: false,
  created_at: 1_700_000_000,
  callback_url: `${ISSUER}/saml/acs`,
  test: null,
  idp_entity_id: "https://idp.acme.example",
  sso_url: "https://idp.acme.example/sso",
  sso_binding: "redirect",
  metadata_url: null,
  certificate_count: 1,
  certificates: [{ fingerprint_sha256: "ab:cd", valid_until: 1_800_000_000 }],
  want_responses_signed: true,
  sp_metadata_url: `${ISSUER}/saml/metadata`,
};
export const group = {
  id: "grp_1",
  name: "Engineering",
  external_id: null,
  member_count: 3,
  roles: [{ id: "role_1", name: "Editor" }],
  updated_at: 1_700_000_000,
};
const theme = {
  primary_color: "#123456",
  secondary_color: "#234567",
  background_color: "#ffffff",
  text_color: "#000000",
  logo_url: null,
  font_family: "Inter",
};
export const branding = {
  tenant: theme,
  profile: null,
  own: { primary_color: "#123456", resettable: true, has_custom_css: false },
  effective: { ...theme, favicon_url: null, color_scheme: "light" },
};
export const agentGrant = {
  id: "agr_1",
  agent: { id: "agt_1", purpose: "Travel desk", platform: "custom", stop_level: "none" },
  member: { user_id: "user-1", email: "ada@acme.example" },
  scopes: ["orders:read"],
  created_at: 1_700_000_000,
  expires_at: null,
  given_for_organization: true,
};
export const logStream = {
  id: "str_1",
  kind: "webhook",
  endpoint: "https://logs.acme.example/in",
  enabled: true,
  last_status: null,
  last_error: null,
  last_attempt_at: null,
};
export const auditEvent = {
  event_id: "evt_1",
  timestamp: "2026-12-01T10:00:00.000Z",
  event_type: "organization_updated",
  outcome: "success",
  category: "organization",
  webhook_event: "organization.updated",
  actor_type: "user",
  actor_id: "user-1",
  user_id: null,
  target_id: null,
  reason: null,
};
export const approval = {
  id: "oca_1",
  action: "domains.claim",
  summary: { domain: "acme.example", nested: { a: 1 } },
  status: "pending",
  requested_by: "user-2",
  requested_at: 1_700_000_000,
  expires_at: 1_700_600_000,
};
export const securityPolicy = {
  allowed_methods: null,
  mfa_required: true,
  sso_enforced: false,
  excluded_user_ids: [],
  exclusion_candidates: [{ user_id: "user-1", username: "ada", email: null }],
  limits: { allowed_methods: ["password", "passkey", "sso"], mfa_required: true, may_enforce_sso: true },
};
export const provisioning = {
  directories: [
    {
      id: "dir_1",
      name: "Entra",
      enabled: true,
      base_url: "https://acme.sigilen.example/scim/v2/dir_1",
      tokens: [{ id: "tok_1", description: "Entra", status: "active", created_at: 1, expires_at: null, last_used_at: null }],
      last_activity_at: null,
    },
  ],
  group_roles: [{ id: "role_1", name: "Editor", slug: "org-editor", source: "organization" }],
};

/** One call of every route: what it sends, and an answer that it reads. */
export const EVERY_CALL: Readonly<Record<OrganizationCall, readonly [run: (api: OrganizationApi) => Promise<unknown>, sent: string, answer: unknown]>> = {
  overview: [(api) => api.getOverview(), "GET ", overview],
  updateProfile: [(api) => api.updateProfile({ displayName: "Acme" }), "PATCH /profile", {}],
  listMembers: [
    (api) => api.listMembers({ search: "a b", status: "active", limit: 10 }),
    "GET /members?search=a+b&status=active&limit=10",
    { members: [member], next_cursor: "1:user-1", unfinished: false, unread: 0 },
  ],
  getMember: [(api) => api.getMember("user|1"), "GET /members/user%7C1", member],
  setMemberStatus: [(api) => api.setMemberStatus("u1", "inactive"), "PATCH /members/u1", {}],
  removeMember: [(api) => api.removeMember("u1"), "DELETE /members/u1", {}],
  grantRole: [(api) => api.grantRole("u1", "r1"), "PUT /members/u1/roles/r1", {}],
  removeRole: [(api) => api.removeRole("u1", "r1"), "DELETE /members/u1/roles/r1", {}],
  sendPasswordReset: [(api) => api.sendPasswordReset("u1"), "POST /members/u1/password-reset", { sent: true }],
  endSessions: [(api) => api.endSessions("u1"), "POST /members/u1/sessions/end", { scope: "organization_only" }],
  listAssignableRoles: [(api) => api.listAssignableRoles(), "GET /assignable-roles", { roles: [{ id: "r1", name: "Editor", slug: "org-editor", source: "organization" }] }],
  listInvitations: [(api) => api.listInvitations({ limit: 20 }), "GET /invitations?limit=20", { invitations: [invitation], next_cursor: null }],
  invite: [
    (api) => api.invite({ email: "bo@acme.example", roleIds: ["r1"] }),
    "POST /invitations",
    { ...invitation, email_sent: true, accept_url: `${ISSUER}/accept?token=one-time` },
  ],
  revokeInvitation: [(api) => api.revokeInvitation("inv_1"), "DELETE /invitations/inv_1", {}],
  listRoles: [(api) => api.listRoles(), "GET /roles", { roles: [role] }],
  createRole: [(api) => api.createRole({ slug: "org-editor", name: "Editor" }), "POST /roles", role],
  updateRole: [(api) => api.updateRole("role_1", { name: "Writer", description: null }), "PATCH /roles/role_1", {}],
  deleteRole: [(api) => api.deleteRole("role_1"), "DELETE /roles/role_1", {}],
  listDomains: [(api) => api.listDomains(), "GET /domains", { domains: [domain] }],
  claimDomain: [(api) => api.claimDomain("acme.example"), "POST /domains", domain],
  verifyDomain: [(api) => api.verifyDomain("dom_1"), "POST /domains/dom_1/verify", { outcome: "not_verified" }],
  removeDomain: [(api) => api.removeDomain("dom_1"), "DELETE /domains/dom_1", {}],
  listConnections: [(api) => api.listConnections(), "GET /sso/connections", { connections: [connection] }],
  getConnection: [(api) => api.getConnection("con_1"), "GET /sso/connections/con_1", connection],
  getConnectionChange: [
    (api) => api.getConnectionChange({ id: "con_1" }),
    "GET /sso/connections/con_1/change",
    { id: "chg_1", state: "pilot", created_at: 1 },
  ],
  getProvisioning: [(api) => api.getProvisioning(), "GET /provisioning", provisioning],
  revokeProvisioningToken: [
    (api) => api.revokeProvisioningToken("tok_1"),
    "DELETE /provisioning/tokens/tok_1",
    {},
  ],
  listProvisioningGroups: [
    (api) => api.listProvisioningGroups({ directoryId: "dir_1", cursor: "2" }),
    "GET /provisioning/groups?directory_id=dir_1&cursor=2",
    { groups: [group], group_count: 1, next_cursor: null },
  ],
  setGroupRole: [(api) => api.setGroupRole("grp_1", { roleId: "role_1", mapped: true }), "PUT /provisioning/groups/grp_1/roles", { changed: true }],
  getSecurityPolicy: [(api) => api.getSecurityPolicy(), "GET /security-policy", securityPolicy],
  updateSecurityPolicy: [(api) => api.updateSecurityPolicy({ mfaRequired: true }), "PUT /security-policy", {}],
  listLogStreams: [(api) => api.listLogStreams(), "GET /log-streams", { log_streams: [logStream] }],
  createLogStream: [
    (api) => api.createLogStream({ kind: "webhook", endpoint: "https://logs.acme.example/in", secret: "long-enough" }),
    "POST /log-streams",
    logStream,
  ],
  deleteLogStream: [(api) => api.deleteLogStream("str_1"), "DELETE /log-streams/str_1", {}],
  getBranding: [(api) => api.getBranding(), "GET /branding", branding],
  listAgentGrants: [(api) => api.listAgentGrants({ cursor: "c2" }), "GET /agent-grants?cursor=c2", { agent_grants: [agentGrant], next_cursor: null }],
  stopAgentGrant: [(api) => api.stopAgentGrant("agr_1"), "DELETE /agent-grants/agr_1", {}],
  listAuditEvents: [
    (api) => api.listAuditEvents({ from: "2026-12-01", cursor: "1:evt_1" }),
    "GET /audit-events?from=2026-12-01&cursor=1%3Aevt_1",
    { events: [auditEvent], next_cursor: null },
  ],
  exportAuditEvents: [
    (api) => api.exportAuditEvents({ from: "2026-12-01", to: "2026-12-02" }),
    "GET /audit-events/export?from=2026-12-01&to=2026-12-02",
    { from: "2026-12-01", to: "2026-12-02", events: [auditEvent], truncated: false },
  ],
  listApprovals: [(api) => api.listApprovals(), "GET /approvals?state=open", { approvals: [approval], next_cursor: null }],
  approve: [(api) => api.approve("oca_1"), "POST /approvals/oca_1/approve", {}],
  reject: [(api) => api.reject("oca_1"), "POST /approvals/oca_1/reject", {}],
  handoff: [
    (api) => api.createHandoff({ section: "sso", returnUrl: "https://app.example/settings", state: "s1" }),
    "POST /handoffs",
    { url: `${ISSUER}/org-portal/go?handoff=orgph_x`, expires_in: 120 },
  ],
};
