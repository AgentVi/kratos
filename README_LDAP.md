# LDAP Integration

This document describes how the `ldap` self-service strategy in
`selfservice/strategy/ldap/` authenticates users against a directory server
(OpenLDAP, Active Directory, or any LDAPv3-compatible server) and turns
directory entries into Kratos identities.

## Where the code lives

```
selfservice/strategy/ldap/
  strategy.go     Strategy struct, dependency wiring, NodeGroup/ID
  config.go       Configuration struct, JSON decoding, validation, search-base resolution
  tls.go          TLS mode resolution and tls.Config construction
  ldap.go         Directory access: connections, searches, filters, login + group resolution
  login.go        Login HTTP handler, identity lookup/creation, error mapping
  registration.go Registration handler stub + identity trait extraction
  nodes.go        UI node for the password input field
  schema.go       Embeds the login payload JSON schema
  error.go        Static strategy-level errors
  types.go        Login request payload, LDAP credentials config, FlowMethod
  .schema/login.schema.json  JSON schema validating the login form payload
  export_test.go  FakeDirectory, an in-memory directory for the end-to-end tests
```

The strategy is registered in `driver/registry_default.go` alongside the
other login/registration strategies (`ldap.NewStrategy(m)`), and it
implements both `login.Strategy` and `registration.Strategy`. Its
`ID()` is `identity.CredentialsTypeLDAP` ("ldap"), and its config lives under
`selfservice.methods.ldap` in `kratos.yml`, validated against
`embedx/config.schema.json`.

## Configuration

```yaml
selfservice:
  methods:
    ldap:
      enabled: true
      config:
        schema_id: ldap                             # identity schema for a first login, defaults to ldap
        ldap_url: ldap://127.0.0.1:1389
        bind_dn: cn=admin,dc=example,dc=org
        bind_pw: adminpassword

        tls:                                        # optional, see below
          mode: ldaps                               # ldaps | starttls | insecure_plaintext
          server_name: directory.example.org        # defaults to the ldap_url host
          insecure_skip_verify: false
          min_version: "1.2"                        # 1.0 | 1.1 | 1.2 | 1.3
          ca_cert:
            path: /etc/ssl/certs/corp-ca.pem        # or base64: <PEM in base64>
          client_cert:                              # optional, requires client_key
            path: /etc/ldap/client.pem
          client_key:
            path: /etc/ldap/client-key.pem

        user_search:
          base_dn: ou=users,dc=example,dc=org      # legacy single base
          # base_dns:                               # OR a list of bases (mutually exclusive with base_dn)
          #   - base_dn: ou=employees,dc=example,dc=org
          #     scope: whole_subtree                # base_object | single_level | whole_subtree
          #   - base_dn: ou=contractors,dc=example,dc=org
          #     scope: single_level
          filter: (objectClass=inetOrgPerson)
          username: uid
          identity_attributes:
            - name: firstname
              attr: givenName
            - name: email
              attr: mail

        group_search:
          base_dn: ou=groups,dc=example,dc=org       # or base_dns, same rules as above
          filter: (objectClass=organizationalUnit)
          name_attr: cn
          groups_from_user_memberof: false
          user_matchers:
            - user_attr: uid
              group_attr: uniqueMember

        update_user_identity:
          enabled: true
          refresh_time: 5m
```

`Strategy.Config(ctx)` (`config.go`) decodes this JSON with a strict decoder
(unknown fields are rejected) and then runs `validate()`, which:

- resolves `user_search`/`group_search` base configuration (see below) and
  rejects `base_dn` + `base_dns` being set together,
- compiles `user_search.filter` and `group_search.filter` as LDAP filters if
  set, rejecting syntactically invalid ones,
- requires at least one `group_search.user_matchers` entry when
  `groups_from_user_memberof` is `false`.

`Strategy.Config` runs on every login, not at startup, so Kratos starts with
an invalid LDAP configuration and every LDAP login then fails with
`herodot.ErrInternalServerError` ("Invalid LDAP configuration").
`embedx/config.schema.json` catches some of these mistakes when the config is
loaded. It rejects:

- `base_dn` and `base_dns` set together, in `user_search` or `group_search`,
  with a `not: {required: [...]}` constraint;
- a `tls.mode`, `tls.min_version` or `scope` value outside the allowed values;
- an empty `base_dn` in a `base_dns` entry.

### Single base vs. multiple search bases

`resolveLDAPSearchBases` (`config.go`) turns the configured `base_dn`
(a single string, whole-subtree scope, kept for backward compatibility) or
`base_dns` (a list of `{base_dn, scope}` objects) into a list of
`resolvedLDAPSearchBase{distinguishedName, searchScope}`. This lets a single
`user_search`/`group_search` block search across several disjoint branches of
the directory tree (e.g. users under both `ou=employees` and
`ou=contractors`) instead of assuming one flat OU. Every search function
(`ldapUserEntry`, `ldapGroupsUserMatchers`) iterates all resolved bases and
merges results.

### TLS

`tls.go` owns everything about transport security. `Strategy.Config` resolves
the block once per call into two unexported fields on `Configuration`:
`resolvedTLSMode` and `resolvedTLSConfig` (nil when the connection is not
encrypted). Because `Strategy.Config` runs on every login, the certificate
files are read on every login too. A replaced certificate file takes effect
without a restart. An unreadable file or malformed PEM fails each login with an
"Invalid LDAP configuration" error rather than a TLS handshake error.

**Modes.** `mode` is optional. When omitted it is derived from the `ldap_url`
scheme — `ldaps://` → `ldaps`, anything else → `insecure_plaintext` — which
reproduces the behaviour of configurations written before this block existed.
Setting it explicitly is what a hardened deployment does, and a mode that
contradicts the URL scheme is rejected as an invalid configuration: `starttls` requires
an `ldap://` URL (go-ldap would otherwise fail with "already encrypted") and
`ldaps` requires an `ldaps://` URL (which would otherwise connect in
plaintext).

**A plaintext connection takes no TLS-only setting.** When the mode resolves to
`insecure_plaintext`, whether derived from an `ldap://` URL or set explicitly,
`server_name`, `insecure_skip_verify`, `min_version`, `ca_cert`, `client_cert`
and `client_key` are rejected as an invalid configuration. Such a setting
suggests that the operator expects an encrypted connection. Ignoring it would
send the service account password and every user password in cleartext.

**StartTLS fails closed.** `openLDAPConnection` issues the StartTLS extended
operation immediately after dialling and before any bind. If the upgrade fails
for any reason — the server does not advertise the extension, the certificate
does not verify — the connection is closed and the login fails. It never
continues on the plaintext connection, because a silent downgrade is exactly
the failure mode that makes opportunistic TLS weaker than implicit TLS.

**Which mode to prefer.** `ldaps` (implicit TLS). StartTLS is the only
IETF-standardized mechanism — RFC 2830, now RFC 4511 §4.14, OID
`1.3.6.1.4.1.1466.20037` — and older documentation (including the still-live
OpenLDAP FAQ) calls `ldaps://` deprecated in its favour. Current practice has
reversed that: following RFC 8314's reasoning for mail submission, implicit TLS
is recommended and optional StartTLS discouraged, since it depends on the
client enforcing the upgrade. On Active Directory there is a concrete reason
too: a connection's authentication state survives the StartTLS upgrade, so
channel-binding validation never fires on the upgraded connection. `starttls`
is here for directories that only expose port 389.

**`ServerName` is always set** — from `server_name`, otherwise from the
`ldap_url` host. This is required, not cosmetic: go-ldap's `Conn.StartTLS`
passes the configuration straight to `tls.Client`, which does not infer a
hostname the way `tls.Dial` does, so an empty `ServerName` with verification
enabled fails outright.

Other details: `min_version` defaults to TLS 1.2 and only needs lowering for
legacy directory servers; `ca_cert` falls back to the system trust store when
unset; `client_cert`/`client_key` must be configured together and both use the
same form, either `path` or `base64`; `insecure_skip_verify` logs a warning
once per process.

## Login flow (`ldap.go` + `login.go`)

`Strategy.Login` is invoked by the login flow handler once the user submits
the LDAP method form (`ldap_identifier` + `ldap_password`, validated against
`.schema/login.schema.json`). It calls `s.ldapLogin(ctx, identifier, password)`,
which does the following on **one service connection**, plus a second
connection for the user bind in step 3. `openLDAPConnection` dials each of
them (dial timeout 9s, request/read timeout 8s via `SetTimeout`):

1. **Bind as the service account** using `bind_dn`/`bind_pw`. Failure here is
   an operational error (misconfiguration or directory outage), not a bad
   end-user password.
2. **Find the user** (`ldapUserEntry`): builds the filter
   `(&(username=<escaped identifier>)<user_search.filter>)` via
   `combineLDAPFilters`, then runs a paged search (`SearchWithPaging`, page
   size 500, `NeverDerefAliases`, 8s server-side time limit) against every
   resolved `user_search` base. A base for which the directory answers
   `noSuchObject` is skipped and logged as a warning, so a renamed or removed
   branch does not lock out the users in the other bases. Zero matches across
   all bases → `errLDAPUserNotFound`. The same entry returned by overlapping
   bases, such as a branch and its parent, counts once (DNs are compared
   case-insensitively). Entries with different DNs → `errLDAPMultipleUsersFound`,
   so a directory that is misconfigured to contain duplicate usernames fails
   closed instead of picking one arbitrarily. An empty password is rejected
   with `errLDAPEmptyPassword` before any of these steps, without contacting
   the directory.
3. **Verify the password** (`verifyLDAPPassword`): opens a *second*, throwaway
   connection and attempts `Bind(user.DN, password)` on it. A separate
   connection is used deliberately so the service connection (still bound as
   the service account) can go on to do the group search; reusing it would
   downgrade its bind to the end user's credentials or require re-binding.
   The directory's answer to that bind decides the outcome:
   - Invalid credentials, and any other result about the account, become
     `errLDAPUserBindRejected`, a normal authentication failure. Some
     directories answer a locked or inactivated account with
     `unwillingToPerform` or `constraintViolation` rather than invalid
     credentials. Treating every such answer alike keeps a wrong password from
     showing which existing accounts are locked. The error keeps the real
     result code for the log.
   - A failure to open the connection is an operational error. So are go-ldap's
     own client-side errors, codes 200 and up, such as a network error or a
     timeout. The results `busy` and `unavailable` describe the server rather
     than the account, so they are operational errors too.
4. **Resolve group membership** (`ldapGroupEntries`) on the original service
   connection — see below.
5. Return the user entry and its groups to `login.go`.

`login.go` then:

- maps directory/operational failures to `schema.NewLDAPStatusServiceUnavailable()`,
  and user-not-found / multiple-users / empty-password / rejected user bind to
  `schema.NewInvalidCredentialsError()` (`ldapLoginError`) — directory errors
  are actionable for an operator, but the "the login didn't match" cases are
  intentionally indistinguishable from each other so no information about
  which usernames exist, or which accounts are locked, leaks to a caller,
- looks up an existing Kratos identity by the LDAP `username` attribute value
  via `FindByCredentialsIdentifier`,
- if none exists, creates a new in-memory identity with the schema that
  `schema_id` names, or `ldap` when it is not set (`newUserSchemaID`) — actual
  persistence is expected to happen through an `after` login webhook (see the
  flow diagram comment in `login.go`); this is a deliberate, still-evolving
  integration point, not a bug. The webhook receiver creates the identity
  through the admin API, which gives an identity with that schema an LDAP
  credential from its `traits.loginId`, requires that trait, and ignores any
  credentials in the request (`identity.LDAPUserSchemaID`). So use a schema
  that only LDAP users have,
- re-derives the identity's `traits` from the current directory data
  (`extractIdentityTraits`, see below) in these cases:
  - `update_user_identity.enabled` is true and the stored identity is older
    than `refresh_time`: the new traits are saved with
    `IdentityManager().UpdateTraits`, which keeps every stored credential and
    may change protected fields such as a verifiable address, and the identity
    is then reloaded without its credentials (`saveIdentityTraits`), so the
    session and the `after` login webhook see the stored traits and addresses;
  - `update_user_identity.enabled` is false, or the identity is new: the new
    traits are set only on the in-memory identity for this login, which the
    `after` login webhook receives, and are not saved.

  When `update_user_identity.enabled` is true and the stored identity is
  younger than `refresh_time`, the stored traits are used unchanged.

## Group resolution: two modes

`ldapGroupEntries` picks one of two strategies based on
`group_search.groups_from_user_memberof`:

### 1. `user_matchers` (default, `ldapGroupsUserMatchers`)

For each configured `{user_attr, group_attr}` pair, builds a match clause:

- if `group_attr` is `member` or `uniqueMember`, matches the group's member
  attribute against the **user's DN** (`(uniqueMember=<user DN>)`) — the
  common "group lists its members by full DN" pattern,
- otherwise matches the group attribute against the corresponding user
  attribute's value (`(memberUid=<user's uid>)`) — the "group lists members
  by short identifier" pattern used by e.g. `posixGroup`. If the user entry
  is missing that attribute, this is a hard error rather than a silently
  empty filter clause.

All matcher clauses plus `group_search.filter` are AND-ed together
(`ldapGroupSearchFilter` + `combineLDAPFilters`), and the resulting filter is
searched across every resolved `group_search` base. Results from all bases
are merged and de-duplicated by DN (case-insensitively).

A base for which the directory answers `noSuchObject` is skipped and logged as
a warning. When every base is missing, the group search fails, and the login
fails with an operational error. Otherwise a renamed group branch would log
every user in without groups, and so without the permissions those groups
grant.

### 2. `groups_from_user_memberof` (`ldapGroupsFromUserMemberOf`)

Reads the user's `memberOf` attribute values (queried as part of the user
search — see `ldapUserSearchAttributes`), de-duplicates them
case-insensitively, and for each unique group DN issues a **base-object
search** (`scope=base`) using that DN directly as the search base with filter
`group_search.filter` (or `(objectClass=*)` if unset). This is deliberately
portable: it works identically on OpenLDAP and Active Directory, and it
resolves a group regardless of where it lives in the tree — it does **not**
require the group to be under the configured `group_search.base_dn`/`base_dns`
(those settings are unused in this mode; only `group_search.filter` and
`group_search.name_attr` apply). A `memberOf` DN for which the directory
answers `noSuchObject` (a deleted group, or one the service account cannot
read) or a referral (a group in another Active Directory domain) is skipped
and logged as a warning. A group that exists but does not match
`group_search.filter` is skipped without a log. More than one entry for the
same DN (which should be impossible in a correctly behaving directory) is
treated as an error.

Only **direct** `memberOf` values are expanded — Active Directory's nested
group membership and a user's primary group (via `primaryGroupID`) are
intentionally not resolved. This is deliberate, deferred follow-up work (see
the comment on `groups_from_user_memberof` in
`contrib/quickstart/kratos/ldap/kratos.yml`).

In both modes, when `group_search.name_attr` is set, only the DN and that
attribute are fetched per group (`ldapGroupSearchAttributes`), because the
full entry isn't needed downstream. When `name_attr` is unset, the search
sends no attribute list, so the directory returns every attribute of each
group.

## Turning directory data into identity traits

`extractIdentityTraits` (`registration.go`) builds a fixed JSON shape:

```json
{
  "loginId": "<user_search.username attribute value>",
  "metadata": { "<identity_attributes[].name>": "<...attr value>", ... },
  "groups": [ { "dn": "<group DN>", "id": "<group_search.name_attr value>" }, ... ]
}
```

This is intentionally coupled to a specific identity schema shape (see
`contrib/quickstart/kratos/ldap/identity.schema.json`, which declares
`traits.loginId` as the LDAP credentials identifier, plus `traits.metadata`
and `traits.groups`). The code has a `TODO` acknowledging this is not yet
generic across arbitrary identity schemas.

## Error handling model

- `ldapOperationalError` (`ldap.go`) wraps any error that reflects a
  directory/connection/search failure as opposed to a credentials problem.
  `isLDAPOperationalError` unwraps via `errors.As` to detect it anywhere in
<<<<<<< HEAD
  an error chain. These map to a 503-style "service unavailable" response.
- `errLDAPUserNotFound` and `errLDAPMultipleUsersFound` are sentinel errors
  (`errors.New`, matched with `errors.Is`) that both map to the generic
  "invalid credentials" response, alongside an actual LDAP invalid-password
  bind result — so an attacker cannot distinguish "wrong password" from
  "no such user" from "directory has duplicate accounts for this username".
- The login notification event still tells these apart. `ldapLoginFailure`
  (`login.go`) maps the same errors to `reason: invalid_credentials` with
  `reason_detail` `unknown_user`, `ambiguous_user` or `wrong_password`, and
  operational errors to `result: failure, reason: ldap_unavailable`. Errors it
  does not know, such as a broken configuration, produce no event. The
  strategy records the submitted `ldap_identifier` and looks up the identity
  with `FindByCredentialsIdentifier(ldap, identifier)`. See
  [README_LOGIN_EVENTS.md](README_LOGIN_EVENTS.md).
=======
  an error chain. These map to `schema.NewLDAPStatusServiceUnavailable()`,
  message 4000037: "Unable to connect to the domain server, please contact
  your IT admin for assistance". The error is a `schema.ValidationError`,
  which carries no HTTP status of its own. An API flow therefore answers with
  HTTP 400, and a browser flow redirects back to the login form. Only the
  message tells a directory failure from bad credentials.
- `errLDAPUserNotFound`, `errLDAPMultipleUsersFound`, `errLDAPEmptyPassword`
  and `errLDAPUserBindRejected` are sentinel errors (`errors.New`, matched
  with `errors.Is`) that all map to the generic "invalid credentials"
  response — so an attacker cannot distinguish "wrong password" from "no such
  user" from "locked account" from "directory has duplicate accounts for
  this username". `ldapLogin` checks for an empty password before it contacts
  the directory. go-ldap rejects an empty password with its own error code
  (206), not with invalid credentials. Without the early check, that code
  would count as an operational error, and only a username that exists would
  get the service-unavailable message.
>>>>>>> origin/feature/handle-users-and-groups-in-different-branches

## Connections, paging, and timeouts

- `ldapDialer` is an injectable function (`Strategy.ldapDial`, defaulting to
  `defaultLDAPDialer`) so tests can substitute a fake `ldapConnection`
  without a live directory.
- `openLDAPConnection` dials with a 9s TCP dial timeout and then sets an 8s
  read/write timeout (`ldapRequestTimeout`) on the connection. In both TLS
  modes, the resolved `tls.Config` is passed as a dial option, which go-ldap
  uses only for an `ldaps://` URL. In `starttls` mode the same configuration
  takes effect through the StartTLS upgrade. In plaintext mode no TLS dial
  option is added at all.
- All searches go through `ldapSearch`, which always uses
  `SearchWithPaging` with a 500-entry page size (`ldapPageSize`) so large
  result sets (e.g. a group search over a big tree) don't require the
  directory to buffer everything in one response.
- Every `SearchRequest` (`newLDAPSearchRequest`) sets an 8-second server-side
  time limit (`ldapSearchTimeLimitSeconds`) and `NeverDerefAliases`.
- Within a single login, the user search and group search share one bound
  connection; only password verification uses a second, separate connection
  (see above). Connections are always closed via `closeLDAPConnection`,
  which logs (but does not fail the request on) close errors.

## Testing

`tls_test.go` covers `tls.go` directly: mode derivation and rejection of
mode/scheme conflicts and of TLS-only settings on a plaintext connection, CA
and client-certificate loading from both `path` and
`base64`, `ServerName` derivation and override, minimum-version resolution,
and the `Config` → `resolveTLS` chain. Certificates are generated in-process;
`internal/testhelpers.GenerateTLSCertificateFilesForTests` cannot be reused
here because `internal/testhelpers` imports `driver`, which imports this
package.

`ldap_test.go` exercises this package against a mock `ldapConnection`
(`ldapConnectionMock`) rather than a real directory, covering: filter
construction for both group-resolution modes, multi-base search and
de-duplication, discarding a partial result that comes with an error,
skipping a search base or `memberOf` group the directory cannot resolve,
timeout/dial-failure wiring, error classification for each bind and search
step, duplicate-user and duplicate-`memberOf`-DN handling, the `validate()`
rejections, config decoding of `base_dns`, the
`Config → validate → resolveLDAPSearchBases` chain, and the
TLS wiring (dial options per mode, StartTLS ordering relative to bind, and the
fail-closed behaviour on a failed upgrade).
<<<<<<< HEAD
`login_event_test.go` runs `ldapLogin` against the mock for every failure the
login event reports (unknown, ambiguous across search bases, wrong password,
service bind, user and group search, StartTLS, LDAPS handshake and dial
failures) and checks how `ldapLoginFailure` classifies it.

`login_event_integration_test.go` is an external test package (`ldap_test`),
so unlike the tests above it can use `internal/testhelpers` and a full
registry. It logs in through the public API for API, browser and SPA flows
against the `FakeDirectory` from `export_test.go`, with an `after` web hook
that creates the identity on the first login and rejects one user, and checks the login events, including that the success event of a
first login carries the identity the hook created.

=======
`login_test.go` covers the identity lookup in `login.go` against a fake
identity pool: a database error is returned, and only "no rows" means that no
identity is stored yet.
>>>>>>> origin/feature/handle-users-and-groups-in-different-branches
`embedx/embedx_test.go` additionally verifies that the JSON schema itself
rejects `base_dn` and `base_dns` being configured together for both
`user_search` and `group_search`.

Run this package's tests, together with the config schema tests in `embedx`,
with:

```sh
go test -tags sqlite ./selfservice/strategy/ldap/... ./embedx/...
```

## Trying it out

`contrib/quickstart/kratos/ldap/` contains a ready-to-use `kratos.yml` (LDAP
method enabled, pointed at a local OpenLDAP on `ldap://127.0.0.1:1389`) and a
matching `identity.schema.json`. It uses `user_matchers` with `uniqueMember`
against `ou=groups,dc=example,dc=org`; the commented-out `base_dns` blocks in
that file show how to opt into multi-branch search bases instead of the
single `base_dn`.

## Standard LDAP compatibility

An assessment of this strategy against LDAPv3 (RFC 4510-4519) and RFC 2696
(paged results), focused on where behavior depends on generic directory
features vs. vendor-specific (mostly Active Directory) conventions.

### Solidly standard-compliant

- **Bind/search/bind pattern**: simple bind (RFC 4513) with the service
  account, a paged search, then a second simple bind to verify the user's
  password. This is the same pattern any `ldapsearch`-based tool uses;
  nothing here assumes Active Directory.
- **Filters**: built with `ldapclient.EscapeFilter` (RFC 4515-correct
  escaping); `combineLDAPFilters` defaults to `(objectClass=*)` when nothing
  is configured, and `objectClass` is mandatory on every entry (RFC 4512), so
  this matches on any compliant server.
- **The default group-matching path (`user_matchers`)** targets
  vendor-neutral schemas: `member`/`uniqueMember` map to
  `groupOfNames`/`groupOfUniqueNames` (RFC 4519), and the generic
  attribute-equality branch covers RFC 2307 `posixGroup`-style `memberUid`.
  This is the idiomatic way to model groups on OpenLDAP/389-ds/FreeIPA, not
  an AD-shaped assumption.
- **Scopes**: `base_object`/`single_level`/`whole_subtree` map directly onto
  the three standard LDAP search scopes; multi-base search (`base_dns`) is a
  generic fan-out over several DIT branches, not tied to any vendor's tree
  layout.
- **Paging degrades gracefully**: the RFC 2696 control is added
  non-critically (go-ldap's `ControlPaging` defaults `Criticality` to
  `false`), so a server or proxy that doesn't support paged results simply
  ignores the control and returns one unpaged response instead of failing
  the search.
- The `memberOf`-DN resolution does a plain base-object search by DN, which
  is itself standard LDAP, not an AD-only lookup mechanism.
- **TLS** covers both transports every LDAPv3 server offers: implicit TLS on a
  separate port and the StartTLS extended operation (RFC 4511 §4.14), with
  configurable trust, client certificates and minimum version. Nothing here is
  vendor-specific.

### Compatibility gaps worth knowing about

1. **`memberOf` isn't a standard attribute.** It has no equivalent in core
   LDAP schema; it's natively maintained by Active Directory, and on
   OpenLDAP only exists if the `memberof` overlay is loaded (not a default
   install). `groups_from_user_memberof: true` will silently return zero
   groups on a stock OpenLDAP/389-ds server without that overlay — a
   directory-side prerequisite this strategy never checks or warns about.
2. **Case-sensitive attribute-name handling** in two places, even though
   RFC 4512 says attribute descriptors are case-insensitive:
   - `ldapGroupSearchFilter`'s `switch matcher.GroupAttr { case
     "uniqueMember", "member": ... }` (`ldap.go`) is a literal string match.
     Configuring `"Member"` or `"UniqueMember"` (an equally valid form)
     silently falls into the generic-attribute branch and builds the wrong
     filter (comparing against a user attribute value instead of the user's
     DN).
   - Every attribute read goes through go-ldap's `GetAttributeValue`/
     `GetAttributeValues`, which do exact-case matching, not
     `GetEqualFoldAttributeValue`. A server or proxy that echoes attribute
     names back in a different case than requested (rare, but
     standards-legal) would silently yield empty values.
3. **Simple bind only** — no SASL/GSSAPI. Fine per spec (simple bind is a
   first-class standard mechanism), but the service account credential must
   always be a plaintext bind DN + password.
4. **Alias dereferencing is hardcoded to `NeverDerefAliases`**, not
   configurable — one of four standard policies (RFC 4511 §4.5.1.3);
   directories that rely on alias entries to point at users/groups elsewhere
   in the tree won't be traversed.
5. **No anonymous or unauthenticated search.** `ldapLogin` always binds with
   `bind_dn`/`bind_pw`, and go-ldap's `Bind` rejects an empty password
   outright, so a service account is mandatory. Plenty of OpenLDAP
   deployments permit anonymous search and have no service account to offer.

### Bottom line

For the primary (`user_matchers`) path, this is a vendor-neutral LDAPv3
client that works against OpenLDAP, 389-ds, FreeIPA, or AD unmodified, using
only core protocol features. The remaining gaps are at the edges:

- the optional `memberOf` mode assumes a non-core, directory-dependent
  attribute;
- two spots do case-sensitive attribute-name comparisons where the standard
  calls for case-insensitivity;
- only simple bind is supported, so the service account needs a bind DN and
  password;
- aliases are never dereferenced, so alias entries in the directory are not
  followed;
- there is no anonymous or unauthenticated search, because go-ldap's `Bind`
  rejects an empty password, so a service account is mandatory.

None of these break compatibility with a properly configured standard
directory. Of these, the case-sensitivity one is
the most likely to affect a real deployment.

## Known limitations (deliberate, not bugs)

- `groups_from_user_memberof` only expands direct group membership; AD
  nested groups and primary-group membership are not resolved.
- `registration.go`'s `Register`/`processRegistration` handlers exist but the
  active identity-creation path today is the "not found → create in-memory
  identity" branch inside `login.go`'s `Login`, intended to be completed by
  an `after` login webhook.
- `Strategy.Config` re-decodes and re-validates the configuration (including
  recompiling both LDAP filters and reading the certificate files) on every
  call, and it is called more than once per login request. This is a minor
  efficiency cost on the authentication hot path. It also means an invalid
  configuration is not reported at startup: Kratos starts, and every LDAP
  login fails until the configuration is fixed.
