# Login Result Notifications

Kratos can tell another service about every login result, so that it can
write an audit log. Successful and failed
logins are sent to the hooks under `selfservice.flows.login.notifications`.

Unlike the `before` and `after` login hooks, a notification hook:

- runs after the session was saved (success) or after the login failed,
- delivers in the background and ignores the response,
- can never change an identity or stop a login,
- never delays a login, even if the receiver is slow or down.

## Configuration

```yaml
selfservice:
  flows:
    login:
      notifications:
        workers: 8                    # default
        queue_size: 1000              # default
        hooks:
          - hook: web_hook
            config:
              url: http://audit-receiver.internal.example/login-events
              method: POST            # default
              headers:                # optional
                X-Source: kratos
              body: file:///etc/config/kratos/login_event.jsonnet # optional
              max_retries: 2          # default, 0 to 10
```

`web_hook` is the only hook type. `url`, `method`, `headers`, `auth` and
`body` work as for the regular `web_hook`. The Jsonnet template receives the
event below as `ctx`. Without a `body`, the event is sent as JSON as it is.

Without an `auth` option, the request carries no credential. Set one
(`api_key` in a header or cookie, or `basic_auth`, as for the regular
`web_hook`) if the receiver checks one.

The hook list takes effect without a restart. `workers` and `queue_size` are
read once, when the first login event is sent, so changing them needs a
restart.

### Delivery

Kratos delivers the events through a fixed number of workers (`workers`) that
take them from a queue of fixed size (`queue_size`). Every notification hook
shares the workers and the queue, and an event for several hooks is one
delivery per hook. A login only puts its event in the queue and never waits
for a delivery. The workers start with the first login event that has a hook
to go to, so Kratos without notification hooks starts none.

Events can arrive in another order than the logins happened, because several
workers deliver at once and a retry holds one event back while later ones go
through. Sort by `occurred_at` when the order matters.

A delivery is retried after most network errors, a 429 response or a 5xx
response other than 501, with the same `event_id` and an `Idempotency-Key`
header that holds it. A TLS certificate from an unknown authority, too many
redirects and any other response of 400 or above fail the delivery without a
retry. A delivery takes at most two minutes, including its retries. The two minutes start when a worker
takes the event, so time spent waiting in the queue does not count.

Delivery is best effort. An event is lost:

- when the queue is full, because every worker is busy and `queue_size`
  events wait already. The event is dropped at once, and the login goes on;
- when the receiver is down for longer than the retries last;
- when the delivery fails without a retry, as described above;
- when Kratos cannot build the request, for example because the Jsonnet
  `body` fails;
- when the delivery panics. The worker recovers and goes on with the next
  event;
- when Kratos stops, together with every event that waits in the queue.

Each lost event, apart from those lost when Kratos stops, logs the same
warning with its `event_id` and `event_type`:

```text
level=warning msg="Could not deliver the login event." error=... event_id=... event_type=...
```

An alert on this message covers a dropped event, a delivery that gave up and
a delivery that panicked. The `error` field tells them apart: `the login event
queue is full` for a dropped event, and an error that starts with `the login
event delivery panicked` for a panic.

A Jsonnet `body` can also cancel the request on purpose, as it can for a
`web_hook` login hook. Kratos then sends nothing for that event and logs no
warning.

The HTTP client is the one the web hooks use, so
`clients.http.disallow_private_ip_ranges` applies.

## Event

```json
{
  "event_id": "0b4ac4b5-0a83-4a7e-8f0c-7a6d0d6b6c3e",
  "type": "login",
  "occurred_at": "2026-11-05T12:00:00Z",
  "flow_id": "5e0b8f39-0e0b-4f4c-9d70-0b5fa3c55d0d",
  "flow_type": "browser",
  "method": "ldap",
  "requested_aal": "aal1",
  "aal": "aal1",
  "is_refresh": false,
  "result": "success",
  "identity_id": "c8a5a7a8-1b9b-4c47-8f9b-0d8b6e1c2f11",
  "claimed_identifier": "alice",
  "session_id": "8c1d0b7e-9d2a-4f0e-b5c3-2a9e6d1f4b7a",
  "client_ip": "192.0.2.10",
  "user_agent": "Mozilla/5.0 ..."
}
```

| Field | Description |
| --- | --- |
| `event_id` | Unique per event, the same for every retry. |
| `type` | `login`, or `verified` for a failed MFA check. |
| `detail` | `mfa` for a `verified` event. |
| `occurred_at` | When Kratos saw the result (UTC). |
| `flow_id`, `flow_type` | The login flow, `api` or `browser` (SPA flows are `browser`). |
| `method` | `password`, `ldap`, `totp`, `lookup_secret`, `webauthn`, ... |
| `requested_aal` | The AAL the flow asked for. |
| `aal` | Success: the AAL the session reached. MFA failure: the AAL of the existing session. Left out of the event for every other failure. |
| `is_refresh` | Whether the flow was a re-authentication. |
| `result` | `success`, `denied` (the login was rejected) or `failure` (Kratos could not decide). |
| `reason`, `reason_detail` | Why a login failed, see below. |
| `identity_id` | The identity, or `null` if Kratos does not know one. |
| `claimed_identifier` | The identifier the user typed (password and LDAP). |
| `session_id` | The saved session, on success only. |
| `client_ip` | `httpx.ClientIP`, as stored for session devices: `True-Client-IP`, then `X-Real-IP`, then the last address in `X-Forwarded-For` that is not a private address (empty if every address in it is private). Only when the request has none of the three headers is it the remote address (including the port). Kratos takes the three headers from the request as it arrives. Unless the proxy in front of Kratos sets or removes them, a client can choose the `client_ip` of its own login. |
| `user_agent` | The `User-Agent` header. |

The event never contains a password, a TOTP or lookup code, a WebAuthn
assertion, a session token or a cookie.

A first-factor login, an MFA step-up and a re-authentication all produce a
`login` success event. Use `aal`, `requested_aal` and `is_refresh` to tell
them apart.

### Failures

Only these failures produce an event:

| `type` | `result` | `reason` | `reason_detail` | When |
| --- | --- | --- | --- | --- |
| `login` | `denied` | `invalid_credentials` | `unknown_user` | Password: no identity has the identifier. LDAP: the directory has no such user. |
| `login` | `denied` | `invalid_credentials` | `ambiguous_user` | LDAP: several directory entries match the username, also across search bases. |
| `login` | `denied` | `invalid_credentials` | `wrong_password` | Password or LDAP: the password is wrong. A password longer than the 72 bytes bcrypt can check counts as wrong. LDAP: also an empty password, and a bind the directory answers with invalid credentials but no known Active Directory data code. |
| `login` | `denied` | `invalid_credentials` | `password_expired` | LDAP, Active Directory: the password has expired (data code `532`) or must be reset (`773`). |
| `login` | `denied` | `invalid_credentials` | `account_disabled` | LDAP, Active Directory: the account is disabled (data code `533`). |
| `login` | `denied` | `invalid_credentials` | `account_expired` | LDAP, Active Directory: the account has expired (data code `701`). |
| `login` | `denied` | `invalid_credentials` | `account_locked` | LDAP, Active Directory: the account is locked out (data code `775`). |
| `login` | `denied` | `invalid_credentials` | `logon_restricted` | LDAP, Active Directory: the account may not log in at this time (data code `530`) or from this workstation (`531`). |
| `login` | `denied` | `invalid_credentials` | `account_rejected` | LDAP: the directory rejected the bind as the user with a result code other than invalid credentials, such as `unwillingToPerform` for an inactivated account. |
| `login` | `denied` | `identity_disabled` | | The identity is not active. |
| `login` | `failure` | `ldap_unavailable` | | LDAP: dial, LDAPS or StartTLS handshake, service bind, user or group search failed, or the bind as the user failed because the directory could not be reached or answered busy or unavailable. |
| `login` | `denied` | `authorization_denied` | | An `after` login hook rejected the login, for example an `after` web hook with `response.parse`. |
| `verified` (`detail: mfa`) | `denied` | `invalid_credentials` | `invalid_code` | TOTP code or lookup code is wrong. |
| `verified` (`detail: mfa`) | `denied` | `invalid_credentials` | `code_already_used` | The lookup code was used before. |
| `verified` (`detail: mfa`) | `denied` | `invalid_credentials` | `invalid_assertion` | The WebAuthn second factor was rejected. |

The user always sees the same generic message for the `invalid_credentials`
cases, `reason_detail` is only in the event.

Active Directory answers most rejected binds with the invalid credentials
result code, and gives the cause only as a data code in its diagnostic
message, such as `AcceptSecurityContext error, data 775`. The LDAP strategy
reads that code for the `reason_detail` (`ldapBindRejectionDetail` in
`selfservice/strategy/ldap/login.go`).

Expired flows, CSRF failures, invalid payloads, "already logged in",
configuration problems and internal errors produce no event. A stored
password hash that Kratos cannot read, such as one of an unknown algorithm,
produces no event either. Kratos treats it as invalid credentials, so the user
sees the same message as for a wrong password.

`identity_id` of a failure:

- Password, wrong password: the identity that has the identifier.
- LDAP, a bind as the user that the directory rejected, or a failed group
  search: the identity whose LDAP credentials have the user's username as the
  directory stores it, as for a successful login. The user may have typed it
  in another case.
- LDAP, every other failure: the identity whose LDAP credentials have the
  identifier the user typed. This covers an empty password and every other
  `ldap_unavailable` failure, including a bind as the user that fails because
  the directory could not be reached.
- LDAP: `null` if there is no such identity, for example before the first
  successful login.
- Disabled identity, hook rejection and MFA: the identity that logged in.

If an `after` web hook creates the identity on a first LDAP login, the
success event carries the ID of that saved identity.

## How it works

- `selfservice/flow/login/event.go`: the event, the `EventNotifier` interface
  and the per-request login attempt. Strategies call
  `Flow.RecordClaimedIdentifier` and `Flow.RecordFailure` on the login flow.
  The attempt lives on the flow object of the request and is never persisted.
- `selfservice/flow/login/hook.go`: `PostLoginHook` sends the success event
  after `UpsertSession` (API) or `UpsertAndIssueCookie` (browser and SPA), and
  records `identity_disabled` and `authorization_denied`.
- `selfservice/flow/login/error.go`: `WriteFlowError` sends the recorded
  failure. Taking the failure clears it, so it is sent at most once, also
  when the handler recurses for an expired flow.
- `selfservice/hook/login_event_web_hook.go`: the `web_hook` notifier. It
  queues the delivery, or logs the warning if the queue is full.
- `selfservice/hook/login_event_dispatcher.go`: the queue and the workers. A
  worker recovers a panic in a delivery and reports it to the notifier as an
  error.
- `driver/registry_default_login.go`: `LoginEventNotifiers` builds the
  notifiers from the configuration on every call, so changes are picked up
  without a restart. `LoginEventDispatcher` creates the one dispatcher of the
  process on its first call.

## Testing

```sh
go test -tags sqlite ./selfservice/flow/login/ -run 'Event|Failure'
go test -tags sqlite ./selfservice/hook/ -run 'TestLoginEvent'
go test -tags sqlite ./selfservice/strategy/password/ -run TestLoginEvents
go test -tags sqlite ./selfservice/strategy/ldap/
go test -tags sqlite ./selfservice/strategy/totp/ -run TestTOTPLoginEvents
go test -tags sqlite ./selfservice/strategy/lookup/ -run TestLookupLoginEvents
go test -tags sqlite ./selfservice/strategy/webauthn/ -run TestWebAuthnLoginEvents
```

`internal/testhelpers.NewLoginEventReceiver` starts a receiver and configures
it as the notification hook.

## Decisions

- Delivery is best effort, with retries and no database outbox. Events can be
  lost in the cases listed under [Delivery](#delivery).
- Kratos reports `authorization_denied` when an `after` hook rejects a login,
  so the hook itself need not report it.
- Kratos sends `client_ip`. Whether to store it is up to the receiver.
