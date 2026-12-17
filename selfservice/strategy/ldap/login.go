// Copyright © 2024-2026 Irisity AB
// SPDX-License-Identifier: Apache-2.0

package ldap

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"time"

	ldapclient "github.com/go-ldap/ldap/v3"
	"github.com/gofrs/uuid"
	"github.com/ory/herodot"
	"github.com/ory/kratos/identity"
	"github.com/ory/kratos/schema"
	"github.com/ory/kratos/selfservice/flow"
	"github.com/ory/kratos/selfservice/flow/login"
	"github.com/ory/kratos/session"
	"github.com/ory/kratos/text"
	"github.com/ory/kratos/ui/node"
	"github.com/ory/kratos/x"
	"github.com/ory/x/decoderx"
	"github.com/ory/x/sqlcon"
	"github.com/pkg/errors"
)

func (s *Strategy) RegisterLoginRoutes(r *x.RouterPublic) {
}

func (s *Strategy) handleLoginError(w http.ResponseWriter, r *http.Request, f *login.Flow, payload *submitSelfServiceLoginFlowWithLDAPMethodBody, err error) error {
	if f != nil {
		f.UI.Nodes.ResetNodes("ldap_password")
		f.UI.Nodes.SetValueAttribute("ldap_identifier", payload.Identifier)
		if f.Type == flow.TypeBrowser {
			f.UI.SetCSRF(s.d.GenerateCSRFToken(r))
		}
	}

	return err
}

func ldapLoginError(err error) error {
	// Directory and search failures are actionable for an administrator, while
	// user-not-found and invalid-password responses intentionally stay generic.
	if isLDAPOperationalError(err) {
		return errors.WithStack(schema.NewLDAPStatusServiceUnavailable())
	}

	if errors.Is(err, errLDAPUserNotFound) ||
		errors.Is(err, errLDAPMultipleUsersFound) ||
		errors.Is(err, errLDAPEmptyPassword) ||
		errors.Is(err, errLDAPUserBindRejected) {
		return errors.WithStack(schema.NewInvalidCredentialsError())
	}

	return err
}

// ldapLoginFailure classifies an error of ldapLogin for the login event. It
// returns false for errors that must not produce an event, such as a broken
// configuration.
func ldapLoginFailure(err error) (login.Failure, bool) {
	failure := login.Failure{
		Result: login.EventResultDenied,
		Reason: login.ReasonInvalidCredentials,
	}

	switch {
	case isLDAPOperationalError(err):
		failure.Result = login.EventResultFailure
		failure.Reason = login.ReasonLDAPUnavailable
	case errors.Is(err, errLDAPUserNotFound):
		failure.ReasonDetail = login.ReasonDetailUnknownUser
	case errors.Is(err, errLDAPMultipleUsersFound):
		failure.ReasonDetail = login.ReasonDetailAmbiguousUser
	case errors.Is(err, errLDAPEmptyPassword):
		failure.ReasonDetail = login.ReasonDetailWrongPassword
	case errors.Is(err, errLDAPUserBindRejected):
		failure.ReasonDetail = ldapBindRejectionDetail(err)
	default:
		return login.Failure{}, false
	}

	return failure, true
}

// activeDirectoryBindDetails maps the data code of an Active Directory bind
// error to a reason detail. Active Directory answers most rejected binds with
// invalid credentials, and gives the cause only as "data <code>" in the
// diagnostic message, such as "80090308: LdapErr: DSID-0C09042A, comment:
// AcceptSecurityContext error, data 775, v3839".
var activeDirectoryBindDetails = map[string]string{
	"52e": login.ReasonDetailWrongPassword,
	"530": login.ReasonDetailLogonRestricted,
	"531": login.ReasonDetailLogonRestricted,
	"532": login.ReasonDetailPasswordExpired,
	"533": login.ReasonDetailAccountDisabled,
	"701": login.ReasonDetailAccountExpired,
	"773": login.ReasonDetailPasswordExpired,
	"775": login.ReasonDetailAccountLocked,
}

var activeDirectoryDataCode = regexp.MustCompile(`\bdata ([0-9a-fA-F]+)\b`)

// ldapBindRejectionDetail returns the reason detail of a bind as the user that
// the directory rejected. It takes the cause from Active Directory's data code
// when the diagnostic message has a known one. Otherwise invalid credentials
// count as a wrong password, and any other result code, such as
// unwillingToPerform for an inactivated account, as a rejected account.
func ldapBindRejectionDetail(err error) string {
	var ldapError *ldapclient.Error
	if errors.As(err, &ldapError) && ldapError.Err != nil {
		if match := activeDirectoryDataCode.FindStringSubmatch(ldapError.Err.Error()); match != nil {
			if detail, found := activeDirectoryBindDetails[strings.ToLower(match[1])]; found {
				return detail
			}
		}
	}
	if isLDAPResultCode(err, ldapclient.LDAPResultInvalidCredentials) {
		return login.ReasonDetailWrongPassword
	}
	return login.ReasonDetailAccountRejected
}

// knownIdentityID returns the ID of the identity behind a failed LDAP login,
// for the login event.
//
//   - It returns uuid.Nil without a database lookup when no login notification
//     hook is configured, because nothing would read the ID.
//   - When the directory found the user (user has a DN), it looks the identity
//     up by the user's username attribute, as a successful login does. The
//     directory may match the typed identifier in another case.
//   - Otherwise it looks the identity up by typedIdentifier.
//   - It returns uuid.Nil if there is no such identity or it can't be looked up.
func (s *Strategy) knownIdentityID(r *http.Request, typedIdentifier string, user ldapclient.Entry) uuid.UUID {
	ctx := r.Context()
	if len(s.d.Config().SelfServiceFlowLoginNotificationHooks(ctx)) == 0 {
		return uuid.Nil
	}

	identifier := typedIdentifier
	if user.DN != "" {
		conf, err := s.Config(ctx)
		if err != nil {
			s.d.Logger().WithError(err).Warn("Could not look up the identity of a failed LDAP login.")
			return uuid.Nil
		}
		if username := user.GetAttributeValue(conf.UserSearch.Username); username != "" {
			identifier = username
		}
	}

	i, _, err := s.d.PrivilegedIdentityPool().FindByCredentialsIdentifier(ctx, s.ID(), identifier)
	if err != nil {
		if !errors.Is(err, sqlcon.ErrNoRows) {
			s.d.Logger().WithError(err).Warn("Could not look up the identity of a failed LDAP login.")
		}
		return uuid.Nil
	}
	return i.ID
}

// isLDAPUserCausedFailure reports whether a failed LDAP login comes from what
// the user typed, such as an unknown username or a wrong password, rather than
// from a fault an operator must fix. Several users with one username is a
// directory fault, so it does not count.
func isLDAPUserCausedFailure(err error) bool {
	return errors.Is(err, errLDAPUserNotFound) ||
		errors.Is(err, errLDAPEmptyPassword) ||
		errors.Is(err, errLDAPUserBindRejected)
}

func (s *Strategy) Login(w http.ResponseWriter, r *http.Request, f *login.Flow, _ *session.Session) (i *identity.Identity, err error) {
	if err := login.CheckAAL(f, identity.AuthenticatorAssuranceLevel1); err != nil {
		return nil, err
	}

	if err := flow.MethodEnabledAndAllowedFromRequest(r, f.GetFlowName(), s.ID().String(), s.d); err != nil {
		return nil, err
	}

	var p submitSelfServiceLoginFlowWithLDAPMethodBody
	if err := s.dec.Decode(r, &p,
		decoderx.HTTPDecoderSetValidatePayloads(true),
		decoderx.MustHTTPRawJSONSchemaCompiler(loginSchema),
		decoderx.HTTPDecoderJSONFollowsFormFormat()); err != nil {
		return nil, s.handleLoginError(w, r, f, &p, err)
	}

	if err := flow.EnsureCSRF(s.d, r, f.Type, s.d.Config().DisableAPIFlowEnforcement(r.Context()), s.d.GenerateCSRFToken, p.CSRFToken); err != nil {
		return nil, s.handleLoginError(w, r, f, &p, err)
	}

	f.RecordClaimedIdentifier(s.ID(), p.Identifier)

	user, groups, err := s.ldapLogin(r.Context(), p.Identifier, p.Password)
	if err != nil {
		if isLDAPUserCausedFailure(err) {
			s.d.Logger().WithError(err).Info("LDAP login rejected")
		} else {
			s.d.Logger().WithError(err).Error("LDAP login failed")
		}
		if failure, ok := ldapLoginFailure(err); ok {
			failure.IdentityID = s.knownIdentityID(r, p.Identifier, user)
			f.RecordFailure(failure)
		}
		return nil, s.handleLoginError(w, r, f, &p, ldapLoginError(err))
	}

	conf, err := s.Config(r.Context())
	if err != nil {
		s.d.Logger().WithError(err).Error("LDAP configuration faulted")
		return nil, err
	}

	userId := user.GetAttributeValue(conf.UserSearch.Username)

	i, err = s.findLDAPIdentity(r.Context(), userId)
	if err != nil {
		return nil, err
	}

	if i == nil {
		// Create new identity in memory, to be able to add the identify if the authorization succeed after login webhook
		// INFORMATION about the flow
		// This require webhook and the receiver handle the creation of the identity and send it back as a response
		// --HAPPY FLOW--
		// KRATOS
		// (Login -> Challenge Authentication using LDAP -> Create temp identity -> Send identity information using LDAP after login webhook) -->
		// WEBHOOK RECEIVER
		// --> (Challenge authorize and add Identity on receiver end -> Return Identity in webhook response) -->
		// KRATOS
		// --> (Create Session and Cookie -> Login Success)
		//
		// -- FAIL FLOW --
		// WEBHOOK RECEIVER
		// --> (If challenge authorize fail -> Remove Identity if exist on receiver end -> Response with 403 and errormessage) -->
		// KRATOS
		// --> (Login failed)

		// TODO! Its also possible to start Registration flow to register a new identity if the authentication success, shall we add that possibility and it to the ldap flow config?
		i = identity.NewIdentity(newUserSchemaID(conf))
	} else if conf.UpdateUserIdentity.Enabled &&
		time.Now().After(i.UpdatedAt.Add(conf.UpdateUserIdentity.RefreshTime.Duration)) {
		traits, err := s.extractIdentityTraits(r.Context(), user, groups)
		if err != nil {
			return nil, herodot.ErrInternalServerError.WithReason("The LDAP user's identity traits could not be built").WithDebug(err.Error()).WithWrap(err)
		}

		if err := s.saveIdentityTraits(r.Context(), i, identity.Traits(traits)); err != nil {
			return nil, err
		}
	}

	if !conf.UpdateUserIdentity.Enabled || i.ID == uuid.Nil {
		// Update traits on every login
		traits, err := s.extractIdentityTraits(r.Context(), user, groups)
		if err != nil {
			return nil, err
		}
		i.Traits = identity.Traits(traits)
	}

	f.Active = s.ID()
	if err = s.d.LoginFlowPersister().UpdateLoginFlow(r.Context(), f); err != nil {
		return nil, s.handleLoginError(w, r, f, &p, errors.WithStack(herodot.ErrInternalServerError.WithReason("Could not update flow").WithDebug(err.Error())))
	}

	return i, nil
}

// findLDAPIdentity returns the stored identity whose LDAP credentials
// identifier is userID, or nil when no identity is stored for it yet. Every
// other lookup failure, such as a database error, is returned as an error.
func (s *Strategy) findLDAPIdentity(ctx context.Context, userID string) (*identity.Identity, error) {
	storedIdentity, _, err := s.d.PrivilegedIdentityPool().FindByCredentialsIdentifier(ctx, s.ID(), userID)
	if errors.Is(err, sqlcon.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return storedIdentity, nil
}

// saveIdentityTraits stores traits on the stored identity i, and then reloads i
// from the store without its credentials. So i carries the new traits and the
// addresses the schema derives from them. It keeps every stored credential, even
// when i was loaded without its credentials, as FindByCredentialsIdentifier
// returns it. i must already be stored.
func (s *Strategy) saveIdentityTraits(ctx context.Context, i *identity.Identity, traits identity.Traits) error {
	// The traits come from the directory, not from the user, so they may change
	// protected fields such as a verifiable address.
	if err := s.d.IdentityManager().UpdateTraits(ctx, i.ID, traits, identity.ManagerAllowWriteProtectedTraits); err != nil {
		return err
	}

	stored, err := s.d.PrivilegedIdentityPool().GetIdentityConfidential(ctx, i.ID)
	if err != nil {
		return err
	}

	*i = *stored.CopyWithoutCredentials()
	return nil
}

// newUserSchemaID returns the identity schema for a user that has no identity yet.
// It is the configured schema_id, or "ldap" when schema_id is not set.
func newUserSchemaID(conf *Configuration) string {
	return identity.LDAPUserSchemaID(conf.SchemaId)
}

func (s *Strategy) PopulateLoginMethod(r *http.Request, requestedAAL identity.AuthenticatorAssuranceLevel, sr *login.Flow) error {
	// This strategy can only solve AAL1
	if requestedAAL > identity.AuthenticatorAssuranceLevel1 {
		return nil
	}

	sr.UI.SetCSRF(s.d.GenerateCSRFToken(r))
	sr.UI.SetNode(node.NewInputField("ldap_identifier", "", node.LDAPGroup, node.InputAttributeTypeText, node.WithRequiredInputAttribute).WithMetaLabel(text.NewInfoNodeLabelID()))
	sr.UI.SetNode(NewLDAPNode("ldap_password", node.InputAttributeAutocompleteCurrentPassword))
	sr.UI.GetNodes().Append(node.NewInputField("method", "ldap", node.LDAPGroup, node.InputAttributeTypeSubmit).WithMetaLabel(text.NewInfoLogin()))

	return nil
}
