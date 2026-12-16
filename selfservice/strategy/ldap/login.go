// Copyright © 2024-2026 Irisity AB
// SPDX-License-Identifier: Apache-2.0

package ldap

import (
	"net/http"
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
		f.UI.Nodes.ResetNodes("password")
		f.UI.Nodes.SetValueAttribute("identifier", payload.Identifier)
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
		ldapclient.IsErrorWithCode(err, ldapclient.LDAPResultInvalidCredentials) {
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
	case ldapclient.IsErrorWithCode(err, ldapclient.LDAPResultInvalidCredentials):
		failure.ReasonDetail = login.ReasonDetailWrongPassword
	default:
		return login.Failure{}, false
	}

	return failure, true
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
		s.d.Logger().WithError(err).Error()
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

	i, _, err = s.d.PrivilegedIdentityPool().FindByCredentialsIdentifier(r.Context(), s.ID(), userId)
	if err != nil && !errors.Is(err, sqlcon.ErrNoRows) {
		return nil, err
	}

	if errors.Is(err, sqlcon.ErrNoRows) {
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
		i = identity.NewIdentity(identity.CredentialsTypeLDAP.String())
	} else if conf.UpdateUserIdentity.Enabled &&
		time.Now().After(i.UpdatedAt.Add(conf.UpdateUserIdentity.RefreshTime.Duration)) {
		traits, err := s.extractIdentityTraits(r.Context(), user, groups)
		if err != nil {
			return nil, herodot.ErrInternalServerError.WithReason("The password credentials could not be decoded properly").WithDebug(err.Error()).WithWrap(err)
		}
		i.Traits = identity.Traits(traits)

		err = s.d.PrivilegedIdentityPool().UpdateIdentity(r.Context(), i)
		if err != nil {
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
