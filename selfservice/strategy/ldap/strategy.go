// Copyright © 2024-2026 Irisity AB
// SPDX-License-Identifier: Apache-2.0

package ldap

import (
	"context"
<<<<<<< HEAD
	"net/http"
	"sync"
=======
>>>>>>> origin/feature/add-ldap-strategy

	"github.com/go-playground/validator/v10"
	"github.com/ory/kratos/continuity"
	"github.com/ory/kratos/driver/config"
	"github.com/ory/kratos/identity"
	"github.com/ory/kratos/selfservice/flow/login"
	"github.com/ory/kratos/selfservice/flow/registration"
	"github.com/ory/kratos/session"
	"github.com/ory/kratos/ui/node"
	"github.com/ory/kratos/x"
	"github.com/ory/x/decoderx"
)

var _ login.Strategy = new(Strategy)
var _ registration.Strategy = new(Strategy)

type dependencies interface {
	config.Provider

	x.LoggingProvider
	x.WriterProvider

	x.CSRFTokenGeneratorProvider

	identity.PrivilegedPoolProvider
	identity.ManagementProvider

	session.HandlerProvider
	session.ManagementProvider

	login.HooksProvider
	login.ErrorHandlerProvider
	login.HookExecutorProvider
	login.FlowPersistenceProvider
	login.HandlerProvider

	registration.HookExecutorProvider
	registration.FlowPersistenceProvider
	registration.HooksProvider
	registration.StrategyProvider
	registration.HandlerProvider
	registration.ErrorHandlerProvider

	continuity.ManagementProvider
}

type Strategy struct {
	d         dependencies
	ldapDial  ldapDialer
	validator *validator.Validate
	dec       *decoderx.HTTP

	// insecureTLSWarning keeps the warning about disabled certificate
	// verification to one log line per process instead of one per login.
	insecureTLSWarning sync.Once
}

func NewStrategy(d dependencies) *Strategy {
	return &Strategy{
		d:         d,
		ldapDial:  defaultLDAPDialer,
		validator: validator.New(),
		dec:       decoderx.NewHTTP(),
	}
}

func (s *Strategy) ID() identity.CredentialsType {
	return identity.CredentialsTypeLDAP
}

func (s *Strategy) NodeGroup() node.UiNodeGroup {
	return node.LDAPGroup
}

func (s *Strategy) CompletedAuthenticationMethod(ctx context.Context, _ session.AuthenticationMethods) session.AuthenticationMethod {
	return session.AuthenticationMethod{
		Method: s.ID(),
		AAL:    identity.AuthenticatorAssuranceLevel1,
	}
}
