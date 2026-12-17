// Copyright © 2026 Irisity AB
// SPDX-License-Identifier: Apache-2.0

package ldap

import (
<<<<<<< HEAD
=======
	"bytes"
>>>>>>> origin/feature/add-ldap-strategy
	"context"
	stderrors "errors"
	"testing"

<<<<<<< HEAD
	"github.com/ory/kratos/identity"
	"github.com/ory/x/sqlcon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// identityPoolMock embeds identity.PrivilegedPool so that it satisfies the
// interface. Only FindByCredentialsIdentifier is implemented; any other call
// panics on the nil embedded pool.
type identityPoolMock struct {
	identity.PrivilegedPool
	findByCredentialsIdentifierFunc func(ctx context.Context, credentialsType identity.CredentialsType, match string) (*identity.Identity, *identity.Credentials, error)
}

func (m *identityPoolMock) FindByCredentialsIdentifier(ctx context.Context, credentialsType identity.CredentialsType, match string) (*identity.Identity, *identity.Credentials, error) {
	if m.findByCredentialsIdentifierFunc == nil {
		return nil, nil, nil
	}

	return m.findByCredentialsIdentifierFunc(ctx, credentialsType, match)
}

func newLDAPIdentityLookupTestStrategy(t *testing.T, identityPool identity.PrivilegedPool) (context.Context, *Strategy) {
	t.Helper()

	ctx, strategy := newLDAPTestStrategy(t, newLDAPTestConfiguration())
	strategy.d.(*ldapTestDependencies).identityPool = identityPool
	return ctx, strategy
}

func TestFindLDAPIdentity_DatabaseError_ShouldReturnError(t *testing.T) {
	// Arrange
	databaseError := stderrors.New("database connection failure")
	ctx, sut := newLDAPIdentityLookupTestStrategy(t, &identityPoolMock{
		findByCredentialsIdentifierFunc: func(ctx context.Context, credentialsType identity.CredentialsType, match string) (*identity.Identity, *identity.Credentials, error) {
			return nil, nil, databaseError
		},
	})

	// Act
	foundIdentity, err := sut.findLDAPIdentity(ctx, "alice")

	// Assert
	assert.ErrorIs(t, err, databaseError)
	assert.Nil(t, foundIdentity)
}

func TestFindLDAPIdentity_NoStoredIdentity_ShouldReturnNoIdentityAndNoError(t *testing.T) {
	// Arrange
	ctx, sut := newLDAPIdentityLookupTestStrategy(t, &identityPoolMock{
		findByCredentialsIdentifierFunc: func(ctx context.Context, credentialsType identity.CredentialsType, match string) (*identity.Identity, *identity.Credentials, error) {
			return nil, nil, sqlcon.ErrNoRows
		},
	})

	// Act
	foundIdentity, err := sut.findLDAPIdentity(ctx, "alice")

	// Assert
	require.NoError(t, err)
	assert.Nil(t, foundIdentity)
}

func TestFindLDAPIdentity_StoredIdentity_ShouldReturnStoredIdentityForLDAPCredentials(t *testing.T) {
	// Arrange
	storedIdentity := identity.NewIdentity(identity.CredentialsTypeLDAP.String())
	var requestedType identity.CredentialsType
	var requestedMatch string
	ctx, sut := newLDAPIdentityLookupTestStrategy(t, &identityPoolMock{
		findByCredentialsIdentifierFunc: func(ctx context.Context, credentialsType identity.CredentialsType, match string) (*identity.Identity, *identity.Credentials, error) {
			requestedType = credentialsType
			requestedMatch = match
			return storedIdentity, nil, nil
		},
	})

	// Act
	foundIdentity, err := sut.findLDAPIdentity(ctx, "alice")

	// Assert
	require.NoError(t, err)
	assert.Same(t, storedIdentity, foundIdentity)
	assert.Equal(t, identity.CredentialsTypeLDAP, requestedType)
	assert.Equal(t, "alice", requestedMatch)
=======
	"github.com/ory/jsonschema/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/selfservice/flow"
	"github.com/ory/kratos/selfservice/flow/login"
	"github.com/ory/kratos/ui/container"
	"github.com/ory/kratos/ui/node"
)

const loginSchemaID = "https://schemas.ory.sh/kratos/selfservice/strategy/ldap/login.schema.json"

func validateLoginPayload(t *testing.T, payload string) error {
	t.Helper()

	compiler := jsonschema.NewCompiler()
	require.NoError(t, compiler.AddResource(loginSchemaID, bytes.NewReader(loginSchema)))
	compiled, err := compiler.Compile(context.Background(), loginSchemaID)
	require.NoError(t, err)

	return compiled.Validate(bytes.NewBufferString(payload))
}

func TestLoginSchema_WithIdentifierAndPassword_ShouldValidate(t *testing.T) {
	err := validateLoginPayload(t, `{"method":"ldap","ldap_identifier":"alice","ldap_password":"secret"}`)

	assert.NoError(t, err)
}

func TestLoginSchema_WithoutPassword_ShouldFailValidation(t *testing.T) {
	err := validateLoginPayload(t, `{"method":"ldap","ldap_identifier":"alice"}`)

	assert.Error(t, err)
}

func TestLoginSchema_WithoutIdentifier_ShouldFailValidation(t *testing.T) {
	err := validateLoginPayload(t, `{"method":"ldap","ldap_password":"secret"}`)

	assert.Error(t, err)
}

func TestHandleLoginError_AfterFailedLogin_ShouldRefillLDAPIdentifierAndClearLDAPPassword(t *testing.T) {
	strategy := NewStrategy(nil)
	f := &login.Flow{Type: flow.TypeAPI, UI: container.New("")}
	f.UI.SetNode(node.NewInputField("identifier", "", node.DefaultGroup, node.InputAttributeTypeText))
	f.UI.SetNode(node.NewInputField("ldap_identifier", "", node.LDAPGroup, node.InputAttributeTypeText))
	f.UI.SetNode(node.NewInputField("ldap_password", "secret", node.LDAPGroup, node.InputAttributeTypePassword))
	loginErr := stderrors.New("login failed")

	err := strategy.handleLoginError(nil, nil, f, &submitSelfServiceLoginFlowWithLDAPMethodBody{Identifier: "alice"}, loginErr)

	assert.ErrorIs(t, err, loginErr)
	assert.Equal(t, "alice", f.UI.Nodes.Find("ldap_identifier").GetValue())
	assert.Empty(t, f.UI.Nodes.Find("ldap_password").GetValue())
	assert.Empty(t, f.UI.Nodes.Find("identifier").GetValue(), "another method's identifier field must stay untouched")
}

func TestNewUserSchemaID_WithConfiguredSchemaID_ShouldReturnIt(t *testing.T) {
	conf := &Configuration{SchemaId: "directory_user"}

	assert.Equal(t, "directory_user", newUserSchemaID(conf))
}

func TestNewUserSchemaID_WithoutConfiguredSchemaID_ShouldReturnLDAP(t *testing.T) {
	assert.Equal(t, "ldap", newUserSchemaID(&Configuration{}))
>>>>>>> origin/feature/add-ldap-strategy
}
