// Copyright © 2026 Irisity AB
// SPDX-License-Identifier: Apache-2.0

package ldap

import (
	"context"
	stderrors "errors"
	"testing"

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
}
