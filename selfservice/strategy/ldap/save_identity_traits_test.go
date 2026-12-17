// Copyright © 2026 Irisity AB
// SPDX-License-Identifier: Apache-2.0

package ldap_test

import (
	"context"
	"testing"

	"github.com/samber/lo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/driver"
	"github.com/ory/kratos/identity"
	"github.com/ory/kratos/internal"
	"github.com/ory/kratos/internal/testhelpers"
	"github.com/ory/kratos/selfservice/strategy/ldap"
	"github.com/ory/kratos/x"
)

const (
	quickstartLDAPSchemaURL = "file://../../../contrib/quickstart/kratos/ldap/identity.schema.json"
	employeeSchemaURL       = "file://../../../identity/stub/handler/employee.schema.json"
)

// newRegistryWithStoredLDAPUser returns a registry that holds one identity
// with an ldap and a password credential, and that identity as the login flow
// loads it: without its credentials.
func newRegistryWithStoredLDAPUser(t *testing.T) (*driver.RegistryDefault, *identity.Identity) {
	t.Helper()
	ctx := context.Background()
	conf, reg := internal.NewFastRegistryWithMocks(t)
	testhelpers.SetIdentitySchemas(t, conf, map[string]string{
		"default": quickstartLDAPSchemaURL,
		"ldap":    quickstartLDAPSchemaURL,
	})

	stored := &identity.Identity{
		ID:       x.NewUUID(),
		SchemaID: "ldap",
		Traits:   identity.Traits(`{"loginId":"alice","metadata":{"displayName":"Alice"},"groups":[]}`),
		Credentials: map[identity.CredentialsType]identity.Credentials{
			identity.CredentialsTypeLDAP: {
				Type:        identity.CredentialsTypeLDAP,
				Identifiers: []string{"alice"},
				Config:      []byte(`{"dn":"alice"}`),
			},
			identity.CredentialsTypePassword: {
				Type:        identity.CredentialsTypePassword,
				Identifiers: []string{"alice@example.org"},
				Config:      []byte(`{"hashed_password":"$2a$04$Q2v6bP7Kq1Zx1lXz8dQ1V.6gS3l6o0hQ2rYJ0u0w9cN8i7J4jKfJ2"}`),
			},
		},
	}
	require.NoError(t, reg.IdentityManager().Create(ctx, stored))

	loaded, _, err := reg.PrivilegedIdentityPool().FindByCredentialsIdentifier(ctx, identity.CredentialsTypeLDAP, "alice")
	require.NoError(t, err)
	require.Empty(t, loaded.Credentials, "the login flow loads the identity without its credentials")

	return reg, loaded
}

func ldapStrategy(t *testing.T, reg *driver.RegistryDefault) *ldap.Strategy {
	t.Helper()
	strategy, err := reg.AllLoginStrategies().Strategy(identity.CredentialsTypeLDAP)
	require.NoError(t, err)
	return strategy.(*ldap.Strategy)
}

func TestSaveIdentityTraits_IdentityLoadedWithoutCredentials_ShouldKeepAllItsCredentials(t *testing.T) {
	// Arrange
	ctx := context.Background()
	reg, loaded := newRegistryWithStoredLDAPUser(t)
	sut := ldapStrategy(t, reg)

	// Act
	err := ldap.SaveIdentityTraits(ctx, sut, loaded, identity.Traits(`{"loginId":"alice","metadata":{"displayName":"Alice Smith"},"groups":[]}`))

	// Assert
	require.NoError(t, err)
	saved, err := reg.PrivilegedIdentityPool().GetIdentityConfidential(ctx, loaded.ID)
	require.NoError(t, err)
	assert.ElementsMatch(t,
		[]identity.CredentialsType{identity.CredentialsTypeLDAP, identity.CredentialsTypePassword},
		lo.Keys(saved.Credentials))
}

func TestSaveIdentityTraits_NewTraits_ShouldStoreThem(t *testing.T) {
	// Arrange
	ctx := context.Background()
	reg, loaded := newRegistryWithStoredLDAPUser(t)
	sut := ldapStrategy(t, reg)
	newTraits := `{"loginId":"alice","metadata":{"displayName":"Alice Smith"},"groups":[]}`

	// Act
	err := ldap.SaveIdentityTraits(ctx, sut, loaded, identity.Traits(newTraits))

	// Assert
	require.NoError(t, err)
	saved, err := reg.PrivilegedIdentityPool().GetIdentity(ctx, loaded.ID, identity.ExpandNothing)
	require.NoError(t, err)
	assert.JSONEq(t, newTraits, string(saved.Traits))
}

func TestSaveIdentityTraits_NewTraits_ShouldSetThemOnGivenIdentity(t *testing.T) {
	// Arrange
	ctx := context.Background()
	reg, loaded := newRegistryWithStoredLDAPUser(t)
	sut := ldapStrategy(t, reg)
	newTraits := `{"loginId":"alice","metadata":{"displayName":"Alice Smith"},"groups":[]}`

	// Act
	err := ldap.SaveIdentityTraits(ctx, sut, loaded, identity.Traits(newTraits))

	// Assert
	require.NoError(t, err)
	assert.JSONEq(t, newTraits, string(loaded.Traits))
}

// newRegistryWithStoredEmployeeLDAPUser returns a registry that holds one
// identity of the employee schema with an ldap credential, and that identity as
// the login flow loads it: without its credentials.
func newRegistryWithStoredEmployeeLDAPUser(t *testing.T) (*driver.RegistryDefault, *identity.Identity) {
	t.Helper()
	ctx := context.Background()
	conf, reg := internal.NewFastRegistryWithMocks(t)
	testhelpers.SetIdentitySchemas(t, conf, map[string]string{
		"default": employeeSchemaURL,
		"ldap":    employeeSchemaURL,
	})
	require.NoError(t, reg.IdentityManager().Create(ctx, &identity.Identity{
		ID:       x.NewUUID(),
		SchemaID: "ldap",
		Traits:   identity.Traits(`{"email":"alice@example.org"}`),
		Credentials: map[identity.CredentialsType]identity.Credentials{
			identity.CredentialsTypeLDAP: {
				Type:        identity.CredentialsTypeLDAP,
				Identifiers: []string{"alice"},
				Config:      []byte(`{"dn":"alice"}`),
			},
		},
	}))
	loaded, _, err := reg.PrivilegedIdentityPool().FindByCredentialsIdentifier(ctx, identity.CredentialsTypeLDAP, "alice")
	require.NoError(t, err)

	return reg, loaded
}

func TestSaveIdentityTraits_DirectoryChangesVerifiableAddress_ShouldStoreIt(t *testing.T) {
	// Arrange
	ctx := context.Background()
	reg, loaded := newRegistryWithStoredEmployeeLDAPUser(t)
	sut := ldapStrategy(t, reg)

	// Act
	err := ldap.SaveIdentityTraits(ctx, sut, loaded, identity.Traits(`{"email":"alice.smith@example.org"}`))

	// Assert
	require.NoError(t, err)
	saved, err := reg.PrivilegedIdentityPool().GetIdentity(ctx, loaded.ID, identity.ExpandDefault)
	require.NoError(t, err)
	require.Len(t, saved.VerifiableAddresses, 1)
	assert.Equal(t, "alice.smith@example.org", saved.VerifiableAddresses[0].Value)
}

func TestSaveIdentityTraits_DirectoryChangesVerifiableAddress_ShouldRefreshAddressesOfGivenIdentity(t *testing.T) {
	// Arrange
	ctx := context.Background()
	reg, loaded := newRegistryWithStoredEmployeeLDAPUser(t)
	sut := ldapStrategy(t, reg)

	// Act
	err := ldap.SaveIdentityTraits(ctx, sut, loaded, identity.Traits(`{"email":"alice.smith@example.org"}`))

	// Assert
	require.NoError(t, err)
	require.Len(t, loaded.VerifiableAddresses, 1)
	assert.Equal(t, "alice.smith@example.org", loaded.VerifiableAddresses[0].Value)
	require.Len(t, loaded.RecoveryAddresses, 1)
	assert.Equal(t, "alice.smith@example.org", loaded.RecoveryAddresses[0].Value)
	assert.Empty(t, loaded.Credentials)
}
