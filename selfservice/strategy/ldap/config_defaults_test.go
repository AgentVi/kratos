// Copyright © 2026 Irisity AB
// SPDX-License-Identifier: Apache-2.0

package ldap_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/driver/config"
	"github.com/ory/kratos/internal"
)

// The LDAP configuration reaches the strategy through Kratos's configuration,
// which fills in the defaults of embedx/config.schema.json. A TLS-only default
// would make every plaintext configuration fail, so this loads one that way.
func TestConfig_PlaintextURLWithoutTLSBlock_ShouldLoad(t *testing.T) {
	// Arrange
	ctx := context.Background()
	conf, reg := internal.NewFastRegistryWithMocks(t)
	conf.MustSet(ctx, config.ViperKeySelfServiceStrategyConfig+".ldap", map[string]interface{}{
		"enabled": true,
		"config": map[string]interface{}{
			"ldap_url": "ldap://directory.example.test",
			"bind_dn":  "cn=admin,dc=example,dc=org",
			"bind_pw":  "adminpassword",
			"user_search": map[string]interface{}{
				"base_dn":  "ou=users,dc=example,dc=org",
				"filter":   "(objectClass=inetOrgPerson)",
				"username": "uid",
			},
			"group_search": map[string]interface{}{
				"base_dn":       "ou=groups,dc=example,dc=org",
				"filter":        "(objectClass=groupOfUniqueNames)",
				"name_attr":     "cn",
				"user_matchers": []map[string]interface{}{{"user_attr": "uid", "group_attr": "uniqueMember"}},
			},
		},
	})
	sut := ldapStrategy(t, reg)

	// Act
	configuration, err := sut.Config(ctx)

	// Assert
	require.NoError(t, err)
	assert.Equal(t, "ldap://directory.example.test", configuration.URL)
}
