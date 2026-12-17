// Copyright © 2026 Irisity AB
// SPDX-License-Identifier: Apache-2.0

package identity

// LDAPUserSchemaID returns the identity schema of LDAP users: the LDAP method's
// schema_id, or "ldap" when schema_id is not set.
func LDAPUserSchemaID(configured string) string {
	if configured != "" {
		return configured
	}

	return CredentialsTypeLDAP.String()
}
