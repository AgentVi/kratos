// Copyright © 2026 Irisity AB
// SPDX-License-Identifier: Apache-2.0

package ldap

import (
	"bytes"
	"context"
	stderrors "errors"
	"testing"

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
}
