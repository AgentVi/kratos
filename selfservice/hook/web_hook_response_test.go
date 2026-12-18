// Copyright © 2026 Irisity AB
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/identity"
)

func webhookResponseWithIdentityID(id uuid.UUID) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader(`{"identity":{"id":"` + id.String() + `"}}`)),
	}
}

func TestParseWebhookResponse_IdentityWithoutID_ShouldTakeIDFromResponse(t *testing.T) {
	returnedID := uuid.Must(uuid.NewV4())
	id := identity.NewIdentity("ldap")

	err := parseWebhookResponse(webhookResponseWithIdentityID(returnedID), id)

	require.NoError(t, err)
	assert.Equal(t, returnedID, id.ID)
}

func TestParseWebhookResponse_IdentityWithID_ShouldKeepItsID(t *testing.T) {
	ownID := uuid.Must(uuid.NewV4())
	id := identity.NewIdentity("default")
	id.ID = ownID

	err := parseWebhookResponse(webhookResponseWithIdentityID(uuid.Must(uuid.NewV4())), id)

	require.NoError(t, err)
	assert.Equal(t, ownID, id.ID)
}
