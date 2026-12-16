// Copyright © 2026 Irisity AB
// SPDX-License-Identifier: Apache-2.0

package ldap

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/ory/kratos/identity"
	"github.com/ory/kratos/selfservice/flow"
	"github.com/ory/kratos/selfservice/flow/registration"
)

func TestRegister_AnyMethod_ShouldNotBeResponsible(t *testing.T) {
	for _, method := range []string{"ldap", "password", "unknown"} {
		t.Run("method="+method, func(t *testing.T) {
			body := url.Values{"method": {method}}.Encode()
			r := httptest.NewRequest("POST", "/self-service/registration", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			f := &registration.Flow{Type: flow.TypeBrowser}

			err := NewStrategy(nil).Register(httptest.NewRecorder(), r, f, identity.NewIdentity("default"))

			assert.ErrorIs(t, err, flow.ErrStrategyNotResponsible)
		})
	}
}
