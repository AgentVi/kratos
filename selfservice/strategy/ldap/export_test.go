// Copyright © 2026 Irisity AB
// SPDX-License-Identifier: Apache-2.0

package ldap

import (
	"context"

	"github.com/ory/kratos/identity"
)

// SaveIdentityTraits lets tests in package ldap_test call saveIdentityTraits.
func SaveIdentityTraits(ctx context.Context, s *Strategy, i *identity.Identity, traits identity.Traits) error {
	return s.saveIdentityTraits(ctx, i, traits)
}
