// Copyright © 2026 Irisity AB
// SPDX-License-Identifier: Apache-2.0

package password

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"github.com/ory/kratos/hash"
)

func TestIsWrongPassword_PasswordDoesNotMatch_ShouldReturnTrue(t *testing.T) {
	testIsWrongPassword(t, "not-the-password", bcryptHash(t, "the-password"), true)
}

func TestIsWrongPassword_PasswordTooLongForBcrypt_ShouldReturnTrue(t *testing.T) {
	testIsWrongPassword(t, strings.Repeat("a", 73), bcryptHash(t, "the-password"), true)
}

func TestIsWrongPassword_StoredHashOfUnknownAlgorithm_ShouldReturnFalse(t *testing.T) {
	testIsWrongPassword(t, "the-password", "$unknown$c2FsdA$aGFzaA", false)
}

func testIsWrongPassword(t *testing.T, password, storedHash string, expected bool) {
	// Arrange
	err := hash.Compare(context.Background(), []byte(password), []byte(storedHash))
	require.Error(t, err)

	// Act
	result := isWrongPassword(err)

	// Assert
	assert.Equal(t, expected, result, "%+v", err)
}

func bcryptHash(t *testing.T, password string) string {
	h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	require.NoError(t, err)
	return string(h)
}
