package exitcode

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/open-cli-collective/newrelic-cli/api"
)

func TestFromError(t *testing.T) {
	assert.Equal(t, Success, FromError(nil))
	assert.Equal(t, AuthError, FromError(fmt.Errorf("condition: %w", &api.APIError{StatusCode: 401})))
	assert.Equal(t, ConfigError, FromError(fmt.Errorf("x: %w", api.ErrAccountIDRequired)))
	assert.Equal(t, GeneralError, FromError(errors.New("other")))
}
