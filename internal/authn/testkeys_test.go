package authn

import (
	"io"
	"log/slog"

	"github.com/ThisIsQasim/token-auth-proxy/pkg/jwtverify/jwtverifytest"
)

type (
	TestIDP   = jwtverifytest.TestIDP
	IDPOption = jwtverifytest.IDPOption
)

var (
	NewTestIDP = jwtverifytest.NewTestIDP
	WithES256  = jwtverifytest.WithES256
	WithIssuer = jwtverifytest.WithIssuer
	WithKID    = jwtverifytest.WithKID
)

var newTestCAPEM = jwtverifytest.CAPEM

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}
