package bearer_test

import (
	"context"
	"fmt"

	authentication "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authentication/v3/bearer"
)

func ExampleNew() {
	authenticator, err := bearer.New(bearer.ValidatorFunc(
		func(_ context.Context, token string) (authentication.Principal, error) {
			if token != "opaque-token" {
				return authentication.Principal{}, authentication.NewFailure(authentication.FailureRejected)
			}
			return authentication.NewPrincipal(authentication.PrincipalSpec{
				Subject: "service", Method: "bearer",
			})
		},
	))
	if err != nil {
		panic(err)
	}
	result, err := authenticator.Authenticate(
		context.Background(),
		authentication.NewBearerCredential("opaque-token"),
	)
	principal, authenticated := result.Principal()
	fmt.Println(err, authenticated, principal.Subject())
	// Output: <nil> true service
}

func ExampleNewStatic() {
	authenticator, err := bearer.NewStatic([]bearer.Entry{
		{Token: "current", Principal: authentication.PrincipalSpec{Subject: "service"}},
		{Token: "previous", Principal: authentication.PrincipalSpec{Subject: "service"}},
	})
	if err != nil {
		panic(err)
	}
	result, err := authenticator.Authenticate(
		context.Background(),
		authentication.NewBearerCredential("previous"),
	)
	principal, authenticated := result.Principal()
	fmt.Println(err, authenticated, principal.Subject())
	// Output: <nil> true service
}
