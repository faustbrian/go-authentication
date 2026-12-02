package basic_test

import (
	"context"
	"fmt"

	authentication "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authentication/v3/basic"
)

func ExampleNewStatic() {
	authenticator, err := basic.NewStatic([]basic.Entry{{
		Username: "service", Password: "password",
		Principal: authentication.PrincipalSpec{Subject: "service-account"},
	}})
	if err != nil {
		panic(err)
	}
	result, err := authenticator.Authenticate(
		context.Background(),
		authentication.NewBasicCredential("service", "password"),
	)
	principal, authenticated := result.Principal()
	fmt.Println(err, authenticated, principal.Subject())
	// Output: <nil> true service-account
}
