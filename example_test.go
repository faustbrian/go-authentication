package authentication_test

import (
	"context"
	"fmt"

	authentication "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authentication/v3/apikey"
)

func ExampleAuthenticator_backgroundConsumer() {
	authenticator, err := apikey.NewStatic([]apikey.Entry{{
		ID: "worker", Key: "secret",
		Principal: authentication.PrincipalSpec{Subject: "invoice-worker"},
	}})
	if err != nil {
		panic(err)
	}
	result, err := authenticator.Authenticate(
		context.Background(),
		authentication.NewAPIKeyCredential("worker", "secret"),
	)
	principal, authenticated := result.Principal()
	fmt.Println(err, authenticated, principal.Subject())
	// Output: <nil> true invoice-worker
}
