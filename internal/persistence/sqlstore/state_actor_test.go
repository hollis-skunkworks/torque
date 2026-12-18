package sqlstore

import (
	"context"
	"testing"

	"github.com/hollis-labs/libs/security/auth"
	"github.com/stretchr/testify/assert"
)

func TestStateActorNamedKeyAndURN(t *testing.T) {
	ctx := func(p auth.Principal) context.Context { return auth.WithPrincipal(context.Background(), p) }

	a := stateActor(ctx(auth.Principal{Verified: true, ID: "key:k_AbC123", Display: "tachyon-v2@home-laptop", Kind: auth.KindService}))
	if assert.NotNil(t, a) {
		assert.Equal(t, "msg://service/key/k_AbC123", a.URN, "the stable key id, not its name")
		assert.Equal(t, "service", a.Kind)
		assert.Equal(t, "token", a.Verified)
	}
	assert.Nil(t, stateActor(ctx(auth.Principal{Verified: false, ID: "key:k_x"})), "unverified is omitted")
	assert.Nil(t, stateActor(ctx(auth.Principal{Verified: true, ID: "key:"})), "an empty id is not an actor")
	assert.Nil(t, stateActor(ctx(auth.Principal{Verified: true, ID: "key:a/b"})), "nor is a malformed one")
	assert.Nil(t, stateActor(ctx(auth.Principal{Verified: true, ID: "operator"})), "a non-URN, non-key id is still omitted")
	u := stateActor(ctx(auth.Principal{Verified: true, ID: "msg://agent/x/y", Kind: auth.KindAgent}))
	if assert.NotNil(t, u) {
		assert.Equal(t, "msg://agent/x/y", u.URN)
	}
	assert.Nil(t, stateActor(context.Background()))
}
