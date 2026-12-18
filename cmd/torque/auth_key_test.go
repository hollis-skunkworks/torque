package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func runAuthKey(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	cmd := authKeyCmd()
	var out, errb bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errb)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), errb.String(), err
}

func TestAuthKeyCreateListRevoke(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TORQUE_LOCAL_KEYS_FILE", filepath.Join(dir, "keys.json"))
	t.Setenv("XDG_CONFIG_HOME", dir)

	keyFile := filepath.Join(dir, "k")
	out, _, err := runAuthKey(t, "create", "tachyon-v2@home-laptop", "--out", keyFile)
	require.NoError(t, err)
	secret, err := os.ReadFile(keyFile)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(secret), "key_"))
	assert.NotContains(t, out, strings.TrimSpace(string(secret)), "the key is written to the file, not printed")
	assert.Contains(t, out, "torque.admin", "default scopes are the full set")
	fi, _ := os.Stat(keyFile)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())

	_, _, err = runAuthKey(t, "create", "other", "--out", keyFile)
	assert.Error(t, err, "--out never overwrites")
	out, _, err = runAuthKey(t, "list")
	require.NoError(t, err)
	assert.Contains(t, out, "tachyon-v2@home-laptop")
	assert.Contains(t, out, "active")
	assert.NotContains(t, out, "other", "a failed --out leaves no key behind")

	_, _, err = runAuthKey(t, "revoke", "tachyon-v2@home-laptop")
	require.NoError(t, err)
	out, _, _ = runAuthKey(t, "list")
	assert.Contains(t, out, "revoked")
	_, _, err = runAuthKey(t, "revoke", "nobody")
	assert.Error(t, err)

	// stdout form: the key is the only thing on stdout; scopes can be narrowed.
	out, errOut, err := runAuthKey(t, "create", "svc", "--scopes", "torque.read,torque.write")
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(strings.TrimSpace(out), "key_"))
	assert.Equal(t, 1, strings.Count(strings.TrimSpace(out), "\n")+1)
	assert.NotContains(t, errOut, strings.TrimSpace(out))
	assert.NotContains(t, errOut, "torque.admin")

	// pair-code: shown once on stdout.
	out, _, err = runAuthKey(t, "pair-code", "laptop", "--code-ttl", "5m")
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(strings.TrimSpace(out), "pair_"))
}
