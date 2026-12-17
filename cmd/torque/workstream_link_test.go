package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseLinkPairs(t *testing.T) {
	const ws = "workstream:01M9ZV5VJFKE8FCYPQVYA86XWV"
	file := filepath.Join(t.TempDir(), "pairs")
	require.NoError(t, os.WriteFile(file, []byte("# threads\nCW-20261217-0008 "+ws+"  # Manifold run\n\nCW-20261216-0001 "+ws+"\n"), 0o600))
	pairs, err := parseLinkPairs([]string{"CW-1=" + ws}, file)
	require.NoError(t, err)
	require.Equal(t, []linkPair{{"CW-1", ws}, {"CW-20261217-0008", ws}, {"CW-20261216-0001", ws}}, pairs)

	for _, bad := range [][]string{{"CW-1"}, {"=" + ws}, {"CW-1="}} {
		_, err = parseLinkPairs(bad, "")
		require.Error(t, err, bad)
	}
	_, err = parseLinkPairs(nil, "")
	require.Error(t, err, "nothing to link")
	require.NoError(t, os.WriteFile(file, []byte("CW-1\n"), 0o600))
	_, err = parseLinkPairs(nil, file)
	require.Error(t, err)
}
