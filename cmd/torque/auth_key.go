package main

import (
	"fmt"
	"io"
	"os"
	"os/user"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/hollis-labs/torque/internal/config"
	"github.com/hollis-labs/torque/internal/httpserver"
)

// authKeyCmd manages this Torque's own named API keys (local keys). It works
// on the key store file directly, so it needs no running server, no hub token
// and no other service: it is also the recovery path. A running `torque serve`
// notices the change on its next request, so a revoke is immediate.
func authKeyCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "auth-key",
		Short: "Mint, pair, list and revoke Torque's own named API keys",
		Long: "Local keys are named, revocable bearer credentials this Torque mints for one caller\n" +
			"(an app, a machine, an agent), in the Substrate identity shape: bearer key_<secret>,\n" +
			"only a hash stored, principal key:<id>. Each state-changing request a key makes is\n" +
			"recorded in the audit log next to the store, and state events carry the key's URN.\n" +
			"The store is local-keys.json in the config directory (TORQUE_LOCAL_KEYS_FILE overrides).\n" +
			"The same operations are served as /api/identity/keys, /api/identity/pairing-codes and\n" +
			"/api/pair for headless and browser-led setup.",
	}
	root.AddCommand(authKeyCreate(), authKeyPairCode(), authKeyRotate(), authKeyList(), authKeyRevoke())
	return root
}

func openKeys() (*httpserver.LocalKeys, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}
	return httpserver.NewLocalKeys(httpserver.LocalKeysPath(cfg.ConfigDir, os.Getenv), nil), nil
}

func cliUser() string {
	if u, err := user.Current(); err == nil {
		return "cli:" + u.Username
	}
	return "cli"
}

func authKeyCreate() *cobra.Command {
	var (
		scopes []string
		note   string
		ttl    time.Duration
		out    string
	)
	c := &cobra.Command{
		Use:   "create <name>",
		Short: "Mint a key; the secret is shown once",
		Long: "Mint a key for <name> (for example tachyon-v2@home-laptop). The key is written to --out\n" +
			"(created 0600, refused if it exists) or, without --out, printed on stdout. It cannot be\n" +
			"read back later. Default scopes: the full set, torque.read,torque.write,torque.dispatch,\n" +
			"torque.admin. Narrow with --scopes, for example torque.read,torque.write for an agent\n" +
			"that only records work.",
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			ks, err := openKeys()
			if err != nil {
				return err
			}
			// Open the destination first: a path that cannot be written must
			// not leave a minted key that nobody holds.
			var f *os.File
			if out != "" {
				if f, err = os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err != nil { // #nosec G304
					return fmt.Errorf("write %s: %w", out, err)
				}
			}
			key, k, err := ks.Mint(httpserver.MintOpts{Name: args[0], Scopes: scopes, Note: note, CreatedBy: cliUser(), TTL: ttl})
			if err != nil {
				if f != nil {
					_ = f.Close()
					_ = os.Remove(out)
				}
				return err
			}
			if f != nil {
				_, werr := io.WriteString(f, key+"\n")
				if cerr := f.Close(); werr == nil {
					werr = cerr
				}
				if werr != nil {
					_ = os.Remove(out)
					_, _ = ks.Revoke(k.ID)
					return fmt.Errorf("write %s: %w (the new key %s was revoked again)", out, werr, k.ID)
				}
				fmt.Fprintf(cmd.OutOrStdout(), "key %s (%s) written to %s\nprincipal key:%s\nscopes %s\n", k.ID, k.Name, out, k.ID, strings.Join(k.Scopes, ","))
				return nil
			}
			fmt.Fprintln(cmd.OutOrStdout(), key)
			fmt.Fprintf(cmd.ErrOrStderr(), "key %s (%s) principal key:%s scopes %s: shown once\n", k.ID, k.Name, k.ID, strings.Join(k.Scopes, ","))
			return nil
		},
	}
	c.Flags().StringSliceVar(&scopes, "scopes", nil, "scopes the key holds (default: the full torque set)")
	c.Flags().StringVar(&note, "note", "", "free text kept with the key")
	c.Flags().DurationVar(&ttl, "ttl", 0, "expire the key after this long (default never)")
	c.Flags().StringVar(&out, "out", "", "write the key to this new 0600 file instead of stdout")
	return c
}

func authKeyPairCode() *cobra.Command {
	var (
		scopes  []string
		codeTTL time.Duration
		keyTTL  time.Duration
	)
	c := &cobra.Command{
		Use:   "pair-code <name>",
		Short: "Make a one-use pairing code another app redeems at POST /api/pair for a key named <name>",
		Long: "The code is shown once and valid for --code-ttl (default 10m, at most 24h). The app posts\n" +
			"{\"code\":\"pair_...\"} to /api/pair and receives its own key; nothing else has to be\n" +
			"copied between hosts.",
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			ks, err := openKeys()
			if err != nil {
				return err
			}
			code, exp, err := ks.NewPairCode(httpserver.MintOpts{Name: args[0], Scopes: scopes, CreatedBy: cliUser(), TTL: keyTTL}, codeTTL)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), code)
			fmt.Fprintf(cmd.ErrOrStderr(), "pairing code for %q valid until %s: shown once, one use\n", args[0], exp.Format(time.RFC3339))
			return nil
		},
	}
	c.Flags().StringSliceVar(&scopes, "scopes", nil, "scopes the paired key will hold (default: the full torque set)")
	c.Flags().DurationVar(&codeTTL, "code-ttl", 0, "how long the code can be redeemed (default 10m)")
	c.Flags().DurationVar(&keyTTL, "ttl", 0, "expire the paired key after this long (default never)")
	return c
}

func authKeyRotate() *cobra.Command {
	var (
		overlap time.Duration
		out     string
	)
	c := &cobra.Command{
		Use:   "rotate <id>",
		Short: "Replace a key with a successor of the same name and scopes; the old key lives for --overlap",
		Long: "The successor's key goes to --out (new 0600 file) or stdout. The old key keeps working for\n" +
			"--overlap (default 0: until you revoke it), so the caller can switch without a gap.",
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			ks, err := openKeys()
			if err != nil {
				return err
			}
			var f *os.File
			if out != "" {
				if f, err = os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err != nil { // #nosec G304
					return fmt.Errorf("write %s: %w", out, err)
				}
			}
			key, succ, pred, err := ks.Rotate(args[0], overlap, nil)
			if err != nil {
				if f != nil {
					_ = f.Close()
					_ = os.Remove(out)
				}
				return err
			}
			if f != nil {
				_, werr := io.WriteString(f, key+"\n")
				if cerr := f.Close(); werr == nil {
					werr = cerr
				}
				if werr != nil {
					_ = os.Remove(out)
					_, _ = ks.Revoke(succ.ID)
					return fmt.Errorf("write %s: %w (the successor %s was revoked again)", out, werr, succ.ID)
				}
				fmt.Fprintf(cmd.OutOrStdout(), "key %s replaces %s (%s), written to %s\n", succ.ID, pred.ID, succ.Name, out)
			} else {
				fmt.Fprintln(cmd.OutOrStdout(), key)
				fmt.Fprintf(cmd.ErrOrStderr(), "key %s replaces %s (%s): shown once\n", succ.ID, pred.ID, succ.Name)
			}
			if overlap > 0 {
				fmt.Fprintf(cmd.ErrOrStderr(), "%s stops working at %s\n", pred.ID, pred.ExpiresAt.Format(time.RFC3339))
			} else {
				fmt.Fprintf(cmd.ErrOrStderr(), "%s keeps working until you revoke it: torque auth-key revoke %s\n", pred.ID, pred.ID)
			}
			return nil
		},
	}
	c.Flags().DurationVar(&overlap, "overlap", 0, "how long the old key keeps working (default: until revoked)")
	c.Flags().StringVar(&out, "out", "", "write the new key to this new 0600 file instead of stdout")
	return c
}

func authKeyList() *cobra.Command {
	return &cobra.Command{
		Use:          "list",
		Short:        "List keys (never the secrets)",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			ks, err := openKeys()
			if err != nil {
				return err
			}
			items, err := ks.List()
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "ID\tNAME\tSTATE\tSCOPES\tCREATED\tBY")
			for _, k := range items {
				state := "active"
				switch {
				case !k.RevokedAt.IsZero():
					state = "revoked"
				case !k.Active(time.Now()):
					state = "expired"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", k.ID, k.Name, state, strings.Join(k.Scopes, ","), k.CreatedAt.Format(time.RFC3339), k.CreatedBy)
			}
			return w.Flush()
		},
	}
}

func authKeyRevoke() *cobra.Command {
	return &cobra.Command{
		Use:          "revoke <id|name>",
		Short:        "Revoke a key; a running Torque rejects it from its next request",
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			ks, err := openKeys()
			if err != nil {
				return err
			}
			k, err := ks.Revoke(args[0])
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "revoked %s (%s)\n", k.ID, k.Name)
			return nil
		},
	}
}
