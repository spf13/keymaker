package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/spf13/rotkey/keyfile"
)

// setJSON is the --json shape of `rotkey set`. No field can carry the value.
type setJSON struct {
	Key     string `json:"key"`
	File    string `json:"file"`
	Changed bool   `json:"changed"`
	Backup  string `json:"backup,omitempty"`
	Preview bool   `json:"preview,omitempty"`
	Restart string `json:"restart,omitempty"`
}

// checkJSON is the --json shape of `rotkey check`.
type checkJSON struct {
	Key               string `json:"key"`
	File              string `json:"file"`
	Present           bool   `json:"present"`
	NonEmpty          bool   `json:"non_empty"`
	Mode              string `json:"mode"`
	DiffersFromBackup bool   `json:"differs_from_backup"`
	Backup            string `json:"backup,omitempty"`
}

func reportSet(cmd *cobra.Command, res keyfile.Result, jsonOut bool) error {
	if jsonOut {
		return writeJSON(cmd, setJSON{
			Key:     res.Key,
			File:    res.File,
			Changed: res.Changed,
			Backup:  res.Backup,
			Preview: res.Preview,
			Restart: res.Restarted,
		})
	}
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "key: %s\n", res.Key)
	fmt.Fprintf(out, "file: %s\n", res.File)
	fmt.Fprintf(out, "changed: %t\n", res.Changed)
	if res.Preview {
		fmt.Fprintln(out, "preview: true (nothing written)")
	}
	if res.Backup != "" {
		fmt.Fprintf(out, "backup: %s\n", res.Backup)
	}
	if res.Restarted != "" {
		fmt.Fprintf(out, "restart: %s\n", res.Restarted)
	}
	return nil
}

func writeJSON(cmd *cobra.Command, v any) error {
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
