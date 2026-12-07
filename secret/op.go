package secret

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
)

// opScheme is the 1Password CLI reference scheme.
const opScheme = "op://"

var (
	// ErrOpAuth means the 1Password CLI is not signed in.
	ErrOpAuth = errors.New("1Password CLI is not signed in")
	// ErrOpNotFound means the vault, item or field does not exist.
	ErrOpNotFound = errors.New("1Password item or field not found")
)

// classifyOp maps an op failure to a sentinel by its diagnostics.
func classifyOp(err error, stderr string) error {
	s := strings.ToLower(stderr)
	switch {
	case strings.Contains(s, "not currently signed in"), strings.Contains(s, "sign in"),
		strings.Contains(s, "signin"), strings.Contains(s, "session expired"), strings.Contains(s, "authorization"):
		return ErrOpAuth
	case strings.Contains(s, "isn't an item"), strings.Contains(s, "not found"),
		strings.Contains(s, "could not find"), strings.Contains(s, "no item"), strings.Contains(s, "isn't a vault"):
		return ErrOpNotFound
	}
	return err
}

// FromOp reads the secret from a 1Password field via `op read REF`. The
// reference travels in argv; the value arrives on a pipe. A reference names a
// vault, item and field — never the secret itself.
func FromOp(ctx context.Context, ref string) (Value, error) {
	if err := validOpRef(ref); err != nil {
		return Value{}, err
	}
	cmd := exec.CommandContext(ctx, "op", "read", ref)
	cmd.WaitDelay = waitDelay
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return Value{}, fmt.Errorf("op read %s: %w%s", ref, classifyOp(err, stderr.String()), diag(stderr.Bytes(), Value{}))
	}
	out = bytes.TrimSuffix(out, []byte("\n"))
	out = bytes.TrimSuffix(out, []byte("\r"))
	if len(out) == 0 {
		return Value{}, fmt.Errorf("%w: op read %s returned nothing", ErrEmpty, ref)
	}
	return Value{b: out}, nil
}

// SaveOp writes the secret to a 1Password field. The item is fetched as JSON,
// the field's value is replaced in memory, and the whole item is piped back to
// `op item edit` on stdin, so the secret never appears in any argv.
func SaveOp(ctx context.Context, ref string, v Value) error {
	vault, item, section, field, err := parseOpRef(ref)
	if err != nil {
		return err
	}
	doc, err := opItemGet(ctx, vault, item, v)
	if err != nil {
		return err
	}
	if !setFieldValue(doc, section, field, string(v.Bytes())) {
		return fmt.Errorf("%w: no field %q in %s", ErrOpNotFound, field, ref)
	}
	payload, err := json.Marshal(doc)
	if err != nil {
		return fmt.Errorf("encoding 1Password item: %w", err)
	}
	edit := exec.CommandContext(ctx, "op", "item", "edit", item, "--vault", vault)
	edit.WaitDelay = waitDelay
	edit.Stdin = bytes.NewReader(payload)
	edit.Stdout = io.Discard
	var stderr bytes.Buffer
	edit.Stderr = &stderr
	if err := edit.Run(); err != nil {
		return fmt.Errorf("op item edit %s/%s: %w%s", vault, item, classifyOp(err, stderr.String()), diag(stderr.Bytes(), v))
	}
	return nil
}

func opItemGet(ctx context.Context, vault, item string, v Value) (map[string]any, error) {
	get := exec.CommandContext(ctx, "op", "item", "get", item, "--vault", vault, "--format", "json")
	get.WaitDelay = waitDelay
	var stderr bytes.Buffer
	get.Stderr = &stderr
	out, err := get.Output()
	if err != nil {
		return nil, fmt.Errorf("op item get %s/%s: %w%s", vault, item, classifyOp(err, stderr.String()), diag(stderr.Bytes(), v))
	}
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("parsing 1Password item JSON: %w", err)
	}
	return doc, nil
}

// setFieldValue replaces the value of the field named field (optionally in the
// section named section) and reports whether it was found.
func setFieldValue(doc map[string]any, section, field, value string) bool {
	sectionIDs := map[string]bool{}
	if section != "" {
		for _, s := range sectionsOf(doc) {
			if nameOf(s) == section || idOf(s) == section {
				sectionIDs[idOf(s)] = true
			}
		}
	}
	found := false
	for _, f := range fieldsOf(doc) {
		if nameOf(f) != field && idOf(f) != field {
			continue
		}
		if section != "" {
			fsec, _ := f["section"].(map[string]any)
			if fsec == nil || !sectionIDs[idOf(fsec)] {
				continue
			}
		}
		f["value"] = value
		found = true
	}
	return found
}

func fieldsOf(doc map[string]any) []map[string]any {
	raw, _ := doc["fields"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, f := range raw {
		if m, ok := f.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func sectionsOf(doc map[string]any) []map[string]any {
	raw, _ := doc["sections"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, s := range raw {
		if m, ok := s.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

// nameOf matches a field or section by its id or label, the two forms `op`
// references accept.
func nameOf(m map[string]any) string {
	if s, _ := m["label"].(string); s != "" {
		return s
	}
	if s, _ := m["id"].(string); s != "" {
		return s
	}
	return ""
}

func idOf(m map[string]any) string {
	s, _ := m["id"].(string)
	return s
}

// parseOpRef splits op://vault/item[/section]/field into its parts.
func parseOpRef(ref string) (vault, item, section, field string, err error) {
	parts := strings.Split(strings.TrimPrefix(ref, opScheme), "/")
	switch len(parts) {
	case 3:
		vault, item, field = parts[0], parts[1], parts[2]
	case 4:
		vault, item, section, field = parts[0], parts[1], parts[2], parts[3]
	default:
		err = fmt.Errorf("%w: 1Password reference %q; want %svault/item/field or %svault/item/section/field", ErrBadSpec, ref, opScheme, opScheme)
	}
	return vault, item, section, field, err
}

func validOpRef(ref string) error {
	if !strings.HasPrefix(ref, opScheme) {
		return fmt.Errorf("%w: 1Password reference %q must start with %s", ErrBadSpec, ref, opScheme)
	}
	_, _, _, _, err := parseOpRef(ref)
	return err
}

// diag formats subprocess stderr for an error message, scrubbed of the value.
func diag(b []byte, v Value) string {
	s := strings.TrimSpace(Scrub(b, v))
	if s == "" {
		return ""
	}
	return ": " + s
}
