package secret

import (
	"fmt"
	"strings"
)

// Kind is where a value comes from.
type Kind int

const (
	// FromPrompt reads the value from a hidden terminal prompt.
	FromPrompt Kind = iota
	// FromStdinPipe reads the value from stdin.
	FromStdinPipe
	// FromOnePassword reads the value with `op read`.
	FromOnePassword
	// FromRandom generates the value.
	FromRandom
)

// Source is a parsed --from spec.
type Source struct {
	Kind Kind
	// Ref is the op:// reference for FromOnePassword.
	Ref string
	// Gen is the Generate spec (hex:32, base64:48) for FromRandom.
	Gen string
}

// ParseSource parses a --from spec:
//
//	prompt                     hidden terminal prompt (the default)
//	-                          stdin
//	op://vault/item[/section]/field
//	random[:hex|base64[:BYTES]]
func ParseSource(spec string) (Source, error) {
	switch {
	case spec == "" || spec == "prompt":
		return Source{Kind: FromPrompt}, nil
	case spec == "-":
		return Source{Kind: FromStdinPipe}, nil
	case strings.HasPrefix(spec, opScheme):
		if err := validOpRef(spec); err != nil {
			return Source{}, err
		}
		return Source{Kind: FromOnePassword, Ref: spec}, nil
	case spec == "random" || strings.HasPrefix(spec, "random:"):
		gen := strings.TrimPrefix(strings.TrimPrefix(spec, "random"), ":")
		if gen == "" {
			gen = "hex"
		}
		if _, _, err := parseGenerate(gen); err != nil {
			return Source{}, err
		}
		return Source{Kind: FromRandom, Gen: gen}, nil
	}
	return Source{}, fmt.Errorf("%w: --from %q; use prompt, - (stdin), op://vault/item/field, or random[:hex|base64[:BYTES]]", ErrBadSpec, spec)
}
