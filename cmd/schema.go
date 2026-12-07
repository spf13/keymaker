package cmd

import (
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// commandSchema is the `help --json` shape: enough for an agent to discover
// every command, argument, flag and example without scraping prose. Its keys
// follow the same no-rename promise as every other --json output.
type commandSchema struct {
	Name     string          `json:"name"`
	Path     string          `json:"path"`
	Usage    string          `json:"usage"`
	Short    string          `json:"short"`
	Long     string          `json:"long,omitempty"`
	Examples []exampleSchema `json:"examples"`
	Flags    []flagSchema    `json:"flags"`
	Commands []commandSchema `json:"commands"`
	Docs     string          `json:"docs"`
}

type exampleSchema struct {
	Description string `json:"description"`
	Command     string `json:"command"`
}

type flagSchema struct {
	Name      string `json:"name"`
	Shorthand string `json:"shorthand,omitempty"`
	Type      string `json:"type"`
	Default   string `json:"default"`
	Usage     string `json:"usage"`
	Inherited bool   `json:"inherited"`
}

func schemaOf(c *cobra.Command) commandSchema {
	s := commandSchema{
		Name:     c.Name(),
		Path:     c.CommandPath(),
		Usage:    c.UseLine(),
		Short:    c.Short,
		Long:     c.Long,
		Examples: parseExamples(c.Example),
		Flags:    []flagSchema{},
		Commands: []commandSchema{},
		Docs:     docsURL(c),
	}
	add := func(inherited bool) func(*pflag.Flag) {
		return func(f *pflag.Flag) {
			if f.Hidden {
				return
			}
			s.Flags = append(s.Flags, flagSchema{
				Name: f.Name, Shorthand: f.Shorthand, Type: f.Value.Type(),
				Default: f.DefValue, Usage: f.Usage, Inherited: inherited,
			})
		}
	}
	c.NonInheritedFlags().VisitAll(add(false))
	c.InheritedFlags().VisitAll(add(true))
	for _, sub := range c.Commands() {
		if sub.IsAvailableCommand() || sub.Name() == "help" {
			s.Commands = append(s.Commands, schemaOf(sub))
		}
	}
	return s
}

// parseExamples reads back the blocks examples() writes.
func parseExamples(text string) []exampleSchema {
	out := []exampleSchema{}
	var desc string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "":
		case strings.HasPrefix(line, "# "):
			desc = strings.TrimPrefix(line, "# ")
		default:
			out = append(out, exampleSchema{Description: desc, Command: line})
			desc = ""
		}
	}
	return out
}
