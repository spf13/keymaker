package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

// canPrompt is the one place that decides whether a question may be asked:
// both stdin and stderr are terminals, and neither --no-input, CI=true nor
// --json was set. Everything interactive has a flag that makes it
// non-interactive, and a non-interactive caller must never block.
func canPrompt(c *cobra.Command, g *globals) bool {
	if g.noInput || g.json || ciEnv() {
		return false
	}
	return isTerminal(c.InOrStdin()) && isTerminal(c.ErrOrStderr())
}

// ciEnv reports the CI convention: any value except "" / false / 0.
func ciEnv() bool {
	v := strings.ToLower(os.Getenv("CI"))
	return v != "" && v != "false" && v != "0"
}

// promptReader is one buffered reader per run, so a command that asks twice
// does not lose the second answer to the first reader's buffer. The hidden
// value prompt still reads the terminal's file descriptor directly.
func (g *globals) promptReader(c *cobra.Command) *bufio.Reader {
	if g.promptIn == nil {
		g.promptIn = bufio.NewReader(c.InOrStdin())
	}
	return g.promptIn
}

// readLine reads one line from the command's stdin. EOF with no bytes is an
// empty answer, which callers treat as the default.
func readLine(c *cobra.Command, g *globals) (string, error) {
	line, err := g.promptReader(c).ReadString('\n')
	if err != nil && line == "" {
		if errors.Is(err, io.EOF) {
			return "", nil
		}
		return "", err
	}
	return line, nil
}

// askChoice prints a numbered list on stderr and returns the chosen index.
// A bad or empty answer is a usage error: nothing is guessed on the user's
// behalf.
func askChoice(c *cobra.Command, g *globals, question string, names []string) (int, error) {
	w := c.ErrOrStderr()
	_, _ = fmt.Fprintf(w, "%s:\n", question)
	for i, name := range names {
		_, _ = fmt.Fprintf(w, "  %d) %s\n", i+1, name)
	}
	_, _ = fmt.Fprintf(w, "Choose a file (1-%d): ", len(names))
	line, err := readLine(c, g)
	if err != nil {
		return 0, err
	}
	n, convErr := strconv.Atoi(strings.TrimSpace(line))
	if convErr != nil || n < 1 || n > len(names) {
		return 0, usageError(c, fmt.Errorf("no file chosen; pass -f <path> to name the file"))
	}
	return n - 1, nil
}

// confirm asks a y/N question; anything but y/yes is no.
func confirm(c *cobra.Command, g *globals, question string) (bool, error) {
	_, _ = fmt.Fprintf(c.ErrOrStderr(), "%s [y/N]: ", question)
	line, err := readLine(c, g)
	if err != nil {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	}
	return false, nil
}
