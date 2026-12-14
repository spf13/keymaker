// Package config reads keymaker's optional YAML configuration. Nothing here
// is required: keymaker works with no config file at all, and every setting
// has a flag or environment variable that wins over it.
//
// Precedence, highest first: -f/--file and -H/--host flags, the
// KEYMAKER_FILE / KEYMAKER_HOST environment variables, the project file
// ./.keymaker.yaml, the per-user file, then auto-discovery.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/viper"

	"github.com/spf13/keymaker/target"
)

// FileName is the project-level config file looked for in the working
// directory.
const FileName = ".keymaker.yaml"

// ErrInvalid marks a config file that exists but cannot be used.
var ErrInvalid = errors.New("invalid config")

// Host holds one named host's defaults. Every field is optional.
type Host struct {
	// DefaultFile is where a new key goes when -f is not given.
	DefaultFile string `mapstructure:"default_file"`
	// Files are glob patterns, relative to the remote user's home or
	// absolute, that discovery probes on this host.
	Files []string `mapstructure:"files"`
}

// Config is the merged configuration. Its zero value is valid and means
// "nothing configured".
type Config struct {
	// DefaultFile is where a new key goes when -f is not given and no
	// other rule picks a file.
	DefaultFile string `mapstructure:"default_file"`
	// Hosts maps a host alias to its defaults. Aliases are matched
	// case-insensitively: the YAML reader lowercases map keys, and lookup
	// does the same.
	Hosts map[string]Host `mapstructure:"hosts"`
}

// Sources records which config files were read, for --verbose.
type Sources struct {
	User    string
	Project string
}

// Loader reads one config layer per call. It is a value, not a global: each
// command tree gets its own, so tests and concurrent callers never share
// Viper state.
type Loader struct {
	// UserPath is the per-user config file. Empty means the platform
	// default from UserPath.
	UserPath string
}

// NewLoader returns a Loader that reads the per-user config at userPath.
// An empty userPath means UserPath's platform default.
func NewLoader(userPath string) *Loader { return &Loader{UserPath: userPath} }

// UserPath is the per-user config file: $XDG_CONFIG_HOME/keymaker/
// config.yaml on Linux and the BSDs, ~/Library/Application Support/
// keymaker/config.yaml on macOS, and %AppData%\keymaker\config.yaml on
// Windows.
func UserPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("finding the user config directory: %w", err)
	}
	return filepath.Join(dir, "keymaker", "config.yaml"), nil
}

// Load merges the per-user config with the project config in projectDir.
// The project file wins where both set the same value; hosts merge per host.
// A missing file is not an error.
func (l *Loader) Load(projectDir string) (Config, Sources, error) {
	var src Sources
	userPath := l.UserPath
	if userPath == "" {
		p, err := UserPath()
		if err != nil {
			return Config{}, src, err
		}
		userPath = p
	}
	src.User = userPath
	if projectDir == "" {
		projectDir = "."
	}
	src.Project = filepath.Join(projectDir, FileName)

	user, err := readFile(userPath)
	if err != nil {
		return Config{}, src, err
	}
	project, err := readFile(src.Project)
	if err != nil {
		return Config{}, src, err
	}
	// The project file can come from a cloned repository, so it may only
	// name local files. A remote default from it would send a new secret
	// over ssh to a host the user never named.
	if err := rejectRemoteDefaults(project, src.Project); err != nil {
		return Config{}, src, err
	}
	return merge(user, project), src, nil
}

// rejectRemoteDefaults refuses a project config that makes a remote file a
// default. The per-user config is the user's own choice and may still set
// one; a flag or the environment always wins over both.
func rejectRemoteDefaults(c Config, path string) error {
	remote := func(def string) bool {
		t, err := target.Parse(def)
		return err == nil && t.Remote()
	}
	if remote(c.DefaultFile) {
		return fmt.Errorf("%w: %s sets default_file %q to a remote file; "+
			"the project config may only name local files, so pass -f %s "+
			"or set it in the user config", ErrInvalid, path, c.DefaultFile, c.DefaultFile)
	}
	for _, name := range slices.Sorted(maps.Keys(c.Hosts)) {
		def := c.Hosts[name].DefaultFile
		if remote(def) {
			return fmt.Errorf("%w: %s sets hosts.%s.default_file %q to a remote file; "+
				"the project config may only name local files, so pass -f %s "+
				"or set it in the user config", ErrInvalid, path, name, def, def)
		}
	}
	return nil
}

// readFile decodes one YAML config file with a fresh Viper instance.
func readFile(path string) (Config, error) {
	v := viper.New()
	v.SetConfigFile(path)
	v.SetConfigType("yaml")
	if err := v.ReadInConfig(); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Config{}, nil
		}
		return Config{}, fmt.Errorf("%w: reading %s: %w", ErrInvalid, path, err)
	}
	if err := validateKeys(v, path); err != nil {
		return Config{}, err
	}
	// Decode the host map on its own: viper flattens nested settings on
	// ".", which would split a dotted alias such as web01.example.com into
	// three levels and silently drop its settings. UnmarshalKey hands
	// mapstructure the literal map, so the alias survives whole.
	c := Config{DefaultFile: v.GetString("default_file")}
	if v.IsSet("hosts") {
		if err := v.UnmarshalKey("hosts", &c.Hosts); err != nil {
			return Config{}, fmt.Errorf("%w: parsing hosts in %s: %w", ErrInvalid, path, err)
		}
	}
	return c, nil
}

// validateKeys rejects keys the schema does not define. Viper ignores them,
// and a misspelled default_file would otherwise send new secrets to a file
// nobody chose.
func validateKeys(v *viper.Viper, path string) error {
	for _, key := range v.AllKeys() {
		ok := key == "default_file" || key == "hosts"
		if rest, found := strings.CutPrefix(key, "hosts."); found && rest != "" {
			switch {
			case !strings.Contains(rest, "."):
				// An empty host block: the alias alone.
				ok = true
			case strings.HasSuffix(rest, ".default_file"), strings.HasSuffix(rest, ".files"):
				ok = true
			}
		}
		if !ok {
			return fmt.Errorf("%w: unknown key %q in %s", ErrInvalid, key, path)
		}
	}
	return nil
}

// merge overlays project on user: a set project value wins, and hosts merge
// field by field so a project may override one host's file list without
// repeating its default_file.
func merge(user, project Config) Config {
	out := Config{DefaultFile: user.DefaultFile}
	if project.DefaultFile != "" {
		out.DefaultFile = project.DefaultFile
	}
	if len(user.Hosts) == 0 && len(project.Hosts) == 0 {
		return out
	}
	out.Hosts = make(map[string]Host, len(user.Hosts)+len(project.Hosts))
	for name, h := range user.Hosts {
		out.Hosts[name] = h
	}
	for name, h := range project.Hosts {
		base := out.Hosts[name]
		if h.DefaultFile != "" {
			base.DefaultFile = h.DefaultFile
		}
		if len(h.Files) > 0 {
			base.Files = h.Files
		}
		out.Hosts[name] = base
	}
	return out
}
