package setup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/lalibi/git-sops/internal/sopsx"
)

// EnvSeparator joins nested keys into one variable name, as .NET configuration expects
// (ConnectionStrings:Default is read from ConnectionStrings__Default).
const EnvSeparator = "__"

// RunWithSecrets starts argv with the values of protected files added to its environment. The
// files are decrypted in memory, so a sealed worktree stays sealed. A later file overrides an
// earlier one, and both override the inherited environment.
func RunWithSecrets(o Options, files, argv []string) error {
	if len(files) == 0 {
		return errors.New("name at least one file to load with --file")
	}
	if len(argv) == 0 {
		return errors.New("name the command to run after --")
	}
	vars := map[string]string{}
	var order []string
	for _, file := range files {
		plain, err := Show(o, file)
		if err != nil {
			return err
		}
		pairs, err := SecretEnv(file, plain)
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		for _, kv := range pairs {
			if _, seen := vars[kv[0]]; !seen {
				order = append(order, kv[0])
			}
			vars[kv[0]] = kv[1]
		}
	}

	env := os.Environ()
	env = slices.DeleteFunc(env, func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		_, overridden := vars[name]
		return overridden
	})
	for _, name := range order {
		env = append(env, name+"="+vars[name])
	}

	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return &ExitCodeError{Code: exitErr.ExitCode()}
		}
		return err
	}
	return nil
}

// SecretEnv turns a decrypted file into NAME, value pairs in file order. dotenv files are used
// as they are; JSON, YAML and INI keys are flattened with EnvSeparator.
func SecretEnv(path string, plain []byte) ([][2]string, error) {
	var pairs [][2]string
	add := func(name, value string) error {
		if name == "" || strings.ContainsAny(name, "=\x00") {
			return fmt.Errorf("%q cannot be an environment variable name", name)
		}
		if strings.ContainsRune(value, 0) {
			return fmt.Errorf("the value of %s contains a NUL byte", name)
		}
		pairs = append(pairs, [2]string{name, value})
		return nil
	}
	switch format := sopsx.TypesFor(path).Plain; format {
	case "dotenv":
		for n, line := range strings.Split(string(plain), "\n") {
			line = strings.TrimSuffix(line, "\r")
			if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			name, value, ok := strings.Cut(line, "=")
			if !ok {
				return nil, fmt.Errorf("line %d is not NAME=value", n+1)
			}
			if err := add(name, value); err != nil {
				return nil, err
			}
		}
	case "json":
		dec := json.NewDecoder(bytes.NewReader(plain))
		dec.UseNumber()
		doc, err := readOrdered(dec)
		if err != nil {
			return nil, err
		}
		if err := flatten("", doc, add); err != nil {
			return nil, err
		}
	case "yaml":
		dec := yaml.NewDecoder(bytes.NewReader(plain))
		for {
			var doc yaml.Node
			if err := dec.Decode(&doc); err == io.EOF {
				break
			} else if err != nil {
				return nil, err
			}
			if err := flattenYAML("", &doc, add); err != nil {
				return nil, err
			}
		}
	case "ini":
		section := ""
		for n, line := range strings.Split(string(plain), "\n") {
			line = strings.TrimSpace(line)
			switch {
			case line == "" || line[0] == '#' || line[0] == ';':
			case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
				section = strings.TrimSpace(line[1 : len(line)-1])
			default:
				name, value, ok := strings.Cut(line, "=")
				if !ok {
					return nil, fmt.Errorf("line %d is not name = value", n+1)
				}
				name = strings.TrimSpace(name)
				if section != "" && section != "DEFAULT" {
					name = section + EnvSeparator + name
				}
				if err := add(name, strings.TrimSpace(value)); err != nil {
					return nil, err
				}
			}
		}
	default:
		return nil, fmt.Errorf("a %s file has no names to turn into environment variables; use a .env, .json, .yaml or .ini file", format)
	}
	return pairs, nil
}

// orderedValue keeps a JSON object's keys in file order; encoding/json maps lose it.
type orderedValue struct {
	keys   []string
	values map[string]any
}

func readOrdered(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch tok {
	case json.Delim('{'):
		o := orderedValue{values: map[string]any{}}
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return nil, err
			}
			value, err := readOrdered(dec)
			if err != nil {
				return nil, err
			}
			k := key.(string)
			if _, dup := o.values[k]; !dup {
				o.keys = append(o.keys, k)
			}
			o.values[k] = value
		}
		_, err := dec.Token()
		return o, err
	case json.Delim('['):
		var list []any
		for dec.More() {
			value, err := readOrdered(dec)
			if err != nil {
				return nil, err
			}
			list = append(list, value)
		}
		_, err := dec.Token()
		return list, err
	}
	return tok, nil
}

func join(prefix, name string) string {
	if prefix == "" {
		return name
	}
	return prefix + EnvSeparator + name
}

func flatten(prefix string, v any, add func(string, string) error) error {
	switch v := v.(type) {
	case orderedValue:
		for _, k := range v.keys {
			if err := flatten(join(prefix, k), v.values[k], add); err != nil {
				return err
			}
		}
		return nil
	case []any:
		for i, e := range v {
			if err := flatten(join(prefix, strconv.Itoa(i)), e, add); err != nil {
				return err
			}
		}
		return nil
	case string:
		return add(prefix, v)
	case json.Number:
		return add(prefix, v.String())
	case bool:
		return add(prefix, strconv.FormatBool(v))
	case nil:
		return add(prefix, "")
	}
	return fmt.Errorf("unsupported value at %s", prefix)
}

func flattenYAML(prefix string, n *yaml.Node, add func(string, string) error) error {
	switch n.Kind {
	case yaml.DocumentNode:
		for _, c := range n.Content {
			if err := flattenYAML(prefix, c, add); err != nil {
				return err
			}
		}
		return nil
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			if err := flattenYAML(join(prefix, n.Content[i].Value), n.Content[i+1], add); err != nil {
				return err
			}
		}
		return nil
	case yaml.SequenceNode:
		for i, c := range n.Content {
			if err := flattenYAML(join(prefix, strconv.Itoa(i)), c, add); err != nil {
				return err
			}
		}
		return nil
	case yaml.AliasNode:
		return flattenYAML(prefix, n.Alias, add)
	case yaml.ScalarNode:
		if n.Tag == "!!null" {
			return add(prefix, "")
		}
		return add(prefix, n.Value)
	}
	return fmt.Errorf("unsupported value at %s", prefix)
}
