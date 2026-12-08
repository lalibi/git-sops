package setup

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/lalibi/git-sops/internal/config"
	"github.com/lalibi/git-sops/internal/gitx"
	"github.com/lalibi/git-sops/internal/ui"
)

func validateCommitOptions(o Options) error {
	if o.Commit && o.NoStage {
		return errors.New("--commit cannot be combined with --no-stage")
	}
	if o.Message != "" {
		if !o.Commit {
			return errors.New("--message requires --commit")
		}
		if strings.TrimSpace(o.Message) == "" {
			return errors.New("--message must not be empty")
		}
	}
	return nil
}

// recipientDifference returns the entries of a that b lacks.
func recipientDifference(a, b []string) []string {
	return slices.DeleteFunc(slices.Clone(a), func(r string) bool { return slices.Contains(b, r) })
}

func generatedCommitMessage(command string, specs []config.Spec, recipients []string) string {
	titles := map[string]string{
		"group-set":         "🔐 Update recipient group",
		"init":              "🔐 Configure transparent file encryption",
		"protect":           "🔐 Protect additional paths",
		"unprotect":         "🔓 Remove file protection",
		"add-recipient":     "🔑 Add encryption recipients",
		"remove-recipient":  "🔑 Remove encryption recipients",
		"replace-recipient": "🔑 Replace encryption recipients",
		"migrate-git-crypt": "🔐 Migrate git-crypt protection to SOPS",
	}
	var body strings.Builder
	fmt.Fprintf(&body, "chore(git-sops): %s\n\n", titles[command])
	pathsLabel := "Protect the following paths:"
	switch command {
	case "unprotect":
		pathsLabel = "Remove protection from the following paths:"
	case "add-recipient", "remove-recipient", "replace-recipient", "group-set":
		label := "Add the following public age recipients:"
		switch command {
		case "replace-recipient":
			label = "Replace the following public age recipients:"
		case "remove-recipient":
			label = "Remove the following public age recipients:"
		case "group-set":
			label = "Set group membership to the following public age recipients:"
		}
		fmt.Fprintln(&body, label)
		for _, r := range recipients {
			fmt.Fprintf(&body, "- %s\n", r)
		}
		body.WriteString("\n")
		pathsLabel = "Re-encrypt the following protected paths:"
	}
	paths := specPaths(specs)
	if len(paths) == 0 && (command == "group-set" || strings.HasSuffix(command, "-recipient")) {
		body.WriteString("No existing protected paths are affected.\n")
	} else if len(paths) == 0 {
		body.WriteString("No paths are protected.\n")
	} else {
		fmt.Fprintln(&body, pathsLabel)
		for _, path := range paths {
			fmt.Fprintf(&body, "- %s\n", path)
		}
	}
	return body.String()
}

// Commit outside staging transactions: failed hooks or signing leave the prepared
// changes available for review and a normal retry of git commit.
func commitChanges(e *Env, o Options, command string, specs []config.Spec, recipients []string) error {
	if !o.Commit {
		return nil
	}
	_, err := e.Git.Run(nil, "diff", "--cached", "--quiet", "--exit-code")
	if err == nil {
		ui.Okf("No staged changes; nothing to commit.")
		return nil
	}
	if gitErr, ok := errors.AsType[*gitx.ExitError](err); !ok || gitErr.Code != 1 {
		return err
	}
	message := o.Message
	if message == "" {
		message = generatedCommitMessage(command, specs, recipients)
		if command == "add-recipient" && o.RecipientName != "" {
			if len(specs) == 0 {
				message = fmt.Sprintf("chore(git-sops): 🔑 Update named encryption recipient\n\nPublic key: %s\n", o.Recipients[0])
			}
			message += "\nRecipient name: " + o.RecipientName + "\n"
		}
		if o.Everywhere {
			message += "\nRecipient scope: every group\n"
		} else if o.Group != "" {
			message += "\nRecipient group: " + o.Group + "\n"
		}
	}
	file, err := os.CreateTemp("", "git-sops-commit-*.txt")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.WriteString(message)
	closeErr := file.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return err
	}
	if err := e.Git.Passthrough("commit", "--file", file.Name()); err != nil {
		return fmt.Errorf("commit failed; prepared changes remain staged for review and retry: %w", err)
	}
	return nil
}

func reviewChanges(o Options) string {
	if o.Commit {
		return "Review with " + ui.Code("git show") + " and " + ui.Code("git status") + " before pushing."
	}
	return "Review with " + ui.Code("git status") + " and " + ui.Code("git diff --cached") + ", then commit."
}
