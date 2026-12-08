package main

import (
	"github.com/lalibi/git-sops/internal/setup"
	"github.com/spf13/cobra"
)

func newRunCommand(o *setup.Options) *cobra.Command {
	var files []string
	cmd := &cobra.Command{
		Use:   "run --file <file>... [--] <command> [args...]",
		Short: "Run a command with the values of protected files as environment variables, without unsealing them",
		Long: `Decrypts the named files in memory and starts the command with their values added to its
environment. A sealed worktree stays sealed, and the command exits with its own exit code.

  .env   each NAME=value line, as written
  .json  nested keys joined with "__", the way .NET reads configuration from the environment
  .yaml  (ConnectionStrings:Default becomes ConnectionStrings__Default; list items are numbered)
  .ini   section__name

A later --file overrides an earlier one, and both override the inherited environment. Other
processes running as you can read a process's environment.`,
		Example: `  git-sops run -f secrets/app.env -- npm start
  git-sops run -f appsettings.Development.json -- dotnet run`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return setup.RunWithSecrets(*o, files, args)
		},
	}
	// Flags after the command name belong to the command.
	cmd.Flags().SetInterspersed(false)
	cmd.Flags().StringArrayVarP(&files, "file", "f", nil, "protected file to load (repeatable)")
	return cmd
}
