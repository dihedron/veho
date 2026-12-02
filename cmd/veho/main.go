package main

import (
	_ "embed"
	"fmt"
	"io"
	"os"

	"github.com/dihedron/veho/internal/config"
	"github.com/dihedron/veho/pkg/metadata"
	"github.com/jessevdk/go-flags"
)

func main() {

	defer cleanup()

	if len(os.Args) >= 2 && (os.Args[1] == "version" || os.Args[1] == "--version" || os.Args[1] == "v" || os.Args[1] == "--ver") {
		if len(os.Args) >= 3 && (os.Args[2] == "--verbose" || os.Args[2] == "-v") {
			metadata.PrintFull(os.Stdout)
			// with --config FILE, the node's deployment mode too (veho-deployment-modes.md §3)
			if len(os.Args) == 5 && os.Args[3] == "--config" {
				if err := printMode(os.Stdout, os.Args[4]); err != nil {
					fmt.Fprintf(os.Stderr, "error: %v\n", err)
					os.Exit(1)
				}
			}
			os.Exit(0)
		}
		metadata.Print(os.Stdout)
		os.Exit(0)
	}

	if len(os.Args) >= 2 && os.Args[1] == "completion" {
		if len(os.Args) != 3 || (os.Args[2] != "bash" && os.Args[2] != "zsh") {
			fmt.Fprintln(os.Stderr, "usage: veho completion bash|zsh")
			os.Exit(1)
		}
		fmt.Print(completionScript)
		os.Exit(0)
	}

	command := Command{}
	parser := flags.NewParser(&command, flags.HelpFlag|flags.PassDoubleDash)
	// without a subcommand, the root's Execute explains what to run
	parser.SubcommandsOptional = true
	if _, err := parser.Parse(); err != nil {
		if flagsErr, ok := err.(*flags.Error); ok && flagsErr.Type == flags.ErrHelp {
			_, _ = fmt.Fprintln(os.Stdout, err)
			os.Exit(0)
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(exitCode(err))
	}
	if parser.Active == nil {
		if err := command.Execute(nil); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	}
}

// completionScript completes veho's commands and options in bash, and in zsh
// through bashcompinit: go-flags answers when GO_FLAGS_COMPLETION is set, so
// the completions always match the binary.
//
//go:embed completion.bash
var completionScript string

// printMode prints the deployment mode of the configuration at path.
func printMode(w io.Writer, path string) error {
	cfg, _, err := config.Load(path)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "Deployment mode: %s\n", cfg.Mode)
	return err
}
