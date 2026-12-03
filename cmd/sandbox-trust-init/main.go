// Command sandbox-trust-init runs as an init container in pods the sandbox trust webhook prepares.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/kubescape/operator/sandboxgateway/trustbundle"
	"github.com/kubescape/operator/sandboxgateway/trustinit"
)

const terminationLog = "/dev/termination-log"

const usage = `usage:
  sandbox-trust-init build --ca FILE --system FILE --out DIR [--helper FILE] [--expect-roots SHA256,...]
  sandbox-trust-init extend --trust DIR --out DIR
  sandbox-trust-init nss --home DIR --db DIR --ca FILE [--readable]`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	switch os.Args[1] {
	case "build":
		ca := fs.String("ca", "", "PEM file with the gateway roots")
		system := fs.String("system", "", "PEM file with the system roots")
		out := fs.String("out", "", "directory to write the trust files into")
		helper := fs.String("helper", "", "where to copy this binary for the later steps")
		expect := fs.String("expect-roots", "", "comma-separated root fingerprints the CA file must hold")
		_ = fs.Parse(os.Args[2:])
		self := ""
		if *helper != "" {
			var err error
			if self, err = os.Executable(); err != nil {
				finish(nil, err)
			}
		}
		warning, err := trustinit.Build(*ca, *system, *out, self, *helper, strings.Split(*expect, ","))
		finish(nonEmpty(warning), err)
	case "extend":
		trust := fs.String("trust", trustbundle.TrustDir, "directory the build step wrote")
		out := fs.String("out", "", "directory to write this container's files into")
		_ = fs.Parse(os.Args[2:])
		fallbacks, err := trustinit.Extend(*trust, *out, os.LookupEnv)
		finish(fallbacks, err)
	case "nss":
		home := fs.String("home", "", "home directory of the browser user")
		db := fs.String("db", "", "directory mounted over the user's NSS store")
		ca := fs.String("ca", trustbundle.CAFile, "PEM file with the gateway roots")
		readable := fs.Bool("readable", false, "leave the store readable by the browser's user, which may differ from this step's")
		_ = fs.Parse(os.Args[2:])
		fallback, err := trustinit.NSS(*home, *db, *ca, *readable, exec.LookPath)
		finish(nonEmpty(fallback), err)
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

// finish reports through the termination message, which the pod's status keeps.
func finish(fallbacks []string, err error) {
	msg := ""
	switch {
	case err != nil:
		msg = "error: " + err.Error()
	case len(fallbacks) > 0:
		msg = trustbundle.FallbackPrefix + strings.Join(fallbacks, "; ")
	}
	if msg != "" {
		fmt.Fprintln(os.Stderr, msg)
		_ = os.WriteFile(terminationLog, []byte(msg), 0o644)
	}
	if err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}
