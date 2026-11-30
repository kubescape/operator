// Command sandbox-trust-init runs as an init container in pods the sandbox trust webhook prepares.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/kubescape/operator/sandboxgateway/trustinit"
)

const terminationLog = "/dev/termination-log"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: sandbox-trust-init build --ca FILE --system FILE --out DIR")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "build":
		fs := flag.NewFlagSet("build", flag.ExitOnError)
		ca := fs.String("ca", "", "PEM file with the gateway roots")
		system := fs.String("system", "", "PEM file with the system roots")
		out := fs.String("out", "", "directory to write the trust files into")
		_ = fs.Parse(os.Args[2:])
		warning, err := trustinit.Build(*ca, *system, *out)
		finish(warning, err)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		os.Exit(2)
	}
}

// finish reports through the termination message, which the pod's status keeps.
func finish(warning string, err error) {
	msg := warning
	if err != nil {
		msg = "error: " + err.Error()
	}
	if msg != "" {
		fmt.Fprintln(os.Stderr, msg)
		_ = os.WriteFile(terminationLog, []byte(msg), 0o644)
	}
	if err != nil {
		os.Exit(1)
	}
}
