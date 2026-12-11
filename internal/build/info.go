// Package build holds the application name and build information.
//
// Version, CommitHash and BuildDate are set at link time (see Makefile):
//
//	-ldflags "-X github.com/dv-net/dv-signer/internal/build.Version=v1.2.3 ... -X .../build.Release=true"
package build

import (
	"fmt"
	"runtime"
)

// AppName is the binary and logger name.
const AppName = "dv-signer"

var (
	Version    = "local"
	CommitHash = "unknown"
	BuildDate  = "unknown"
	// Release is "true" only in builds for packages and deployment
	// (make ... RELEASE=true). Release builds refuse to start on an insecure
	// host setup that development builds only warn about.
	Release = "false"
)

// IsRelease reports whether this is a release build.
func IsRelease() bool { return Release == "true" }

// Short is "<version>-<commit>", used in logs and Status.
func Short() string { return Version + "-" + CommitHash }

// Info is a multi-line description for `dv-signer version`.
func Info() string {
	return fmt.Sprintf(
		"release: %s\ncommit hash: %s\nbuild date: %s\nrelease build: %s\ngo version: %s",
		Version, CommitHash, BuildDate, Release, runtime.Version(),
	)
}
