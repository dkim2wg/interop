package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// §14.2: a Null Recipe set by a listed domain is localpass and exits 0; set
// by any other domain it is the PERMERROR and exits 1.
func TestAcceptLocalPassExitCodes(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "dkim2verify")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	const permerror = "ERROR: PERMERROR: Message-Instance m=2 has a null recipe\n"
	for _, tc := range []struct {
		name   string
		args   []string
		exit   int
		stdout string
		stderr string
	}{
		{"no list", nil, 1, "", permerror},
		{"another domain", []string{"--accept-localpass", "test1.dkim2.com", "--accept-localpass", "dkim2.com"}, 1, "", permerror},
		{"listed", []string{"--accept-localpass", "test1.dkim2.com", "--accept-localpass", "test2.dkim2.com"}, 0,
			"localpass (Message-Instance m=2 has a null recipe)\n", ""},
	} {
		msg, err := os.Open("../../../vectors/spec-11/localpass.eml")
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, append([]string{"--dns", "../../../dns.json", "--ignore-timestamps"}, tc.args...)...)
		var stdout, stderr strings.Builder
		cmd.Stdin, cmd.Stdout, cmd.Stderr = msg, &stdout, &stderr
		err = cmd.Run()
		msg.Close()
		exit := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			exit = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		if exit != tc.exit || stdout.String() != tc.stdout || !strings.HasPrefix(stderr.String(), tc.stderr) {
			t.Errorf("%s: exit %d stdout %q stderr %q, want exit %d stdout %q stderr starting %q",
				tc.name, exit, stdout.String(), stderr.String(), tc.exit, tc.stdout, tc.stderr)
		}
	}
}
