// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

package redact

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// lateUnits are the adversarial runs of the late rows (P4): every needle
// alone, glued and followed by a body that is too short, then each place a
// named value is looked for, open and nested.
func lateUnits() []string {
	var units []string
	seen := map[string]bool{}
	for _, sh := range shapes {
		for _, n := range sh.needles {
			if !seen[n] {
				seen[n] = true
				units = append(units, n, "-"+n+strings.Repeat("a", 12), " "+n+strings.Repeat("A1", 20)+"."+strings.Repeat("b", 12)+"_", n+strings.Repeat("a", 40)+" ")
			}
		}
	}
	for _, name := range []string{"pass", "DB_PASS", "x_key", "API_KEY_2", "mnemonic", "a-b-c-d-e-f-g-pass", strings.Repeat("a", 90) + "pass"} {
		for _, after := range []string{"", " ", "=", ":", "= ", `="`, `='x`, `":"`, `' => '`, `", "`, " | ", "\t", "(", `("`, " is ", "\n", ":\n", " || ", ": string = ", "</name><value>", "=a1b2", "=Ab1$", ",", `\":\"`, "=\\\\\\", ": |\n  "} {
			units = append(units, name+after, `"`+name+after, "<"+name+after, "name: "+name+after, "-"+name+after)
		}
	}
	for _, c := range commandFlags {
		units = append(units, c.command, c.command+" -", c.command+" -u a:b ", c.command+" -p ", c.command+" --user=")
	}
	return append(units, "mot de passe ", "mot de passe : ", "login x password ", "login ", "login\n", "echo a", `echo "aaaaaa" | `, `login("a", "`, "identified by ", "identified with a by '",
		"-----BEGIN PGP PRIVATE KEY BLOCK-----", "-----BEGIN PGP PRIVATE KEY BLOCK-----\na", "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\n", "Private-Lines: 1\n", "- - - -", "MIIEpAIBAAKCA\n", "b3BlbnNzaC1rZXktdjE\\n",
		"a:b@tcp(", ":a@tcp(", "://a:b#", "://a@", "://"+strings.Repeat("a", 20), ":5432:a:b:", "clé api ", "clé api: ", "jeton:", "basic a", "basic YTpi", `"d":"kty"`, "[REDACTED:aws-access-key:0a1b2c3d] ", "[REDACTED:", "Authorization: ${", "Authorization: `Bearer ${a} ", "token=${a}", "token=${a", "token=$(", `"token":"{{a}}`, "next_token=aaaaaaaaaa ", "Authorization: <a", "`Authorization: `", "`Authorization: a", "client_token=", `"secret":"a`, `"credentials":{"message":"a b`, `"secret":"0b7c1f7e-9f0d-4a55-9d43-0a1b2c3d4e5f",`, `{"password":{"code":"too_small","x":1}},`, "TOKEN=$A/a", "TOKEN=${A#", "TOKEN=$(a ", "TOKEN=a.b(", "TOKEN=<a ", "credentials: a must ", "TOKEN=/etc/a", "TOKEN=/etc/a/a-", "TOKEN=a/b.", `TOKEN="a b:c:`, "TOKEN=A_KEY_", "TOKEN=a_b-access_", "TOKEN=fake-a.", `TOKEN="$(a b -`, "TOKEN: a=true", "TOKEN=ENC[A,data:", `TOKEN=" + a.b(`,
		"password\u00a0\u202f", "password\u00a0: ", "\u00a0password\u00a0=", "mysql -p -p ", "mysql -p -p", "API_KEY=«redacted:sk-", "API_KEY=«redacted:sk-…» ", "API_KEY=[REDACTED ", "API_KEY="+strings.Repeat("\\", 40)+"u00ab",
		"https://h/?X-Amz-Expires=900&X-Amz-Signature="+strings.Repeat("0", 63), "&X-Amz-Expires=900&X-Amz-Signature="+strings.Repeat("0", 64)+").", "`https://h/?sig=aaaaaaaa")
}

// TestLateRowsAreLinear bounds the table on those runs, glued and
// on lines of about 1 KB: 100 KB in a third of linearBoundMs of CPU time at most.
// CAVIAR_LINEAR_REPORT=1 prints the runs that take a tenth of that.
func TestLateRowsAreLinear(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	const size, bound = 100_000, linearBoundMs / 3
	r := keyed()
	report := os.Getenv("CAVIAR_LINEAR_REPORT") != ""
	units := lateUnits()
	jobs := make(chan string)
	var wg sync.WaitGroup
	for range min(8, runtime.GOMAXPROCS(0)) {
		wg.Go(func() {
			for unit := range jobs {
				in := linearInput(unit, size)
				ms := bestCPUMs(1, func() { _, _, _ = r.String(in) })
				if ms > bound { // retry once in case of a GC/measurement spike
					ms = bestCPUMs(3, func() { _, _, _ = r.String(in) })
				}
				if report && ms > bound/10 {
					fmt.Printf("%8.1f ms  %q\n", ms, unit[:min(len(unit), 60)])
				}
				if ms > bound {
					t.Errorf("%q: 100 KB in %.0f ms CPU (bound %.0f)", unit[:min(len(unit), 60)], ms, bound)
				}
			}
		})
	}
	for _, u := range units {
		jobs <- u
		jobs <- strings.Repeat(u, 1+700/len(u)) + "\n"
	}
	close(jobs)
	wg.Wait()
}
