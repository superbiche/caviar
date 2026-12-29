// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

package redact

import (
	"encoding/base64"
	"math/rand"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"testing"
)

// witness writes a random text that a pattern matches, and where capture
// group g of it lies. Classes are read in ASCII, letters and digits first.
type witness struct {
	rng  *rand.Rand
	out  []byte
	g    int
	a, b int
}

func (w *witness) write(re *syntax.Regexp) {
	times := func(lo, hi int) {
		if hi < 0 || hi > lo+6 {
			hi = lo + 6
		}
		for range lo + w.rng.Intn(hi-lo+1) {
			w.write(re.Sub[0])
		}
	}
	switch re.Op {
	case syntax.OpLiteral:
		w.out = append(w.out, string(re.Rune)...)
	case syntax.OpCharClass, syntax.OpAnyCharNotNL:
		in := func(c byte) bool {
			for i := 0; i+1 < len(re.Rune); i += 2 {
				if rune(c) >= re.Rune[i] && rune(c) <= re.Rune[i+1] {
					return true
				}
			}
			return re.Op == syntax.OpAnyCharNotNL
		}
		for range 64 {
			if c := cAlnum[w.rng.Intn(len(cAlnum))]; in(c) {
				w.out = append(w.out, c)
				return
			}
		}
		var others []byte
		for c := byte('\t'); c < 0x7f; c++ {
			if in(c) && (c == '\t' || c >= ' ') {
				others = append(others, c)
			}
		}
		if len(others) == 0 {
			w.out = append(w.out, string(re.Rune[0])...)
			return
		}
		w.out = append(w.out, others[w.rng.Intn(len(others))])
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			w.write(sub)
		}
	case syntax.OpAlternate:
		w.write(re.Sub[w.rng.Intn(len(re.Sub))])
	case syntax.OpCapture:
		if re.Cap == w.g {
			w.a = len(w.out)
		}
		w.write(re.Sub[0])
		if re.Cap == w.g {
			w.b = len(w.out)
		}
	case syntax.OpStar:
		times(0, -1)
	case syntax.OpPlus:
		times(1, -1)
	case syntax.OpQuest:
		times(0, 1)
	case syntax.OpRepeat:
		times(re.Min, re.Max)
	}
}

// shapePrefix is the text a row expects before its needle.
var shapePrefix = map[string]string{
	"mailchimp-key":       synth(1, 32, "0123456789abcdef"),
	"terraform-token":     synth(2, 14, cAlnum),
	"telegram-bot-token":  "6123456789",
	"azure-client-secret": "a1~",
	"firebase-key":        synth(3, 14, cB64URL),
}

// TestEveryShapeCatchesItsOwnTexts writes random texts from each row's body
// and checks that the profile hides them, whichever alternative they use. It
// fails when a needle misses an alternative, or an edge refuses the format.
func TestEveryShapeCatchesItsOwnTexts(t *testing.T) {
	r, first := keyed(), withoutLateRules(keyed())
	rng := rand.New(rand.NewSource(7))
	rows := slices.Concat(shapeRows, lastShapeRows)
	for i := range rows {
		row := &rows[i]
		if row.group < 0 {
			continue // the secret is before the body: TestNamedPlaces
		}
		re, err := syntax.Parse(row.body, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		prefix := shapePrefix[row.id]
		if row.id == "newrelic-key" && strings.HasSuffix(row.body, "NRAL") {
			prefix = synth(4, 32, "abcdef0123456789")
		}
		lead := "x " + prefix
		switch row.id {
		case "openssl-pass":
			lead = "openssl enc -"
			prefix = ""
		case "cookie-flag":
			lead = "curl https://x.io"
		case "jwk-private":
			lead = `{"kty":"EC",`
		}
		seen := 0
		for try := 0; try < 4000 && seen < 60; try++ {
			w := witness{rng: rng, g: max(row.group, 0)}
			w.write(re)
			body := string(w.out)
			if row.id == "openssl-pass" {
				body = strings.Replace(body, "pass:", "pass pass:", 1)
				w.a, w.b = w.a+5, w.b+5
			}
			secret := body[w.a:max(w.b, w.a)]
			if row.group == 0 {
				secret = prefix + body
			}
			if row.id == "basic-auth" {
				plain := "u:" + synth(uint32(try), 12, cAlnum)
				body = "Basic " + base64.StdEncoding.EncodeToString([]byte(plain))
				secret = body[6:]
			}
			if row.id == "cookie-flag" {
				body = body[:w.a] + "sid=" + body[w.a:]
				w.b += 4
				secret = body[w.a:w.b]
			}
			text := lead + body + "\nend"
			at := len(lead)
			if row.group != 0 && v8String(t, first, text) != text {
				continue // an earlier row was there first
			}
			if m := matchAt(row.scan.anchored(), text, at); row.accept != nil && row.id != "openssl-pass" && (m == nil || !row.accept(text, m)) || exempt(secret) || row.group != 0 && templated(secret) {
				continue
			}
			seen++
			out := v8String(t, r, text)
			if tail := secret[len(secret)/2:]; strings.Contains(out, secret) || len(tail) >= 12 && strings.Contains(out, tail) {
				t.Errorf("%s: a text of the row's own body stays readable: %q -> %q", row.id, text, out)
				break
			}
		}
		if seen == 0 {
			t.Errorf("%s (%.40s): no text accepted", row.id, row.body)
		}
	}
}

// TestEveryTextOfARowHoldsItsNeedle writes random texts from each row's regex:
// the index finds a needle of the row in all of them. The needles are written
// by hand beside the regexes, and a row that misses one is silent.
func TestEveryTextOfARowHoldsItsNeedle(t *testing.T) {
	rng := rand.New(rand.NewSource(13))
	for _, ru := range keyed().table {
		var body string
		switch l := ru.locator().(type) {
		case *candidateScan:
			if l == scanNames || l == scanCommands {
				continue // no regex: the needles are the row
			}
			body = l.anchored().String()
		case *prefixScan:
			body = l.re().String()
		}
		re, err := syntax.Parse(body, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		for range 400 {
			w := witness{rng: rng}
			w.write(re)
			d := newDocument(allNeedles(), string(w.out))
			absent := ru.locator().absent(d)
			d.release()
			if absent {
				t.Errorf("%s: no needle in %q", ru.id, w.out)
				break
			}
		}
	}
}

// withoutLateRules is r with the first rows of the table only.
func withoutLateRules(r *Redactor) *Redactor {
	r.table = r.table[:len(r.table)-len(r.lateRules())]
	return r
}

func v8String(t *testing.T, r *Redactor, in string) string {
	t.Helper()
	out, _, err := r.String(in)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// namedPlaces are texts where § is a credential that only its name, or the
// command around it, gives away.
var namedPlaces = []string{
	"DB_PASS=§", "export DB_PASS='§'", "smtp_pass: §", "MYSQL_PWD=§", "GPG_PASSPHRASE=§", `{"passphrase": "§"}`, `{"pwd":"§"}`, "{\\\"db_pass\\\":\\\"§\\\"}",
	"MEILI_MASTER_KEY=§x", "APP_KEY=base64:§§=", "PrivateKey = §§", "PresharedKey = §§=", "encryptionKey: §x", "'pass' => '§',", ":pass => \"§\"",
	"define('AUTH_SALT', '§xx');", "{'passphrase': '§'}", strings.Join([]string{"Server=db", "Uid=app", "Pwd=§", "Port=1"}, ";"), "<pass>§</pass>", `<add key="DbPass" value="§" />`,
	"<name>db_pass</name><value>§</value>", `<string name="smtp_pass">§</string>`, "- name: DB_PASS\n  value: §", `{"name":"DB_PASS","value":"§"}`, `"DB_PASS=§",`,
	"| db_pass | § |", "db_pass\t§", "|smtppassword|§|", "(db_pass=§)", `x\npwd=§`, "The passphrase is §", "Le mot de passe est §", "Mot de passe : §", "Mot de passe : §\u00a0;", "mot de passe: `§`", "ALTER ROLE app PASSWORD '§';",
	"API key: §", "Secret access key: §§", "const pass = process.env.DB_PASS || '§';", `var dbPass string = "§"`, `client.setPassphrase("§")`, "ENV DB_PASS §", "requirepass §",
	"passphrase: |\n  §\n", "cle\tapi: §", "The passphrase is §!", "curl -uadmin:§ https://x.io", "redis-cli -a'§' ping", "mongosh --host x -p§ db", "- name:'DB_PASS\n  value: §", "app_pat: §", "wp_page_token => '§',", "https://x.io/cb?db_pass=§&x=1", "--db-pass §", "--db-pass=§", "clé API : §", "jeton : §", "DB_PASS_2=§", "PASSWORD_CONFIRMATION=§",
	"curl -u admin:§ https://x.io", "curl -sS --user admin:§ https://x.io", "sshpass -p § ssh root@x",
	"mysql -u root -p'§' shop", "mysqldump -uroot -p\"§\" shop > a.sql", "docker exec db mysql -uroot -p'§' -e 'select 1'", "bash -c \"mysql -uroot -p'§' shop\"", "bash -c \"mysql -uroot -p\\\"§\\\" shop\"", `{"cmd": "bash -c \"mysql -uroot -p\\\"§\\\" shop\""}`,
	"kubectl exec db-0 -- mariadb-dump -uroot -p\"§\"", "mysqlimport -uroot -p§ shop a.txt", "zip -P '§' -r a.zip d", "zip -r -P § a.zip d", "ssh-keygen -t ed25519 -N '§' -f k", "ipmitool -H h -U root -P § power status",
	"curl -u admin:'§' https://x.io", "curl -u \"a;b\":'§' https://x.io", "curl -u \"curl x\":'§' https://x.io", "curl --user=admin:\"§\" https://x.io", "curl -uadmin:'§' https://x.io", "curl -u \"$USER\":'§' https://x.io", "curl -u \"admin\":§ https://x.io", "curl -u 'admin:'§ https://x.io", "curl -u 'admin:'\"§\" https://x.io", "smbclient -U admin%'§' //h/s", "bash -c \"curl -u admin:\\\"§\\\" https://x.io\"", "sshpass -p'§' ssh root@x", "redis-cli -h x -a § ping", "docker login -u a -p § r.io",
	"mongosh --host x -p § db", "ldapsearch -x -D cn=a -w § -b dc=x", "smbclient -U a%§ //x/y", "machine x.io login bot password §", "machine x.io\n  login bot\n  password §\n",
	"db.x.io:5432:app:app:§", "openssl rsa -in k -passin pass:§", "app:§@tcp(db:3306)/x", "htpasswd -b f admin §", "mc alias set s3 http://x admin §", "echo § | docker login --password-stdin",
	"IDENTIFIED BY '§'", `smtp.login("a@b.c", "§")`, "Authorization: Basic †", urlOf("postgres", "a", "p?§#", "db/x"), "https://" + "§§@x.io/r.git", `curl -b "sid=§" https://x.io`,
	"-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n§\n§\n-----END PGP PRIVATE KEY BLOCK-----", "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\n§\n---- END SSH2 ENCRYPTED PRIVATE KEY ----",
	"Private-Lines: 1\n§\nPrivate-MAC: 00", "MIIEpAIBAAKCAQEA§§\n§§\n",
	`{"Database password": "§"}`, `{"db-2.main_x password": "§"}`, "{\\\"Admin password\\\": \\\"§\\\"}", "'SMTP password' => '§',", `{"AWS secret access key": "§"}`, `{"Stripe key": "§"}`, "- name: API key\n  value: §", "- name: mot de passe\n  value: §", "the password `§` works", "set_password(user, password b\"§\")", `{"note": "use password \\"§\\" now"}`, `{"name": "Database password", "value": "§"}`,
	`{"API key": "§"}`, `{"deploy key": "§"}`, `{"mot de passe": "§"}`, `{"Contraseña del admin password": "§"}`, "the `root password`: `§`", `define("the password", "§")`, "masterauth §",
	`login a password login b password §`, "connect [\"alice\", \"§\"]", "requests.get(url, auth=(\"a\", \"§\"))",
}

func placeText(place string, seed uint32) (text, secret string) {
	secret = "k7" + synth(seed, 14, cAlnum) + "Q2"
	basic := base64.StdEncoding.EncodeToString([]byte("admin:" + secret))
	return strings.NewReplacer("§", secret, "†", basic).Replace(place), secret
}

// secretRun is a credential of a place, with the rest of the value it is in.
var secretRun = regexp.MustCompile(`(?:p\?|sid=|MIIEpAIBAAKCAQEA)?[§†]+[x=#]*(?:\n§+)?`)

func TestNamedPlaces(t *testing.T) {
	r := keyed()
	for i, place := range namedPlaces {
		for seed := range uint32(5) {
			text, secret := placeText(place, uint32(i)*5+seed)
			out := v8String(t, r, text)
			hidden := secret
			if strings.Contains(place, "†") {
				hidden = base64.StdEncoding.EncodeToString([]byte("admin:" + secret))
			}
			if strings.Contains(out, hidden[len(hidden)/2:]) {
				t.Errorf("readable: %q -> %q", text, out)
				break
			}
			if !strings.Contains(place, "Private-") && !strings.Contains(place, "PRIVATE KEY") { // only the credential goes
				want := secretRun.ReplaceAllString(strings.ReplaceAll(place, "base64:§", "§"), "§")
				if got := markerRe.ReplaceAllString(out, "§"); got != want {
					t.Errorf("%q: got %q, want %q", text, got, want)
				}
			}
			if again := v8String(t, r, out); again != out {
				t.Errorf("not idempotent: %q -> %q", out, again)
			}
		}
	}
}

// simplePasswords are places that only hold a password: a simple one goes too.
var simplePasswords = []string{
	"app:§à2@tcp(db:3306)/x", "app:à§2@tcp(db:3306)/x", "requests.get(url, auth=(\"admin\", \"§2022\"))", "client.login(\"admin\", \"§2022\")", "curl -uadmin:§ https://x.io", "curl -u admin:§ https://x.io", "redis-cli -a'§' ping", "redis-cli -a § ping", "DB_PASS=§", "The passphrase is k7q2§9x4", "The passphrase is §#2", "The passphrase is aBcDeFgH§", "redis-cli -a  § ping", "curl -u  admin:§ https://x.io", "curl https://x.io?a=1&b=2 -u admin:§", "sudo mongo -p §", "docker exec mongo sh -c \"curl -u admin:§ https://x.io\"", "sudo mongo --eval \"f(1)\" -p §", `{"cmd": "curl -H \"A: b\" -u admin:§ https://x.io"}`, "redis-cli --user \"a\" -a §", "sshpass -e ssh root@x curl -u admin:§ https://x.io", "curl https://x.io \\\n  -u admin:§", "kubectl exec db-0 -- mongo -p §", "echo \"$(redis-cli -a § ping)\" -a", "sshpass -p 'my curl §' -p §", "FOO=1; mongo -p §", "ls && mongo -p §", "{DB_PASS:?§}", "curl -u -dmin:§ https://x.io", "mongo -p §;echo done", "unzip -P§2x a.zip",
}

func TestSimplePasswords(t *testing.T) {
	r := keyed()
	for _, text := range simplePasswords {
		in := strings.ReplaceAll(text, "§", "hunterhunt")
		out := v8String(t, r, in)
		if strings.Contains(out, "hunt") {
			t.Errorf("readable: %q -> %q", in, out)
		}
		if again := v8String(t, r, out); again != out {
			t.Errorf("not idempotent: %q -> %q", out, again)
		}
	}
}

// ordinaryTexts are names that hold no credential, and credential names whose
// value is a word, a reference, a path or code.
func ordinaryTexts() []string {
	token := "k7" + synth(3, 22, cAlnum) + "Q2"
	const uuid = "0b7c1f7e-9f0d-4a55-9d43-0a1b2c3d4e5f"
	return []string{
		"pad_token: <|endoftext_01|>", "max_tokens: 4096000000", "passphrase: 'required|string|min:12'", "cache_key: " + token, "primary_key=" + token,
		"public_key: " + token, "Sec-WebSocket-Key: " + token + "==", "idempotency-key: " + token, "React key: user-row-2026", "sort_key=created_at_desc",
		"password = getpass.getpass()", "password: str = Field(min_length=12)", "passphrase = os.environ['GPG_PASSPHRASE']", "pass = ${DB_PASS_2026}", "DB_PASS={{ vault_db_pass1 }}",
		"DB_PASS=$(cat /run/secrets/db1)", "SMTP_PASS=/run/secrets/smtp_pass1", "passphrase: ./keys/passphrase1.txt", "const pass = await readSecret('db-pass-2026')", "getPassword('service-account-2')",
		"pass: 2026-12-23T10:00:00Z", "PASS: TestRedaction_Case12", "PASS internal/redact2 0.312s", "--- PASS: TestX (0.01s)", "bypass=Ab12cd34ef56",
		"compass: heading-2026-north", "passenger: AB12CD34EF", "tokens: 123456789", "The password is stored in the vault", "The token is expired", "Le mot de passe est obligatoire",
		"if password == other.password2 {", "password !== confirm2026", "std::pass::Manager2", "keyboard: azerty-2026-fr", "monkey=Ab12cd34ef56gh78", "ENCRYPTION_KEY=changeme", "encryption_key: aes-256-gcm",
		"api_key_id: " + uuid, "signing_key_file: keys/signing-2026.pem", "salt rounds: 12", "mnemonic: the quick brown fox", "auth_key: k7Kc****Q2ab", "**DB_PASS** = **k7Kc2ab9Q2**", "db_pass: *default_pass1",
		"The password is invalid!", "The token was expired!", "The token is sha256sum", "The token is oauth2client.", "root:*:0:0:System2 Administrator:/var/root:/bin/sh", "postgres:5432:app:error:timeout", "redis:*:0:0:Redis2b:/var/lib/redis:/bin/false",
		`connect("signal", "slot1a")`, `plain("format", "iso8601utc")`, `auth("role", "oauth2client")`, `regex_pat = "^[A-Za-z0-9]+$"`, `render_pass = "v2beta10"`, `shader_pass = "shadow2x"`,
		"run 'redis-cli -a' instead of 'redis-cli --pass'", "redis-cli -askpass2", "redis-cli -a -verbosé12 ping", "connect (\"signal\", \"onClick2Handler\")", "mongo -prefer-secondary", "cqlsh -protocol-version=4", "sqlcmd -Password", "rabbitmqadmin -port=15672", "curl --user-agent=MyApp:v2beta1 https://x.io", "mongo -u admin -p --authenticationDatabase admin", "curl --negotiate -u : https://x.io",
		"docker run --name mongo -p 27017:27017 mongo", "mysql -p shop_production", "mysql -u root -p 'shop_production2' x", "docker run --name mysql -p '3306:3306' mysql:8", "docker run --name mysql -p'127.0.0.1:3306:3306' mysql:8", "mysql -uroot -p\"$DB_PASSWORD\" shop", "mysql -uroot -p'${DB_PASSWORD}'", "ssh-keygen -t ed25519 -N '' -f /home/a/.ssh/id_2024x",
		"curl -u admin: https://x.io/a1b2c3d4e5", "$(curl -u \"admin\":)Ab12cd34ef", `{"cmd": "say \"curl -u admin:\"Ab12cd34ef"}`, `{"cmd": "say \"redis-cli -a\"Ab12cd34ef\" x"}`, "curl -u admin:'$PASS' https://x.io", "curl -u \"$USER\":\"$PASS\" https://x.io", "\"curl -u admin:\" and \"Ab12cd34ef\"", "curl -u admin:\ncurl 'Ab12cd34ef'", "gzip -P 'Ab12cd34ef' x", "docker login -p [::1]:27017:27017", "sshpass -p sshpass -p sshpass -p ", "mongosh -p mongodump -p mongosh ", "docker login -p host.local:27017:27017",
		"docker compose -f mongo.yml -p myproject up -d", "docker start mongo && mkdir -p backups", "redis-cli ping && grep -a pattern file.log", "redis-cli ping & grep -a pattern file.log", "redis-cli ping&& grep -a pattern file.log", "kubectl logs mongo-0 -p sidecar", "git log --grep=mongo -p config.yaml", "docker compose up mongo -p myproject", "docker exec mongo mkdir -p backups", "docker compose exec mongo sh -c \"mkdir -p backups\"", "kubectl exec mongo -- mkdir -p backups", "git log --grep \"mongo db\" -p Makefile", "echo \"$(sudo redis-cli ping)\" -a pattern", "sh -c 'redis-cli ping' -a pattern",
		`{"cmd": "redis-cli ping", "msg": "use -a pattern"}`, `{"text": "{\"cmd\": \"redis-cli ping\", \"msg\": \"use -a pattern\"}"}`, "influx apply -p mypackage", "The password is 'must-not-be-empty!'", "The token is sha256-hmac-auth-key-prod", `plain("error", "must-not-be-empty!")`, `auth("scheme", "sha256-hmac-auth-header-val")`, `custom_auth = "grant_type=client_credentials_flow"`, `regex_pat = "foo+bar+baz+qux+quux"`, "app --mongo -p config.yaml", "curl --user-agents:v2beta1x https://x.io", "redis-cli ping; grep -a pattern f", "redis-cli ping | grep -a pattern", "redis-cli-stats -a pattern", "Starting http proxy -a localhost:myservice", "curl -user-agent=MyApp:v2beta1 https://x.io",
		"use `redis-cli ping` and grep -a pattern", "v=$(redis-cli ping) grep -a pattern", "The token is OAuth2Client", "The token is Base64Encoded", "The password is Argon2id", "The password is 'Invalid!'", `plain("greeting", "Hello!")`, `connect("signal", "onClick2Handler")`, "docker run --name mongo -p 127.0.0.1:27017:27017/tcp mongo", "docker login -p \"$TOKEN\"", "curl -u \"$USER:$PASS\" https://x.io",
		"curl -u admin https://x.io", "redis-cli -a $REDIS_PASS ping", "ssh -p 2222222 host", "basic YWJjZGVmZ2hpamts", "Basic authentication", "IDENTIFIED BY '%s'", "login(\"user\", \"name\")",
		"https://api.x.io:8443?mail=a@b.c", "see https://user-documentation-pages@x.io", "echo aaaaaa | sha256sum", "pass:deliverables", "commit 9f3c2b1a7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a", "key-value-store-2026", "SG.ordinary.text",
		"| next_token | " + token + " |", "| pad_token | " + token + " |", "tenant_key: " + uuid, "tenant_key: user-profile-settings-12", "test_ReplicationControllerManager12", "passphrase: region=Ab12cd34ef", "DB_PASS=secret2::Value", "DB_PASS=2026-12-23T10:00:00Z",
		"DB_PASS=smtp-pass1.txt", "PASS: 3f9a2b1c", "pass: 3f9a2b1c", `mnemonic: "the quick brown fox jumps"`, "DB_PASS == Ab12cd34ef", "DB_PASS==Ab12cd34ef", "DB_PASS=process.env.DB_PASS2", "dbPass: process.env.DB_PASS!", "smtpPass = process.env.SMTP_PASS!;", "DB_PASS=a2||null", "DB_PASS=DB_PASS2??fallback", "x-goog-credential=svc2%40proj.iam.gserviceaccount.com%2F20261008", "USER:PASSWORD@tcp(db:3306)/x", "passphrase=~Ab12cd34ef", "DB_PASS=required|string|min:12", "IDENTIFIED BY '%(db_password)s'", "IDENTIFIED BY '<%= db_pass1 %>'", "passphrase =~ Ab12cd34ef", "getPassphrase(\"k7Kc2ab9Q2\")",
		"db_pass=" + strings.Repeat("A1b2", 80), "influx -precision rfc3339ab12", "sshpass -p /run/secrets/pass1 ssh a@b", "curl https://x.io; sort -u app:Ab12cd34ef", "curl https://x.io\nsort -u app:Ab12cd34ef",
		"key-" + synth(5, 33, "0123456789abcdef"), synth(6, 33, "0123456789abcdef") + "-us12", "IDENTIFIED BY '${DB_PASSWORD}'", strings.Repeat("a1", 60) + "_db_pass=k7Kc2ab9Q2",
		`{"Forgot password": "Mot de passe oublié ?"}`, `{"Invalid token": "Jeton2 invalide"}`, `{"New password": "Passwort"}`, `{"Reset your password": "resetPassword"}`, `{"deploy key": "ssh-keys-2026"}`, "pass the token `sha256-hmac-auth-key-prod`", "exec db-0--- mongo -p hunterhunt", "set the password `MIN_LENGTH_12`", `{"next page token": "cursor_abc1234567"}`, `{"final pass": "k7Kc2ab9Q2"}`, `{"Cache key": "` + token + `"}`,
		"{'" + strings.Repeat("words ", 11) + "password': 'k7Kc2ab9Q2'}", `{"a": "b", c password": "k7Kc2ab9Q2"}`,
		"dbAuth = \"aB3x9K2mPqR7tV1w\"", "sshpass -p os.environ/MY_PASS ssh host", "curl foo-b \"session_id=abcdef0123456789\"", "db_pass = \"Ab3!xY9@\\\\\"", "sshpass -p -MyPass99 ssh host", "setenv(\"db_pass\",\n  \"Ab3!xY9@kL\")",
		"-----BEGIN PGP PUBLIC KEY BLOCK-----\nmQGNBGk7a1b2\n-----END PGP PUBLIC KEY BLOCK-----", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGk7a1b2c3d4 a@b", `{"kid":"` + token + `","kty":"EC"}`,
	}
}

func TestNamedPlacesKeepOrdinaryText(t *testing.T) {
	r := keyed()
	for _, in := range ordinaryTexts() {
		if out := v8String(t, r, in); out != in {
			t.Errorf("damaged: %q -> %q", in, out)
		}
	}
}

// TestKeyBlockEnds: a block without its END line stops at the next block, and a
// PuTTY key at its MAC.
func TestKeyBlockEnds(t *testing.T) {
	r := keyed()
	body := synth(8, 64, cAlnum)
	for in, want := range map[string]string{
		"a\n-----BEGIN PGP PRIVATE KEY BLOCK-----\n" + body + "\n-----BEGIN PGP PRIVATE KEY BLOCK-----\n" + body + "\n-----END PGP PRIVATE KEY BLOCK-----\nb": "a\n§§\nb",
		"-----BEGIN PGP PRIVATE KEY BLOCK-----\nComment: BEGIN SSH2 note\n" + body + "\n-----END PGP PRIVATE KEY BLOCK-----\nb":                               "§\nb",
		"------BEGIN PGP PRIVATE KEY BLOCK-----\n-" + body + "\n------END PGP PRIVATE KEY BLOCK-----\n b":                                                     "-§\n b", // a diff
		"----- BEGIN SSH2 PRIVATE KEY ----\n-" + body + "\n----- END SSH2 PRIVATE KEY ----\n b":                                                               "-§\n b",
		"Public-Lines: 1\nPrivate-Lines: 1\n" + body + "\nPrivate-MAC: 00":                                                                                    "Public-Lines: 1\n§Private-MAC: 00",
	} {
		if got := markerRe.ReplaceAllString(v8String(t, r, in), "§"); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// TestNamedLeaves: the same names in structured values.
func TestNamedLeaves(t *testing.T) {
	r := keyed()
	secret := "k7" + synth(9, 14, cAlnum) + "Q2"
	github := "ghp_" + synth(10, 36, cAlnum)
	in := map[string]any{
		"auth_key": github, "db_pass": secret, "cacheKey": secret, "note": secret, "smtpPass": "changeme",
		"env":    []any{map[string]any{"name": "SMTP_PASS", "value": secret}, map[string]any{"name": "REGION", "value": secret}},
		"nested": map[string]any{"passphrase": secret, "cache_key": secret, "Deploy key": secret[:10]},
	}
	got, hits, err := r.Value(in)
	if err != nil {
		t.Fatal(err)
	}
	out := got.(map[string]any)
	env, nested := out["env"].([]any), out["nested"].(map[string]any)
	hidden := []any{out["db_pass"], env[0].(map[string]any)["value"], nested["passphrase"], nested["Deploy key"]}
	for i, v := range hidden {
		if !strings.HasPrefix(v.(string), "[REDACTED:named-secret:") {
			t.Errorf("leaf %d stays readable: %q", i, v)
		}
	}
	kept := []any{out["cacheKey"], out["note"], env[1].(map[string]any)["value"], nested["cache_key"]}
	for i, v := range kept {
		if v != any(secret) {
			t.Errorf("ordinary leaf %d damaged: %q", i, v)
		}
	}
	if v := out["auth_key"].(string); !strings.HasPrefix(v, "[REDACTED:github-token:") { // the marker of an earlier row stays
		t.Errorf("auth_key: %q", v)
	}
	if out["smtpPass"] != "changeme" || len(hits) != 2 || hits[1].Rule != "named-secret" || hits[1].Count != 4 {
		t.Errorf("counts %+v", hits)
	}
	again, _, err := r.Value(got)
	if err != nil || again.(map[string]any)["db_pass"] != out["db_pass"] {
		t.Error("structured redaction is not idempotent")
	}
}

// TestMarkerIsNoName: a hash that starts with a letter reads like the type of a
// typed assignment, `secret: string = "…"`.
func TestMarkerIsNoName(t *testing.T) {
	in := "PresharedKey = [REDACTED:named-secret:edfd3fa2] = 'k7Kc2ab9Q2xx'"
	if out := v8String(t, keyed(), in); out != in {
		t.Errorf("a second pass changes the output: %q", out)
	}
}

// TestLongNames: a name of several words can be longer than one run, and a key
// of a structured value has any length. Each hump of the name adds a sign to
// its normal form.
func TestLongNames(t *testing.T) {
	r := keyed()
	secret := "k7" + synth(11, 14, cAlnum) + "Q2"
	for _, words := range []int{1, 31, 32, 40, 47, 48, 100, 1000} {
		for _, name := range []string{
			strings.Repeat("aA", words) + "password",
			strings.Repeat("aA", 31) + " " + strings.Repeat("bB", words) + "password",
			strings.Repeat("a ", words) + "password",
		} {
			for _, in := range []string{`{"` + name + `":"` + secret + `"}`, name + ": " + secret, `{"name": "` + name + `", "value": "` + secret + `"}`, `<` + name + `>` + secret + `</` + name + `>`} {
				out := v8String(t, r, in)
				if again := v8String(t, r, out); again != out {
					t.Errorf("not idempotent: %.80q", in)
				}
			}
			if _, _, err := r.Value(map[string]any{name: secret, "list": []any{map[string]any{"name": name, "value": secret}}}); err != nil {
				t.Error(err)
			}
		}
	}
	name := strings.Repeat("aA", 30) + " " + strings.Repeat("bB", 40) + "password"
	if out := v8String(t, r, `{"`+name+`":"`+secret+`"}`); strings.Contains(out, secret) {
		t.Errorf("readable: %q", out)
	}
}

// A final pw component is a password name before and after case normalization.
// The locator must admit all of these names without making pw a substring rule.
func TestPasswordComponentParity(t *testing.T) {
	r := keyed()
	value := "k7" + synth(12, 12, cAlnum) + "Q2"
	for _, key := range []string{"pw", "userPw", "dbPw", "admin-pw", "db_pw", "bindPw", "rootpw", "upward", "shopwindow"} {
		want := key != "upward" && key != "shopwindow"
		text, _, err := r.String(key + "=" + value)
		if err != nil || (!strings.Contains(text, value)) != want {
			t.Errorf("text %q: mask wanted %v, error %v", key, want, err)
		}
		obj, _, err := r.Value(map[string]any{key: value})
		if err != nil || (obj.(map[string]any)[key] != value) != want {
			t.Errorf("structured %q: mask wanted %v, error %v", key, want, err)
		}
	}
}
