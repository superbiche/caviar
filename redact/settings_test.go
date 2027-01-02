// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

package redact

import (
	"strings"
	"testing"
)

// settingTexts hold the name of a credential and, as its value, a setting: where
// the credential is, what it is, or that it is none.
func settingTexts() []string {
	return []string{
		// the name of a kind of credential, or of the variable that holds one
		`TOKEN_KIND = "stored-access-token"`, "CREDENTIAL_KIND=access_key", `"API_KEY=api_key",`, "SECRET_TYPE='client-secret'", "AUTH_TOKEN_KIND=refresh_token;",
		"PASSWORD_FIELD=REDIS_PASSWORD", `TOKEN_MARKER = "CREDENTIAL_MARKER"`, "API_KEY=OPENAI_API_KEY", `GIT_TOKEN = "GITHUB_TOKEN_2",`, "secret_key: AWS_SECRET_ACCESS_KEY",
		// a place in a vault
		`GITHUB_TOKEN="GitHub bot:token"`, "DB_PASSWORD='" + guardUUID + ":password'", `API_KEY="<item id>:api_key"`, `SMTP_PASSWORD="Mail/relay EU:smtp:password"`,
		// a path
		`CREDENTIALS_DIRECTORY="/run/credentials/unit.service"`, "API_TOKEN=~/.config/example/token", `TOKEN_FILE="%h/.config/example/api-token"`, `SECRET_FILE = "$HOME/.local/share/example/key.age"`,
		`API_TOKEN="/etc/example/secrets/api_token"`, "TOKEN_PATH=./config/tokens/dev.json", `SECRET_KEY="deploy/prod/secrets.sops.yaml"`, "API_KEY=file:///run/secrets/api_key", "TOKEN_DIR=/var/lib/<name>/tokens",
		// encrypted in its file
		"api_token: ENC[AES256_GCM,data:" + guardToken + ",iv:" + guardToken + ",type:str]",
		// a command that prints it, up to the quote inside
		`API_TOKEN="$(cat "$CREDENTIALS_DIRECTORY/token")"`, `DB_PASSWORD="$(pass show "example/db")"`, `GH_TOKEN="$(get-token prod/ci "main")"`,
		// the code around a string
		`url = "https://example.com/?token=" + token, `, `log("api_key=" + cfg.apiKey);`, `"access_token=" + getToken())`, `"?api_key="+key+"&x=1"`,
		// a YAML tag
		"db_password: !env_var DB_PASSWORD", "api_token: !reference [job, token]", "client_secret: !vault |",
		// a table of credentials
		"API_KEY: refreshed=2027-01-02", "GITHUB_TOKEN: refreshed=never", "DB_PASSWORD: enrolled=true", "API_TOKEN: valid=true", "API_TOKEN: rotated=2027-01-02T10:11:12Z",
		// the value of a test
		"API_TOKEN=fake-token-1", "DB_PASSWORD='synthetic password 2'", `API_KEY="test-stub-key"`, "API_TOKEN=FAKE_TOKEN_A1", `SECRET="dummy.value"`,
		// code, and settings that describe a credential
		"APISecret: &logical.Secret{", "SECRET_NAMESPACE=vault-system", "LoadCredential=api-token:%h/.config/example/token", "LoadCredentialEncrypted=api-token:", "ImportCredential=example-token-*", "ImportCredential=example-token-*:token",
	}
}

// settingNeighbours are close to them, and can be a credential.
func settingNeighbours() []string {
	token := guardToken
	return []string{
		// words that people type as a password
		"API_KEY=my-secret-key", "DB_PASSWORD=staging-password", "DB_PASSWORD=my_password", "DB_PASSWORD=admin:password1", "DB_PASSWORD=admin:password", "API_KEY='root:secret'", `CREDENTIALS="service_account:secret"`, "CREDENTIALS=admin-user:password", "CREDENTIALS=john.doe:password;", "DB_PASSWORD=localhost:admin:password", "CREDENTIALS=my-app:client_secret", "API_KEY=access-key-k7q2m9x4", "API_KEY=access_key.k7q2m9x4",
		"DB_PASSWORD=CORRECT_HORSE_BATTERY", "DB_PASSWORD=HORSEPASSWORD", "API_KEY=ABCD1234_KEY99X_TOKEN7Z", "DB_PASSWORD=REDIS_PASSWORD!2026",
		// user:password
		"curl -u api_token:fake-token-1 https://x.io", "curl -u my_token:access_key https://x.io",
		// something after the field of a vault, or no field
		`DB_PASSWORD="GitHub bot:token9x"`, `DB_PASSWORD="horse:battery:staple"`, `DB_PASSWORD="k7Kc2ab9Q2x7mmmmmmmmmmmmm:password"`,
		// an opaque part in a path, a path from no known folder
		"API_TOKEN=/run/secrets/" + token, "API_TOKEN=/k7Kc2ab9/Q2x7", "API_TOKEN=/horse/battery/staple", "API_TOKEN=~/" + token, "API_TOKEN=deploy/" + token + ".json", "API_TOKEN=aB3/dE6gH9/k7Q2.key", "API_TOKEN=/etc/example/k7q2m9x4",
		"API_TOKEN=horse/battery", "API_TOKEN=/run/secrets/api?" + token,
		// a command that holds the value
		`DB_PASSWORD="$(echo MySecretPass "x")"`, `DB_PASSWORD="$(printf MySecretPass "x")"`, `DB_PASSWORD="$(vault login -p MySecretPass "x")"`, `DB_PASSWORD="$(login --password MySecretPass "x")"`, `DB_PASSWORD="$(login --token=MySecretPass "x")"`, `DB_PASSWORD="$(cat x)MySecretPass"`, `DB_PASSWORD="$(openssl k7q2m9x4 "x")"`,
		// a string, and what follows it
		`DB_PASSWORD=+horse+battery`, `DB_PASSWORD="+horsebattery"`, `DB_PASSWORD=",horsebattery"`, `DB_PASSWORD=" +k7q2m9x4, "`, `"access_token=` + token + `" + x`,
		// a mark that is no tag, a state that is a password
		"db_password: !horsebattery", `db_password: "!reference"`, "DB_PASSWORD=configured", "db_password: encrypted", "db_password: would-orchid", "DB_PASSWORD: configured,", "WEBHOOK_TOKEN: would-orchid", "AUTH_TOKEN: encrypted", "API_KEY: refreshed", "API_TOKEN: orchid=enabled", "API_TOKEN: valid=enabled", "API_TOKEN: orchid=2027-01-02", "app_secret: disabled", "secret_key: encrypted", "access_key: forbidden", `db_password: "refreshed"`, "db_password: refreshed2026", "db_password: valid=k7q2m9x4",
		// a secret behind the word of a test
		"API_TOKEN=fake-" + token, "API_TOKEN=test-k7q2m9x4", "API_TOKEN=fakek7q2m9x4", "DB_PASSWORD=fakehorse", "API_TOKEN=fake-token-k7q2m9x4", "API_TOKEN=test_token_12345", "API_TOKEN=fake-12345678901",
		// too long, and a mark of SOPS that is none
		"DB_PASSWORD=fake-" + strings.Repeat("horse-", 40), "DB_PASSWORD=/etc/" + strings.Repeat("horse/", 40), "api_token: ENC[horse,data:" + token, "api_token: xENC[AES256_GCM,data:" + token,
		// code and names with a value in them
		"DB_PASSWORD=&horse.battery{k7q2m9x4", "SECRET_NAMESPACE=k7Kc2ab9Q2x7", "app_secret: vault-system", "LoadCredential=api-token:" + token, "LoadCredential=api-token:%h" + token, "ImportCredential=a/" + token, "IMPORT_CREDENTIAL=horse-token-1x", "API_KEY : refreshed=2027-01-02", "API_KEY=refreshed=2027-01-02", "SetCredential=api-token:" + token,
	}
}

func TestSettingsAreNoCredentials(t *testing.T) {
	for _, in := range settingTexts() {
		if out := v8Redact(t, "fast-1", in); out != in {
			t.Errorf("damages %q -> %q", in, out)
		}
	}
	for _, in := range settingNeighbours() {
		for _, profile := range []string{"fast-1", "full-1"} {
			if profile == "fast-1" && strings.HasPrefix(in, "curl") {
				continue // the password of a user has a row of its own in full-1
			}
			if out := v8Redact(t, profile, in); out == in {
				t.Errorf("%s: leaves %q readable", profile, in)
			} else if again := v8Redact(t, profile, out); again != out {
				t.Errorf("%s: not idempotent: %q -> %q", profile, out, again)
			}
		}
	}
}
