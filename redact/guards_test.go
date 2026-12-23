// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

const guardUUID = "0b7c1f7e-9f0d-4a55-9d43-0a1b2c3d4e5f"

// guardToken is an opaque value, as a cursor or a credential can be.
var guardToken = "k7" + synth(21, 30, cAlnum) + "Q2"

// guardedTexts are texts a row that reads a name would mask, and that hold no
// credential.
func guardedTexts() []string {
	token := guardToken
	return []string{
		// a reference
		"Authorization: `Bearer ${process.env.API_TOKEN}` }", "headers: { Authorization: `Bearer ${token}` },", "headers: { Authorization: `Bearer ${await getToken()}` } });", "Authorization: `Bearer ${auth?.token!}`,",
		"Use `Authorization: Bearer <your token>`", "Authorization: Token {settings.token})", "# with the API token (Authorization: Token $GITEA_API_TOKEN).", "say \"Authorization: Bearer $API_...\"", "$headers[] = 'Authorization: Bearer ' . $token;", `{"token": "Bearer ${API_TOKEN}"}`, `{"token": "={{ $json.api_token }}"}`, `{"token": "Bearer {{ .Values.token }}"}`,
		"API_TOKEN=${process.env.API_TOKEN}", "--token ${{github.token}}`,", `{"credentials": {"header": "Basic ${API_TOKEN}"}}`,
		"API_TOKEN=${API_TOKEN:?missing token}", `{"token": "${OAUTH2_TOKEN_1:?}"}`, "DB_PASSWORD=$(vault kv get -field=token secret/app)", "API_TOKEN=${API_TOKEN%%,*}", "API_TOKEN=${(f)API_TOKENS}", "API_TOKEN=$CREDENTIALS_DIRECTORY/api_token", `{"token": "$(vault kv get -field=token secret/app)"}`, "Authorization: Bearer $API_TOKEN",
		`{"api_key": "os.environ/OPENAI_API_KEY"}`, `{"password": "env:PGPASSWORD"}`, `{"passphrase": "env:GPG_PASSPHRASE_2"}`, `{"api_key": "env.OPENAI_API_KEY"}`,
		"DB_PASSWORD=crypto.randomBytes(", "DB_PASSWORD=z.string({", "DB_PASSWORD=hash(password,", "DB_PASSWORD=hashlib.sha256(password", "DB_PASSWORD=getPassword()", `{"api_key": "<your-api-key>"}`, `{"password": "{password}"}`, "DB_PASSWORD=<your api key>",
		"Authorization: `<your-token>`.", "TOKEN_FILE=${TOKEN_FILE:-$HOME/.config/token}", "TOKEN_RE=gh[ps]_[A-Za-z0-9]{36}", `{"passphrase": "\\b[A-Z0-9]{32}\\b"}`,
		// a cursor, a CSRF token, the identifier of a request
		"nextPageToken: " + token, "prev_page_token: " + token, `{"previousToken": "` + token + `"}`, `{"prevToken": "` + token + `"}`, "x-next-continuation-token: x next_sync_token=" + token, `{"nextToken": "` + token + `"}`, "continuation_token=" + token, "--starting-token " + token,
		`{"syncToken": "` + token + `"}`, `{"startPageToken": "` + token + `"}`, `{"resumeToken": "` + token + `"}`, `{"resumptionToken": "` + token + `"}`, `{"deltaToken": "` + token + `"}`, `{"changeToken": "` + token + `"}`, "scroll_token=" + token, "after_token: " + token, `{\"pageToken\": \"` + token + `\"}`,
		"csrf_token=" + token, "csrfmiddlewaretoken=" + token, "xsrf_token=" + token, `"csrfToken":"` + token + `"`, "X-CSRF-TOKEN: " + token, "authenticity_token=" + token, "__RequestVerificationToken=" + token, `"_token": "` + token + `"`,
		`{"ClientRequestToken": "` + token + `"}`, `{"idempotencyToken": "` + token + `"}`, `{"clientToken": "` + guardUUID + `"}`, `{"nextPageToken": 202612231000}`, `{"LockToken": "` + guardUUID + `"}`,
		`{"Description": {"secret": "` + guardUUID + `"}}`, `{\"secret\": \"` + guardUUID + `\"}`,
		`[{"Name": "Client agent channels", "Secret": "` + guardUUID + `"}]`, `{"Name": "Client agent channels", "Project": "Example (client)", "user": "a1", "url": "https://x.io/w", "Secret": "` + guardUUID + `"}`,
		// a setting that describes a credential
		"AUTH_TOKEN_HEADER=X-Auth-Token", "API_KEY_ENV=OPENAI_API_KEY", `{"password_env_var": "PGPASSWORD_2"}`, "token_name: accessToken", "TOKEN_ENDPOINT=https://login.example.com/oauth/v2/token", "existingSecret: gateway-credentials", `{"secret": {"secretName": "gateway-credentials"}}`, "imagePullSecrets: registry-pull", "fetch(url, { credentials: 'same-origin' })", "LoadCredential=api-token:/etc/caviar/token",
		// the text of an error
		`{"password": "The password field is required."}`, `{"password": "The password can’t be blank and must not be short."}`, `{"password": "The password confirmation does not match."}`, `{"password": {"message": "too short", "code": "too_small"}}`, `{"api_key": "Invalid API key provided"}`, `{"new_password": "Your new password is not strong enough."}`, `{"password": "The password is too short."}`, `{"password": "Password required"}`, `{"password": "The token is invalid, or is expired."}`, `{"Name": "client: agents", "Secret": "` + guardUUID + `"}`, `{"Name": "the client : agents", "Secret": "` + guardUUID + `"}`,
		`{"password": {"code": "too_small", "path": ["a", "b"], "msg": "at least eight characters"}}`,
		// inline code in a text
		"Send `Authorization: Bearer` with the token you received.", "The header `X-Api-Key: <key>` is required for every call.",
	}
}

// maskedTexts are their neighbours: they hold a credential, or could.
func maskedTexts() []string {
	token := guardToken
	return []string{
		"Authorization: Bearer " + token, "Authorization: `Bearer ${prefix}" + token + "`", "Authorization: Bearer <id> " + token, "API_TOKEN=${PREFIX}" + token, `{"token": "a$` + token + `"}`,
		"API_TOKEN=Pa$" + token, "access_token=" + token, "page_access_token=" + token, `{"client_secret": "` + guardUUID + `"}`, `{"AWS secret": "` + guardUUID + `"}`, `{"name": "secret", "value": "` + guardUUID + `"}`, "db_pass: éèab!cde", `{"auth": {"clé_token": "` + guardUUID + `"}}`, `{"token": "` + guardUUID + `"}`, `{"secret": "` + token + `"}`,
		"DB_PASSWORD=${A}correcthorsebatterystaple", "DB_PASSWORD=${A}20261223", "DB_PASSWORD=${A}aBcDeFgH", "DB_PASSWORD=${A}k7q2m9x4", "DB_PASSWORD=${DB_PASS:-sunshine}", "DB_PASSWORD=${DB_PASS:=sunshine}", "DB_PASSWORD=x{{db|sunshine}}", "DB_PASSWORD=${DB_PASS-sunshine}", "PASSWORD=\"{{ Ab12cd34ef }}{{ b }}\"", "DB_PASSWORD=${A}*&Y!9^+x*S", "Authorization: `Bearer ${token}` " + token, "Authorization: `Bearer ${token}`sunshine", "Authorization: `Bearer ${token} sunshine` }", "DB_PASSWORD='$WxGzzb&P@x9'", "Authorization: Bearer ${a} k7,q2;m9", "DB_PASSWORD={abcdefghij}", "DB_PASSWORD=%syvjyfqi", "DB_PASSWORD=x$tokenabcd#9", "DB_PASSWORD=x$tokenabcd", "DB_PASSWORD=x${correcthorsebatterystaple}", "DB_PASSWORD=horse%battery", "DB_PASSWORD=horse$battery", "DB_PASSWORD=${A}sunshine42", "DB_PASSWORD=x:{Pass2026}", "DB_PASSWORD=k7q2m9x4${A}",
		"FACEBOOK_PAGE_TOKEN=" + token, "facebook.page_token=" + token, "ARGOCD_SYNC_TOKEN=" + token, "vault_sync_token=" + token, "PAGE_TOKEN=" + token, "SYNC_TOKEN=" + token, "CSRF_SECRET_TOKEN=" + token, "csrf_token_secret=" + token, `{"facebook_page_token": "` + token + `"}`, "curl -u csrf_token:" + token + " https://x.io",
		`{"password": "a $ b c d e"}`, "DB_PASSWORD=$Horse!Battery-Staple#2026", "DB_PASSWORD=MyPass{{abc}}!99", "DB_PASSWORD=Correct$(Horse)99", "API_KEY=${PREFIX}-Correct-Horse-Battery-Staple-2026", "Authorization: Basic ${USER}:MySecretPass!2026",
		// what stands beside a reference or inside it may be the credential
		`{"authorization": "Bearer {{ default 'MySecretPass99' .Values.token }}"}`, `{"authorization": "Bearer {{ env.API_TOKEN or 'MySecretPass99' }}"}`, `{"password": "${isProd && 'MySecretPass99'}"}`, `{"authorization": "Bearer $(echo MySecretPass99)"}`, `DB_PASSWORD="${VAR/old/MySecretPass99}"`,
		"DB_PASSWORD=${MySecret!Pass#2026}", "DB_PASSWORD=Tr0ub${MyPass!99}", "DB_PASSWORD=x9!{{K#m!@2026}}", "DB_PASSWORD=P@ss99!${}", "Authorization: Basic ${USER}:Pass99", "Authorization: Bearer x9kQ2p!${ENV}", "DB_PASSWORD=x9!kQ2p${ENV}", `{"password": "x9!kQ2p${ENV}"}`,
		"Authorization: `Bearer ${token}`, // prod fallback: MySecretPass!2026", "Authorization: Bearer <your token> to it now", "Authorization: Bearer ${a} 2026", "API_TOKEN=pre-${VAULT_TOKEN}-x", "DB_PASSWORD={correcthorse}", "X-Api-Key: {S3cr3tPwd99}", "Private-Token: {S3cr3tPwd99}", "Authorization: {S3cr3tPwd99}", "X-Api-Key: $correcthorse!", "DB_PASSWORD=$correcthorse!", "DB_PASSWORD=%s8k2m9x4",
		"WTF_CSRF_SECRET_KEY=" + token, "XSRF_SECRET=" + token, "DB_PASSWORD={S3cr3tPwd}", "DB_PASSWORD=x:<aB3dE6gH9>", "DB_PASSWORD=x:$aB3dE6gH9k", "DB_PASSWORD=${A}{Ab12cd34ef}",
		// an expansion or a call that holds a value
		"API_TOKEN=${API_TOKEN:?" + "x}" + token, `{"token": "$HOME+` + token + `"}`, "API_TOKEN=$DIR/" + token, "DB_PASSWORD=env:hunter2hunter2", "DB_PASSWORD=login(k7q2m9x4)", "API_KEY=" + strings.Repeat("a(", 40), "DB_PASSWORD=horse(battery)", "DB_PASSWORD=horse(battery)staple", `{"password": "horse.battery(k7q2)"}`, "DB_PASSWORD={passw0rd99}", "DB_PASSWORD=<my-token>" + token,
		// the start of a reference, or code, in quotes; a random token behind a reference sign
		`{"token": "sunshines("}`, `DB_PASSWORD="sunshines("`, `{"token": "$(sunshine"}`, `{"password": "<password"}`, `{"token": "GBuTEfrYprAG$("}`, "API_TOKEN='$(iWDxAeVmWCkQndhzx'", "Authorization: Bearer $e5V7ouhxUSKd5LmSsgQnj;", `{"token": "Bearer <cWDP11wrejcQnuqoXFjz>"}`, `{"token": "${pre,QaJbWn-n&-ssom1zE+B9=^x}"}`, `{"credentials":{"header":"Bearer  $TOKEN66d600d317a89dc86a"}}`,
		// a name that is close to a cursor, or a value that is not an identifier
		"uploadToken: " + token, "taskToken: " + token, "confirmation_token=" + token, "email_change_token=" + token, "clientToken: " + token, "lock_token=" + token, "_token_secret=" + token, "refresh_token=" + token,
		"SECRET=" + guardUUID, "secret: " + guardUUID, `{"secret_key": "` + guardUUID + `"}`, `{"secretKey": "` + guardUUID + `"}`, "<secret>" + guardUUID + "</secret>", `{"clientId": "a1", "secret": "` + guardUUID + `"}`, `{"secret": "` + guardUUID + `", "client_id": "a1"}`, `{"secret": "k7` + guardUUID[2:] + `x"}`,
		// the secret of a client, of a webhook, of a signature; the token of Vault
		`{"client": {"secret": "` + guardUUID + `"}}`, `{"auth": {"secret": "` + guardUUID + `"}}`, `{"clients": [{"id": "webapp", "secret": "` + guardUUID + `"}]}`, `{"oauthClient": {"web": {"secret": "` + guardUUID + `"}}}`, `{"webhook": {"url": "https://x.io/h", "secret": "` + guardUUID + `"}}`,
		`{"jwt": {"algorithm": "HS256", "secret": "` + guardUUID + `"}}`, `{"alg": "HS256", "secret": "` + guardUUID + `"}`, `{"username": "bob", "secret": "` + guardUUID + `"}`, `{\"clientId\": \"a1\", \"secret\": \"` + guardUUID + `\"}`,
		`{"auth": {"client_token": "` + guardUUID + `"}}`, "client_token: " + guardUUID, "CLIENT_TOKEN=" + guardUUID, "lock_token=" + guardUUID,
		// a setting whose value can be the credential
		"AUTH_TOKEN_HEADER=k7Kc2ab9Q2x7", "API_KEY_ENV=k7Kc2ab9Q2x7", "DB_PASSWORD_ENV=opensesame", "API_KEY_HEADER=AbCdEfGhIjKlMnOpQr", "TOKEN_ENDPOINT=https://x.io/" + token, "WEBHOOK_SECRET_URL=https://x.io/hooks/k7Kc2ab9Q2x7", "existingSecret: k7Kc2ab9Q2x7", "app_secret: gateway-credentials", "credentials: k7Kc2ab9Q2x7", "LoadCredential=k7Kc2ab9Q2x7",
		`{"secret": {"secretName": "k7Kc2ab9Q2x7"}}`, "Authorization: `k7Kc2ab9Q2x7`.", "DB_PASSWORD=${DB_PASS:-$Horse9Battery9Staple}", "DB_PASSWORD=[abc-def]k7Kc2ab9", "DB_PASSWORD=k7Kc[ab]{2}Q2x7",
		// words that are a passphrase
		`{"password": "correct horse battery staple"}`, `{"password": "the horse is a battery"}`, `{"password": "must be k7q2m9x4 sunshine"}`, `{"password": {"message": "k7Kc2ab9Q2x7"}}`, `{"password": {"value": "too short"}}`, `{"password": {"message": "sunshine42"}}`, `{"password": "Invalid sunshine"}`, `{"password": "the horse has a battery"}`,
		`{"password": "the password is opensesame"}`, `{"password": "password is Winter-Sky"}`, `{"password": "my password sunshine"}`, `{"password": "The temporary password is opensesame and must be changed"}`, `{"password": "token value is AbCdEfGhIjKlMnOp"}`, `{"password": "nothing is required here"}`, `{"password": {"code": "opensesame"}}`, `{"secret": {"error": "", "code": "tango-foxtrot"}}`,
		`{"password": {"code": "opensesame"}, "login": {"message": "too short"}}`, `{"login": {"message": "too short"}, "password": {"code": "opensesame"}}`, `{"password": "the password must be k7q2m9x4"}`, `{"password": "The password must ` + strings.Repeat("hold words ", 20) + `"}`,
		// inline code that holds a credential
		"Use `Authorization: Token " + token + "` with every call.", "Use `X-Api-Key: " + token + "` with every call.",
	}
}

func TestGuardsKeepWhatIsNoCredential(t *testing.T) {
	r := keyed()
	for _, in := range guardedTexts() {
		if out := v8String(t, r, in); out != in {
			t.Errorf("damages %q -> %q", in, out)
		}
	}
	for _, in := range maskedTexts() {
		if out := v8String(t, r, in); out == in {
			t.Errorf("leaves %q readable", in)
		} else if again := v8String(t, r, out); again != out {
			t.Errorf("not idempotent: %q -> %q", out, again)
		}
	}
}

// TestHeaderInInlineCode: the text after the code stays readable, and only it.
func TestHeaderInInlineCode(t *testing.T) {
	r := keyed()
	for in, want := range map[string]string{
		"Use `Authorization: Token " + guardToken + "` with every call.": "Use `Authorization: Token §` with every call.",
		"Use `X-Api-Key: " + guardToken + "`, then retry it":             "Use `X-Api-Key: §`, then retry it",
		"Use X-Api-Key: " + guardToken + "`, then retry it":              "Use X-Api-Key: §",
		"Use `X-Api-Key: ` " + guardToken:                                "Use `X-Api-Key: §",
	} {
		if got := markerRe.ReplaceAllString(v8String(t, r, in), "§"); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestGuardsOnStructuredValues(t *testing.T) {
	token := guardToken
	in := map[string]any{"nextPageToken": token, "secret": guardUUID, "token": "Bearer ${API_TOKEN}", "access_token": token, "client_secret": guardUUID, "facebook_page_token": token,
		"syncToken": token, "clientToken": guardUUID, "uploadToken": token, "password": "The password field is required.", "api_key": "os.environ/OPENAI_API_KEY",
		"credentials": map[string]any{"header": "Basic ${API_TOKEN}", "value": token, "message": "too short", "error": "k7Kc2ab9Q2x7", "note": "too short", "secretName": "gateway-credentials"}}
	kept := map[string]bool{"nextPageToken": true, "token": true, "syncToken": true, "clientToken": true, "password": true, "api_key": true, "header": true, "message": true, "secretName": true}
	check := func(got, was map[string]any) {
		for k, v := range was {
			if _, ok := v.(string); ok && (got[k] == v) != kept[k] {
				t.Errorf("%s: %q, kept %v", k, got[k], kept[k])
			}
		}
	}
	got, _, err := keyed().Value(in)
	if err != nil {
		t.Fatal(err)
	}
	out := got.(map[string]any)
	check(out, in) // a client secret beside it: the UUID under `secret` is masked
	check(out["credentials"].(map[string]any), in["credentials"].(map[string]any))
}

// TestGuardsReadAValueAsItsText: a JSON text has the same guards as the value it
// states.
func TestGuardsReadAValueAsItsText(t *testing.T) {
	r, documents := keyed(), 0
	for i, texts := range [][]string{guardedTexts(), maskedTexts()} {
		for _, in := range texts {
			if !json.Valid([]byte(in)) {
				continue
			}
			documents++
			out, _, err := r.JSON(json.RawMessage(in))
			if err != nil {
				t.Fatal(err)
			}
			if masked := string(out) != in; masked != (i == 1) {
				t.Errorf("%q: masked %v", in, masked)
			}
		}
	}
	if documents < 80 {
		t.Errorf("%d documents", documents)
	}
}
