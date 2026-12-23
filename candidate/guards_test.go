// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

const guardUUID = "0b7c1f7e-9f0d-4a55-9d43-0a1b2c3d4e5f"

// TestGuardsKeepReferencesAndHandles: texts that full-1 masks and full-2
// leaves whole, and their neighbours that hold a credential and stay masked.
func TestGuardsKeepReferencesAndHandles(t *testing.T) {
	full, more := New([]byte("0123456789abcdef")), extended(t)
	token := "k7" + synth(21, 30, cAlnum) + "Q2"
	for _, in := range []string{
		"Authorization: `Bearer ${process.env.API_TOKEN}` }", "headers: { Authorization: `Bearer ${token}` },", "headers: { Authorization: `Bearer ${await getToken()}` } });", "Authorization: `Bearer ${auth?.token!}`,",
		"Use `Authorization: Bearer <your token>`", "Authorization: Token {settings.token})", `{"token": "Bearer ${API_TOKEN}"}`, `{"token": "={{ $json.api_token }}"}`, `{"token": "Bearer {{ .Values.token }}"}`,
		"API_TOKEN=${process.env.API_TOKEN}", "--token ${{github.token}}`,", `{"credentials": {"header": "Basic ${API_TOKEN}"}}`,
		"nextPageToken: " + token, "x-next-continuation-token: x next_sync_token=" + token, `{"nextToken": "` + token + `"}`, "continuation_token=" + token, "--starting-token " + token,
		"csrf_token=" + token, "csrfmiddlewaretoken=" + token, "xsrf_token=" + token, `"csrfToken":"` + token + `"`,
		`{"Description": {"secret": "` + guardUUID + `"}}`, `{\"secret\": \"` + guardUUID + `\"}`,
	} {
		if out := v8String(t, full, in); out == in {
			t.Errorf("full-1 leaves %q readable: the case shows nothing", in)
		}
		if out := v8String(t, more, in); out != in {
			t.Errorf("full-2 damages %q -> %q", in, out)
		}
	}
	for _, in := range []string{
		"Authorization: Bearer " + token, "Authorization: `Bearer ${prefix}" + token + "`", "Authorization: Bearer <id> " + token, "API_TOKEN=${PREFIX}" + token, `{"token": "a$` + token + `"}`,
		"API_TOKEN=Pa$" + token, "x-csrf-token: " + token, "access_token=" + token, "page_access_token=" + token, `{"client_secret": "` + guardUUID + `"}`, `{"token": "` + guardUUID + `"}`, `{"secret": "` + token + `"}`,
		"DB_PASSWORD=${A}correcthorsebatterystaple", "DB_PASSWORD=${A}20261223", "DB_PASSWORD=${A}aBcDeFgH", "DB_PASSWORD=${A}k7q2m9x4", "DB_PASSWORD=${DB_PASS:-sunshine}", "DB_PASSWORD=${DB_PASS:=sunshine}", "DB_PASSWORD=x{{db|sunshine}}", "DB_PASSWORD=${DB_PASS-sunshine}", "Authorization: `Token ${a || 'sunshine'}`", "PASSWORD=\"{{ Ab12cd34ef }}{{ b }}\"", "DB_PASSWORD=${A}*&Y!9^+x*S", "Authorization: `Bearer ${token}` " + token, "Authorization: `Bearer ${token}`sunshine", "Authorization: `Bearer ${token} sunshine` }", "DB_PASSWORD='$WxGzzb&P@x9'", "Authorization: Bearer ${a} k7,q2;m9", "DB_PASSWORD={abcdefghij}", "DB_PASSWORD=%syvjyfqi", "DB_PASSWORD=x$tokenabcd#9", "DB_PASSWORD=x$tokenabcd", "DB_PASSWORD=x${correcthorsebatterystaple}", "DB_PASSWORD=horse%battery", "DB_PASSWORD=horse$battery", "DB_PASSWORD=${A}sunshine42", "DB_PASSWORD=x:{Pass2026}", "DB_PASSWORD=k7q2m9x4${A}",
		"FACEBOOK_PAGE_TOKEN=" + token, "ARGOCD_SYNC_TOKEN=" + token, "vault_sync_token=" + token, "PAGE_TOKEN=" + token, "CSRF_SECRET_TOKEN=" + token, "csrf_token_secret=" + token, `{"facebook_page_token": "` + token + `"}`, "curl -u csrf_token:" + token + " https://x.io",
		`{"password": "a $ b c d e"}`, "DB_PASSWORD=$Horse!Battery-Staple#2026", "DB_PASSWORD=MyPass{{abc}}!99", "DB_PASSWORD=Correct$(Horse)99", "API_KEY=${PREFIX}-Correct-Horse-Battery-Staple-2026", "Authorization: Basic ${USER}:MySecretPass!2026",
		// what stands beside a reference or inside it may be the credential
		`{"authorization": "Bearer {{ default 'MySecretPass99' .Values.token }}"}`, `{"authorization": "Bearer {{ env.API_TOKEN or 'MySecretPass99' }}"}`, `{"password": "${isProd && 'MySecretPass99'}"}`, `{"authorization": "Bearer $(echo MySecretPass99)"}`, `DB_PASSWORD="${VAR/old/MySecretPass99}"`,
		"DB_PASSWORD=${MySecret!Pass#2026}", "DB_PASSWORD=Tr0ub${MyPass!99}", "DB_PASSWORD=x9!{{K#m!@2026}}", "DB_PASSWORD=P@ss99!${}", "Authorization: Basic ${USER}:Pass99", "Authorization: Bearer x9kQ2p!${ENV}", "DB_PASSWORD=x9!kQ2p${ENV}", `{"password": "x9!kQ2p${ENV}"}`,
		"Authorization: `Bearer ${token}`, // prod fallback: MySecretPass!2026", "Authorization: Bearer <your token> to it now", "Authorization: Bearer ${a} 2026", "API_TOKEN=pre-${VAULT_TOKEN}-x", "DB_PASSWORD={correcthorse}", "X-Api-Key: {S3cr3tPwd99}", "Private-Token: {S3cr3tPwd99}", "Authorization: {S3cr3tPwd99}", "Authorization: Bearer $correcthorse;", "DB_PASSWORD=$correcthorse!", "DB_PASSWORD=%s8k2m9x4",
		"WTF_CSRF_SECRET_KEY=" + token, "XSRF_SECRET=" + token, "DB_PASSWORD={S3cr3tPwd}", "DB_PASSWORD=x:<aB3dE6gH9>", "DB_PASSWORD=x:$aB3dE6gH9k", "DB_PASSWORD=${A}{Ab12cd34ef}",
	} {
		if one, two := v8String(t, full, in), v8String(t, more, in); one == in || two != one {
			t.Errorf("%q: full-1 %q, full-2 %q", in, one, two)
		}
	}
}

// TestExtendedKeepsTheCorpus runs full-2 on the redact-v8 corpus: every marker
// of full-1 stays, so no guard applies to a case, and what a case says must
// stay readable does.
func TestExtendedKeepsTheCorpus(t *testing.T) {
	full, more := New([]byte("0123456789abcdef")), extended(t)
	for _, c := range loadCorpus(t) {
		if c.Tier != "rules" {
			continue
		}
		in := c.text(t)
		redact := func(r *Redactor) (string, error) {
			if c.Structured {
				out, _, err := r.JSON(json.RawMessage(in))
				return string(out), err
			}
			out, _, err := r.String(in)
			return out, err
		}
		one, errOne := redact(full)
		two, errTwo := redact(more)
		if (errOne == nil) != (errTwo == nil) {
			t.Errorf("%s: full-1 error %v, full-2 error %v", c.ID, errOne, errTwo)
		}
		at := 0
		for _, m := range markerRe.FindAllString(one, -1) {
			j := strings.Index(two[at:], m)
			if j < 0 {
				t.Errorf("%s: full-2 lost %s", c.ID, m)
				break
			}
			at += j + len(m)
		}
		for _, keep := range c.MustRemain {
			if !strings.Contains(two, keep) {
				t.Errorf("%s: full-2 damages %q in %q", c.ID, keep, two)
			}
		}
	}
}

func TestGuardsOnStructuredValues(t *testing.T) {
	more := extended(t)
	token := "k7" + synth(22, 30, cAlnum) + "Q2"
	in := map[string]any{"nextPageToken": token, "secret": guardUUID, "token": "Bearer ${API_TOKEN}", "access_token": token, "client_secret": guardUUID, "facebook_page_token": token,
		"credentials": map[string]any{"header": "Basic ${API_TOKEN}", "value": token}}
	got, _, err := more.Value(in)
	if err != nil {
		t.Fatal(err)
	}
	out := got.(map[string]any)
	for _, k := range []string{"nextPageToken", "secret", "token"} {
		if out[k] != in[k] {
			t.Errorf("%s damaged: %q", k, out[k])
		}
	}
	held := out["credentials"].(map[string]any)
	if held["header"] != "Basic ${API_TOKEN}" || held["value"] == token {
		t.Errorf("credentials: %v", held)
	}
	for _, k := range []string{"access_token", "client_secret", "facebook_page_token"} {
		if out[k] == in[k] {
			t.Errorf("%s stays readable", k)
		}
	}
}
