// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

package redact

// The shape rows: credentials recognised by their own shape.
//
// Each row is a vendor's documented token format, or a standard container of
// key material, that the first rows do not know. A row needs a literal
// of three characters or more, which the needle index locates; the body, the
// left edge and the length floor keep ordinary identifiers out. The prefixes are
// the vendors' public ones; no row is copied from another scanner.

import (
	"bytes"
	"encoding/base64"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	run64 = `[A-Za-z0-9_-]` // the base64url alphabet
	hexLo = `[a-f0-9]`
)

// shape is one row of the table below.
type shape struct {
	id      string
	body    string
	needles []string                          // without the final sign when the scanner of the release takes it for a token beside the next string of the binary
	group   int                               // the capture group holding the secret, a free value; 0 the whole match, a token format
	closed  bool                              // the match must not go on into another word character
	before  func(s string, f int) (int, bool) // for a needle that is not at the start: the match start, or false
	accept  func(s string, m []int) bool      // a last check on the match
	ci      bool
}

var shapes = []shape{
	{id: "slack-token", body: `(?:xapp-[0-9]-|xox[cd]-|xoxe[.-](?:xox[bp]-)?)[A-Za-z0-9%/+=_-]{20,}`, needles: []string{"xapp-", "xoxc-", "xoxd-", "xoxe-", "xoxe."}},
	{id: "webhook-url", body: `(?:hooks\.slack\.com/(?:services|workflows|triggers)|discord(?:app)?\.com/api(?:/v[0-9]+)?/webhooks|webhook\.office\.com/webhookb2|chat\.googleapis\.com/v1/spaces)/([^\s"'<>\\` + "`" + `]{24,256})`, needles: []string{"hooks.slack.com/", "discord.com/api", "discordapp.com/api", "webhook.office.com/", "chat.googleapis.com/v1/spaces"}, group: 1,
		accept: func(s string, m []int) bool { return hasDigit(s[m[2]:m[3]]) }},
	{id: "telegram-bot-token", body: `:AA[A-Za-z0-9_-]{32,34}`, needles: []string{":AA"}, closed: true, before: telegramBotID},
	{id: "discord-bot-token", body: `(?:M[Tjz]|N[DTjz]|O[DT])[AEIMQUYcgk][A-Za-z0-9_-]{21,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}`, needles: digitsBase64()},
	{id: "sendgrid-key", body: `SG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{32,}`, needles: []string{"SG."}},
	{id: "mailgun-key", body: `key-[0-9a-f]{32}`, needles: []string{"key-"}, closed: true, before: notInWord},
	{id: "mailchimp-key", body: `-us[0-9]{1,2}`, needles: []string{"-us"}, closed: true, before: func(s string, f int) (int, bool) { return fixedRunBefore(s, f, 32, isLowerHex) }},
	{id: "brevo-key", body: `xkeysib-` + hexLo + `{40,}(?:-[A-Za-z0-9]{10,})?|xsmtpsib-` + hexLo + `{40,}(?:-[A-Za-z0-9]{10,})?`, needles: []string{"xkeysib-", "xsmtpsib-"}},
	{id: "resend-key", body: `re_[A-Za-z0-9]{8}_[A-Za-z0-9]{20,}`, needles: []string{"re_"}},
	{id: "digitalocean-token", body: `do[opr]_v1_` + hexLo + `{40,}`, needles: []string{"dop_v1_", "doo_v1_", "dor_v1_"}},
	{id: "shopify-token", body: `shp(?:at|ca|pa|ss|ua)_[A-Za-z0-9]{24,}`, needles: []string{"shpat_", "shpca_", "shppa_", "shpss_", "shpua_"}},
	{id: "stripe-key", body: `(?:whsec_[A-Za-z0-9+/]{24,}=*|sk_org_[A-Za-z0-9_]{16,})`, needles: []string{"whsec_", "sk_org_"}},
	{id: "google-oauth-secret", body: `(?:ya29\.[A-Za-z0-9_-]{20,}|GOCSPX-[A-Za-z0-9_-]{20,}|1//0[A-Za-z0-9_-]{30,})`, needles: []string{"ya29", "GOCSPX", "1//0"}},
	{id: "vault-token", body: `hv[sbr]\.[A-Za-z0-9_-]{20,}`, needles: []string{"hvs.", "hvb.", "hvr."}},
	{id: "terraform-token", body: `\.atlasv1\.[A-Za-z0-9_-]{40,}`, needles: []string{".atlasv1."}, before: func(s string, f int) (int, bool) { return fixedRunBefore(s, f, 14, isAlnum) }},
	{id: "databricks-token", body: `(?:dapi|dose|dkea)` + hexLo + `{32}(?:-[0-9]{1,2})?`, needles: []string{"dapi", "dose", "dkea"}, closed: true},
	{id: "doppler-token", body: `dp\.(?:pt|st|ct|sa|scim|audit)\.[A-Za-z0-9._-]{30,}`, needles: []string{"dp.pt.", "dp.st.", "dp.ct.", "dp.sa.", "dp.scim.", "dp.audit."}},
	{id: "linear-key", body: `lin_(?:api|oauth|wh)_[A-Za-z0-9]{32,}`, needles: []string{"lin_api_", "lin_oauth_", "lin_wh_"}},
	{id: "notion-token", body: `(?:ntn_[A-Za-z0-9]{40,}|secret_[A-Za-z0-9]{43})`, needles: []string{"ntn_", "secret_"}, closed: true},
	{id: "figma-token", body: `fig(?:[dour]|or|ur|oh)_[A-Za-z0-9_-]{32,}`, needles: []string{"figd_", "figo_", "figu_", "figr_", "figor_", "figur_", "figoh_"}},
	{id: "postman-key", body: `PMAK-` + hexLo + `{24}-` + hexLo + `{34}`, needles: []string{"PMAK-"}},
	{id: "pulumi-token", body: `pul-` + hexLo + `{40}`, needles: []string{"pul-"}, closed: true},
	{id: "newrelic-key", body: `(?:NRAK|NRII|NRRA|NRBR)-[A-Za-z0-9_-]{24,}|NRJS-` + hexLo + `{19}`, needles: []string{"NRAK", "NRII", "NRRA", "NRBR", "NRJS"}},
	{id: "newrelic-key", body: `(?:FFFF)?NRAL`, needles: []string{"NRAL", "FFFFNRAL"}, closed: true, before: func(s string, f int) (int, bool) { return minRunBefore(s, f, 28, 40, isLowerAlnum) }},
	{id: "sentry-token", body: `sntry[sua]_[A-Za-z0-9+/=_-]{40,}`, needles: []string{"sntrys_", "sntryu_", "sntrya_"}},
	{id: "supabase-key", body: `(?:sbp_` + hexLo + `{40}|sbp_v0_` + hexLo + `{40}|sb_secret_[A-Za-z0-9_-]{20,})`, needles: []string{"sbp_", "sb_secret_"}},
	{id: "planetscale-token", body: `pscale_(?:tkn|pw|oauth)_[A-Za-z0-9=._-]{32,}`, needles: []string{"pscale_"}},
	{id: "neon-key", body: `(?:napi|npg)_[A-Za-z0-9]{12,}`, needles: []string{"napi_", "npg_"}, accept: func(s string, m []int) bool { return hasDigit(s[m[0]:m[1]]) }},
	{id: "groq-key", body: `gsk_[A-Za-z0-9]{40,}`, needles: []string{"gsk_"}},
	{id: "xai-key", body: `xai-[A-Za-z0-9_-]{40,}`, needles: []string{"xai-"}},
	{id: "replicate-token", body: `r8_[A-Za-z0-9]{32,}`, needles: []string{"r8_"}},
	{id: "perplexity-key", body: `pplx-[A-Za-z0-9]{32,}`, needles: []string{"pplx-"}},
	{id: "nvidia-key", body: `nvapi-[A-Za-z0-9_-]{40,}`, needles: []string{"nvapi-"}},
	{id: "tavily-key", body: `tvly-[A-Za-z0-9_-]{20,}`, needles: []string{"tvly-"}},
	{id: "firecrawl-key", body: `fc-` + hexLo + `{32}`, needles: []string{"fc-"}, closed: true, before: notInWord},
	{id: "langsmith-key", body: `lsv2_(?:pt|sk)_` + hexLo + `{32}_` + hexLo + `{10}`, needles: []string{"lsv2_"}},
	{id: "elevenlabs-key", body: `sk_` + hexLo + `{48}`, needles: []string{"sk_"}, closed: true},
	{id: "pinecone-key", body: `pcsk_[A-Za-z0-9_]{40,}`, needles: []string{"pcsk_"}},
	{id: "cerebras-key", body: `csk-[a-z0-9]{40,}`, needles: []string{"csk-"}},
	{id: "jina-key", body: `jina_[A-Za-z0-9_-]{48,}`, needles: []string{"jina_"}},
	{id: "e2b-key", body: `e2b_` + hexLo + `{40}`, needles: []string{"e2b_"}, closed: true},
	{id: "wandb-key", body: `wandb_v1_[A-Za-z0-9_-]{40,}`, needles: []string{"wandb_v1_"}},
	{id: "logfire-token", body: `pylf_v[0-9]+_(?:[a-z]{2}_)?[A-Za-z0-9]{40,}`, needles: []string{"pylf_v"}},
	{id: "docker-token", body: `dckr_(?:pat|oat)_[A-Za-z0-9_-]{20,}`, needles: []string{"dckr_pat_", "dckr_oat_"}},
	{id: "rubygems-key", body: `rubygems_` + hexLo + `{48}`, needles: []string{"rubygems_"}},
	{id: "crates-token", body: `cio[A-Za-z0-9]{32}`, needles: []string{"cio"}, closed: true, accept: func(s string, m []int) bool { return hasDigit(s[m[0]:m[1]]) }},
	{id: "nuget-key", body: `oy2[a-z0-9]{43}`, needles: []string{"oy2"}, closed: true},
	{id: "atlassian-token", body: `(?:AT(?:ATT3|CTT3|STT3)[A-Za-z0-9_=+/-]{40,}|ATBB[A-Za-z0-9]{28,})`, needles: []string{"ATATT3", "ATCTT3", "ATSTT3", "ATBB"}},
	{id: "gitlab-token", body: `gl(?:dt|rt|rtr|ptt|ft|soat|imt|agent|oas|ffct|wt|sr)-[A-Za-z0-9_.=-]{20,}`, needles: []string{"gldt-", "glrt-", "glrtr-", "glptt-", "glft-", "glsoat-", "glimt-", "glagent-", "gloas-", "glffct-", "glwt-", "glsr-"}},
	{id: "grafana-token", body: `glc_[A-Za-z0-9+/_-]{32,}={0,2}`, needles: []string{"glc_"}},
	{id: "airtable-token", body: `pat[A-Za-z0-9]{14}\.` + hexLo + `{64}`, needles: []string{"pat"}, before: func(s string, f int) (int, bool) { return f, f+17 < len(s) && s[f+17] == '.' && !pyWordBefore(s, f) }},
	{id: "hubspot-token", body: `pat-(?:na|eu|ap)[0-9]-[a-f0-9]{8}-[a-f0-9-]{27}`, needles: []string{"pat-na", "pat-eu", "pat-ap"}},
	{id: "heroku-key", body: `HRKU-[A-Za-z0-9_-]{36,}`, needles: []string{"HRKU-"}},
	{id: "netlify-token", body: `nf[pcobu]_[A-Za-z0-9]{32,}`, needles: []string{"nfp_", "nfc_", "nfo_", "nfb_", "nfu_"}},
	{id: "vercel-token", body: `vc[pkiar]_[A-Za-z0-9]{24,}`, needles: []string{"vcp_", "vck_", "vci_", "vca_", "vcr_"}},
	{id: "fly-token", body: `(?:fm(?:1[ar]?|2)_[A-Za-z0-9+/=_-]{60,}|fo1_[A-Za-z0-9_-]{40,})`, needles: []string{"fm1a_", "fm1r_", "fm1_", "fm2_", "fo1_"}},
	{id: "render-key", body: `rnd_[A-Za-z0-9]{24,}`, needles: []string{"rnd_"}},
	{id: "square-token", body: `sq0(?:csp|atp|idp)-[A-Za-z0-9_-]{22,}`, needles: []string{"sq0csp", "sq0atp", "sq0idp"}},
	{id: "paypal-token", body: `access_token\$(?:production|sandbox)\$[a-z0-9]{16}\$` + hexLo + `{32}`, needles: []string{"access_token$"}},
	{id: "buildkite-token", body: `bk(?:ua|ct|at|rt|pat|pt)_[A-Za-z0-9]{36,}`, needles: []string{"bkua_", "bkct_", "bkat_", "bkrt_", "bkpat_", "bkpt_"}},
	{id: "circleci-token", body: `CCI(?:PAT|PRJ)_[A-Za-z0-9]{20,}_[a-f0-9]{40}`, needles: []string{"CCIPAT_", "CCIPRJ_"}},
	{id: "posthog-key", body: `ph[xrsa]_[A-Za-z0-9]{32,}`, needles: []string{"phx_", "phr_", "phs_", "pha_"}},
	{id: "onepassword-token", body: `(?:ops_eyJ[A-Za-z0-9_-]{60,}={0,2}|A3-[A-Z0-9]{6}-(?:[A-Z0-9]{11}|[A-Z0-9]{6}-[A-Z0-9]{5})(?:-[A-Z0-9]{5}){3})`, needles: []string{"ops_eyJ", "A3-"}},
	{id: "contentful-token", body: `CFPAT-[A-Za-z0-9_-]{40,}`, needles: []string{"CFPAT-"}},
	{id: "dynatrace-token", body: `dt0[cers][0-9]{2}\.[A-Z0-9]{24}\.[A-Z0-9]{64}`, needles: []string{"dt0c", "dt0s", "dt0e", "dt0r"}},
	{id: "easypost-key", body: `EZ[AT]K[A-Za-z0-9]{54}`, needles: []string{"EZAK", "EZTK"}},
	{id: "typeform-token", body: `tfp_[A-Za-z0-9_-]{40,}`, needles: []string{"tfp_"}},
	{id: "readme-key", body: `rdme_[a-z0-9]{60,}`, needles: []string{"rdme_"}},
	{id: "adafruit-key", body: `aio_[A-Za-z0-9]{28}`, needles: []string{"aio_"}, closed: true},
	{id: "razorpay-key", body: `rzp_(?:live|test)_[A-Za-z0-9]{14,}`, needles: []string{"rzp_live_", "rzp_test_"}},
	{id: "flutterwave-key", body: `FLWSECK(?:_TEST)?-[A-Za-z0-9-]{12,}`, needles: []string{"FLWSECK"}},
	{id: "duffel-token", body: `duffel_(?:live|test)_[A-Za-z0-9_=-]{40,}`, needles: []string{"duffel_"}},
	{id: "shippo-token", body: `shippo_(?:live|test)_` + hexLo + `{40}`, needles: []string{"shippo_"}},
	{id: "mapbox-secret", body: `sk\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}`, needles: []string{"sk.eyJ"}},
	{id: "openshift-token", body: `sha256~[A-Za-z0-9_-]{40,}`, needles: []string{"sha256~"}},
	{id: "k3s-token", body: `K10` + hexLo + `{64}::[A-Za-z0-9:._-]{16,}`, needles: []string{"K10"}},
	{id: "rancher-token", body: `token-[a-z0-9]{5}:[a-z0-9]{50,}`, needles: []string{"token-"}},
	{id: "artifactory-token", body: `(?:AKCp[A-Za-z0-9]{60,}|cmVmdGtu[A-Za-z0-9+/=]{40,})`, needles: []string{"AKCp", "cmVmdGtu"}},
	{id: "sonarqube-token", body: `sq[pau]_` + hexLo + `{40}`, needles: []string{"sqp_", "sqa_", "squ_"}, closed: true},
	{id: "azure-client-secret", body: `[0-9]Q~[A-Za-z0-9_~.-]{30,}`, needles: []string{"0Q~", "1Q~", "2Q~", "3Q~", "4Q~", "5Q~", "6Q~", "7Q~", "8Q~", "9Q~"}, before: func(s string, f int) (int, bool) {
		return fixedRunBefore(s, f, 3, func(c byte) bool { return isAlnum(c) || c == '_' || c == '~' || c == '.' || c == '-' })
	}},
	{id: "aws-bedrock-key", body: `ABSK[A-Za-z0-9+/]{80,}={0,2}`, needles: []string{"ABSK"}},
	{id: "aws-secret-pair", body: `\[REDACTED:aws-access-key:[0-9a-f]{8}\][^A-Za-z0-9/+=\n]{1,16}([A-Za-z0-9/+]{40})`, needles: []string{"[REDACTED:aws-access-key:"}, group: 1, closed: true},
	{id: "cohere-key", body: `co_api_[A-Za-z0-9]{24,}`, needles: []string{"co_api_"}},
	{id: "age-secret-key", body: `AGE-SECRET-KEY-PQ-1[A-Z0-9]{58,}`, needles: []string{"AGE-SECRET-KEY-PQ-1"}},
	{id: "age-plugin-key", body: `AGE-PLUGIN-[A-Z0-9-]{1,32}-1[A-Z0-9]{20,}`, needles: []string{"AGE-PLUGIN-"}},
	{id: "tailscale-key", body: `(?:tskey|tskeys?)-(?:auth|api|client|webhook|scim)-[A-Za-z0-9-]{16,}`, needles: []string{"tskey-", "tskeys-"}},
	{id: "password-hash", body: `(?:\$2[abxy]\$[0-9]{2}\$[./A-Za-z0-9]{53}|\$argon2(?:id|i|d)\$v=[0-9]+\$[a-z0-9=,]+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]{16,}|\$(?:1|5|6|7|y|apr1)\$(?:[./A-Za-z0-9=]{1,32}\$){1,2}[./A-Za-z0-9]{22,}|\$P\$[./A-Za-z0-9]{31}|\{S?SHA(?:256|512)?\}[A-Za-z0-9+/]{27,}={0,2})`,
		needles: []string{"$2a$", "$2b$", "$2y$", "$2x$", "$argon2", "$1$", "$5$", "$6$", "$y$", "$7$", "$apr1$", "$P$", "{SHA", "{SSHA"}},
	{id: "scram-secret", body: `SCRAM-SHA-(?:1|256)\$[0-9]+:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+`, needles: []string{"SCRAM-SHA-"}},
	// A private key PEM encoded once more in base64, as Kubernetes and CI store it.
	{id: "pem-base64", body: `LS0tLS1CRUdJTiB(?:QUklW|SU0Eg|FQyBQ|FTkNS|PUEVO|EU0Eg|QR1Ag)[A-Za-z0-9+/]{20,}={0,2}`, needles: []string{"LS0tLS1CRUdJTiB"}},
	{id: "url-credentials", body: `://([A-Za-z0-9_~.-]{16,})@`, needles: []string{"://"}, group: 1, before: anywhere,
		accept: func(s string, m []int) bool { return opaqueToken(s[m[2]:m[3]]) }},
	// A password holding a raw `?`, `#` or `@`, which the row `url-credentials` stops at.
	{id: "url-credentials", body: `://[^\s:/"'<>\\` + "`" + `]{0,64}:([^\s"'<>/\\` + "`" + `]{4,128})@[A-Za-z0-9\[][A-Za-z0-9.\[\]-]*`, needles: []string{"://"}, group: 1, before: anywhere,
		accept: func(s string, m []int) bool {
			return !portValue.MatchString(s[m[2]:m[3]]) && !urlTemplatePassword(s[m[2]:m[3]])
		}},
	{id: "url-credentials", body: `@(?:tcp|unix)\(`, needles: []string{"@tcp(", "@unix("}, group: -1, before: dsnPassword},
	{id: "netrc-password", body: `login\s+\S+\s+(?:account\s+\S+\s+)?password\s+(\S{4,})`, needles: []string{"login"}, group: 1,
		accept: func(s string, m []int) bool { return password(s[m[2]:m[3]], false, false) }},
	{id: "pgpass-password", body: `(?::543[23]:|:6432:|:\*:)[^\s:]{1,64}:[^\s:]{1,64}:([^\s:"']{4,})(?:["']|\s*(?:\n|$))`, needles: []string{":5432:", ":5433:", ":6432:", ":*:"}, group: 1, before: anywhere,
		accept: func(s string, m []int) bool { return password(s[m[2]:m[3]], false, false) }},
	{id: "openssl-pass", body: `pass:([^\s"']{4,})`, needles: []string{"pass:"}, group: 1, before: func(s string, f int) (int, bool) {
		return f, strings.Contains(s[max(0, f-10):f], "-pass")
	}},
	{id: "twilio-key", body: `SK[0-9a-f]{32}`, needles: []string{"SK0", "SK1", "SK2", "SK3", "SK4", "SK5", "SK6", "SK7", "SK8", "SK9", "SKa", "SKb", "SKc", "SKd", "SKe", "SKf"}, closed: true},
	{id: "facebook-token", body: `EAA[A-Za-z0-9]{100,}`, needles: []string{"EAA"}, before: notInWord},
	{id: "firebase-key", body: `:APA91b[A-Za-z0-9_-]{100,}`, needles: []string{":APA91b"}, before: func(s string, f int) (int, bool) { return minRunBefore(s, f, 11, 22, cliGlue) }},
	{id: "amazon-token", body: `amzn\.mws\.[0-9a-f-]{36}|amzn1\.oa2-cs\.v1\.[0-9a-f]{64}`, needles: []string{"amzn.mws.", "amzn1.oa2-cs."}},
	{id: "launchdarkly-key", body: `(?:sdk|api)-[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}`, needles: []string{"sdk-", "api-"}, closed: true, before: notInWord},
	{id: "plaid-token", body: `access-(?:sandbox|development|production)-[0-9a-f-]{36}`, needles: []string{"access-sandbox-", "access-development-", "access-production-"}},
	{id: "atlassian-token", body: `ATTA[A-Za-z0-9]{60,}`, needles: []string{"ATTA"}},
	{id: "asana-token", body: `[12]/[01][0-9]{9,}(?:/[0-9]{10,})?:[a-f0-9]{32}`, needles: []string{"1/1", "2/1", "1/0", "2/0"}, closed: true, before: notInWord},
	{id: "webhook-url", body: `hooks\.zapier\.com/hooks/catch/([0-9]+/[A-Za-z0-9]+)`, needles: []string{"hooks.zapier.com/"}, group: 1},
	{id: "cloudflare-token", body: `v1\.0-[a-f0-9]{24}-[a-f0-9]{100,}`, needles: []string{"v1.0-"}},
	{id: "grafana-token", body: `eyJrIjoi[A-Za-z0-9+/_-]{40,}={0,2}`, needles: []string{"eyJrIjoi"}},
	{id: "sourcegraph-token", body: `sgp_(?:[A-Za-z0-9]+_)?[A-Za-z0-9]{40,}`, needles: []string{"sgp_"}},
	{id: "deno-token", body: `dd[pow]_[A-Za-z0-9]{36,}`, needles: []string{"ddp_", "ddo_", "ddw_"}},
	{id: "trigger-key", body: `tr_(?:dev|prod|stg|pat|preview)_[A-Za-z0-9]{16,}`, needles: []string{"tr_dev_", "tr_prod_", "tr_stg_", "tr_pat_", "tr_preview_"}},
	{id: "inngest-key", body: `signkey-(?:prod|test|branch)-` + hexLo + `{32,}`, needles: []string{"signkey-"}},
	{id: "polar-token", body: `polar_[a-z]{2,4}_[A-Za-z0-9]{32,}`, needles: []string{"polar_"}},
	{id: "paddle-key", body: `pdl_(?:live|sdbx)_apikey_[A-Za-z0-9_]{40,}`, needles: []string{"pdl_live_", "pdl_sdbx_"}},
	{id: "mollie-key", body: `(?:live|test)_[A-Za-z0-9]{30}`, needles: []string{"live_", "test_"}, closed: true, before: notInWord, accept: func(s string, m []int) bool {
		v := s[m[0]+5 : m[1]]
		return digitRuns(v) > 1 || hasDigit(v) && mixedCase(v)
	}},
	{id: "honeycomb-key", body: `hc(?:[abx]ik|amk)_[a-z0-9]{40,}`, needles: []string{"hcaik_", "hcbik_", "hcxik_", "hcamk_"}},
	{id: "axiom-token", body: `xa[ap]t-[0-9a-f-]{36}`, needles: []string{"xaat-", "xapt-"}},
	{id: "runpod-key", body: `rpa_[A-Z0-9]{36,}`, needles: []string{"rpa_"}},
	{id: "prefect-key", body: `pn[ub]_[A-Za-z0-9]{36}`, needles: []string{"pnu_", "pnb_"}},
	{id: "infracost-key", body: `ico-[A-Za-z0-9]{32}`, needles: []string{"ico-"}, closed: true, before: notInWord},
	{id: "octopus-key", body: `API-[A-Z0-9]{26,}`, needles: []string{"API-"}, closed: true, before: notInWord, accept: func(s string, m []int) bool { return hasDigit(s[m[0]:m[1]]) }},
	{id: "zoho-token", body: `1000\.[0-9a-f]{32}\.[0-9a-f]{32}`, needles: []string{"1000."}, closed: true},
	{id: "bitwarden-token", body: `0\.[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\.[A-Za-z0-9]{24,}:[A-Za-z0-9+/=]{20,}`, needles: []string{"0.0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "0.a", "0.b", "0.c", "0.d", "0.e", "0.f"}, before: func(s string, f int) (int, bool) { return f, f+10 < len(s) && s[f+10] == '-' && !pyWordBefore(s, f) }},
	{id: "paseto-token", body: `v[1-4]\.(?:local|public)\.[A-Za-z0-9_-]{32,}(?:\.[A-Za-z0-9_-]+)?`, needles: []string{"v1.local.", "v2.local.", "v3.local.", "v4.local.", "v1.public.", "v2.public.", "v3.public.", "v4.public."}},
	// The DER of a private key starts with fixed bytes, so its base64 has a
	// fixed head: the body of a PEM block whose BEGIN line is out of view.
	{id: "pem-block", body: `(?:b3BlbnNzaC1rZXktdjE|MII[A-Za-z0-9+/]{1,3}(?:IBAAK[A-Za-z0-9+/]{2}|gIBADANBgkqhkiG9w0BAQEFAAS|QIBADANBgkqhkiG9w0BAQEFAAS)|MIGHAgEAMBMGByqGSM49|MIG2AgEAMBAGByqGSM49|MHcCAQEEI|MIGkAgEBBD|MC4CAQAwBQYDK2V)[A-Za-z0-9+/]*(?:(?:\r?\n|\\n)[ \t]*[A-Za-z0-9+/=]{4,})*={0,2}`,
		needles: []string{"b3BlbnNzaC1rZXktdjE", "MII", "MIGHAgEAMBMG", "MIG2AgEAMBAG", "MHcCAQEEI", "MIGkAgEBBD", "MC4CAQAwBQYDK2V"}},
	{id: "basic-auth", body: `(?i)basic[ \t]+([A-Za-z0-9+/]{8,}={0,2})`, needles: []string{"basic"}, ci: true, group: 1, accept: func(s string, m []int) bool { return basicCredentials(s[m[2]:m[3]]) }},
	{id: "sql-password", body: `(?i)identified[ \t]+(?:with[ \t]+\S+[ \t]+)?by[ \t]+(?:password[ \t]+)?["']([^"'\n]{4,})["']`, needles: []string{"identified"}, ci: true, group: 1},
	{id: "login-call", body: `(?i)(?:connect|connection|login|auth|basic_?auth|basicauthentication|passwordauthentication|passwordcredentials?|userpassword|networkcredential|credentials|pdo|plain|create_?user|authenticate)[ \t]*[=:]?[ \t]*[(\[](?:[^()\[\]"'\n]{0,80},[ \t]*|["'][^"'\n]{0,120}["'],[ \t]*)?["'][^"'\n]{1,80}["'],[ \t]*["']([^"'\n]{6,})["']`,
		needles: []string{"connect", "login", "auth", "basic", "passwordcredential", "passwordauth", "userpassword", "networkcredential", "credentials", "pdo", "plain", "create"}, ci: true, group: 1,
		accept: func(s string, m []int) bool {
			v := s[m[2]:m[3]]
			return password(v, false, true) && (mixed(v) || !anyCall.MatchString(s[m[0]:m[1]]))
		}},
	{id: "piped-password", body: `echo[ \t]+(?:-n[ \t]+)?["']?(?:[a-z_][a-z0-9_-]*:)?([^"'\s|]{6,})["']?[ \t]*\|[ \t]*(?:[^|\n]{0,160}--password-stdin|sudo[ \t]+(?:-[A-Za-z]+[ \t]+)*-S|(?:sudo[ \t]+)?passwd[ \t]+--stdin|(?:sudo[ \t]+)?chpasswd|(?:sudo[ \t]+)?cryptsetup|gpg[^|\n]{0,120}--passphrase-fd)`, needles: []string{"echo"}, group: 1},
	{id: "cli-flag-secret", body: `(?:htpasswd[ \t]+-[A-Za-z]*b[A-Za-z]*[ \t]+(?:-[A-Za-z]+[ \t]+)*\S+[ \t]+\S+|mc (?:alias[ \t]+set|config[ \t]+host[ \t]+add)[ \t]+\S+[ \t]+\S+[ \t]+\S+|rabbitmqctl[ \t]+(?:add_user|change_password)[ \t]+\S+)[ \t]+["']?([^\s"']{4,})`, needles: []string{"htpasswd", "mc alias", "mc config", "rabbitmqctl"}, group: 1},
	{id: "cookie-flag", body: `[ ](?:--cookie|-b)[ \t=]+["']([^"'\n]{16,})["']`, needles: []string{" -b", " --cookie"}, group: 1, before: curlArgument, accept: func(s string, m []int) bool { return strings.IndexByte(s[m[2]:m[3]], '=') > 0 }},
	{id: "named-secret", body: `(?i)cl(?:é|e)s?[ \t]+(?:d['’]|de[ \t]+)?(?:api|secr(?:è|e)te|priv(?:é|e)e|acc(?:è|e)s|chiffrement|licence|ma(?:î|i)tre)[^\n:=]{0,24}[:=][ \t]*["'«` + "`" + `]?[ \t]*([^\s"'»` + "`" + `]{12,96})`, needles: []string{"clé", "clÉ", "cle ", "cle\t", "cles ", "cles\t"}, ci: true, group: 1, accept: func(s string, m []int) bool { return password(s[m[2]:m[3]], false, false) }},
	{id: "named-secret", body: `(?i)jeton[^\n:=]{0,24}[:=][ \t]*["'«` + "`" + `]?[ \t]*([^\s"'»` + "`" + `]{12,96})`, needles: []string{"jeton"}, ci: true, group: 1, accept: func(s string, m []int) bool { return password(s[m[2]:m[3]], false, false) }},
	{id: "jwk-private", body: `"[dk]"\s*:\s*"([A-Za-z0-9_-]{32,})"`, needles: []string{`"d"`, `"k"`}, group: 1, before: func(s string, f int) (int, bool) {
		return f, strings.Contains(s[max(0, f-2048):min(len(s), f+2048)], `"kty"`)
	}},
}

// anyCall is a call whose two arguments are often no user and password:
// `connect("signal", "slot1a")`.
var anyCall = regexp.MustCompile(`^(?i:connect|connection|plain|auth)[ \t]*\(`)

var portValue = regexp.MustCompile(`^[0-9]{1,5}(?:[?#&]|$)`) // `://host:8080?mail=a@b`

// ------------------------------------------------------------------ edges

func isAlnum(c byte) bool      { return c >= '0' && c <= '9' || isASCIILetter(c) }
func isLowerHex(c byte) bool   { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' }
func isLowerAlnum(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' }

func hasDigit(s string) bool { return strings.IndexAny(s, "0123456789") >= 0 }

// digitsBase64 lists the base64 heads of a text that starts with two digits, the
// first not a zero: a Discord token starts with its numeric bot id.
func digitsBase64() []string {
	var heads []string
	for n := 10; n < 100; n++ {
		heads = append(heads, base64.StdEncoding.EncodeToString([]byte(strconv.Itoa(n) + "0"))[:3])
	}
	return heads
}

func anywhere(_ string, f int) (int, bool) { return f, true }

// notInWord refuses a needle glued to an identifier, dashes included.
func notInWord(s string, f int) (int, bool) { return f, f == 0 || !cliGlue(s[f-1]) }

// fixedRunBefore is the start of exactly n characters of a class before f.
func fixedRunBefore(s string, f, n int, class func(byte) bool) (int, bool) {
	return minRunBefore(s, f, n, n, class)
}

// minRunBefore is the start of the run of least to most characters of a class
// that ends at f, itself not inside a longer word.
func minRunBefore(s string, f, least, most int, class func(byte) bool) (int, bool) {
	st := f
	for st > 0 && f-st < most && class(s[st-1]) {
		st--
	}
	return st, f-st >= least && (st == 0 || !isAlnum(s[st-1]))
}

// curlArgument starts after the blank of a flag on a curl command.
func curlArgument(s string, f int) (int, bool) {
	return f, strings.Contains(s[max(0, f-400):f], "curl")
}

// basicCredentials reports base64 text that decodes to `user:password`.
func basicCredentials(v string) bool {
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(v, "="))
	if err != nil {
		return false
	}
	i := bytes.IndexByte(raw, ':')
	if i < 0 || i == len(raw)-1 {
		return false
	}
	for _, c := range raw {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return utf8.Valid(raw)
}

func telegramBotID(s string, f int) (int, bool) {
	return minRunBefore(s, f, 8, 10, func(c byte) bool { return c >= '0' && c <= '9' })
}

// dsnPassword is the password of `user:password@tcp(host)/db`, before the `@`.
func dsnPassword(s string, f int) (int, bool) {
	st := f
	for st > 0 {
		c, w := utf8.DecodeLastRuneInString(s[:st])
		if f-st+w > 128 || isPySpace(c) || strings.ContainsRune(":\"'`/", c) {
			break
		}
		st -= w
	}
	return st, st > 0 && s[st-1] == ':' && f-st >= 4 && !urlTemplatePassword(s[st:f])
}

// ------------------------------------------------------------------ rows

// lastShapes are the shapes that redact-v13 adds. They run after every other row:
// a row that masks a value whole leaves alone a value that holds a marker, so a
// shape that ran first would leave readable the rest of a value that redact-v10
// masks (`API_TOKEN=<token>:<more>`).
var lastShapes = []shape{
	// Warden: a service token (`cws.` before 0.22) is 64 characters of base64url
	// after its prefix, a ticket the base64url of its sealed payload.
	{id: "warden-token", body: `(?:wds|wdt|cws)\.[A-Za-z0-9_-]{40,}`, needles: []string{"wds.", "wdt.", "cws."}},
	// Memoire: a minted client or forward token is 32 bytes in hexadecimal.
	{id: "memoire-token", body: `mem_` + hexLo + `{40,}`, needles: []string{"mem_"}},
}

type shapeRow struct {
	shape
	scan *candidateScan
}

var shapeRows, lastShapeRows = newShapeRows(shapes), newShapeRows(lastShapes)

func newShapeRows(shapes []shape) []shapeRow {
	rows := make([]shapeRow, len(shapes))
	for i, sh := range shapes {
		rows[i] = shapeRow{sh, newCandidateScan(candidateSpec{body: sh.body, needles: sh.needles, ci: sh.ci, wordStart: sh.before == nil && isAlnum(sh.needles[0][0])})}
	}
	return rows
}

func (r *Redactor) shapeApply(row *shapeRow) applyFunc {
	return func(d *document, counts map[string]int) (string, error) {
		s, o := d.s, d.owned()
		var spans []span
		sc := row.scan.scanner(d)
		for pos := 0; pos < len(s); {
			c, which := sc.next(pos)
			if c < 0 {
				break
			}
			sc.skipCandidate(which)
			start, ok := c, true
			if row.before != nil {
				start, ok = row.before(s, c)
			}
			if !ok || start < pos {
				continue
			}
			m := matchAt(row.scan.anchored(), s, c)
			if m == nil || row.closed && m[1] < len(s) && (isAlnum(s[m[1]]) || s[m[1]] == '_') || row.accept != nil && !row.accept(s, m) {
				continue
			}
			a, b := start, m[1]
			switch {
			case row.group > 0:
				a, b = m[2*row.group], m[2*row.group+1]
			case row.group < 0: // the secret ends where the needle starts
				b = c
			}
			if v := s[a:b]; !exempt(v) && !marked(v) && !o.overlaps(a, b) && (row.group == 0 || !templated(v)) {
				spans = append(spans, r.captureSpan(a, b, row.id, v))
			}
			pos = max(pos, b)
		}
		out, applied := r.applySpans(d, spans, o)
		merge(counts, applied)
		return out, nil
	}
}

// ------------------------------------------------------------------ private key blocks

// scanKeyBlock locates the armours the PEM row does not know: OpenPGP, SSH2
// and PuTTY private keys.
var scanKeyBlock = newCandidateScan(candidateSpec{
	body:    `(?:-----BEGIN PGP PRIVATE KEY BLOCK-----|---- BEGIN SSH2 (?:ENCRYPTED )?PRIVATE KEY ----|Private-Lines: [0-9]+)`,
	needles: []string{"BEGIN PGP PRIVATE KEY BLOCK", "BEGIN SSH2 ", "Private-Lines: "}})

var keyBlockEnd = regexp.MustCompile(`-----END PGP PRIVATE KEY BLOCK-----|---- END SSH2 (?:ENCRYPTED )?PRIVATE KEY ----|Private-MAC:|PuTTY-User-Key-File`)

// keyBlockHead is the head of the armour whose needle is at i, from floor on.
// `-----` or `---- ` stands before a BEGIN; one more dash is the mark of a diff.
func keyBlockHead(s string, i, floor int) []int {
	if s[i] == 'B' {
		i -= len("-----")
	}
	if i < floor {
		return nil
	}
	return matchAt(scanKeyBlock.anchored(), s, i)
}

func (r *Redactor) keyBlockApply(d *document, counts map[string]int) (string, error) {
	s := d.s
	var spans []span
	loc := scanKeyBlock.scanner(d)
	for pos := 0; pos < len(s); {
		c, which := loc.next(pos)
		if c < 0 {
			break
		}
		loc.skipCandidate(which)
		head := keyBlockHead(s, c, pos)
		if head == nil {
			pos = c + 1
			continue
		}
		start, end := head[0], len(s)
		for { // a block never reaches into the next one (P4)
			next, which := loc.next(head[1])
			if next < 0 {
				break
			}
			if h := keyBlockHead(s, next, head[1]); h != nil {
				end = h[0]
				break
			}
			loc.skipCandidate(which) // a comment that names an armour
		}
		if m := findBounded(keyBlockEnd, s, head[1], end); m != nil {
			end = m[1]
			if t := s[m[0]:m[1]]; t == "Private-MAC:" || t == "PuTTY-User-Key-File" {
				end = m[0]
			}
		}
		if block := s[start:end]; !exempt(block) {
			spans = append(spans, r.captureSpan(start, end, "pem-block", block))
		}
		pos = end
	}
	out, applied := r.applySpans(d, spans, noOwned)
	merge(counts, applied)
	return out, nil
}
