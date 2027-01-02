# Rules: redact-v14

This document says what the engine redacts, and what it leaves readable. The
engine reports `redact-v14` as its rules identity. A change to anything here is
a new rules identity.

Three things state the rules, and the release gate checks that they agree:

- this document;
- the reference, a Python implementation of these rules
  (`fixtures/redact-v14.reference.b85`);
- the corpus, 2,127 cases with their expected result
  (`fixtures/redact-v14.corpus.b85`). It retains every case of `redact-v8`.
  The two short links with abbreviated signatures are masked because they
  do not meet the [short-lived link](#short-lived-links) requirements.

`redact-v9` was never a rules identity: that name belongs to the consumer API.
The two unreleased candidates `redact-v11` and `redact-v12` were combined here.

## What a redaction is

A row of the table finds a credential and replaces it with
`[REDACTED:<rule>:<hash8>]`. `hash8` is the first eight hex digits of
HMAC-SHA256 of the replaced bytes under the caller's key, or of their SHA-256
without a key. The same credential gives the same marker, so two documents can
be compared without the value.

The rows run in order. Each one reads the whole text that the rows before it
left, collects its spans, then writes its markers. A span that overlaps a marker
is dropped (*ownership*).

A second run on the output keeps every marker, so it can only mask more. It
changes nothing, but for rare texts: a marker is shorter than the value that it
replaces, and ends it. It can bring a flag within reach of its command, leave
another token at a boundary that the first run did not see, or cut a
[short-lived link](#short-lived-links) in two. We saw it in ten of a million
mutated texts, and in none of 900,000 tool outputs.

A value is *eligible* when it has eight characters or more, holds no marker and
is not exempt. A text of fewer than seven characters is left alone. Exempt
values are a complete reference (`$NAME`, `${NAME}`, `$(…)`, `{{ … }}`, `<…>`,
`%NAME%`, `op://…`), a placeholder word (`required`, `redacted`), a placeholder
prefix (`changeme`, `example`, `your-`) and a *mask*.

A *mask* is a value that something masked before, whole: three stars or more, a
word in brackets such as `[REDACTED]`, or a mark that Hermes Agent writes, as it
is or in a JSON string (`\u00ab`). The signs that end a sentence or a list can
follow it. Only these exact marks count, and nothing in one is free text: a tool
can print `«redacted:…»` around a credential, so a mark with anything else in it
is read as any other value. So is a value that only starts or ends with a mask.

<!-- rules:masks -->
```text
mask                ^(?:\*{3,}|\[(?i:redacted(?: private key)?|filtered|masked|hidden)|(?:«|\\+u00[aA][bB])redacted(?:-secret|-vault-secret|:secret-source|:(?:1//0|AIza|AKIA|AQ|GOCSPX-|GR1348941|SG|am_|bb_live_|brv_|ctx7sk-|doo_v1_|dop_v1_|exa_|fal_|fc-|fpk_|fw-|fw_|gAAAA|gho_|ghp_|ghr_|ghs_|ghu_|github_pat_|glagent-|glc_eyJ|glcbt-|gldt-|glffct-|glft-|glimt-|gloas-|glpat-|glptt-|glrt-|glrtr-|glsa_|glsoat-|glwt-|gsk_|hf_|hsk-|mem0_|npm_|ntn_|pk-lf-|pplx-|pypi-|r8_|retaindb_|rk_live_|sk-|sk_|sk_live_|sk_test_|syt_|tvly-|xai-|xapp-|xox|ya29)(?:…|\\+u2026))(?:»|\\+u00[bB][bB]))[.,;)\]}]*$
```
<!-- /rules -->

## The first rows

These rows and their procedures are the ones of `redact-v8`, whose public
reference is their exact statement. Exempt values include every *mask*,
the [guards](#guards) apply, and inline code ends a value of
`header-credential` and `signed-url-param`.

| Rows | What they redact |
| --- | --- |
| `pem-block` | A private key block, from its BEGIN line to its END line |
| `github-stateless-token`, `gitlab-job-token`, `jwt`, `aws-access-key`, `openai-key`, `github-token`, `github-fine-grained-pat`, `gitlab-token`, `liaison-letterbox-token`, `slack-token`, `google-api-key`, `stripe-key`, `huggingface-token`, `npm-token`, `pypi-token`, `tailscale-key`, `age-secret-key`, `grafana-token`, `cloudflare-token`, `gemini-auth-key`, `antiphon-capability-token` | A token of that format, anywhere |
| `signed-url-param` | The signature or the key in the query of a URL |
| `bearer-header`, `header-credential` | The value of `Authorization`, `Cookie`, `X-Api-Key` and the like |
| `json-secret-field` | The value of a JSON key that ends with a credential name |
| `json-schema-default`, `json-secret-object` | The strings of an object under such a key |
| `url-credentials` | The password in `scheme://user:password@host` |
| `cli-flag-secret` | The value of `--token`, `--password` and the like |
| `mysql-p-flag` | The password glued to `-p` in a MySQL command |
| `env-secret-assignment` | The value of `API_TOKEN=…`, `db_password: …` |
| `bare-bearer-token` | A token after the word `Bearer` or `token` |

**Inline code.** When a backtick stands right before the header name of
`header-credential`, and the value does not start with one, a value without
quotes ends at the next backtick of the line: in ``Send `X-Api-Key: …` with
every call``, the text after the code stays readable. A value of
`signed-url-param` always ends at a backtick, as a *link* does.

## The late rows

They run after the first rows, in this order: the key blocks, the shapes in the
order of their table, the command flags, the names, the last shapes.

Distances and lengths here count bytes of UTF-8, except the floor of eight
characters. Letters and digits are ASCII unless a rule says otherwise. In the
patterns of this document, `\s` is a space, `\t`, `\n`, `\f` or `\r`, `\S` is
the rest, and `(?i)` also takes `ſ` for `s` and the Kelvin sign for `k`. *White
space*, in the sentences, is wider: it is what Python takes for `\s` in a text,
the no-break spaces included (the set that *link* leaves out, below). A *line
end* is `\n`, and a line stands between two of them. A *blank* is a space or a
tab, and in [the place](#names) of a named value also a no-break space. A *sign*
is one character that is not a letter or a digit, `é` included. A *name byte* is
a letter, a digit, `_`, `-` or `.`; a *glue byte* is the same without the dot.

### Key blocks

Row `pem-block`. The head of a block is `-----BEGIN PGP PRIVATE KEY BLOCK-----`,
`---- BEGIN SSH2 PRIVATE KEY ----`, the same with `ENCRYPTED` before `PRIVATE`,
or `Private-Lines: ` and a number (PuTTY). Whatever stands before the head does
not count: a diff adds a dash. The block ends with the first of:

- `-----END PGP PRIVATE KEY BLOCK-----` or `---- END SSH2 PRIVATE KEY ----`
  (or its `ENCRYPTED` form), included;
- `Private-MAC:` or `PuTTY-User-Key-File`, not included;
- the next head, not included;
- the end of the text.

The block is replaced whole, even when it holds a marker.

### Shapes

Each line of this table is one row: the rule, its options, its pattern. The
pattern is matched where it starts, from left to right.

- By default the character before the match is not a word character, in the
  Unicode sense of Python's `\b`. A pattern that starts with a sign has no such
  condition.
- `group` marks a row whose credential is the first group of the pattern. In the
  other rows it is the whole match. A credential in a group must not be
  *templated* (see [Values](#values)).
- `closed`: the character after the match is not a letter, a digit or `_`.
- `edge`: the condition on the left is not the default one, see below.
- `check`: the match must pass one more test, see below.

Where the pattern matches but its left side, `closed` or its check refuses, there is
no credential: the search goes on right after the start of that place, so a later
start inside the same text counts. A credential that is exempt, holds a marker or
overlaps one is skipped; there is no other floor than the pattern. After a
credential, skipped or not, the search goes on from its end. A match does not start
before that point.

<!-- rules:shapes -->
```text
slack-token          -                (?:xapp-[0-9]-|xox[cd]-|xoxe[.-](?:xox[bp]-)?)[A-Za-z0-9%/+=_-]{20,}
webhook-url          group,check      (?:hooks\.slack\.com/(?:services|workflows|triggers)|discord(?:app)?\.com/api(?:/v[0-9]+)?/webhooks|webhook\.office\.com/webhookb2|chat\.googleapis\.com/v1/spaces)/([^\s"'<>\\`]{24,256})
telegram-bot-token   closed,edge      :AA[A-Za-z0-9_-]{32,34}
discord-bot-token    -                (?:M[Tjz]|N[DTjz]|O[DT])[AEIMQUYcgk][A-Za-z0-9_-]{21,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}
sendgrid-key         -                SG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{32,}
mailgun-key          closed,edge      key-[0-9a-f]{32}
mailchimp-key        closed,edge      -us[0-9]{1,2}
brevo-key            -                xkeysib-[a-f0-9]{40,}(?:-[A-Za-z0-9]{10,})?|xsmtpsib-[a-f0-9]{40,}(?:-[A-Za-z0-9]{10,})?
resend-key           -                re_[A-Za-z0-9]{8}_[A-Za-z0-9]{20,}
digitalocean-token   -                do[opr]_v1_[a-f0-9]{40,}
shopify-token        -                shp(?:at|ca|pa|ss|ua)_[A-Za-z0-9]{24,}
stripe-key           -                (?:whsec_[A-Za-z0-9+/]{24,}=*|sk_org_[A-Za-z0-9_]{16,})
google-oauth-secret  -                (?:ya29\.[A-Za-z0-9_-]{20,}|GOCSPX-[A-Za-z0-9_-]{20,}|1//0[A-Za-z0-9_-]{30,})
vault-token          -                hv[sbr]\.[A-Za-z0-9_-]{20,}
terraform-token      edge             \.atlasv1\.[A-Za-z0-9_-]{40,}
databricks-token     closed           (?:dapi|dose|dkea)[a-f0-9]{32}(?:-[0-9]{1,2})?
doppler-token        -                dp\.(?:pt|st|ct|sa|scim|audit)\.[A-Za-z0-9._-]{30,}
linear-key           -                lin_(?:api|oauth|wh)_[A-Za-z0-9]{32,}
notion-token         closed           (?:ntn_[A-Za-z0-9]{40,}|secret_[A-Za-z0-9]{43})
figma-token          -                fig(?:[dour]|or|ur|oh)_[A-Za-z0-9_-]{32,}
postman-key          -                PMAK-[a-f0-9]{24}-[a-f0-9]{34}
pulumi-token         closed           pul-[a-f0-9]{40}
newrelic-key         -                (?:NRAK|NRII|NRRA|NRBR)-[A-Za-z0-9_-]{24,}|NRJS-[a-f0-9]{19}
newrelic-key         closed,edge      (?:FFFF)?NRAL
sentry-token         -                sntry[sua]_[A-Za-z0-9+/=_-]{40,}
supabase-key         -                (?:sbp_[a-f0-9]{40}|sbp_v0_[a-f0-9]{40}|sb_secret_[A-Za-z0-9_-]{20,})
planetscale-token    -                pscale_(?:tkn|pw|oauth)_[A-Za-z0-9=._-]{32,}
neon-key             check            (?:napi|npg)_[A-Za-z0-9]{12,}
groq-key             -                gsk_[A-Za-z0-9]{40,}
xai-key              -                xai-[A-Za-z0-9_-]{40,}
replicate-token      -                r8_[A-Za-z0-9]{32,}
perplexity-key       -                pplx-[A-Za-z0-9]{32,}
nvidia-key           -                nvapi-[A-Za-z0-9_-]{40,}
tavily-key           -                tvly-[A-Za-z0-9_-]{20,}
firecrawl-key        closed,edge      fc-[a-f0-9]{32}
langsmith-key        -                lsv2_(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10}
elevenlabs-key       closed           sk_[a-f0-9]{48}
pinecone-key         -                pcsk_[A-Za-z0-9_]{40,}
cerebras-key         -                csk-[a-z0-9]{40,}
jina-key             -                jina_[A-Za-z0-9_-]{48,}
e2b-key              closed           e2b_[a-f0-9]{40}
wandb-key            -                wandb_v1_[A-Za-z0-9_-]{40,}
logfire-token        -                pylf_v[0-9]+_(?:[a-z]{2}_)?[A-Za-z0-9]{40,}
docker-token         -                dckr_(?:pat|oat)_[A-Za-z0-9_-]{20,}
rubygems-key         -                rubygems_[a-f0-9]{48}
crates-token         closed,check     cio[A-Za-z0-9]{32}
nuget-key            closed           oy2[a-z0-9]{43}
atlassian-token      -                (?:AT(?:ATT3|CTT3|STT3)[A-Za-z0-9_=+/-]{40,}|ATBB[A-Za-z0-9]{28,})
gitlab-token         -                gl(?:dt|rt|rtr|ptt|ft|soat|imt|agent|oas|ffct|wt|sr)-[A-Za-z0-9_.=-]{20,}
grafana-token        -                glc_[A-Za-z0-9+/_-]{32,}={0,2}
airtable-token       edge             pat[A-Za-z0-9]{14}\.[a-f0-9]{64}
hubspot-token        -                pat-(?:na|eu|ap)[0-9]-[a-f0-9]{8}-[a-f0-9-]{27}
heroku-key           -                HRKU-[A-Za-z0-9_-]{36,}
netlify-token        -                nf[pcobu]_[A-Za-z0-9]{32,}
vercel-token         -                vc[pkiar]_[A-Za-z0-9]{24,}
fly-token            -                (?:fm(?:1[ar]?|2)_[A-Za-z0-9+/=_-]{60,}|fo1_[A-Za-z0-9_-]{40,})
render-key           -                rnd_[A-Za-z0-9]{24,}
square-token         -                sq0(?:csp|atp|idp)-[A-Za-z0-9_-]{22,}
paypal-token         -                access_token\$(?:production|sandbox)\$[a-z0-9]{16}\$[a-f0-9]{32}
buildkite-token      -                bk(?:ua|ct|at|rt|pat|pt)_[A-Za-z0-9]{36,}
circleci-token       -                CCI(?:PAT|PRJ)_[A-Za-z0-9]{20,}_[a-f0-9]{40}
posthog-key          -                ph[xrsa]_[A-Za-z0-9]{32,}
onepassword-token    -                (?:ops_eyJ[A-Za-z0-9_-]{60,}={0,2}|A3-[A-Z0-9]{6}-(?:[A-Z0-9]{11}|[A-Z0-9]{6}-[A-Z0-9]{5})(?:-[A-Z0-9]{5}){3})
contentful-token     -                CFPAT-[A-Za-z0-9_-]{40,}
dynatrace-token      -                dt0[cers][0-9]{2}\.[A-Z0-9]{24}\.[A-Z0-9]{64}
easypost-key         -                EZ[AT]K[A-Za-z0-9]{54}
typeform-token       -                tfp_[A-Za-z0-9_-]{40,}
readme-key           -                rdme_[a-z0-9]{60,}
adafruit-key         closed           aio_[A-Za-z0-9]{28}
razorpay-key         -                rzp_(?:live|test)_[A-Za-z0-9]{14,}
flutterwave-key      -                FLWSECK(?:_TEST)?-[A-Za-z0-9-]{12,}
duffel-token         -                duffel_(?:live|test)_[A-Za-z0-9_=-]{40,}
shippo-token         -                shippo_(?:live|test)_[a-f0-9]{40}
mapbox-secret        -                sk\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}
openshift-token      -                sha256~[A-Za-z0-9_-]{40,}
k3s-token            -                K10[a-f0-9]{64}::[A-Za-z0-9:._-]{16,}
rancher-token        -                token-[a-z0-9]{5}:[a-z0-9]{50,}
artifactory-token    -                (?:AKCp[A-Za-z0-9]{60,}|cmVmdGtu[A-Za-z0-9+/=]{40,})
sonarqube-token      closed           sq[pau]_[a-f0-9]{40}
azure-client-secret  edge             [0-9]Q~[A-Za-z0-9_~.-]{30,}
aws-bedrock-key      -                ABSK[A-Za-z0-9+/]{80,}={0,2}
aws-secret-pair      group,closed     \[REDACTED:aws-access-key:[0-9a-f]{8}\][^A-Za-z0-9/+=\n]{1,16}([A-Za-z0-9/+]{40})
cohere-key           -                co_api_[A-Za-z0-9]{24,}
age-secret-key       -                AGE-SECRET-KEY-PQ-1[A-Z0-9]{58,}
age-plugin-key       -                AGE-PLUGIN-[A-Z0-9-]{1,32}-1[A-Z0-9]{20,}
tailscale-key        -                (?:tskey|tskeys?)-(?:auth|api|client|webhook|scim)-[A-Za-z0-9-]{16,}
password-hash        -                (?:\$2[abxy]\$[0-9]{2}\$[./A-Za-z0-9]{53}|\$argon2(?:id|i|d)\$v=[0-9]+\$[a-z0-9=,]+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]{16,}|\$(?:1|5|6|7|y|apr1)\$(?:[./A-Za-z0-9=]{1,32}\$){1,2}[./A-Za-z0-9]{22,}|\$P\$[./A-Za-z0-9]{31}|\{S?SHA(?:256|512)?\}[A-Za-z0-9+/]{27,}={0,2})
scram-secret         -                SCRAM-SHA-(?:1|256)\$[0-9]+:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+
pem-base64           -                LS0tLS1CRUdJTiB(?:QUklW|SU0Eg|FQyBQ|FTkNS|PUEVO|EU0Eg|QR1Ag)[A-Za-z0-9+/]{20,}={0,2}
url-credentials      group,edge,check ://([A-Za-z0-9_~.-]{16,})@
url-credentials      group,edge,check ://[^\s:/"'<>\\`]{0,64}:([^\s"'<>/\\`]{4,128})@[A-Za-z0-9\[][A-Za-z0-9.\[\]-]*
url-credentials      edge             @(?:tcp|unix)\(
netrc-password       group,check      login\s+\S+\s+(?:account\s+\S+\s+)?password\s+(\S{4,})
pgpass-password      group,edge,check (?::543[23]:|:6432:|:\*:)[^\s:]{1,64}:[^\s:]{1,64}:([^\s:"']{4,})(?:["']|\s*(?:\n|$))
openssl-pass         group,edge       pass:([^\s"']{4,})
twilio-key           closed           SK[0-9a-f]{32}
facebook-token       edge             EAA[A-Za-z0-9]{100,}
firebase-key         edge             :APA91b[A-Za-z0-9_-]{100,}
amazon-token         -                amzn\.mws\.[0-9a-f-]{36}|amzn1\.oa2-cs\.v1\.[0-9a-f]{64}
launchdarkly-key     closed,edge      (?:sdk|api)-[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}
plaid-token          -                access-(?:sandbox|development|production)-[0-9a-f-]{36}
atlassian-token      -                ATTA[A-Za-z0-9]{60,}
asana-token          closed,edge      [12]/[01][0-9]{9,}(?:/[0-9]{10,})?:[a-f0-9]{32}
webhook-url          group            hooks\.zapier\.com/hooks/catch/([0-9]+/[A-Za-z0-9]+)
cloudflare-token     -                v1\.0-[a-f0-9]{24}-[a-f0-9]{100,}
grafana-token        -                eyJrIjoi[A-Za-z0-9+/_-]{40,}={0,2}
sourcegraph-token    -                sgp_(?:[A-Za-z0-9]+_)?[A-Za-z0-9]{40,}
deno-token           -                dd[pow]_[A-Za-z0-9]{36,}
trigger-key          -                tr_(?:dev|prod|stg|pat|preview)_[A-Za-z0-9]{16,}
inngest-key          -                signkey-(?:prod|test|branch)-[a-f0-9]{32,}
polar-token          -                polar_[a-z]{2,4}_[A-Za-z0-9]{32,}
paddle-key           -                pdl_(?:live|sdbx)_apikey_[A-Za-z0-9_]{40,}
mollie-key           closed,edge,check (?:live|test)_[A-Za-z0-9]{30}
honeycomb-key        -                hc(?:[abx]ik|amk)_[a-z0-9]{40,}
axiom-token          -                xa[ap]t-[0-9a-f-]{36}
runpod-key           -                rpa_[A-Z0-9]{36,}
prefect-key          -                pn[ub]_[A-Za-z0-9]{36}
infracost-key        closed,edge      ico-[A-Za-z0-9]{32}
octopus-key          closed,edge,check API-[A-Z0-9]{26,}
zoho-token           closed           1000\.[0-9a-f]{32}\.[0-9a-f]{32}
bitwarden-token      edge             0\.[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\.[A-Za-z0-9]{24,}:[A-Za-z0-9+/=]{20,}
paseto-token         -                v[1-4]\.(?:local|public)\.[A-Za-z0-9_-]{32,}(?:\.[A-Za-z0-9_-]+)?
pem-block            -                (?:b3BlbnNzaC1rZXktdjE|MII[A-Za-z0-9+/]{1,3}(?:IBAAK[A-Za-z0-9+/]{2}|gIBADANBgkqhkiG9w0BAQEFAAS|QIBADANBgkqhkiG9w0BAQEFAAS)|MIGHAgEAMBMGByqGSM49|MIG2AgEAMBAGByqGSM49|MHcCAQEEI|MIGkAgEBBD|MC4CAQAwBQYDK2V)[A-Za-z0-9+/]*(?:(?:\r?\n|\\n)[ \t]*[A-Za-z0-9+/=]{4,})*={0,2}
basic-auth           group,check      (?i)basic[ \t]+([A-Za-z0-9+/]{8,}={0,2})
sql-password         group            (?i)identified[ \t]+(?:with[ \t]+\S+[ \t]+)?by[ \t]+(?:password[ \t]+)?["']([^"'\n]{4,})["']
login-call           group,check      (?i)(?:connect|connection|login|auth|basic_?auth|basicauthentication|passwordauthentication|passwordcredentials?|userpassword|networkcredential|credentials|pdo|plain|create_?user|authenticate)[ \t]*[=:]?[ \t]*[(\[](?:[^()\[\]"'\n]{0,80},[ \t]*|["'][^"'\n]{0,120}["'],[ \t]*)?["'][^"'\n]{1,80}["'],[ \t]*["']([^"'\n]{6,})["']
piped-password       group            echo[ \t]+(?:-n[ \t]+)?["']?(?:[a-z_][a-z0-9_-]*:)?([^"'\s|]{6,})["']?[ \t]*\|[ \t]*(?:[^|\n]{0,160}--password-stdin|sudo[ \t]+(?:-[A-Za-z]+[ \t]+)*-S|(?:sudo[ \t]+)?passwd[ \t]+--stdin|(?:sudo[ \t]+)?chpasswd|(?:sudo[ \t]+)?cryptsetup|gpg[^|\n]{0,120}--passphrase-fd)
cli-flag-secret      group            (?:htpasswd[ \t]+-[A-Za-z]*b[A-Za-z]*[ \t]+(?:-[A-Za-z]+[ \t]+)*\S+[ \t]+\S+|mc (?:alias[ \t]+set|config[ \t]+host[ \t]+add)[ \t]+\S+[ \t]+\S+[ \t]+\S+|rabbitmqctl[ \t]+(?:add_user|change_password)[ \t]+\S+)[ \t]+["']?([^\s"']{4,})
cookie-flag          group,edge,check [ ](?:--cookie|-b)[ \t=]+["']([^"'\n]{16,})["']
named-secret         group,check      (?i)cl(?:é|e)s?[ \t]+(?:d['’]|de[ \t]+)?(?:api|secr(?:è|e)te|priv(?:é|e)e|acc(?:è|e)s|chiffrement|licence|ma(?:î|i)tre)[^\n:=]{0,24}[:=][ \t]*["'«`]?[ \t]*([^\s"'»`]{12,96})
named-secret         group,check      (?i)jeton[^\n:=]{0,24}[:=][ \t]*["'«`]?[ \t]*([^\s"'»`]{12,96})
jwk-private          group,edge       "[dk]"\s*:\s*"([A-Za-z0-9_-]{32,})"
```
<!-- /rules -->

**Edges and checks**, by rule:

| Row | Condition |
| --- | --- |
| `telegram-bot-token` | Starts with the 8 to 10 digits before the pattern, not after a letter or digit |
| `mailchimp-key` | Starts with the 32 lowercase hex digits before the pattern, not after a letter or digit |
| `terraform-token` | Starts with the 14 letters and digits before the pattern, not after a letter or digit |
| `newrelic-key` (`NRAL`) | Starts with the 28 to 40 lowercase letters and digits before the pattern, as many as there are, not after a letter or digit |
| `azure-client-secret` | Starts with the 3 letters, digits, `_`, `~`, `.` or `-` before the pattern, not after a letter or digit |
| `firebase-key` | Starts with the 11 to 22 glue bytes before the pattern, as many as there are, not after a letter or digit |
| `mailgun-key`, `firecrawl-key`, `facebook-token`, `launchdarkly-key`, `asana-token`, `mollie-key`, `infracost-key`, `octopus-key` | Not after a glue byte |
| `airtable-token`, `bitwarden-token` | The default edge |
| `neon-key`, `crates-token`, `octopus-key` | The match holds a digit |
| `webhook-url`, first row | The credential holds a digit |
| `mollie-key` | After the first five characters, the match holds two separate numbers, or one digit and *mixed case* |
| `url-credentials`, first row | No condition on the left. The credential passes the *opaque* test |
| `url-credentials`, second row | No condition on the left. The credential is not `PASS`, `PASSWORD`, `PASSWD`, `PWD`, `SECRET`, `TOKEN` or `PASSPHRASE`, and does not start with 1 to 5 digits then `?`, `#`, `&` or the end |
| `url-credentials`, third row | The credential stands before the pattern: 4 to 128 bytes back to a `:`, without white space, a quote, a backtick or `/`. It is not one of the words above |
| `netrc-password`, `pgpass-password` | The credential passes the *password* test. `pgpass-password` has no condition on the left |
| `openssl-pass` | `-pass` stands in the 10 bytes before the pattern |
| `basic-auth` | The credential is base64 of valid UTF-8 without control characters, with a `:` that is not the last byte |
| `login-call` | The credential passes the *password* test as a quoted value. When the text matched starts with `connect(`, `connection(`, `plain(` or `auth(`, in any case, with nothing but blanks before the `(`, it is also *mixed* |
| `cookie-flag` | `curl` stands in the 400 bytes before the pattern, and the credential holds a `=` after its first character |
| `named-secret` | The credential passes the *password* test |
| `jwk-private` | `"kty"` stands less than 2048 bytes before or after the start of the pattern |

### Command flags

Row `cli-flag-secret`. These commands take a credential after a short flag. The
second column is the letters of the flag. With a separator, the flag takes
`user<separator>password` and only the password is the credential; the flags
`--user`, `--proxy-user` and `--auth` count too.

<!-- rules:commands -->
```text
curl            uU  :
sshpass         p
redis-cli       a
docker login    p
podman login    p
registry login  p
nerdctl login   p
az login        p
mongo           p     start
mongosh         p
mongodump       p
mongorestore    p
mongoexport     p
mongoimport     p
mongostat       p
mysql           p     glued
mysqldump       p     glued
mysqladmin      p     glued
mysqlimport     p     glued
mysqlcheck      p     glued
mysqlpump       p     glued
mysqlsh         p     glued
mariadb         p     glued
mariadb-dump    p     glued
mariadb-admin   p     glued
mariadb-import  p     glued
mariadb-check   p     glued
sqlcmd          P
cqlsh           p
ldapsearch      w
ldapmodify      w
ldapadd         w
ldapwhoami      w
mosquitto_pub   P
mosquitto_sub   P
smbclient       U   %
rabbitmqadmin   p
ipmitool        P
ftp             u   , start
httpie          a   : start
http            a   : start
zip             P
unzip           P
ssh-keygen      NP
```
<!-- /rules -->

- The command is a word of the text: no word character before it, a blank after
  it. A command marked `start` is also a common word. It counts only where a
  command can start: at the start of the text, after `;`, `|`, `&`, `(`, `$`,
  `#`, `>`, a quote, a backtick or a line end, blanks aside, or after the word
  `sudo`, `time`, `then`, `do`, `else`, `nohup`, `env` or `--` and a blank. That
  word is the whole run of name bytes: `---` is not `--`.
- A command marked `glued` takes only a value glued to its flag. After a blank or
  `=`, `-p` asks for the password and the next word is something else, such as
  the name of a database. The search goes on at that word, which can be a flag
  itself: `mysql -p -p'…'` gives a password.
- Its flags are looked for in the 1024 bytes from its first letter, and before
  the next command of the table; a command inside the value of a flag does not
  count, and a value does not start at one. They stop earlier at `;`, `|`, a
  backtick, a line end without a `\` before it, `&&`, an `&` after a space, a
  `)` that the command did not open, or the quote that opened right before the
  command (the same quote, with the same number of `\` before it). No value
  starts where the command stops, nor at the `\` of the quote that stops it.
- A flag is a blank, `-` and one of the letters, or a long flag followed by a
  blank or `=`. Its value starts right after it, or after one blank or `=` and
  more blanks. The value is read as for a name (below), as a configuration line.
  Where the command stops does not end a value: without quotes, `-p word;ls` is
  read up to the white space, as the value of `--password` is. The search for
  flags goes on after the value, and nothing inside it stops the command.
- With a separator, the user is what stands before its first occurrence in the
  value. When the value has none but a separator follows it at once, after its
  closing quote if it has one, the user is the whole value. A value without a
  separator in either place is skipped, and so is a value glued to the flag whose
  user holds a `=`.
- The password is the rest of the value. When nothing is left there, it is the
  value read right after: after the separator that follows the value, or after
  the closing quote. The shell joins the two in `me:'…'`, `"$USER":'…'` and
  `'me:'"…"`. That place is within reach of the flags, as above, with what
  stands inside the first value left out: `;` does not stop `"a;b":'…'`.
- The credential has 6 characters or more, is not exempt, holds no marker, is
  not *templated*, not a *path*, not a *numeric*, not only digits, and not a
  *port mapping*. A value without a separator that is glued to its flag and not
  in quotes passes the *password* test. A value without a separator that stands
  after a blank and not in quotes does not start with `-`.

### Names

Row `named-secret`: a value that its name says is a credential. It knows more
names than the first rows, in more places.

**The name.** A name is a run of at most 96 name bytes that holds one of the
*anchors*, in any case: in the text as it is, before the name is normalized. A
run is read once. It does not start before the end of the last credential found.
When a `\` stands before a run that starts with `n`, `r`, `t`, `b` or `f`, that
letter is part of the escape and not of the name.
`${NAME:?` is an expansion, not a name. Nor is the rule that a marker names, the
`named-secret` of `[REDACTED:named-secret:edfd3fa2]`.

To *normalize* a name: `-`, `.`, `_` and space become `_`, once, and none stays
at either end; letters become lowercase; a `_` is added before an uppercase
letter that follows a lowercase one, that follows a digit and precedes a
lowercase one, or that follows an uppercase one and precedes a lowercase one.
`dbPass`, `DB-PASS` and `db.pass` are `db_pass`.

A name *ends with* a word when the word is the whole name, or its end after a
`_`. The *kind* of a normalized name is the first that applies:

1. While its last part, after the last `_`, is a number or a *qualifier*, that
   part goes, unless it is the whole name. Then the digits at the end go, unless
   a `_` or nothing would stand there.
2. It ends with `token` after a *not a token* word, or with `pass` after a *not
   a password* word: no kind.
3. It ends with a *strong* word, or its last letters are a *glued* word:
   *strong*.
4. Its last part is a *holder* followed by `pass` or `pwd`: *strong*.
5. Its last part is `salt`, `pepper`, `dsn`, `auth` or `pat`: *weak*.
6. Its last part is `mnemonic` or `seedphrase`, or it ends with `seed_phrase`:
   *words*.
7. It ends with `key` after at least one other part, and that part is not a *not
   a secret key* word: *weak*.

`passe` after `mot de ` is strong, whatever stands before `mot`. `key` alone after
one space and a *label* word (at most 15 letters) is strong: `API key: …`. The name
then starts at `mot` or at the label. Both hold in any case, and at the end of a key
of a structured value too.

<!-- rules:names -->
- *anchors*: `pass`, `pwd`, `secret`, `token`, `key`, `credential`, `mdp`, `salt`, `pepper`, `psk`, `_dsn`, `_auth`, `jwt`, `bearer`, `mnemonic`, `seed_phrase`, `seedphrase`, `pw`, `_pat`, `contrasena`, `passwort`, `kennwort`, `masterauth`.
- *qualifiers*: `value`, `val`, `string`, `str`, `b64`, `base64`, `hex`, `raw`, `plain`, `plaintext`, `prod`, `production`, `dev`, `staging`, `stage`, `test`, `live`, `old`, `new`, `prev`, `previous`, `next`, `current`, `confirm`, `confirmation`, `default`, `enc`, `encrypted`, `main`, `backup`, `v1`, `v2`, `v3`.
- *not a token*: `pad`, `eos`, `bos`, `unk`, `sep`, `mask`, `cls`, `stop`, `start`, `end`, `special`, `max`, `min`, `num`, `total`, `per`, `last`, `first`, `cancel`, `cancellation`, `first_token`, `current`, `image`, `audio`, `text`, `prompt`, `completion`, `input`, `output`.
- *not a password*: `render`, `shader`, `shadow`, `geometry`, `lighting`, `light`, `compute`, `depth`, `color`, `blur`, `bloom`, `post`, `forward`, `deferred`, `compiler`, `optimization`, `opt`, `first`, `second`, `third`, `final`, `multi`, `single`, `two`, `one`, `boarding`, `bus`, `ski`, `season`.
- *strong*: `password`, `passwd`, `passphrase`, `passcode`, `passwort`, `kennwort`, `contrasena`, `pass`, `pwd`, `mdp`, `mot_de_passe`, `motdepasse`, `secret`, `token`, `apikey`, `api_key`, `access_key`, `accesskey`, `secret_key`, `secretkey`, `private_key`, `privatekey`, `master_key`, `masterkey`, `preshared_key`, `psk`, `credential`, `credentials`, `jwt`, `bearer`, `rootpw`, `bindpw`, `pw`, `masterauth`, `encryption_key`, `signing_key`, `account_key`, `shared_access_key`, `auth_key`, `authkey`, `license_key`.
- *glued*: `password`, `passwd`, `passphrase`, `apikey`, `secretkey`, `privatekey`, `accesskey`, `authtoken`, `clientsecret`, `accesstoken`.
- *holder*: `db`, `user`, `root`, `admin`, `smtp`, `mail`, `imap`, `ftp`, `sql`, `pg`, `redis`, `store`, `key`, `require`, `my`, `http`, `proxy`, `ldap`, `bind`, `app`, `login`, `auth`, `ssh`, `rcon`, `web`, `database`, `master`, `old`, `new`.
- *not a secret key*: `public`, `pub`, `primary`, `foreign`, `partition`, `sort`, `cache`, `object`, `s3`, `hash`, `range`, `map`, `json`, `group`, `row`, `index`, `unique`, `i18n`, `translation`, `trans`, `lang`, `label`, `routing`, `message`, `event`, `composite`, `idempotency`, `dedupe`, `deduplication`, `dedup`, `lookup`, `registry`, `host`, `known`, `hot`, `short`, `shortcut`, `react`, `query`, `lock`, `queue`, `column`, `col`, `field`, `table`, `db`, `entity`, `parent`, `child`, `node`, `metric`, `tag`, `config`, `setting`, `settings`, `option`, `param`, `header`, `attr`, `attribute`, `property`, `prop`, `item`, `record`, `document`, `doc`, `file`, `path`, `storage`, `bucket`, `redis`, `memcache`, `memo`, `session`, `state`, `store`, `sorting`, `order`, `filter`, `search_results`, `surrogate`, `natural`, `business`, `job`, `task`, `issue`, `project`, `jira`, `ticket`, `space`, `license_plate`, `arrow`, `enter`, `escape`, `any`, `press`, `which`, `error`, `log`, `trace`, `span`, `context`, `locale`, `resource`, `dictionary`, `dict`, `enum`, `test_case`, `commit`, `build`, `artifact`, `image`, `layer`, `asset`, `content`, `version`, `release`, `component`, `ssh`, `host_key`, `restore`, `finding`, `claim`, `topic`, `subscription_topic`, `feature`, `flag`, `experiment`, `thread`, `conversation`, `request`, `client_request`, `dns`, `zone`, `site`, `recaptcha_site`, `publishable`, `pk`, `websocket`, `socket`, `kms`, `gpg`, `pgp`, `signing_public`, `id`, `answer`.
- *label*: `api`, `access`, `secret`, `private`, `master`, `auth`, `encryption`, `signing`, `license`, `account`, `preshared`, `deploy`, `admin`, `service`.
- *reader*: `get`, `find`, `fetch`, `read`, `load`, `lookup`, `resolve`, `validate`, `check`, `verify`, `compare`, `generate`, `create`, `make`, `new`, `test`, `is`, `has`, `need`, `require`, `parse`, `decode`, `delete`, `remove`, `revoke`, `list`, `show`, `print`, `log`, `describe`, `it`, `on`, `handle`, `use`, `refresh`, `rotate`.
<!-- /rules -->

**The place.** Here, and in the patterns that name a place, a *blank* is a space, a
tab, U+00A0 or U+202F: French puts a no-break space before a colon, as in `Mot de
passe : …`. A name in quotes (`"`, `'` or a backtick, with the same number of `\`
before both, at most 63) ends after its closing quote. Other words can stand before
the name in the quotes, as in `"AWS secret access key"`: at most 64 bytes of name
bytes, spaces and characters beyond ASCII, the last one a space. The name is then
all the text in the quotes, read as the key of a structured value is: for its kind,
for the guards, and for what stands before it. The 128 bytes after the name say
where the value starts. The first case that applies decides:

1. `>`: the value is the text of the element, if `<` stands right before the
   name, or `=` right before a name in quotes. Otherwise there is no value.
2. `<`: the value is the text of the next element, if *tag pair* matches.
   Otherwise there is no value.
3. `(`: the value is the quoted argument, blanks aside, unless the last part of
   the name after a `.`, normalized, starts with a *reader* word. A name in
   quotes without a `.` has no value here.
4. A line end, `\r`, `,`, a blank, a quote or `\`, when `:` or `=` stands before the
   name, blanks and quotes aside: the value follows *pair value*, if it matches.
   `- name: DB_PASS` and `value: …` on the next line are such a pair.
5. `,` after a name in quotes that follows `(` or `,`, blanks aside: the value is
   the quoted text after it.
6. *typed value* matches: the quoted text after it.
7. *fallback* matches: the quoted text after it.
8. *assignment* matches: the value after it, but none if the next character is
   `=`, `~` or `:`. It is a *configuration line* when the name has no quotes and
   no lowercase letter, and the sign is `=`, `:=` or `=>`.
9. *table* matches after a name without quotes: a cell.
10. *prose* matches: a word of a sentence.
11. A blank: the quoted text after the blanks, in any quote, escaped or not (in
    backticks it is inline code, and counts as a word of a sentence); or, without
    quotes, the value after the blanks when the name starts with `-`, when *caller*
    matches the 24 bytes before a name without quotes, or when the name ends with
    `requirepass` or `masterauth`. It is a configuration line when the name does
    not start with `-` and has no lowercase letter.

**Reading the value**, in at most 1024 bytes:

- The text of an element ends at the next `<`, and loses its outer white space.
  It counts as quoted.
- One letter of `bBrRfFuU@$` before a `"` or `'` is skipped, then *block scalar*
  if it matches.
- A value in quotes ends on its line, at the same quote with the same number of
  `\` before it. With fewer, there is no value.
- Without quotes the value ends at white space, a quote, a backtick, `\` or `<`.
  It also ends at `;` or `,`, except on a configuration line; at `&` or `#` when
  `?` or `&` stands before the name; at `|` in a table cell; at `│` or `┃`. It
  has at most 256 bytes: a longer one is no value. Then `,`, `;`, `)`, `]` and
  `}` go from its end. A value that starts with `\` and no quote is no value.
- In a sentence, `!`, `?` and `.` go from the end of a value without quotes.

**The test.** The value is eligible, not *templated*, not a
[reference](#guards) and not a [handle](#guards). A value after a strong name
passes the *password* test and is no *test result*. After a weak name it passes
the *opaque* test. After a *words* name it is a list of 12 to 24 words of 3 to 8
lowercase letters. In a sentence the value is also *mixed*, except after a
*words* name.

### Last shapes

Same table, same conditions as the [shapes](#shapes), for what every other row left.
A row that masks a value whole leaves alone a value that holds a marker. A shape that
ran before it would leave readable the rest of a value such as
`API_TOKEN=<token>:<more>`.

<!-- rules:last-shapes -->
```text
warden-token         -                (?:wds|wdt|cws)\.[A-Za-z0-9_-]{40,}
memoire-token        -                mem_[a-f0-9]{40,}
```
<!-- /rules -->

### Values

- *mixed case*: more than three times, a lowercase letter then an uppercase one.
- *wordy*: every piece between `-`, `_`, `.`, `:`, `/`, space and `,` is letters
  then digits, at most 20 letters without mixed case and at most 8 digits, and at
  most 2 digits after two letters or more.
- *led*: the value is itself a `name=value` or `name:value`. The name starts with
  a letter, `_` or `-`, has two characters or more of letters, `_`, `-` and,
  after a first `_` or `-`, digits. Something follows the sign, and it is not a
  second `=`.
- *mixed*: two separate numbers; or a digit and one of `!@#$%^&*+=~?`, the `!`
  and `?` at the end aside; or mixed case.
- *password*: the value has 4 letters and digits or more, no white space, and
  matches none of *code*, *path*, *email*, *validator*, *numeric*, *date* and
  *file*. On a configuration line without quotes, it is also no *dotted* name,
  and nothing more is asked. Elsewhere, all of this too:
  - it holds a letter and a digit, or one of `!@#%^&*+=~$?` with fewer signs than
    letters and digits, or mixed case;
  - it is not led, not wordy, and does not hold `...`;
  - it holds none of `(){}[]|<>,;`, unless it is quoted and holds a digit, an
    uppercase letter and a lowercase one.
- *opaque*: without a `base64:` prefix, the value has 16 bytes or more, matches
  *token*, holds no `:`, is no *path*, *file*, *uuid*, *date* and not wordy, and
  holds two letters and two digits, or mixed case.
- *test result*: the name is `pass` alone, in any case, the value has no quotes,
  and one of these holds: the name is `PASS`; the value has no digit; it has no
  uppercase letter; its letters are all uppercase; it holds `_`, `-`, `/` or `:`;
  it starts with `Test`.

<!-- rules:patterns -->
```text
tag pair            ^</(?:name|key)>\s*<(?:value|string)>
pair value          (?i)^(?:,\s*\\*"[a-z_]+\\*"\s*:\s*(?:true|false|null|\\*"[a-z_]{0,16}\\*")){0,2}\s*,?\s*(?:-\s*)?(?:\\*["'])?(?:value|defaultvalue|default_value|content|val)(?:\\*["'])?\s*[:=]\s*
typed value         ^(?:[ \t\x{a0}\x{202f}]*[?!]?:[ \t\x{a0}\x{202f}]*|[ \t\x{a0}\x{202f}]+)[A-Za-z_][A-Za-z0-9_.<>\[\]| ]{0,40}[ \t\x{a0}\x{202f}]=[ \t\x{a0}\x{202f}]*
fallback            ^[ \t\x{a0}\x{202f}]*\]?\)?[ \t\x{a0}\x{202f}]*(?:\|\||\?\?|\?:|or)[ \t\x{a0}\x{202f}]*
assignment          ^[ \t\x{a0}\x{202f}]*\]?[ \t\x{a0}\x{202f}]*(?:=>|:=|=|:)[ \t\x{a0}\x{202f}]*
table               ^[ \t\x{a0}\x{202f}]*(?:\||│|┃|\t)[ \t\x{a0}\x{202f}]*
prose               ^["'`*]{0,3}[ \t\x{a0}\x{202f}]+(?:is|est|was|are)[ \t\x{a0}\x{202f}]*:?[ \t\x{a0}\x{202f}]*
caller              (?:^|[\s;])(?:ENV|SetEnv|config|fastcgi_param|uwsgi_param|set|SET|\\set|config set|CONFIG SET|requirepass|masterauth)[ \t]+$
block scalar        ^[|>][-+]?[ \t]*\r?\n[ \t]+
templated           \$\{|\$\(|\{\{|<%|%\(|#\{|^\$[A-Za-z_]|\$[A-Z_]{3,}|^[%@&][A-Za-z_.-]+%?$|^\*[A-Za-z0-9_.-]+\*?$|\*\*|^%[-0-9.]*[a-z]$
code                ^process\.env\.|\|\||&&|\?\?|\(\)|=>|->|::|\)\.|</|^[A-Za-z_$][A-Za-z0-9_$.]*[(\[]|[)\]];?$
path                ^(?:[A-Za-z]:[\\/]|~?/|\.{1,2}/)|://|^[a-z0-9_.@-]+(?:/[a-z0-9_.@-]+)+$
file                (?i)\.(?:pem|key|crt|cer|json|ya?ml|txt|p12|pfx|jks|php|jsx?|tsx?|py|go|rb|java|env|conf|cfg|ini|toml|md|html?|sh|gpg|age|enc|log|local|internal|com|org|net|io|fr)$
email               ^[A-Za-z0-9._%+-]+(?:@|%40)[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?:%2F|$)
uuid                ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$
date                ^[0-9]{4}-[0-9]{2}-[0-9]{2}|^[0-9]{1,2}[:/][0-9]{2}[:/]
token               ^[A-Za-z0-9+/=_.:~-]+$
validator           ^[a-z_]+(?::[A-Za-z0-9_,.]+)?(?:\|[a-z_]+(?::[A-Za-z0-9_,.]+)?)+$
numeric             ^(?:[-+]?(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][-+]?[0-9]+)?|[-+]?[0-9]+[eE][-+]?[0-9]+|v?[0-9]+(?:\.[0-9]+){2,})$
dotted              ^[A-Za-z_$][A-Za-z0-9_$]*(?:(?:\??\.|->)[A-Za-z_$][A-Za-z0-9_$]*)+$
port mapping        ^(?:.+:)?[0-9-]+:[0-9-]+(?:/[a-z]+)?$
```
<!-- /rules -->

A pattern applies where it starts, `^` being the start of the value or of the
place, and `$` its very end: a line feed there is a character like any other.
*templated*, *code*, *path*, *file*, *email* and the patterns of the
[guards](#guards) look anywhere in the value, or in the name, where they have no `^`
or `$`.

## Structured values

A JSON value is walked: every key and every string goes through the text rows. In
`full-1` a key can also redact its value:

1. A string or a number under a key that ends with a credential name is
   redacted whole (`json-secret-field`), as in `redact-v8`, unless a guard
   applies.
2. Under such a key, the strings of an object are redacted whole
   (`json-schema-default`, `json-secret-object`), as in `redact-v8`. A guard can
   apply to `json-secret-object`; `json-schema-default` has none.
3. A string of an object in which the rows above and the text rows found nothing,
   the [last shapes](#last-shapes) aside, is tested as a quoted value after the name
   of its key (`named-secret`). When it passes, it is redacted whole. Under
   `value`, `Value`, `defaultValue`, `default_value` or `content`, it is also
   tested after the string under `name`, `key`, `Name` and `Key` of the same
   object. A value over 1024 bytes and a name over 96 are not tested.

**Keys that become the same.** An object keeps all its entries. Two of its keys can
redact to one text: a raw token beside the marker that an earlier run left for it. A
key that the text rows leave as it was keeps its name. The others are named after
that, in the order of the code points of their original text: each gets its redacted
text or, when another entry has that name, the text followed by the first free `#2`,
`#3`, and so on. The key as it was decides how its value is read, not its new name.

## Guards

A wrong mask has a cost: a tool that loses the cursor of a list, or the reason of
an error, cannot make its next call. So the rows that read a name leave a value
readable when its own form, or its whole name, says that it is no credential. A
value that can be one by chance stays masked. The rows that know a token by its
format never ask: a GitHub token under `nextPageToken` is masked. Only a
[short-lived link](#short-lived-links) stays readable for every row.

A guarded value is dropped as if it had not been found.

| Row | It leaves readable |
| --- | --- |
| `header-credential` | The value without the backticks, `.`, `,`, `;`, `)`, spaces and tabs around it, when it is a *reference*, or a *template* value once the letters that stand before the value (`Bearer`), blanks, quotes and backticks aside, are put before it with a space; the value of a CSRF header |
| `json-secret-field` | A *reference*, a *handle*, an *error sentence*, a *document handle* |
| `json-secret-object` | A *reference*, a *handle*, an *error sentence*; a *wordy* value without a digit under `message`, `msg`, `error`, `reason` or `detail`, in any case; the same under `code` or `rule` when a *message* stands beside it |
| `env-secret-assignment`, `cli-flag-secret` | A *reference*; an *opened* reference or a *call*, when no quote, backtick or `\` stands right before the value; a *handle*, unless the name and the value are only separated by `:` |
| `env-secret-assignment` | Also a *setting* |
| `bare-bearer-token` | A *handle*, under the same condition |
| `named-secret` | A *reference*, a *handle*; a *document handle* when the name is a key: a `"` and a `:` stand between it and the value, and nothing else but quotes, `\` and white space |

A guard applies to every row of that name, the first and the late ones.

In a text, the name of a value is the run of name bytes before it, at most 24 bytes
away, without the dashes at its start. Characters beyond ASCII count in that run,
but not as its last one: the name in `"clé_token": …` is `clé_token`, not `_token`.
It has at most 96 bytes. For `bare-bearer-token` that
run holds the word `Bearer` or `token` itself: it is `starting-token` in
`--starting-token x`, and `Bearer` in `page_token: Bearer x`. For `named-secret`
it is the name that the row read, with the dashes at its start: `-_token` is not
`_token` written exactly so. In a structured value it is the key.

- *reference*: *template* matches a value that holds `<`, `{` or `$`; or *shell
  expansion*, *elsewhere*, *placeholder* or *regular expression* matches.
- *handle*, by the normalized name:
  - a *csrf* name;
  - a *cursor* or a *request* name with a lowercase letter: `PAGE_TOKEN` is a
    setting and stays masked;
  - `clientToken`, `ClientToken`, `lockToken` or `LockToken`, written exactly so,
    when the value is a UUID: `client_token` is the token of Vault;
  - a *describing* name, when the value is a *plain word*;
  - a *variable* name, when the value is a *plain setting*;
  - an *address* name, when the value is a *plain address*;
  - a *kubernetes object* name, when the value is a *plain label*;
  - a *systemd load* name, when the value is a *loaded path*;
  - `ImportCredential`, written exactly so, when the value is an *imported name*;
  - `_token` written exactly so, the field of a form;
  - `credentials`, when the value is `same-origin`.
- *setting*: what a configuration, a program, a test or a table of credentials
  holds beside the name of a credential: where the credential is, what kind it is,
  or that it is none. When the name and the value are only separated by `:`, the
  name is a user and the value its password: no such value is a setting. Any
  other value is one when it matches *sealed*, or when it has at most 200 bytes
  and meets one of these:
  - it matches *credential kind*: `access_key`, `stored-access-token`. People type
    `my-secret-key` and `staging-password` as real ones, so they stay masked;
  - it matches *credential variable*, and *credential word* matches in it:
    `REDIS_PASSWORD`;
  - it matches *vault field*, and not *plain names*: `GitHub bot:token`. Only
    plain names between the `:`, as in `service_account:secret`, can be a user and
    its password;
  - it matches *absolute path* or *relative path*: no part of a path mixes letters
    and digits as a token does;
  - it matches *printing command*, and *typed argument* does not match in it. A
    quote inside the command ends the value, as in `"$(cat "$FILE")"`;
  - it matches *test value*;
  - a quote, a backtick or `\` stands right before it and it matches *joined
    code*, the code after a string that ends with the name: `"?token=" + token, `;
  - none of these signs stands right before it, and it matches *yaml tag*;
  - none of these signs stands right before it, a `:` touches the end of the name,
    and it matches *state*: `API_KEY: refreshed=2027-01-02`, but neither
    `API_KEY : refreshed=2027-01-02` nor `API_KEY=refreshed=2027-01-02`. A lone
    word is no state: in `db_password: encrypted` it can be the password.
- *document handle*: a UUID under the exact name `secret`, in any case, without
  an *owner* beside it: a key whose normalized name matches *owner* (`client_id`,
  `webhook`, `algorithm`). In a structured value, the keys of the same object and
  all the keys that lead to it are looked at. In a text, the keys in the 256
  bytes before and after the value are. The row `named-secret` does not look for
  an owner: `json-secret-field` read the value first.
- A key of a text is the name before a `:`, read as the name of a value is, when a
  `"` stands between the two.
- *message*: a key `message`, `msg`, `reason` or `detail`, in any case. In a
  structured value it is in the same object. In a text it is in the 512 bytes
  before the value, after the last `{`, or in the 512 bytes after it, before the
  first `}`.
- *error sentence*: a value of at most 200 bytes. Its words are what white space
  separates, a lone `'` too. Without the `.,:;!()"'` around it, no word holds both letters and digits, more than three digits or more than
  one sign. One word is a *verdict* and one a *subject*. A word right after `is`
  or `are` is a *verdict*: `the password is …` tells the password.

### Short-lived links

A tool prints a signed link to be opened now, and without its signature it opens
nothing. When the link says that it stops working within the hour, every row of
both profiles leaves the values that sign it readable. They give no access to
anything else: the id of a key, a session token without its secret key, and a
signature for this link only.

- A link is a *link* match, up to the next *link start* inside it. Its
  parameters stand after its first `?`, between *link separators*. A name ends at
  the first `=`.
- *lifetime name* matches once in the whole link, and that match is the exact
  name of a parameter: `X-Amz-Expires` or `X-Goog-Expires`. Its value matches
  *lifetime*: 1 to 3600 seconds.
- The values that sign the link are those of `X-Amz-Credential`,
  `X-Amz-Signature` and `X-Amz-Security-Token` with `X-Amz-Expires`, and those of
  `X-Goog-Credential` and `X-Goog-Signature` with `X-Goog-Expires`, written
  exactly so. The value of `X-Amz-Signature` or `X-Goog-Signature` matches
  *signature*: 64 hexadecimal digits or more. The others match *link value*.
- The link has such a signature. Without one it opens nothing, and what stands
  under these names can be any credential: the link is masked as any other.
- What a row would replace stays readable when it lies inside one such value and
  the separator after it. A wider one is masked: the whole link as the value of
  `DOWNLOAD_TOKEN`, for one.

A link without a duration, with a longer one, with two, or with a date (`se=`,
`Expires=`) is masked as any other: the rules do not know the time.

The form of `X-Amz-Security-Token` is not checked. The services that speak the S3
protocol do not write it in the same way, and a rule on its form would cut the
links of some of them.

<!-- rules:guards -->
```text
template            ^[=`]?[ \t]*(?:(?i:bearer|basic|token|digest)[ \t]+(?:\{(?:await )?[.$]?_*[A-Za-z]+[0-9]{0,2}[A-Za-z]*(?:_+(?:[A-Za-z]+[0-9]{0,2}[A-Za-z]*|[0-9]{1,3}))*_*(?:\??\._*[A-Za-z]+[0-9]{0,2}[A-Za-z]*(?:_+(?:[A-Za-z]+[0-9]{0,2}[A-Za-z]*|[0-9]{1,3}))*_*)*(?:\(\))?!?\}|<[A-Za-z]{1,16}(?:[ _-]+[A-Za-z]{1,16}){0,7}[0-9]{0,2}>|\$_*[A-Za-z]+[0-9]{0,2}[A-Za-z]*(?:_+(?:[A-Za-z]+[0-9]{0,2}[A-Za-z]*|[0-9]{1,3}))*_*)|(?:(?i:bearer|basic|token|digest)[ \t]+)?(?:\$\{(?:await )?[.$]?_*[A-Za-z]+[0-9]{0,2}[A-Za-z]*(?:_+(?:[A-Za-z]+[0-9]{0,2}[A-Za-z]*|[0-9]{1,3}))*_*(?:\??\._*[A-Za-z]+[0-9]{0,2}[A-Za-z]*(?:_+(?:[A-Za-z]+[0-9]{0,2}[A-Za-z]*|[0-9]{1,3}))*_*)*(?:\(\))?!?\}|\$?\{\{[ \t]*(?:await )?[.$]?_*[A-Za-z]+[0-9]{0,2}[A-Za-z]*(?:_+(?:[A-Za-z]+[0-9]{0,2}[A-Za-z]*|[0-9]{1,3}))*_*(?:\??\._*[A-Za-z]+[0-9]{0,2}[A-Za-z]*(?:_+(?:[A-Za-z]+[0-9]{0,2}[A-Za-z]*|[0-9]{1,3}))*_*)*(?:\(\))?!?[ \t]*\}\}))[\s`"'(){}\[\],;:]*$
shell expansion     ^(?:\$\{(?:\([A-Za-z]+\))?_*[A-Za-z]+[0-9]{0,2}[A-Za-z]*(?:_+(?:[A-Za-z]+[0-9]{0,2}[A-Za-z]*|[0-9]{1,3}))*_*(?:\[[@*]\])?(?::?\?[^{}()"'`\\]*|:?-(?:\$_*[A-Za-z]+[0-9]{0,2}[A-Za-z]*(?:_+(?:[A-Za-z]+[0-9]{0,2}[A-Za-z]*|[0-9]{1,3}))*_*(?:/[A-Za-z._-]*)*)?|[#%^,@][^A-Za-z0-9{}()"'`\\]*(?:\.[a-z]{1,5})?|:[0-9]+(?::[0-9]+)?)?\}|\$(?:_*[A-Za-z]+[0-9]{0,2}[A-Za-z]*(?:_+(?:[A-Za-z]+[0-9]{0,2}[A-Za-z]*|[0-9]{1,3}))*_*|\{_*[A-Za-z]+[0-9]{0,2}[A-Za-z]*(?:_+(?:[A-Za-z]+[0-9]{0,2}[A-Za-z]*|[0-9]{1,3}))*_*\})(?:/[A-Za-z._-]*)+)$
elsewhere           ^(?:os\.environ/|env://|env[:.])[A-Z_][A-Z0-9_]*$
placeholder         (?i)^(?:<[a-z_ -]*(?:token|key|secret|passw|credential|your|name|value)[a-z_ -]*>|\{[a-z_ -]*(?:token|key|secret|passw|credential|your|name|value)[a-z_ -]*\})[,;]?$
regular expression  \[[^\]\s]*[A-Za-z0-9]-[A-Za-z0-9][^\]\s]*\][+*{]
opened              ^(?:\$\{_*[A-Za-z]+[0-9]{0,2}[A-Za-z]*(?:_+(?:[A-Za-z]+[0-9]{0,2}[A-Za-z]*|[0-9]{1,3}))*_*:?\?[^{}()"'`\\]*|\$\([a-z][a-z_./-]*[0-9]{0,3}[a-z_./-]*|(?i:<[a-z_ -]*(?:token|key|secret|passw|credential|your|name|value)[a-z_ -]*))$
call                ^(?:[A-Za-z_]+(?:\??\.[A-Za-z_]+[0-9]{0,3})+\([A-Za-z_$.()\[\]{},:]*|[&*]?[A-Za-z_]+(?:\.[A-Za-z_]+)+\{(?:[A-Za-z_]+:)?|[A-Za-z_]{3,}\((?:[A-Za-z_$.()\[\]{},:]*[,({\[]|\)[,;)]*)?|[A-Za-z_.]{3,}\[\][;,]?)$
cursor              ^(?:(?:next|prev|previous|page|pagination|continuation|cursor|starting|start|sync|resume|resumption|delta|change|scroll|after|before)_)+token$
csrf                ^(?:x_)?[cx]srf_?(?:middleware_?)?token$|^(?:authenticity|request_?verification)_?token$
request             ^(?:client_request|idempotency)_token$
describing          _(?:name|namespace|header)$
variable            _env(?:_var)?$
address             _(?:endpoint|url|uri)$
kubernetes object   ^(?:existing|image_pull|pull|github_config|(?:[a-z]+_)*(?:tls|cert))_secrets?$
systemd load        ^(?:load_credential(?:_encrypted)?|import_credential)$
owner               (?:^|_)(?:client|web_?hook|hook|jw[kst]|alg|algorithm|oauth2?|oidc|saml|hmac|sign|signing|signature|issuer|consumer|login|user_?name|app|application|credential|password|redirect|scope|grant|api|key)s?(?:_|$)
plain word          ^[A-Z]*[a-z]*(?:[A-Z][a-z]+){0,3}(?:[_-][A-Z]*[a-z]*(?:[A-Z][a-z]+){0,3})*[,;]?$
plain setting       ^[A-Z]+[0-9]{0,2}(?:_(?:[A-Z]+[0-9]{0,2}|[0-9]{1,3}))*[,;]?$
plain label         ^[a-z]+(?:[.-][a-z]+)+[,;]?$
plain address       ^https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/(?:[A-Za-z._~-]{0,32}|v[0-9]))*[,;]?$
loaded path         ^[A-Za-z0-9_.-]+:(?:(?:%[A-Za-z])?/[A-Za-z0-9_./%-]*)?$
imported name       ^[A-Za-z0-9_.*?-]+(?::[A-Za-z0-9_.-]+)?$
sealed              ^ENC\[[A-Z0-9_]+,data:
credential kind     ^(?:(?:[a-z]{1,16}[_ -]){0,6}(?:access|api|auth|bearer|csrf|deploy|id|refresh|session)[_ -](?:key|token)|(?:access|api|auth|bearer|client|deploy|encryption|id|private|public|refresh|secret|session|shared|signing|webhook)[_ -](?:id|key|secret|token))[`.,;)\]}]*$
credential variable ^[A-Z]{1,16}[0-9]{0,2}(?:_(?:[A-Z]{1,16}[0-9]{0,2}|[0-9]{1,3}))+[`.,;)\]}]*$
credential word     (?:^|_)(?:CREDENTIALS?|KEY|PASS|PASSWD|PASSWORD|SECRET|TOKEN)(?:[^A-Z0-9]|$)
vault field         ^(?:(?:[A-Za-z]{1,16}[0-9]{0,2}(?:[ _./-][A-Za-z]{1,16}[0-9]{0,2}){0,7}|<[A-Za-z][A-Za-z _-]{0,31}>|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}):){1,3}(?:key|notes|password|secret|token|username|(?:access|api|client|private|secret)_(?:id|key|secret|token))[`.,;)\]}]*$
plain names         ^(?:[A-Za-z]{1,16}[0-9]{0,2}(?:[_.-][A-Za-z]{1,16}[0-9]{0,2}){0,7}:){1,3}[a-z_]+[`.,;)\]}]*$
absolute path       ^(?:file://)?(?:~|%[A-Za-z]|/(?:app|credentials|data|dev|etc|home|mnt|opt|proc|root|run|secrets|srv|tmp|usr|var|vault))(?:/(?:[._-]*(?:[a-z]+[0-9]{0,2}|[0-9]{1,4})(?:[._-]+(?:[a-z]+[0-9]{0,2}|[0-9]{1,4}))*|[A-Z]+(?:_[A-Z]+)*(?:\.[a-z]+)*|<[a-z_-]+>|%[A-Za-z]|\$(?:[A-Za-z_]+|\{[A-Za-z_]+\})))+/?[`.,;)\]}]*$
relative path       ^(?:\.{1,2}/)*(?:[._-]*(?:[a-z]+[0-9]{0,2}|[0-9]{1,4})(?:[._-]+(?:[a-z]+[0-9]{0,2}|[0-9]{1,4}))*|[A-Z]+(?:_[A-Z]+)*(?:\.[a-z]+)*|<[a-z_-]+>|%[A-Za-z]|\$(?:[A-Za-z_]+|\{[A-Za-z_]+\}))(?:/(?:[._-]*(?:[a-z]+[0-9]{0,2}|[0-9]{1,4})(?:[._-]+(?:[a-z]+[0-9]{0,2}|[0-9]{1,4}))*|[A-Z]+(?:_[A-Z]+)*(?:\.[a-z]+)*|<[a-z_-]+>|%[A-Za-z]|\$(?:[A-Za-z_]+|\{[A-Za-z_]+\})))*/(?:[._-]*(?:[a-z]+[0-9]{0,2}|[0-9]{1,4})(?:[._-]+(?:[a-z]+[0-9]{0,2}|[0-9]{1,4}))*|[A-Z]+(?:_[A-Z]+)*(?:\.[a-z]+)*|<[a-z_-]+>|%[A-Za-z]|\$(?:[A-Za-z_]+|\{[A-Za-z_]+\}))\.(?:age|conf|cred|crt|enc|env|ini|js|json|key|md|pem|py|sh|sops|toml|ts|txt|ya?ml)[`.,;)\]}]*$
printing command    ^\$\([a-z][a-z_./-]*[0-9]{0,3}[a-z_./-]*(?:[ \t]+[A-Za-z_./=:${}-]+)*[ \t]*$
typed argument      ^\$\((?:echo|printf)(?:[ \t]|$)|[ \t]-[A-Za-z]|[ \t]--[a-z-]*(?:key|pass|pw|secret|token)
joined code         ^[ \t]*[+,](?:[ \t]+[A-Za-z_$][A-Za-z_.$]*(?:\(\))?|[A-Za-z_$][A-Za-z_.$]*(?:\(\))?[ \t]*[,;+)\]])[ \t]*[,;+)\]]*[ \t]*$
yaml tag            ^!(?:env_var|reference|secret|vault)$
state               ^(?:absent|allowed|available|configured|created|defined|delivered|denied|deployed|disabled|enabled|encrypted|enrolled|expired|forbidden|inherited|injected|installed|invalid|mapped|masked|missing|optional|pending|present|provided|redacted|refreshed|removed|required|revoked|rotated|sealed|unavailable|unchanged|unconfigured|undefined|unknown|unmapped|unset|updated|valid|validated)=(?:true|false|yes|no|none|never|null|[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9:.]+(?:Z|[+-][0-9:]+)?)?)[`.,;)\]}]*$
test value          ^(?i:(?:(?:[A-Za-z]+|[0-9]{1,10}|[A-Za-z][0-9][A-Za-z0-9]?|[A-Za-z]{2}[0-9]|[0-9][A-Za-z][A-Za-z0-9]?|[0-9]{2}[A-Za-z])[ _.-])*(?:dummy|fake|fixture|invented|mock|placeholder|stub|synthetic|throwaway)(?:[ _.-](?:[A-Za-z]+|[0-9]{1,10}|[A-Za-z][0-9][A-Za-z0-9]?|[A-Za-z]{2}[0-9]|[0-9][A-Za-z][A-Za-z0-9]?|[0-9]{2}[A-Za-z]))*)[`.,;)\]}]*$
link start          https?:(?://|\\/\\/)
link                https?:(?://|\\/\\/)(?:[^\t\n\v\f\r \x1c-\x1f\x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}"'`<>\\]|\\/|\\u0026)*
link separator      &(?:amp;|#0*38;|#x0*26;)?|\\u0026
lifetime name       (?i)x-(?:amz|goog)-expires
lifetime            ^(?:[1-9][0-9]{0,2}|[12][0-9]{3}|3[0-5][0-9]{2}|3600)[).,;\]}*|]*$
link value          ^(?:[A-Za-z0-9%+=_.~:@/-]|\\/)+[).,;\]}*|]*$
signature           ^[0-9A-Fa-f]{64,}[).,;\]}*|]*$
```

- *verdict*: `can't`, `cannot`, `does`, `expired`, `incorrect`, `invalid`, `missing`, `must`, `not`, `required`, `should`, `too`.
- *subject*: `character`, `characters`, `credentials`, `email`, `field`, `key`, `match`, `password`, `passwords`, `secret`, `string`, `token`, `value`.
<!-- /rules -->

## Profiles

- `full-1` is the whole table.
- `fast-1` keeps the rows that know a credential by its own format, plus
  `env-secret-assignment`, with its guards. It leaves out every row that finds a
  credential by the text around it: <!-- rules:structural -->`bare-bearer-token`, `basic-auth`, `bearer-header`, `cli-flag-secret`, `cookie-flag`, `header-credential`, `json-schema-default`, `json-secret-field`, `jwk-private`, `login-call`, `mysql-p-flag`, `named-secret`, `netrc-password`, `openssl-pass`, `pem-base64`, `pem-block`, `pgpass-password`, `piped-password`, `signed-url-param`, `sql-password`, `url-credentials`<!-- /rules -->.
  A structured value has no rule on its keys there. `jwt` runs last, for the reason
  that the [last shapes](#last-shapes) give.

`docs/RULE-PROFILES.json` lists the rows of each profile in order. A rule can
appear twice: a late row can redact under the name of a first one.

## Time

Every row takes time linear in the input. A pattern reads a bounded distance, or
goes on from where it stopped. `redact/linear_test.go` and
`redact/late_linear_test.go` hold the inputs that would be slow otherwise.

## What stays readable

- A value with no name and no known format beside it, as `pass show x` prints.
- A password in a sentence that looks like a word.
- A UUID used as a client secret under the bare key `secret`, in an object that
  does not name a client.
- Another credential written as the `X-Amz-Security-Token` of a signed link of one
  hour or less, or 64 hexadecimal digits written as its signature.
- In `fast-1`, everything that only the text around it gives away.
- A credential that has the form of a *setting*: a password that someone typed as
  the name of a kind of credential (`API_KEY=access_key`), as a path, or with the
  word `fake` in it. `full-1` masks some of them: `named-secret` has no such guard.
