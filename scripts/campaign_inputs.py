# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Michel Tomas

"""Deterministic corpus and fuzz materialization shared by oracle runners.

redact-v8: every 20th differential case (i % 20 == 3) is replaced by a variant
of the v8 shape rows, drawn from a private generator so the other cases keep
their redact-v7 draws.

redact-v10: four more cases in twenty (V10_CASES) are variants of what v10 adds:
names, commands, sentences, tables, guards and cut or stretched credentials. They
too have a private generator.

redact-v13: one more case in twenty (V12_CASES) is a token of the fleet's own
services at a boundary, or an object whose keys redact to one text. V12_LETTERS,
which Unicode 15.1 and 16 added, are also in the alphabet of the random texts.

redact-v14: two more cases in twenty (V14_CASES) are settings beside the name of a
credential, whole, cut, or with a part that a credential could have.
"""
import json
import random
TEXT_CAP = 65536
V8_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
V8_ALNUM = V8_B64[:-2]


def v8_text(i):
    rng = random.Random(0xCA68 * 100003 + i)
    walk = lambda n, alphabet=V8_B64: "".join(rng.choice(alphabet) for _ in range(n))
    threshold = rng.choice((-1, 0, 0, 1, 5))
    kind = rng.randrange(7)
    if kind == 0:  # github stateless: id segment, 2..4 dotted segments
        token = "ghs_" + walk(rng.choice((1, 7, 40, 41))) + "".join("." + walk(max(1, 16 + threshold + rng.choice((0, 0, 300)))) for _ in range(rng.randrange(1, 5)))
    elif kind == 1:  # gitlab job token, legacy or JWT-like
        token = "glcbt-" + walk(max(1, 20 + threshold)) + "".join("." + walk(rng.randrange(1, 60)) for _ in range(rng.choice((0, 2))))
    elif kind == 2:
        token = rng.choice(("cfast_", "cfut_", "cfat_", "cfzt_")) + walk(max(1, 40 + threshold + rng.choice((0, 8))), rng.choice((V8_ALNUM, V8_B64)))
    elif kind == 3:
        token = rng.choice(("AQ.", "AQ.Ab8RN6", "AQ")) + walk(max(1, 50 + threshold))
    elif kind == 4:
        token = "antiphon_cap_" + walk(max(1, 20 + threshold + rng.choice((0, 23))))
    elif kind == 5:
        token = rng.choice(("sk-ant-usr-", "sk-ant-svc-", "sk-ant-oat01-", "sk-ant-ort01-", "sk-svcacct-", "sk-proj-")) + walk(rng.choice((20, 40, 95)))
    else:  # task 944 shapes
        token = rng.choice(("--setenv=CREDENTIALS_DIRECTORY=/run/credentials/", "MY_DIR=./", "TOKEN_FILE=~/", "http://USER:PASS@", "http://USER:PASSWORD@", "ftp://u:" + walk(9) + "@")) + walk(rng.randrange(1, 12), V8_ALNUM)
    wrapper = rng.choice(("{}", "x {} y", "{}.", "({})", '"{}"', '{{"note":"{}","n":1}}', "Authorization: Bearer {}", "https://h.example/p?ref={}&a=1", "MY_VALUE={}", "MY_API_TOKEN={}", "{}-", "{}_", "{}\u03b1", "\u03b1{}", "_{}"))
    return wrapper.replace("{}", token) if "{{" not in wrapper else wrapper.replace("{{", "{").replace("}}", "}").replace("{}", token)

V10_CASES = (7, 9, 14, 18)
V10_NAMES = ("DB_PASS", "dbPass", "passphrase", "PASSPHRASE", "MASTER_KEY", "masterKey", "mot de passe", "Mot de passe", "motdepasse", "Passwort", "pwd", "PGPASSWORD", "password", "Password", "admin_password", "secret", "client_secret", "SIGNING_KEY", "encryption_key", "auth_token", "accessToken", "X-Auth-Token", "SENTRY_DSN", "webhook_url", "salt", "username", "api key", "API token")
V10_GUARDED = ("nextPageToken", "page_token", "continuationToken", "cursor", "csrf_token", "csrfToken", "_token", "clientToken", "ClientToken", "lockToken", "client_token", "secret_name", "token_env", "password_env_var", "auth_header", "secretId", "token_type", "tokenUsage", "password_hint", "secret_arn", "key_id", "token_url", "password_policy", "message", "code", "rule", "error")
V10_OWNERS = ("scopes", "email", "name", "type", "status", "ruleId", "severity", "line", "nextToken", "items", "createdAt", "message")
V10_WORDS = ("hunter2", "sunshine", "correct-horse-battery", "p4ssw0rd!", "S3cure#Pass", "azerty", "changeme", "required", "missing", "none", "null", "is required", "must not be empty", "is too short", "not found", "The password is too short", "Password must contain a digit", "true", "X-Api-Key", "Bearer", "GITHUB_TOKEN", "vault/db/password", "arn:aws:iam::123456789012:role/reader", "https://example.invalid/token", "$DB_PASS", "${DB_PASS}", "<password>", "****", "é\u200bpassé", "12345678", "4821")
V10_COMMANDS = ("curl -u admin:{}", "curl --user admin:{} https://h.example", "mysql -u root -p{} db", "mysql -p {}", "mysqldump --password={}", "redis-cli -h h -a {} ping", "sshpass -p {} ssh h", "sshpass -p{} ssh h", "docker login -u u -p {}", "htpasswd -b f u {}", "openssl enc -k {}", "openssl rsa -passin pass:{}", "ldapsearch -D cn=x -w {}", "psql postgres://u:{}@h/db", "wget --http-password={} u", "zip -P {} a.zip a", "7z x -p{} a.7z", "smbclient //h/s -U u%{}", "PGPASSWORD={} psql", "export DB_PASS={} && run", "sudo -S <<< {}", "echo {} | sudo -S ls", "git -c http.extraHeader='Authorization: Basic {}' pull", "net use z: \\\\h\\s {} /user:u", "mosquitto_pub -u u -P {}", "helm login -p {}", "gpg --passphrase {} f", "cat {} | grep -p x", "kill -p {}", "mkdir -p {}")


def v10_value(rng):
    walk = lambda n, alphabet=V8_ALNUM: "".join(rng.choice(alphabet) for _ in range(n))
    kind = rng.randrange(8)
    if kind < 3:
        return rng.choice(V10_WORDS)
    if kind == 3:
        return "-".join(walk(n, "0123456789abcdef") for n in (8, 4, 4, 4, 12))
    if kind == 4:
        return walk(rng.choice((16, 32, 40, 64, 128)), "0123456789abcdef")
    if kind == 5:
        return walk(rng.randrange(1, 48), V8_ALNUM + "!@#%^*-_.+/=")
    if kind == 6:
        return walk(rng.randrange(1, 14), "abcdefghijklmnopqrstuvwxyz")
    return walk(rng.randrange(8, 90), V8_B64)


def v10_text(i, corpus_inputs):
    rng = random.Random(0xCA10 * 100003 + i)
    name = rng.choice(V10_NAMES + V10_GUARDED)
    value = v10_value(rng)
    kind = rng.randrange(9)
    if kind == 0:  # an assignment, in the ways configurations write one
        quote = rng.choice(("", "", '"', "'", '\\"', "`"))
        text = rng.choice(("", "  ", "export ", "- ", "$", "x.", "# ", '{"a":1,')) + rng.choice(("", quote)) + name + rng.choice(("", quote)) + rng.choice(("=", ": ", ":", " = ", " => ", " := ", "\t", " ", " == ", "|")) + quote + value + quote + rng.choice(("", ",", ";", "\n", " # note", ")"))
    elif kind == 1:  # a command, alone or among others
        text = rng.choice(("", "$ ", "+ ", "sudo ", "RUN ")) + rng.choice(V10_COMMANDS).replace("{}", rng.choice(("", "'", '"')).join(("", value, "")))
        if rng.randrange(3) == 0:
            text += rng.choice((" && ", " | ", "; ", " ")) + rng.choice(V10_COMMANDS).replace("{}", v10_value(rng))
    elif kind == 2:  # an object whose keys may tell what a value is
        pairs = [(name, value)] + [(rng.choice(V10_OWNERS + V10_GUARDED), rng.choice((v10_value(rng), 1, None, ["a"]))) for _ in range(rng.randrange(4))]
        rng.shuffle(pairs)
        text = json.dumps(dict(pairs), indent=rng.choice((None, 2)), ensure_ascii=rng.choice((True, False)))
        for _ in range(rng.choice((0, 0, 0, 1, 2))):
            text = json.dumps(text)
    elif kind == 3:  # a sentence
        text = rng.choice(("The {n} is {v}.", "Use {n} {v} to log in", "{n} for admin: {v}", "Votre {n} est {v}", "Das {n} lautet {v}", "login: admin / {n}: {v}", "{n}: `{v}`", "I set the {n} to {v} yesterday", "{n} {v}", "- **{n}**: {v}")).replace("{n}", name).replace("{v}", value)
    elif kind == 4:  # a table, a pair of cells, a tag
        text = rng.choice(("| user | {n} |\n|---|---|\n| admin | {v} |\n", "{n}\n{v}\n", "<{n}>{v}</{n}>", '<add key="{n}" value="{v}"/>', '{"name":"{n}","value":"{v}"}', '{"value":"{v}","name":"{n}"}', "- name: {n}\n  value: {v}\n", "{n},user\n{v},admin\n", "'{n}' => '{v}',", "define('{n}', '{v}');", "set {n} {v}", "{n}\t{v}\tx")).replace("{n}", name).replace("{v}", value)
    else:  # a corpus text, cut, stretched or joined to another
        text = rng.choice(corpus_inputs)
        for _ in range(rng.randrange(1, 3)):
            position = rng.randrange(len(text) + 1)
            change = rng.randrange(5)
            if change == 0:
                text = text[:position]
            elif change == 1:
                text = text[position:]
            elif change == 2:
                text = text[:position] + v10_value(rng)[:rng.randrange(1, 12)] + text[position:]
            elif change == 3:
                text = text[:position] + text[position + rng.randrange(1, 9):]
            else:
                text = text[:30000] + rng.choice(("", " ", "\n", "\t", ",", "/", "_")) + rng.choice(corpus_inputs)[:30000]
    return text


V12_CASES = (11,)
# Word characters of the reference's Unicode 16 that Unicode 15 does not have:
# two letters, a decimal digit, a hieroglyph, an outlined digit, an ideograph.
V12_LETTERS = "\u1c89\ua7cb\U00010d40\U00013460\U0001ccf0\U0002ebf0"


def v12_text(i):
    rng = random.Random(0xCA12 * 100003 + i)
    walk = lambda n, alphabet=V8_B64: "".join(rng.choice(alphabet) for _ in range(n))
    threshold = rng.choice((-1, 0, 0, 1, 24))

    def token():
        kind = rng.randrange(6)
        if kind == 0:
            return rng.choice(("wds.", "wdt.", "cws.", "wdx.")) + walk(40 + threshold)
        if kind == 1:
            return "mem_" + walk(40 + threshold, "0123456789abcdef")
        if kind == 2:
            return "eyJ" + walk(10 + threshold) + "." + walk(10 + threshold) + "." + walk(max(1, 5 + threshold))
        if kind == 3:
            return rng.choice(("hvs.", "hvb.", "hvr.", "s.")) + walk(20 + threshold)
        if kind == 4:  # the bound of the instance prefix
            return walk(rng.choice((1, 31, 32, 33, 34)), V8_ALNUM) + "-glcbt-" + walk(20 + threshold)
        return "ghp_" + walk(36 + threshold, V8_ALNUM)

    if rng.randrange(4) == 0:  # keys that redact to one text, or nearly
        first, second = token(), token()
        mark = "[REDACTED:" + rng.choice(("github-token", "warden-token")) + ":" + walk(8, "0123456789abcdef") + "]"
        keys = [first, second, first + " " + mark, mark, mark + "#2", first + "#2", "note"]
        rng.shuffle(keys)
        return json.dumps({key: rng.choice(("a", second, 1)) for key in keys[:rng.randrange(2, 8)]}, ensure_ascii=rng.choice((True, False)))
    letter = rng.choice(V12_LETTERS)
    wrapper = rng.choice(("{}", "@{}", "{}@", "@{}@", "@ {} @", "-{}@", "{}-@", "x-api-key: {}", "API_TOKEN={}@", "@API_TOKEN={}", '{"note":"{}"}', "`{}`",
                          "API_TOKEN={}:Ab3xyz9Q", "passphrase = Ab3xyz9Q:{}", "https://h.example/p?token={}.Ab3xyz9Q"))
    return wrapper.replace("{}", token()).replace("@", letter)


V14_CASES = (13, 16)
V14_NAMES = ("API_TOKEN", "DB_PASSWORD", "api_key", "secret_key", "TOKEN_KIND", "PASSWORD_FIELD", "CREDENTIALS_DIRECTORY", "SECRET_FILE", "apiKey", "MY_TOKEN_PATH", "SECRET_NAMESPACE", "secret_name", "LoadCredential", "LoadCredentialEncrypted", "ImportCredential", "SetCredential", "--api-token", "password", "_token", "-_token", "--clientToken", "lockToken")
V14_WORDS = ("access", "api", "client", "refresh", "secret", "session", "signing", "my", "staging", "horse", "key", "token", "password", "id", "fake", "mock", "stub", "test", "synthetic", "configured", "valid", "required", "refreshed", "a1", "x9k", "k7q2m9x4", "2027", "12345678901")
V14_SETTINGS = ("{w}_{w}", "{w}-{w}-{w}", "{w} {w} {w}", "{W}_{W}", "{W}_{W}_{W}", "{w}", "{w}:{w}", "{w}_{w}:{w}", "{w}.{w}:{w}:{w}", "{w} {w}:{w}", "<{w} {w}>:{w}", "0b7c1f7e-9f0d-4a55-9d43-0a1b2c3d4e5f:{w}", "/etc/{w}/{w}", "/{w}/{w}", "~/.{w}/{w}-{w}", "%h/{w}/{w}", "$HOME/{w}/{w}.age", "./{w}/{w}.json", "{w}/{w}.{w}", "file:///run/{w}/{w}", "/run/<{w}>/${W}/{w}", "ENC[AES256_GCM,data:{w}", "$({w} {w}/{w} ", "$({w} --{w} {w} ", "$({w} -p {w} ", "$(echo {w} ", " + {w}.{w}, ", "+{w}+", "+{w}", " , {w}() ", "!env_var", "!reference", "!{w}", "{w}={w}", "{w}=true", "{w}=2027-01-02", "would-{w}", "{w}: {w}", "&{w}.{w}{{", "{w}.{w}{{{w}:", "{w}:%h/{w}", "{w}:", "{w}-*", "{w}.*:{w}")


def v14_text(i):
    rng = random.Random(0xCA14 * 100003 + i)
    value = rng.choice(V14_SETTINGS).replace("{{", "\0")
    while "{w}" in value or "{W}" in value:
        value = value.replace("{w}", rng.choice(V14_WORDS), 1).replace("{W}", rng.choice(V14_WORDS).upper(), 1)
    value = value.replace("\0", "{") + rng.choice(("", "", "", "", ",", ";", "`.", ")", "!", "/", "9", "\n", " x"))
    kind = rng.randrange(8)
    if kind == 0:  # around the longest setting
        value = (value + rng.choice(("/", "-", "_", " "))) * 200
        value = value[:rng.choice((199, 200, 201, 400))]
    elif kind == 1:
        position = rng.randrange(len(value) + 1)
        value = value[:position] + rng.choice(("é", "ſ", "K", "#", "@", "7", "Q", "\\", "\"", *V12_LETTERS)) + value[position:]
    quote = rng.choice(("", "", '"', "'", "`", '\\"'))
    return rng.choice(("", "", "export ", "  ", '"x?', "- ")) + rng.choice(V14_NAMES) + rng.choice(("=", "=", ": ", " = ", ":", '": ')) + quote + value + quote + rng.choice(("", "", "\n", " y", ", z"))


def materialize(seed):
    if "input" in seed:
        return seed["input"]
    generator = seed["generator"]
    body = generator["unit"] * generator["count"]
    if generator["kind"] == "repeat":
        return generator.get("prefix", "") + body + generator.get("suffix", "")
    if generator["kind"] == "json-string":
        return '{"' + generator["key"] + '":"' + body + '"}'
    raise SystemExit("Unsupported corpus generator")


def generate(rng, i, corpus_inputs):
    keys = ("API_KEY", "API_KEY_v2", "sampled_token_ids", "api_key", "apiKey", "self.token", "secret_key_old", "db_password", "tokenizer", "token_count", "token2", "nTOKEN", "private_key_pem", "access_key", "credentialToRevoke", "ſecret", "API_KEY", "APı_KEY")
    values = ("Ab3xyz9Q", "abc(def)", "os.environ[", "config.get(", "str(process.env.TOKEN)", "$(cat", "Optional[str]", "self.token", "api_key)", "Deno.env.get(", "settings.TOKEN", "System.getenv<String>()", "get_random_secret_key()", "this?.token", "app.config.get<T>()", "random.path()", "Environment.TOKEN||fallback")
    separators = ("=", ":", " = ", ":\t")
    prefixes = ("", " ", "\n", "α", "-", "export ", "const\t", "conſt ", "\\n", "\\t", "\\token:")
    quote = rng.choice(("", "'", '"', '\\"'))
    value = rng.choice(values)
    kind = i % 8
    if i % 5 == 0:
        text = rng.choice(corpus_inputs)
        for _ in range(rng.randrange(1, 4)):
            position = rng.randrange(len(text) + 1)
            change = rng.choice(("\n", "\\n", "α", "ſ", "K", "-", "'", '"', " ", "token_", "API_KEY=", *V12_LETTERS))
            text = text[:position] + change + text[position + rng.randrange(2):]
    elif kind == 0:
        text = rng.choice(prefixes) + rng.choice(keys) + rng.choice(separators) + quote + value + quote
    elif kind == 1:
        text = rng.choice(("", " ", "α", "foo", "\\n", "\\t", "262144")) + rng.choice(("-", "--", "---")) + rng.choice(("", "my_", "new-", "word_" * rng.randrange(1, 40))) + rng.choice(("token", "secret", "api_key", "ſecret")) + rng.choice(("=", " ")) + quote + value + quote
    elif kind == 2:
        text = rng.choice(("Bearer ", "bearer\t", "TOKEN ")) + "aB7x" * rng.randrange(1, 10) + rng.choice(("", "=", "==", "α"))
    elif kind == 3:
        text = "https://example.invalid/" + rng.choice(("?", "#", "&", "&amp;", "&#38;", "\\u0026")) + rng.choice(("key", "auth", "pwd", "sig", "X-Amz-Signature", "ordinary")) + "=" + quote + value + quote
    elif kind == 4:
        text = rng.choice(("Cookie", "Authorization", "X-Api-Key")) + ": " + quote + rng.choice(("ordinary prose sentence", "two words", "three-letter ordinary words!", value, "Bearer " + value)) + quote
    elif kind == 5:
        text = json.dumps({rng.choice(keys): value, "ordinary": rng.choice(values)}, ensure_ascii=rng.choice((True, False)))
        for _ in range(rng.randrange(4)):
            text = json.dumps(text)
    elif kind == 6:
        text = rng.choice(prefixes) + rng.choice(keys) + "=" + "wrap(" * rng.randrange(1, 100) + rng.choice(values) + ")" * rng.randrange(1, 100)
    else:
        alphabet = "abcDEF019_.-=:;()[]{}'\"\\ \t\nαſKıİ" + V12_LETTERS
        text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(1, 256)))
    if i % 20 == 3:
        text = v8_text(i)
    if i % 20 in V10_CASES:
        text = v10_text(i, corpus_inputs)
    if i % 20 in V12_CASES:
        text = v12_text(i)
    if i % 20 in V14_CASES:
        text = v14_text(i)
    if i % 137 == 0:
        text += "\n" + "token_ids " * 256
    assert len(text.encode()) <= TEXT_CAP
    return text
