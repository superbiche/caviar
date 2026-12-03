# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Michel Tomas

"""The redact-v8 oracle: the pinned public redact-v7 reference plus the v8 delta.

The delta is written independently of the Go engine, as Python `re` rows and two
narrow overrides, and is the executable statement of redact-v8 for every
campaign. It changes nothing else of the pinned reference.

v8 adds five shape rows (github-stateless-token and gitlab-job-token before
`jwt`; cloudflare-token, gemini-auth-key and antiphon-capability-token after
grafana-token), a template exemption for url-credentials passwords and a
path-valued directory/file exemption for bare env-secret-assignment values.
"""
import re
import types

V8_RULES = "redact-v8"
BEFORE_JWT = (
    ("github-stateless-token", r"\bghs_[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9_-]+){2,}(?![A-Za-z0-9_-])"),
    ("gitlab-job-token", r"\b(?:[A-Za-z0-9][A-Za-z0-9_-]{0,31}-)?glcbt-[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9_-]+)*(?![A-Za-z0-9_-])"),
)
AFTER_GRAFANA = (
    ("cloudflare-token", r"\bcf(?:ast|ut|at|k)_[A-Za-z0-9_-]{40,}(?![A-Za-z0-9_-])"),
    ("gemini-auth-key", r"\bAQ\.[A-Za-z0-9_-]{50,}(?![A-Za-z0-9_-])"),
    ("antiphon-capability-token", r"\bantiphon_cap_[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
)
URL_TEMPLATE_PASSWORDS = frozenset(("PASS", "PASSWORD", "PASSWD", "PWD", "SECRET", "TOKEN", "PASSPHRASE"))
PATH_NAME_SUFFIXES = ("_DIRECTORY", "_DIR", "_FILE", "_PATH")
PATH_VALUE = re.compile(r"(?:/|\./|\.\./|~/)/*(?:[A-Za-z0-9_.@%:,-]{1,32}/+)*[A-Za-z0-9_.@%:,-]{0,32}[,;]?")
KEY_TAIL = re.compile(r"[A-Za-z0-9_.]*$")


def _path_named(s, span, value):
    """A bare whole-value path (no base64 padding, segments up to 32) of a variable whose last name segment ends in _DIRECTORY, _DIR, _FILE or _PATH."""
    if not PATH_VALUE.fullmatch(value):
        return False
    key = KEY_TAIL.search(s[span[0]:span[4]].rstrip(" \t")).group(0)
    key = key.rsplit(".", 1)[-1]
    return key.upper().endswith(PATH_NAME_SUFFIXES)


def v8_reference(reference):
    """A module-like view of the reference whose Redactor implements redact-v8."""
    base = reference.Redactor
    original_assign_code = reference._assign_code

    def assign_code_v8(s, span, vs, ve, value):
        return _path_named(s, span, value) or original_assign_code(s, span, vs, ve, value)

    class V8Redactor(base):
        def _build_rules(self):
            rules = super()._build_rules()
            by_id = {row.id: i for i, row in enumerate(rules)}
            for name, pattern in reversed(BEFORE_JWT):
                rules.insert(by_id["jwt"], reference.Rule(name, pattern, 0))
            index = next(i for i, row in enumerate(rules) if row.id == "grafana-token") + 1
            for offset, (name, pattern) in enumerate(AFTER_GRAFANA):
                rules.insert(index + offset, reference.Rule(name, pattern, 0))
            at = next(i for i, row in enumerate(rules) if row.id == "env-secret-assignment")
            rules[at] = reference.Rule("env-secret-assignment", apply=self._prefix_value_apply(
                "env-secret-assignment", reference.assign_prefix_find, reference.FLOOR, reference.BARE_RE, assign_code_v8))
            return rules

        def _url_credentials_apply(self, s, counts, owned):
            original = reference.exempt
            reference.exempt = lambda value: original(value) or value in URL_TEMPLATE_PASSWORDS
            try:
                return super()._url_credentials_apply(s, counts, owned)
            finally:
                reference.exempt = original

    view = types.SimpleNamespace(**vars(reference))
    view.Redactor = V8Redactor
    return view
