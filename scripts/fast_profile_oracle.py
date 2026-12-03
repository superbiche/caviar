# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Michel Tomas
"""Caviar fast-1 overlay of the pinned public Python reference, not a new engine.

The 20 vendor-shaped rows (15 from redact-v7, 5 from redact-v8) plus the existing assignment row run. Structured
values walk keys and string leaves without secret-named, schema or numeric receivers.
The explicit list is independent of the Go implementation and build manifest.
"""
FAST_RULES = (
    'github-stateless-token', 'gitlab-job-token',
    'aws-access-key', 'openai-key', 'github-token', 'github-fine-grained-pat',
    'gitlab-token', 'liaison-letterbox-token', 'slack-token', 'google-api-key',
    'stripe-key', 'huggingface-token', 'npm-token', 'pypi-token', 'tailscale-key',
    'age-secret-key', 'grafana-token', 'cloudflare-token', 'gemini-auth-key',
    'antiphon-capability-token', 'env-secret-assignment',
)


def fast_oracle(reference, key=None):
    class FastRedactor(reference.Redactor):
        def rules(self):
            selected = [row for row in super().rules() if row.id in FAST_RULES]
            if tuple(row.id for row in selected) != FAST_RULES:
                raise ValueError('pinned reference fast rule order mismatch')
            return selected

        def _walk(self, value, counts, under_secret_key, depth):
            if isinstance(value, (dict, list)) and depth > reference.MAX_NESTING:
                raise reference.RedactDepthError('fast container depth exceeded')
            if isinstance(value, str):
                result, hits = self.string(value)
                for hit in hits:
                    counts[hit['rule']] = counts.get(hit['rule'], 0) + hit['count']
                return result
            if isinstance(value, dict):
                return {self._walk(key, counts, False, depth + 1):
                        self._walk(item, counts, False, depth + 1)
                        for key, item in value.items()}
            if isinstance(value, list):
                return [self._walk(item, counts, False, depth + 1) for item in value]
            return value

    return FastRedactor(key=key)
