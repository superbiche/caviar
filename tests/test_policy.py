# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Michel Tomas
"""Flow policy and incident custody unit tests."""
import unittest
from unittest import mock
from caviar_redact import CaviarError, Delivery
from caviar_redact.policy import filter_or_original


class PolicyTests(unittest.TestCase):
    def test_every_engine_error_returns_the_exact_original(self):
        for code, expected in (("unavailable", 1), ("busy", 1), ("deadline", 1), ("rules_mismatch", 1),
                               ("request_too_large", 2), ("unsupported_value", 2), ("protocol", 2)):
            original = {"unsupported": object()}
            client = mock.Mock()
            client._call.side_effect = CaviarError(code)
            writer = mock.Mock()
            writer.emit.return_value = Delivery("id", "queued")
            result = filter_or_original(client, original, mode="value", writer=writer)
            self.assertIs(result.content, original)
            self.assertEqual(result.status, "unprocessed")
            self.assertEqual(writer.emit.call_args.kwargs["failure_class"], expected)
            self.assertNotIn("value", writer.emit.call_args.kwargs)
            self.assertEqual(result.error, code)
            client._call.assert_called_once()

    def test_writer_failure_does_not_lose_the_original(self):
        client, writer = mock.Mock(), mock.Mock()
        client._call.side_effect = CaviarError("unavailable")
        writer.emit.side_effect = OSError("synthetic failure")
        original = object()
        result = filter_or_original(client, original, writer=writer)
        self.assertIs(result.content, original)
        self.assertEqual(result.incidents, (Delivery(None, "failed"),))

    def test_redaction_incident_has_only_applied_metadata(self):
        metadata = {"identity": {}, "rule_profile": {}, "key_scope": {"domain": "test", "epoch": "one"},
                    "findings": [{"rule": "github-token", "fingerprint": "hmac-sha256:v1:"+"a"*64,"count":1}],
                    "findings_omitted": 0}
        client, writer = mock.Mock(), mock.Mock()
        client._call.return_value = ("masked result", [{"rule":"github-token","count":1}], metadata)
        writer.emit.return_value = Delivery("id", "queued")
        result = filter_or_original(client, "synthetic original", writer=writer, exposure="local_only")
        self.assertEqual(result.content, "masked result")
        self.assertEqual(result.status, "redacted")
        self.assertNotIn("synthetic original", str(writer.emit.call_args))
        self.assertEqual(writer.emit.call_args.kwargs["priority"], 2)
        self.assertEqual(writer.emit.call_args.kwargs["observed_domain"], "test")

    def test_omitted_findings_are_incomplete_metadata_not_delivery_failure(self):
        client,writer=mock.Mock(),mock.Mock()
        client._call.return_value=('masked',[],{'identity':{},'rule_profile':{},'key_scope':{'domain':'test','epoch':'one'},'findings':[],'findings_omitted':3})
        writer.emit.return_value=Delivery('id','queued')
        outcome=filter_or_original(client,'synthetic original',writer=writer)
        self.assertEqual(len(outcome.incidents),1)
        metadata=writer.emit.call_args.kwargs
        self.assertEqual(metadata['kind'],'metadata_incomplete')
        self.assertEqual(metadata['signal'],'findings_omitted')
        self.assertEqual(metadata['findings_omitted'],3)
        self.assertNotIn('fingerprint',metadata)


    def test_burst_marker_is_first_final_and_independent_of_sink_refusals(self):
        for fail_after in (0, 4, 64):
            client, writer = mock.Mock(), mock.Mock()
            findings = [{"rule": "github-token", "fingerprint": "hmac-sha256:v1:"+format(i, "064x"), "count": 1} for i in range(70)]
            client._call.return_value = ("masked", [], {"identity": {}, "rule_profile": {},
                "key_scope": {"domain": "test", "epoch": "one"}, "findings": findings, "findings_omitted": 3})
            emitted = []
            def emit(**metadata):
                emitted.append(metadata)
                return Delivery(None, "queued" if len(emitted) <= fail_after else "failed")
            writer.emit.side_effect = emit
            result = filter_or_original(client, "ordinary", writer=writer)
            self.assertEqual(len(emitted), 64)
            self.assertEqual(emitted[0]["kind"], "metadata_incomplete")
            self.assertEqual(emitted[0]["count"], 10)
            self.assertEqual(emitted[0]["findings_omitted"], 10)
            self.assertTrue(all(m["kind"] == "secret_observed" for m in emitted[1:]))
            self.assertEqual(sum(d.status == "failed" for d in result.incidents), 64-fail_after)

    def test_64_observations_reserve_one_marker_without_engine_omissions(self):
        client, writer = mock.Mock(), mock.Mock()
        client._call.return_value = ("masked", [], {"identity": {}, "rule_profile": {},
            "key_scope": {"domain": "test", "epoch": "one"}, "findings": [
                {"rule": "github-token", "fingerprint": "hmac-sha256:v1:"+"a"*64, "count": 1}]*64,
            "findings_omitted": 0})
        writer.emit.return_value = Delivery(None, "queued")
        filter_or_original(client, "ordinary", writer=writer)
        self.assertEqual(writer.emit.call_count, 64)
        self.assertEqual(writer.emit.call_args_list[0].kwargs["findings_omitted"], 1)
