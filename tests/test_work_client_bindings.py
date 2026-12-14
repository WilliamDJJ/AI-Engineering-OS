import unittest
from types import SimpleNamespace

from bridge.mac_local import conversation
from bridge.mac_local.local import Rejected


class WorkEnvelopeBinding(unittest.TestCase):
    def setUp(self):
        self.envelope = dict.fromkeys(('submission_id', 'plan', 'request_id', 'domain',
            'admission_sha256', 'revision', 'package_sha256', 'target', 'actions',
            'limits', 'cancel_policy', 'final_boundary'))
        self.envelope.update(schema=2, origin={'schema': 2}, source={'schema': 2})
        self.domain = SimpleNamespace(admission=None, envelope={})

    def test_missing_session_refuses_cloud_envelope(self):
        with self.assertRaisesRegex(Rejected, 'current admitted normalized consumer'):
            conversation.validate_envelope(None, self.envelope, self.domain)
        with self.assertRaisesRegex(Rejected, 'current admitted normalized consumer'):
            conversation._validate_envelope(None, self.envelope, None, {}, current=False)

    def test_live_consumer_sees_exact_envelope_at_use(self):
        observations = []
        def validate(chat, envelope):
            observations.append((chat, envelope))
            raise Rejected('No matching committed relay import')
        self.domain.relay_session = SimpleNamespace(validate=validate)
        chat = object()
        with self.assertRaisesRegex(Rejected, 'No matching committed relay import'):
            conversation.validate_envelope(chat, self.envelope, self.domain)
        self.assertEqual(len(observations), 1)
        self.assertIs(observations[0][0], chat)
        self.assertIs(observations[0][1], self.envelope)
