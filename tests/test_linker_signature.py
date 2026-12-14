"""Static and admission regressions for the reviewed-linker contract."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'tests/discovery_support')]
from adhoc_cases import fixture
from stage_integrated import signed_admission
from stage_link_signature import linker_signature


class SignedIntermediateTests(unittest.TestCase):
    def test_format_controls(self):
        valid = fixture()
        observation = linker_signature(valid, 'ai-engineering-os', '27.0', '1.0')
        self.assertEqual((observation['verified_pages'], observation['cms_slots']), (1, 0))
        for key, expected in [('flags','LINK_CODEDIRECTORY_SIGNER'), ('cms_slot','LINK_SIGNATURE_SLOTS'),
                              ('content','LINK_CODE_PAGE_HASH'), ('page_hash','LINK_CODE_PAGE_HASH'),
                              ('duplicate','LINK_SIGNATURE_COMMAND'), ('truncated','LINK_SEGMENT')]:
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, expected):
                linker_signature(fixture(key), 'ai-engineering-os', '27.0', '1.0')
        for identifier, sdk, version, reason in [
                ('other','27.0','1.0','LINK_CODEDIRECTORY_IDENTIFIER'),
                ('ai-engineering-os','26.0','1.0','LINK_BUILD_VERSION'),
                ('ai-engineering-os','27.0','1.1','LINK_BUILD_VERSION')]:
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                linker_signature(valid, identifier, sdk, version)

    def test_native_requires_separate_approval(self):
        with self.assertRaisesRegex(ValueError, 'LINK_INDEPENDENT_REVIEW_REQUIRED'):
            signed_admission({}, {'profile':'native15','link_effects':{'sha256':'0'*64}}, {}, [], 0)

    def test_native_refuses_fixture_review(self):
        import hashlib
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            refpath = Path(directory).resolve()/'effect.json'
            effect = {'schema':'DIRECT_LINK_EFFECTS/2','kind':'synthetic','argv_sha256':'0'*64,
                      'subject_sha256':'0'*64,'linker_version':'1.0','signing':'linker-ad-hoc',
                      'descendants':0,'network':False,'unresolved':[],
                      'descendants_evidence':None,'network_evidence':None}
            raw = json.dumps(effect).encode()
            refpath.write_bytes(raw)
            digest = hashlib.sha256(raw).hexdigest()
            ref = {'path':str(refpath),'size':len(raw),'sha256':digest}
            with self.assertRaisesRegex(ValueError, 'INTEGRATED_LINK_SAFETY_UNRESOLVED'):
                signed_admission({'link_review_sha256':digest}, {'profile':'native15','link_effects':ref}, {}, [], 0)
