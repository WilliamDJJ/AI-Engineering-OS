"""Controlled filesystem checks for inventory publication and error precedence."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from stage_errors import Owner
from stage_integrated import retain_prelaunch
from stage_io import parse, pinned


class CacheCheckpointOrder(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.entry = Path(tmp.name)
        self.checkpoint = {'phase':'before_1','inventory':{'objects':[],'bytes':0}}
        self.refs = []
        self.rows = []

    def boundary(self):
        return retain_prelaunch(self.entry,2,self.checkpoint,self.refs,self.rows)

    def test_receipt_available_inside_prelaunch_and_after_refusal(self):
        with self.assertRaisesRegex(ValueError,'LATER_PHYSICAL_CHECK'):
            with self.boundary():
                self.assertEqual(parse(pinned(self.refs[0],self.rows)),self.checkpoint)
                raise ValueError('LATER_PHYSICAL_CHECK')
        self.assertEqual(parse(pinned(self.refs[0],self.rows)),self.checkpoint)

    def test_physical_refusal_stays_primary_if_publication_also_fails(self):
        earlier = self.entry/'cache-2.json'
        earlier.write_bytes(b'existing fixture receipt')
        error = ValueError('INTEGRATED_CACHE_STABILITY')
        retained = Owner()
        try:
            with self.boundary():
                raise error
        except ValueError as actual:
            self.assertIs(actual,error)
            retained.capture('fixture',actual)
        self.assertIs(retained.primary[1],error)
        self.assertEqual(len(retained.secondary),1)
        self.assertIsInstance(retained.secondary[0][1],FileExistsError)
        self.assertEqual(self.refs,[])
        self.assertEqual(earlier.read_bytes(),b'existing fixture receipt')

    def test_publication_failure_alone_prevents_the_next_job(self):
        (self.entry/'cache-2.json').write_bytes(b'existing fixture receipt')
        validations = []
        with self.assertRaises(FileExistsError):
            with self.boundary():
                validations.append('checked')
            self.fail('The next job must remain held')
        self.assertEqual(validations,['checked'])
        self.assertEqual(self.refs,[])
