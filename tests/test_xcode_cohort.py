"""Data-only contracts for the additional reviewed Xcode cohort."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import stage_confinement as confinement
import stage_integrated as integrated
import stage_object as objects


class XcodeCohort(unittest.TestCase):
    def test_per_command_environment(self):
        base = {'common': {'cwd': '/private/tmp'}}
        self.assertNotIn('DEVELOPER_DIR', confinement.environment(base, 123))
        scoped = {**base, 'schema': 'PUBLIC_LITERAL_INTEGRATED_BOUNDARY/1', 'role': 'native_object',
                  'common': {**base['common'], 'interpreter': None},
                  'logical_argv': [confinement.XCODE_USR + '/bin/swift-frontend'],
                  'developer_dir': confinement.XCODE_DEVELOPER}
        for change in ({'role': 'other'}, {'schema': 'PUBLIC_LITERAL_OBJECT_BOUNDARY/1'},
                       {'logical_argv': ['/usr/bin/true']}, {'common': {'cwd': '/private/tmp', 'interpreter': {}}}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'XCODE_DEVELOPER_ENVIRONMENT'):
                confinement.environment({**scoped, **change}, 123)
        self.assertEqual(confinement.environment(scoped, 123)['DEVELOPER_DIR'],
                         confinement.XCODE_DEVELOPER)
        with self.assertRaisesRegex(ValueError, 'XCODE_DEVELOPER_ENVIRONMENT'):
            confinement.environment({**base, 'developer_dir': '/Library/Developer'}, 123)

    def test_path_is_part_of_each_file_reference(self):
        for expected in (objects.XCODE_FRONTEND, objects.XCODE_SETTINGS, integrated.XCODE_LD,
                         *integrated.XCODE_LIBRARIES.values()):
            path, size, digest, _ = expected
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'XCODE_FILE_BINDING'):
                objects.check_xcode_file({'path': '/different/' + Path(path).name,
                                          'size': size, 'sha256': digest}, expected)

    def test_new_cohort_requires_limited_link_and_exact_sdk(self):
        base = {'schema': integrated.LIMITED_SCHEMA, 'sdk_version': '27.2',
                'link_runtime': {'path': '/usr/lib/swift', 'object': {'uid': 0, 'mode': 0o40755}}}
        for change in ({'schema': integrated.SCHEMA}, {'schema': integrated.SIGNED_SCHEMA},
                       {'sdk_version': '27.0'}, {'link_runtime': {'path': '/usr/lib'}}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'XCODE_LINK_COHORT'):
                integrated.check_xcode_link({**base, **change})
        for owner, mode in ((1, 0o40755), (0, 0o40777)):
            directory = {'path': '/usr/lib/swift', 'object': {'uid': owner, 'mode': mode}}
            with self.assertRaisesRegex(ValueError, 'XCODE_LINK_RUNTIME'):
                integrated.check_xcode_link({**base, 'link_runtime': directory})
