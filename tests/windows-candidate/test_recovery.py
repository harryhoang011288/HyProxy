"""Verify country database selection without opening binaries or changing any data."""
import unittest

import recovery


class CountryRecoveryTests(unittest.TestCase):
    def test_each_build_uses_its_own_pin_unless_the_local_update_is_active(self):
        previous, current = 'a' * 64, 'b' * 64
        for phase, expected in [('previous', previous), ('candidate', current), ('restored', previous)]:
            with self.subTest(phase=phase):
                bundled = recovery.country_pin(phase, previous, current, local=False)
                override = recovery.country_pin(phase, previous, current, local=True)
                self.assertEqual(('Bundled', expected), bundled)
                self.assertEqual(('Local update', current), override)
                info = dict(source='Bundled', sha256=expected, updated='2026-01-01', problem=None)
                recovery.check_country(info, bundled)
                with self.assertRaises(RuntimeError):
                    recovery.check_country(info, override)
                info.update(source='Local update', sha256=current)
                recovery.check_country(info, override)
                with self.assertRaises(RuntimeError):
                    recovery.check_country(info, bundled)

    def test_digest_mismatch_missing_metadata_or_load_failure_stops_recovery(self):
        for source in ('Bundled', 'Local update'):
            info = dict(source=source, sha256='a' * 64, updated='2026-01-01', problem=None)
            for change in [dict(sha256='b' * 64), dict(updated=None), dict(problem='private detail')]:
                with self.subTest(source=source, field=next(iter(change))):
                    with self.assertRaisesRegex(RuntimeError, '^Unexpected country database$'):
                        recovery.check_country(info | change, (source, 'a' * 64))
