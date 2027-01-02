"""Regression tests for the recursive roadmap source-entry inventory."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('master_roadmap_inventory', ROOT / 'scripts/master-roadmap-inventory.py')
inventory = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = inventory
spec.loader.exec_module(inventory)


class InventoryTests(unittest.TestCase):
    def test_fenced_examples_and_numbered_checkboxes(self):
        text = '- [x] shipped\n```md\n- [ ] example\n```\n2. [ ] planned\n~~~\n- [x] example\n~~~\n'
        found = [(n, inventory.CHECK.match(line).group(1)) for n, line in inventory.visible_lines(text) if inventory.CHECK.match(line)]
        self.assertEqual(found, [(1, 'x'), (5, ' ')])

    def test_recursive_links_are_confined_and_skip_history(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            master = root / inventory.MASTER
            master.parent.mkdir(parents=True)
            (root / 'docs/a.md').write_text('[nested](b.md) [bad](../HistoryTest/old.md)')
            (root / 'docs/b.md').write_text('content')
            (root / 'HistoryTest').mkdir()
            (root / 'HistoryTest/old.md').write_text('history')
            master.write_text('[a](../a.md) [escape](../../../../outside.md) [web](https://example.com/x.md)')
            self.assertEqual(set(inventory.reachable(root)), {inventory.MASTER, Path('docs/a.md'), Path('docs/b.md')})

    def test_unx_partial_and_unmarked_are_not_done(self):
        self.assertEqual(inventory.unx_state('**Source done on 2026-01-01 (Partial: backend missing):**')[0], 'source-partial')
        self.assertEqual(inventory.unx_state('**Partial on 2026-01-01:**')[0], 'source-partial')
        self.assertEqual(inventory.unx_state('**Met on 2026-01-01:**')[0], 'source-claims-done')
        self.assertEqual(inventory.unx_state('Not yet measured.')[0], 'source-unmarked')

    def test_live_inventory_is_consistent_and_mirror_is_checked(self):
        paths = inventory.reachable(ROOT)
        items = inventory.extract(ROOT, paths)
        inventory.validate(items, ROOT)
        caps = [i for i in items if i.kind == 'Fourth Mode CAP catalog']
        self.assertTrue({f'CAP-{n:03}' for n in range(1, 16861)} <= {i.key for i in caps})
        self.assertGreaterEqual(len([i for i in items if i.kind == 'UNX task backlog']), 191)
        self.assertGreaterEqual(len([i for i in items if i.kind == 'UNX parity/backend/desktop requirements']), 181)
        self.assertTrue({i.key for i in items if i.audit} <= set(inventory.REVIEWED_ROWS))
        self.assertTrue(any(i.source.endswith('NXLLM-ROADMAP.md') and i.kind == 'Unmarked plan actions and milestones' for i in items))

    def test_checklist_section_and_document_counts_match_statuses(self):
        items = [
            inventory.Item('Example section', 'docs/a.md', 1, 'one', 'one', 'source-checked', True),
            inventory.Item('Example section', 'docs/a.md', 2, 'two', 'two', 'source-claims-done'),
            inventory.Item('Example section', 'docs/a.md', 3, 'three', 'three', 'source-partial'),
            inventory.Item('Example section', 'docs/b.md', 1, 'four', 'four', 'source-unchecked'),
            inventory.Item('Example section', 'docs/b.md', 2, 'five', 'five', 'source-unmarked'),
            inventory.Item('Other section', 'docs/a.md', 4, 'six', 'six', 'source-unchecked'),
        ]
        checklist, totals = inventory.render(items, [Path('docs/a.md'), Path('docs/b.md'), Path('docs/empty.md')])
        self.assertIn('===== Example section | total=5 | source-claimed complete=2 | needs review=3 | independently verified=1 | not independently verified=4 =====', checklist)
        self.assertIn('===== Other section | total=1 | source-claimed complete=0 | needs review=1 | independently verified=0 | not independently verified=1 =====', checklist)
        self.assertIn('docs/a.md | checkbox-only | total=4 | source-claimed complete=2 | needs review=2 | independently verified=1', checklist)
        self.assertIn('docs/empty.md | checkbox-only | total=0 | source-claimed complete=0 | needs review=0 | independently verified=0', checklist)
        self.assertIn('SOURCE_ENTRIES_TOTAL = 6', totals)
        self.assertIn('SOURCE_CHECKED_OR_CLAIMED_DONE = 2', totals)
        self.assertIn('SOURCE_PARTIAL_UNCHECKED_OR_UNMARKED = 4', totals)
        self.assertIn('INDEPENDENTLY_VERIFIED = 1', totals)

    def test_feature_plan_status_cells_are_read_conservatively(self):
        """Feature-plan rows (NRT, NFL, RCR, NNS, OGEC, MPI, SWM, NT, SWP) count with their own status."""
        f = inventory.feature_state
        self.assertEqual(f('**done** (PR #360)'), 'source-claims-done')
        self.assertEqual(f('`[x]` codec; the partial folder is the quarantine'), 'source-claims-done')
        self.assertEqual(f('`[~]` transport half done'), 'source-partial')
        self.assertEqual(f('`[ ]` research'), 'source-unchecked')
        self.assertEqual(f('done: session API; other chat templates open'), 'source-partial')
        self.assertEqual(f('part 1 done (#361)'), 'source-partial')
        self.assertEqual(f('fixtures done; real run on the PC'), 'source-partial')
        self.assertEqual(f('blocked on `NRT-7`'), 'source-unchecked')
        self.assertEqual(f('Planned'), 'source-unchecked')
        self.assertEqual(f('open'), 'source-unchecked')
        self.assertEqual(f('Waiting'), 'source-unchecked')
        self.assertEqual(f('**Built (first cut)** 2026-12-21'), 'source-partial')   # built is not tested
        self.assertEqual(f('**passed 2026-12-22**: 28 tests'), 'source-claims-done')
        self.assertEqual(f('owned by another plan'), 'source-unmarked')
        self.assertEqual(f(''), 'source-unmarked')
        self.assertEqual(f('see the notes'), 'source-unmarked')

    def test_feature_plan_rows_use_the_status_column_and_skip_goals(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            plan = root / 'docs/roadmap/SWEEP-MODES-ROADMAP.md'
            plan.parent.mkdir(parents=True)
            plan.write_text(
                '| Id | Task | Status | Notes |\n|---|---|---|---|\n'
                '| SWP-01 | full mode | Done | done later is only a note |\n'
                '| SWP-C3 | composites | Planned | needs work |\n'
                '| SWP-G1 | a goal row, not a task | Done | |\n'
                '\n| Id | Task |\n|---|---|\n| SWP-99 | table with no status column |\n'
                '```\n| SWP-77 | inside a code fence | Done | |\n```\n', encoding='utf-8')
            items = inventory.extract(root, [Path('docs/roadmap/SWEEP-MODES-ROADMAP.md')])
            got = {i.key: i.state for i in items if i.kind == inventory.FEATURE_PLAN_KIND}
            self.assertEqual(got, {'SWP-01': 'source-claims-done', 'SWP-C3': 'source-unchecked',
                                   'SWP-99': 'source-unmarked'})

    def test_state_in_front_of_the_task_counts_only_without_a_status_column(self):
        """CSH and NBS write the state as bold text in front of the task (2026-12-26)."""
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            name = 'docs/roadmap/COMMUNITY-SHARING-HUB-PLAN.md'
            plan = root / name
            plan.parent.mkdir(parents=True)
            plan.write_text(
                '| Id | Repo | Task | Depends |\n|---|---|---|---|\n'
                '| CSH-1 | engine | **Done 2026-12-21.** crate; later work is open | 0 |\n'
                '| CSH-2 | engine | **Done in the cloud (PC recheck open):** card | 0 |\n'
                '| CSH-3 | engine | **Partial 2026-12-22**: listing | 0 |\n'
                '| CSH-4 | engine | Docs, not done yet | 0 |\n'
                '\n| Id | Task | Status |\n|---|---|---|\n'
                '| CSH-5 | **Done** in the text, but the status decides | Planned |\n', encoding='utf-8')
            got = {i.key: i.state for i in inventory.extract(root, [Path(name)])
                   if i.kind == inventory.FEATURE_PLAN_KIND}
            self.assertEqual(got, {'CSH-1': 'source-claims-done', 'CSH-2': 'source-partial',
                                   'CSH-3': 'source-partial', 'CSH-4': 'source-unmarked',
                                   'CSH-5': 'source-unchecked'})

    def test_every_registered_feature_plan_is_counted_in_the_live_inventory(self):
        items = inventory.extract(ROOT, inventory.reachable(ROOT))
        rows = [i for i in items if i.kind == inventory.FEATURE_PLAN_KIND]
        self.assertEqual({i.source for i in rows}, set(inventory.FEATURE_PLANS))
        keys = {i.key for i in rows}
        for expected in ('NRT-1', 'NFL-1', 'RCR-1', 'NNS-6', 'OGEC-4', 'MPI-5', 'SWM-9', 'NT-13', 'SWP-C1',
                         'CSH-1', 'NBS-1', 'FQK-1', 'SHP-1', 'DST-1'):
            self.assertIn(expected, keys)
        # LAT-D<n> are real desktop tasks in LATENCY-PLAN.md (decisions there use LAT-DEC<n>);
        # OMS-D<n> and LTX-D<n> are tasks for the database repository.
        self.assertFalse({
            k for k in keys
            if '-G' in k or '-SR' in k or '-M' in k or '-DEC' in k
            or ('-D' in k and not k.startswith(('LAT-D', 'OMS-D', 'LTX-D')))
        })
        self.assertFalse(any(i.audit for i in rows))   # a status cell is never verification

    def test_unknown_status_fails_instead_of_miscounting(self):
        item = inventory.Item('test', 'x', 1, 'one', 'one', 'invented')
        with self.assertRaisesRegex(ValueError, 'unknown inventory states'):
            inventory.entry_counts([item])

    def test_mirror_disagreement_fails(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            path = root / inventory.CAP_TEXT
            path.parent.mkdir(parents=True)
            path.write_text('1. [ ] CAP-001 — example\n')
            items = [inventory.Item('UNX task backlog', 'x', 1, 'UNX-DOC-01', '', 'source-unmarked'),
                     inventory.Item('UNX parity/backend/desktop requirements', 'x', 2, 'PAR-A1', '', 'source-unmarked'),
                     inventory.Item('Fourth Mode CAP catalog', 'x', 3, 'CAP-001', '', 'source-checked')]
            with self.assertRaisesRegex(ValueError, 'mirror'):
                inventory.validate(items, root)

    def test_long_documents_are_folded_without_hiding_open_rows(self):
        kind = 'Other linked document checkboxes'
        states = ['source-checked'] * (inventory.FOLD_OVER + 1)
        states[5] = 'source-unchecked'
        rows = [inventory.Item(kind, 'long.md', n, f'long.md:{n}', f'row {n}', state) for n, state in enumerate(states, 1)]
        rows += [inventory.Item(kind, 'short.md', 1, 'short.md:1', 'short row', 'source-checked')]
        short = ''.join(inventory.section_rows(rows, full=False))
        self.assertIn(f'[folded] long.md | {inventory.FOLD_OVER} source-checked rows not listed here', short)
        self.assertIn('[ ] long.md:6 | row 6', short)
        self.assertIn('[x] short.md:1 | short row', short)
        self.assertNotIn('long.md:7 |', short)
        # The digest changes when a folded row changes, so --check still sees every edit.
        changed = list(rows)
        changed[6] = inventory.Item(kind, 'long.md', 7, 'long.md:7', 'another text', 'source-checked')
        self.assertNotEqual(short, ''.join(inventory.section_rows(changed, full=False)))
        # The full form lists every row.
        self.assertEqual(len(rows), len(inventory.section_rows(rows, full=True)))

    def test_partial_rows_are_folded_only_in_the_cap_catalogue(self):
        many = inventory.FOLD_OVER + 1
        for kind, listed in ((inventory.CAP_KIND, 1), ('Other linked document checkboxes', many)):
            rows = [inventory.Item(kind, 'long.md', n, f'long.md:{n}', f'row {n}', 'source-partial') for n in range(many)]
            self.assertEqual(listed, len(inventory.section_rows(rows, full=False)), kind)

    def test_committed_checklist_stays_small(self):
        # GitHub warns at 50 MB and refuses a file of 100 MB; the short form needs far less than 5 MB.
        self.assertLess((ROOT / inventory.CHECKLIST).stat().st_size, 5_000_000)

    def test_generated_files_match_sources(self):
        result = subprocess.run([sys.executable, '-I', str(ROOT / 'scripts/master-roadmap-inventory.py'), '--check'], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
