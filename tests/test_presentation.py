import unittest
from core.presentation import NAV_TABS, PAGE_TAB, should_render
from core.performance import normalize_cpu

class PresentationTests(unittest.TestCase):
    def test_navigation_covers_every_page_once(self):
        indices = [index for index, _ in NAV_TABS]
        self.assertEqual(sorted(indices), list(range(29)))

    def test_navigation_starts_at_home_and_ends_at_settings(self):
        self.assertEqual(NAV_TABS[0], (0, "Inicio"))
        self.assertEqual(NAV_TABS[-1], (9, "Ajustes"))

    def test_direct_tabs_and_stable_indices(self):
        self.assertEqual(len(NAV_TABS), 29)
        self.assertEqual(set(PAGE_TAB), set(range(29)))
        self.assertEqual(PAGE_TAB[0], 0)
        for position, (page, _) in enumerate(NAV_TABS):
            self.assertEqual(PAGE_TAB[page], position)

    def test_only_active_page_renders(self):
        for current in range(29):
            for page in range(29):
                self.assertEqual(should_render(current, page), current == page)

    def test_minimized_never_renders(self):
        for page in range(29):
            self.assertFalse(should_render(page, page, minimized=True))

    def test_cpu_percent_normalized_to_whole_machine(self):
        self.assertEqual(normalize_cpu(100, 8), 12.5)
        self.assertEqual(normalize_cpu(800, 8), 100)

    def test_cpu_percent_unknown_cores(self):
        self.assertEqual(normalize_cpu(5, None), 5)
        self.assertEqual(normalize_cpu(5, 0), 5)
        self.assertEqual(normalize_cpu(-1, 4), 0)
