import unittest
from unittest import mock

from crmsh import command, ui_context


class TestFormatMatches(unittest.TestCase):
    def tearDown(self):
        command.required_completions.clear()

    @mock.patch('shutil.get_terminal_size', return_value=mock.Mock(columns=25))
    def test_required_first_line_and_aligned(self, mock_size):
        command.required_completions.update(['ip=', 'nic='])
        lines = ui_context.format_matches(['ip=', 'arp_bg=', 'nic=', 'mac=', 'cidr=', 'iflabel='])
        self.assertEqual(
            ['ip=       nic=', 'arp_bg=   cidr=', 'mac=      iflabel='],
            lines,
        )

    def test_no_required(self):
        self.assertEqual([], ui_context.format_matches(['arp_bg=', 'mac=']))


class TestDisplayMatches(unittest.TestCase):
    def tearDown(self):
        command.required_completions.clear()

    @mock.patch('builtins.print')
    @mock.patch('shutil.get_terminal_size', return_value=mock.Mock(columns=80))
    @mock.patch('readline.get_line_buffer', return_value='params ')
    @mock.patch('crmsh.ui_context.clidisplay.colors_enabled', return_value=False)
    def test_display_matches(self, mock_colors, mock_buffer, mock_size, mock_print):
        command.required_completions.add('ip=')
        context = ui_context.Context(mock.Mock())
        context.display_matches('', ['ip=', 'mac='], 4)
        self.assertEqual(mock.call('\nip=\nmac='), mock_print.call_args_list[0])
