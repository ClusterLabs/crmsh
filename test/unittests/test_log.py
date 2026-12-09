import logging
import unittest
from unittest import mock

from crmsh import log


class TestQuietLogging(unittest.TestCase):

    def test_quiet_logger_adapter_logs_when_not_quiet(self):
        logger = mock.Mock()
        adapter = log.QuietLoggerAdapter(logger, quiet=False)

        adapter.error("message %s", "value")

        logger.log.assert_called_once_with(logging.ERROR, "message %s", "value")

    def test_quiet_logger_adapter_drops_when_quiet(self):
        logger = mock.Mock()
        adapter = log.QuietLoggerAdapter(logger, quiet=True)

        adapter.warning("message")

        logger.log.assert_not_called()

    def test_quiet_logger_adapter_resolves_callable_quiet(self):
        quiet = False
        logger = mock.Mock()
        adapter = log.QuietLoggerAdapter(logger, quiet=lambda: quiet)

        adapter.warning("visible")
        logger.log.assert_called_once_with(logging.WARNING, "visible")

        quiet = True
        logger.log.reset_mock()
        adapter.warning("hidden")
        logger.log.assert_not_called()



class TestLogFormula(unittest.TestCase):

    def setUp(self):
        self.utils = log.LoggerUtils(mock.Mock())

    @mock.patch('crmsh.log.LoggerUtils.log_only_to_file')
    def test_log_formula(self, mock_log_only_to_file):
        self.utils.log_formula("msgwait", "2*watchdog", 20, watchdog=10)

        mock_log_only_to_file.assert_called_once_with("Formula for msgwait: 2*watchdog = 20 (watchdog=10)")

    @mock.patch('crmsh.log.LoggerUtils.log_only_to_file')
    def test_log_formula_without_inputs(self, mock_log_only_to_file):
        self.utils.log_formula("watchdog", "from profile", 15)

        mock_log_only_to_file.assert_called_once_with("Formula for watchdog: from profile = 15")
