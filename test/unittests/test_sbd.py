import logging
import unittest
from unittest.mock import patch, MagicMock, call, Mock
from crmsh.sbd import SBDUtils, SBDManager
from crmsh import corosync
from crmsh import utils
from crmsh import sbd
from crmsh import constants


class TestSBDUtils(unittest.TestCase):

    TEST_DATA = """
    UUID : 1234-5678
    Timeout (watchdog) : 5
    Timeout (loop) : 1
    Timeout (msgwait) : 10
    """

    @patch('crmsh.sbd.SBDUtils.get_sbd_device_metadata_raw')
    def test_get_sbd_device_metadata_success(self, mock_get_sbd_device_metadata_raw):
        mock_get_sbd_device_metadata_raw.return_value = self.TEST_DATA
        result = SBDUtils.get_sbd_device_metadata("/dev/sbd_device")
        expected = {"uuid": "1234-5678", "watchdog": 5, "loop": 1, "msgwait": 10}
        self.assertEqual(result, expected)

    @patch('crmsh.sbd.SBDUtils.get_sbd_device_metadata_raw')
    def test_get_sbd_device_metadata_timeout_only(self, mock_get_sbd_device_metadata_raw):
        mock_get_sbd_device_metadata_raw.return_value = self.TEST_DATA
        result = SBDUtils.get_sbd_device_metadata("/dev/sbd_device", timeout_only=True)
        expected = {"watchdog": 5, "loop": 1, "msgwait": 10}
        self.assertNotIn('uuid', result)
        self.assertEqual(result, expected)

    @patch('crmsh.sh.cluster_shell')
    def test_get_sbd_device_metadata_raw_failure(self, mock_cluster_shell):
        mock_cluster_shell.return_value.get_stdout_or_raise_error.side_effect = ValueError("Command failed")
        with self.assertRaises(ValueError):
            SBDUtils.get_sbd_device_metadata_raw("/dev/sbd_device")
        mock_cluster_shell.return_value.get_stdout_or_raise_error.assert_called_once_with("sbd -d /dev/sbd_device dump", None)

    @patch('crmsh.sbd.SBDUtils.get_sbd_device_metadata')
    def test_get_device_uuid_success(self, mock_get_sbd_device_metadata):
        mock_get_sbd_device_metadata.return_value = {'uuid': '1234-5678'}
        result = SBDUtils.get_device_uuid("/dev/sbd_device")
        self.assertEqual(result, '1234-5678')

    @patch('crmsh.sbd.SBDUtils.get_device_uuid')
    def test_compare_device_uuid_empty_node_list(self, mock_get_device_uuid):
        result = SBDUtils.compare_device_uuid("/dev/sbd_device", [])
        self.assertIsNone(result)

    @patch('crmsh.sbd.SBDUtils.get_device_uuid')
    def test_compare_device_uuid_same_uuid(self, mock_get_device_uuid):
        mock_get_device_uuid.return_value = '1234-5678'
        SBDUtils.compare_device_uuid("/dev/sbd_device", ["node1", "node2"])

    @patch('crmsh.sbd.SBDUtils.get_device_uuid')
    def test_compare_device_uuid_different_uuid(self, mock_get_device_uuid):
        mock_get_device_uuid.side_effect = lambda dev, node=None: '1234-5678' if node is None else '8765-4321'
        with self.assertRaises(ValueError):
            SBDUtils.compare_device_uuid("/dev/sbd_device", ["node1"])

    @patch('crmsh.sbd.storage_utils.get_non_block_device_nodes')
    @patch('crmsh.sbd.SBDUtils.compare_device_uuid')
    def test_verify_sbd_device_exceeds_max(self, mock_compare_device_uuid, mock_get_non_block_device_nodes):
        dev_list = [f"/dev/sbd_device_{i}" for i in range(SBDManager.SBD_DEVICE_MAX + 1)]
        with self.assertRaises(ValueError) as context:
            SBDUtils.verify_sbd_device(dev_list)
        self.assertTrue(f"Maximum number of SBD device is {SBDManager.SBD_DEVICE_MAX}" in str(context.exception))

    @patch('crmsh.sbd.storage_utils.get_non_block_device_nodes')
    @patch('crmsh.sbd.SBDUtils.compare_device_uuid')
    def test_verify_sbd_device_non_block(self, mock_compare_device_uuid, mock_get_non_block_device_nodes):
        mock_get_non_block_device_nodes.return_value = ["node1"]
        with self.assertRaises(ValueError) as context:
            SBDUtils.verify_sbd_device(["/dev/not_a_block_device"])
        self.assertTrue(f"/dev/not_a_block_device is not a block device on node1" in str(context.exception))

    @patch('crmsh.sbd.storage_utils.get_non_block_device_nodes')
    @patch('crmsh.sbd.SBDUtils.compare_device_uuid')
    def test_verify_sbd_device_valid(self, mock_compare_device_uuid, mock_get_non_block_device_nodes):
        mock_get_non_block_device_nodes.return_value = []
        SBDUtils.verify_sbd_device(["/dev/sbd_device"], ["node1", "node2"])

    @patch('crmsh.utils.parse_sysconfig')
    def test_get_sbd_value_from_config(self, mock_parse_sysconfig):
        mock_parse_sysconfig.return_value = {'SBD_DEVICE': '/dev/sbd_device'}
        result = SBDUtils.get_sbd_value_from_config("SBD_DEVICE")
        self.assertEqual(result, '/dev/sbd_device')

    @patch('crmsh.sbd.SBDUtils.get_sbd_value_from_config')
    def test_get_sbd_device_from_config(self, mock_get_sbd_value_from_config):
        mock_get_sbd_value_from_config.return_value = '/dev/sbd_device;/dev/another_sbd_device'
        result = SBDUtils.get_sbd_device_from_config()
        self.assertEqual(result, ['/dev/sbd_device', '/dev/another_sbd_device'])

    @patch("crmsh.sbd.SBDUtils.get_sbd_value_from_config")
    def test_get_sbd_opts_int_value(self, mock_get_sbd_value_from_config):
        mock_get_sbd_value_from_config.return_value = "-S 1 -t 10 -I 7 -C 60 -Z"
        self.assertEqual(SBDUtils.get_sbd_opts_int_value("-t"), 10)
        self.assertEqual(SBDUtils.get_sbd_opts_int_value("-I"), 7)
        self.assertEqual(SBDUtils.get_sbd_opts_int_value("-C"), 60)

    @patch("crmsh.sbd.SBDUtils.get_sbd_value_from_config")
    def test_get_sbd_opts_int_value_not_found(self, mock_get_sbd_value_from_config):
        mock_get_sbd_value_from_config.return_value = "-S 1 -P"
        self.assertIsNone(SBDUtils.get_sbd_opts_int_value("-t"))
        mock_get_sbd_value_from_config.return_value = None
        self.assertIsNone(SBDUtils.get_sbd_opts_int_value("-t"))

    @patch("crmsh.sbd.SBDUtils.get_sbd_value_from_config")
    def test_get_sbd_opts_int_value_no_value(self, mock_get_sbd_value_from_config):
        mock_get_sbd_value_from_config.return_value = "-S 1 -t"
        with self.assertRaises(ValueError) as err:
            SBDUtils.get_sbd_opts_int_value("-t")
        self.assertEqual(str(err.exception), "Cannot get the value of -t in SBD_OPTS")

    @patch('crmsh.sbd.SBDUtils.get_sbd_value_from_config')
    def test_get_crashdump_watchdog_timeout_none(self, mock_get_sbd_value_from_config):
        mock_get_sbd_value_from_config.return_value = None
        result = SBDUtils.get_crashdump_watchdog_timeout()
        self.assertIsNone(result)

    @patch('crmsh.sbd.SBDUtils.get_sbd_value_from_config')
    def test_get_crashdump_watchdog_timeout(self, mock_get_sbd_value_from_config):
        mock_get_sbd_value_from_config.return_value = "-C 60 -Z"
        result = SBDUtils.get_crashdump_watchdog_timeout()
        self.assertEqual(result, 60)

    @patch('crmsh.sbd.SBDUtils.get_sbd_device_from_config')
    @patch('crmsh.service_manager.ServiceManager.service_is_active')
    def test_is_using_diskless_sbd(self, mock_service_is_active, mock_get_sbd_device_from_config):
        mock_get_sbd_device_from_config.return_value = []
        mock_service_is_active.return_value = True
        result = SBDUtils.is_using_diskless_sbd()
        self.assertTrue(result)

    @patch('crmsh.sbd.SBDUtils.get_sbd_device_from_config')
    @patch('crmsh.service_manager.ServiceManager.service_is_active')
    def test_is_using_disk_based_sbd(self, mock_service_is_active, mock_get_sbd_device_from_config):
        mock_get_sbd_device_from_config.return_value = ['/dev/sbd_device']
        mock_service_is_active.return_value = True
        result = SBDUtils.is_using_disk_based_sbd()
        self.assertTrue(result)

    @patch('crmsh.sbd.ShellUtils.get_stdout_stderr')
    def test_has_sbd_device_already_initialized(self, mock_get_stdout_stderr):
        mock_get_stdout_stderr.return_value = (0, '', '')
        result = SBDUtils.has_sbd_device_already_initialized('/dev/sbd_device')
        self.assertTrue(result)

    @patch('crmsh.bootstrap.confirm')
    @patch('crmsh.sbd.SBDUtils.has_sbd_device_already_initialized')
    def test_no_overwrite_device_check(self, mock_has_sbd_device_already_initialized, mock_confirm):
        mock_has_sbd_device_already_initialized.return_value = True
        mock_confirm.return_value = False
        result = SBDUtils.no_overwrite_device_check('/dev/sbd_device')
        self.assertTrue(result)

    @patch('crmsh.sbd.SBDUtils.get_sbd_device_metadata')
    def test_check_devices_metadata_consistent_single_device(self, mock_get_sbd_device_metadata):
        dev_list = ['/dev/sbd_device']
        result = SBDUtils.check_devices_metadata_consistent(dev_list)
        self.assertTrue(result)

    @patch('crmsh.sbd.SBDUtils.get_sbd_device_metadata')
    def test_check_devices_metadata_consistent_multiple_devices_consistent(self, mock_get_sbd_device_metadata):
        dev_list = ['/dev/sbd_device1', '/dev/sbd_device2']
        mock_get_sbd_device_metadata.side_effect = ['metadata1', 'metadata1']
        result = SBDUtils.check_devices_metadata_consistent(dev_list)
        self.assertTrue(result)

    @patch('crmsh.sbd.SBDUtils.get_sbd_device_metadata')
    @patch('logging.Logger.error')
    def test_check_devices_metadata_consistent_multiple_devices_inconsistent(self, mock_logger_error, mock_get_sbd_device_metadata):
        dev_list = ['/dev/sbd_device1', '/dev/sbd_device2']
        mock_get_sbd_device_metadata.side_effect = ['metadata1', 'metadata2']
        result = SBDUtils.check_devices_metadata_consistent(dev_list)
        self.assertFalse(result)
        mock_logger_error.assert_called_once_with("Device %s doesn't have the same metadata as %s", '/dev/sbd_device2', '/dev/sbd_device1')

    @patch('crmsh.sbd.SBDUtils.check_devices_metadata_consistent')
    @patch('crmsh.sbd.SBDUtils.no_overwrite_device_check')
    def test_handle_input_sbd_devices_exception(self, mock_no_overwrite_device_check, mock_check_devices_metadata_consistent):
        mock_no_overwrite_device_check.return_value = True
        mock_check_devices_metadata_consistent.return_value = False
        with self.assertRaises(utils.TerminateSubCommand):
            SBDUtils.handle_input_sbd_devices(['/dev/sbd1'], dev_list_from_config=['/dev/sbd2'])
        mock_no_overwrite_device_check.assert_called_once_with('/dev/sbd1')
        mock_check_devices_metadata_consistent.assert_called_once_with(['/dev/sbd2', '/dev/sbd1'])

    @patch('crmsh.sbd.SBDUtils.check_devices_metadata_consistent')
    @patch('crmsh.sbd.SBDUtils.no_overwrite_device_check')
    def test_handle_input_sbd_devices(self, mock_no_overwrite_device_check, mock_check_devices_metadata_consistent):
        mock_no_overwrite_device_check.return_value = False
        _list1, _list2 = SBDUtils.handle_input_sbd_devices(['/dev/sbd1'])
        self.assertEqual(_list1, ['/dev/sbd1'])
        self.assertEqual(_list2, [])
        mock_no_overwrite_device_check.assert_called_once_with('/dev/sbd1')
        mock_check_devices_metadata_consistent.assert_not_called()

    @patch('crmsh.sbd.SBDUtils.get_sbd_device_from_config')
    def test_diskbased_sbd_configured(self, mock_get_sbd_device_from_config):
        mock_get_sbd_device_from_config.return_value = ['/dev/sbd_device']
        self.assertTrue(SBDUtils.diskbased_sbd_configured())

    @patch('crmsh.utils.get_property')
    def test_diskless_sbd_configured(self, mock_get_property):
        mock_get_property.return_value = 100
        self.assertTrue(SBDUtils.diskless_sbd_configured())


class TestSBDTimeout(unittest.TestCase):
    """
    Unitary tests for crmsh.sbd.SBDTimeout
    """
    @patch('crmsh.sbd.SBDUtils.get_sbd_value_from_config')
    def test_get_sbd_watchdog_timeout_exception(self, mock_get_sbd_value_from_config):
        mock_get_sbd_value_from_config.return_value = None
        with self.assertRaises(ValueError) as context:
            sbd.SBDTimeout.get_sbd_watchdog_timeout()
            self.assertTrue("Cannot get the value of SBD_WATCHDOG_TIMEOUT" in str(context.exception))

    @patch('crmsh.sbd.SBDUtils.get_sbd_value_from_config')
    def test_get_sbd_watchdog_timeout(self, mock_get_sbd_value_from_config):
        mock_get_sbd_value_from_config.return_value = 5
        result = sbd.SBDTimeout.get_sbd_watchdog_timeout()
        self.assertEqual(result, 5)

    @patch("crmsh.sbd.SBDUtils.get_sbd_value_from_config")
    def test_get_sbd_servant_restart_interval_default(self, mock_get_sbd_value_from_config):
        mock_get_sbd_value_from_config.return_value = None
        result = sbd.SBDTimeout.get_sbd_servant_restart_interval()
        self.assertEqual(result, 5)

    @patch("crmsh.sbd.SBDUtils.get_sbd_value_from_config")
    def test_get_sbd_servant_restart_interval(self, mock_get_sbd_value_from_config):
        mock_get_sbd_value_from_config.return_value = "-S 1 -t 10 -P"
        result = sbd.SBDTimeout.get_sbd_servant_restart_interval()
        self.assertEqual(result, 10)

    @patch("crmsh.sbd.SBDUtils.get_sbd_value_from_config")
    def test_get_sbd_servant_restart_interval_zero(self, mock_get_sbd_value_from_config):
        mock_get_sbd_value_from_config.return_value = "-t 0"
        result = sbd.SBDTimeout.get_sbd_servant_restart_interval()
        self.assertEqual(result, 0)

    @patch("crmsh.sbd.SBDUtils.is_sbd_pacemaker_enabled", new=Mock(return_value=False))
    @patch("crmsh.storage_utils.get_multipath_checker_timeout")
    @patch("crmsh.storage_utils.get_multipath_max_polling_interval")
    @patch("crmsh.storage_utils.is_scsi_device")
    @patch("crmsh.storage_utils.is_multipath_device")
    @patch("crmsh.sbd.SBDTimeout.get_sbd_servant_restart_interval")
    def test_get_sbd_watchdog_timeout_from_disk_multipath(
        self,
        mock_get_servant_restart_interval,
        mock_is_multipath_device,
        mock_is_scsi_device,
        mock_get_multipath_max_polling_interval,
        mock_get_multipath_checker_timeout,
    ):
        mock_get_servant_restart_interval.return_value = 5
        mock_is_multipath_device.return_value = True
        mock_is_scsi_device.return_value = False
        mock_get_multipath_max_polling_interval.return_value = 20
        mock_get_multipath_checker_timeout.return_value = 30

        result = sbd.SBDTimeout.get_sbd_watchdog_timeout_from_disk("/dev/mapper/mpatha")

        self.assertEqual(result, 66)

    @patch("crmsh.sbd.SBDUtils.is_sbd_pacemaker_enabled", new=Mock(return_value=False))
    @patch("crmsh.storage_utils.get_scsi_timeout")
    @patch("crmsh.storage_utils.is_scsi_device")
    @patch("crmsh.storage_utils.is_multipath_device")
    @patch("crmsh.sbd.SBDTimeout.get_sbd_servant_restart_interval")
    def test_get_sbd_watchdog_timeout_from_disk_scsi(
        self,
        mock_get_servant_restart_interval,
        mock_is_multipath_device,
        mock_is_scsi_device,
        mock_get_scsi_timeout,
    ):
        mock_get_servant_restart_interval.return_value = 5
        mock_is_multipath_device.return_value = False
        mock_is_scsi_device.return_value = True
        mock_get_scsi_timeout.return_value = 30

        result = sbd.SBDTimeout.get_sbd_watchdog_timeout_from_disk("/dev/sda1")

        self.assertEqual(result, 42)

    @patch("crmsh.sbd.SBDUtils.is_sbd_pacemaker_enabled", new=Mock(return_value=False))
    @patch("crmsh.storage_utils.get_multipath_checker_timeout")
    @patch("crmsh.storage_utils.get_multipath_max_polling_interval")
    @patch("crmsh.storage_utils.is_scsi_device")
    @patch("crmsh.storage_utils.is_multipath_device")
    @patch("crmsh.sbd.SBDTimeout.get_sbd_servant_restart_interval")
    def test_get_sbd_watchdog_timeout_from_disk_clamp(
        self,
        mock_get_servant_restart_interval,
        mock_is_multipath_device,
        mock_is_scsi_device,
        mock_get_multipath_max_polling_interval,
        mock_get_multipath_checker_timeout,
    ):
        mock_get_servant_restart_interval.return_value = 0
        mock_is_multipath_device.return_value = True
        mock_is_scsi_device.return_value = False
        mock_get_multipath_max_polling_interval.return_value = 0
        mock_get_multipath_checker_timeout.return_value = 0

        result = sbd.SBDTimeout.get_sbd_watchdog_timeout_from_disk("/dev/mapper/mpatha")

        self.assertEqual(result, 1)

    @patch("crmsh.sbd.SBDUtils.is_sbd_pacemaker_enabled", new=Mock(return_value=False))
    @patch("crmsh.storage_utils.is_scsi_device")
    @patch("crmsh.storage_utils.is_multipath_device")
    @patch("crmsh.sbd.SBDTimeout.get_sbd_servant_restart_interval")
    def test_get_sbd_watchdog_timeout_from_disk_not_multipath_nor_scsi(
        self,
        mock_get_servant_restart_interval,
        mock_is_multipath_device,
        mock_is_scsi_device,
    ):
        mock_get_servant_restart_interval.return_value = 5
        mock_is_multipath_device.return_value = False
        mock_is_scsi_device.return_value = False

        self.assertIsNone(sbd.SBDTimeout.get_sbd_watchdog_timeout_from_disk("/dev/nvme0n1"))

    @patch("crmsh.sbd.SBDUtils.is_sbd_pacemaker_enabled", new=Mock(return_value=True))
    def test_get_sbd_watchdog_timeout_from_disk_sbd_pacemaker_enabled(self):
        self.assertIsNone(sbd.SBDTimeout.get_sbd_watchdog_timeout_from_disk("/dev/mapper/mpatha"))

    @patch('crmsh.sbd.SBDTimeout.get_sbd_watchdog_timeout_from_disk')
    def test_adjust_sbd_watchdog_timeout_with_disk_backstore(self, mock_from_disk):
        inst = sbd.SBDTimeout(diskless_sbd=False, quiet=True, corosync_cfg=Mock())
        inst.sbd_devices = ["/dev/sda1"]
        inst.sbd_watchdog_timeout = 5
        mock_from_disk.return_value = 38

        inst._adjust_sbd_watchdog_timeout_with_disk_backstore()

        self.assertEqual(inst.sbd_watchdog_timeout, 38)
        mock_from_disk.assert_called_once_with("/dev/sda1")

    @patch('crmsh.qdevice.QDevice.get_qdevice_sync_timeout')
    @patch('crmsh.sbd.ServiceManager')
    def test_get_sbd_watchdog_timeout_with_qdevice(self, mock_service, mock_sync_timeout):
        mock_cfg = Mock()
        mock_cfg.is_qdevice_configured.return_value = True
        mock_service.return_value.service_is_active.return_value = True
        mock_sync_timeout.return_value = 30

        self.assertEqual(sbd.SBDTimeout.get_sbd_watchdog_timeout_with_qdevice(mock_cfg), 35)

    @patch('crmsh.sbd.ServiceManager')
    def test_get_sbd_watchdog_timeout_with_qdevice_not_configured(self, mock_service):
        mock_cfg = Mock()
        mock_cfg.is_qdevice_configured.return_value = False

        self.assertIsNone(sbd.SBDTimeout.get_sbd_watchdog_timeout_with_qdevice(mock_cfg))

    @patch('crmsh.sbd.ServiceManager')
    def test_get_sbd_watchdog_timeout_with_qdevice_not_running(self, mock_service):
        mock_cfg = Mock()
        mock_cfg.is_qdevice_configured.return_value = True
        mock_service.return_value.service_is_active.return_value = False

        self.assertIsNone(sbd.SBDTimeout.get_sbd_watchdog_timeout_with_qdevice(mock_cfg))

    @patch('crmsh.sbd.SBDTimeout.get_sbd_watchdog_timeout_with_qdevice')
    def test_adjust_sbd_watchdog_timeout_with_disk_based_and_qdevice(self, mock_with_qdevice):
        inst = sbd.SBDTimeout(diskless_sbd=False, quiet=True, corosync_cfg=Mock())
        inst.context = Mock(qdevice_inst=None)
        inst.sbd_watchdog_timeout = 15
        mock_with_qdevice.return_value = 35

        inst._adjust_sbd_watchdog_timeout_with_disk_based_and_qdevice()

        self.assertEqual(inst.sbd_watchdog_timeout, 35)

    @patch('crmsh.sbd.SBDTimeout.get_sbd_watchdog_timeout_with_qdevice')
    def test_adjust_sbd_watchdog_timeout_with_disk_based_and_qdevice_larger(self, mock_with_qdevice):
        inst = sbd.SBDTimeout(diskless_sbd=False, quiet=True, corosync_cfg=Mock())
        inst.context = Mock(qdevice_inst=None)
        inst.sbd_watchdog_timeout = 50
        mock_with_qdevice.return_value = 35

        inst._adjust_sbd_watchdog_timeout_with_disk_based_and_qdevice()

        self.assertEqual(inst.sbd_watchdog_timeout, 50)

    @patch('crmsh.sbd.SBDTimeout.get_sbd_watchdog_timeout_with_qdevice')
    def test_adjust_sbd_watchdog_timeout_with_disk_based_and_qdevice_together(self, mock_with_qdevice):
        inst = sbd.SBDTimeout(diskless_sbd=False, quiet=True, corosync_cfg=Mock())
        inst.context = Mock(qdevice_inst=Mock())
        inst.sbd_watchdog_timeout = 15
        mock_with_qdevice.return_value = None

        inst._adjust_sbd_watchdog_timeout_with_disk_based_and_qdevice()

        self.assertEqual(inst.sbd_watchdog_timeout, sbd.SBDTimeout.SBD_WATCHDOG_TIMEOUT_DEFAULT_WITH_QDEVICE)

    @patch('crmsh.sbd.SBDTimeout.get_sbd_watchdog_timeout_with_qdevice')
    def test_adjust_sbd_watchdog_timeout_with_disk_based_no_qdevice(self, mock_with_qdevice):
        inst = sbd.SBDTimeout(diskless_sbd=False, quiet=True, corosync_cfg=Mock())
        inst.context = Mock(qdevice_inst=None)
        inst.sbd_watchdog_timeout = 15
        mock_with_qdevice.return_value = None

        inst._adjust_sbd_watchdog_timeout_with_disk_based_and_qdevice()

        self.assertEqual(inst.sbd_watchdog_timeout, 15)

    @patch('crmsh.storage_utils.pick_backstore_device')
    @patch('crmsh.sbd.SBDTimeout.get_sbd_watchdog_timeout_from_disk')
    @patch('crmsh.sbd.SBDTimeout.get_sbd_watchdog_timeout_expected')
    @patch('crmsh.sbd.SBDTimeout._load_configurations_from_runtime', autospec=True)
    def test_get_sbd_metadata_expected_from_disk(self, mock_load, mock_watchdog_expected, mock_from_disk, mock_pick):
        mock_pick.return_value = "/dev/mapper/mpatha"
        mock_watchdog_expected.return_value = 5
        mock_from_disk.return_value = 38
        mock_load.side_effect = lambda inst: [
            setattr(inst, name, value) for name, value in {
                "sbd_watchdog_timeout": 5, "sbd_msgwait": 10,
                "crashdump_watchdog_timeout": None, "sbd_devices": ["/dev/sda1"],
            }.items()
        ]

        self.assertEqual(sbd.SBDTimeout.get_sbd_metadata_expected(Mock()), (38, 76))
        mock_pick.assert_called_once_with(["/dev/sda1"])
        mock_from_disk.assert_called_once_with("/dev/mapper/mpatha")

    @patch('crmsh.sbd.SBDUtils.get_sbd_value_from_config')
    def test_is_sbd_delay_start(self, mock_get_sbd_value_from_config):
        mock_get_sbd_value_from_config.return_value = "yes"
        result = sbd.SBDTimeout.is_sbd_delay_start()
        self.assertTrue(result)

    @patch('crmsh.utils.get_systemd_timeout_start_in_sec')
    @patch('crmsh.sh.cluster_shell')
    def test_get_sbd_systemd_start_timeout(self, mock_cluster_shell, mock_get_systemd_timeout_start_in_sec):
        mock_cluster_shell.return_value.get_stdout_or_raise_error = MagicMock(return_value="1min 30s")
        mock_get_systemd_timeout_start_in_sec.return_value = 90
        result = sbd.SBDTimeout.get_sbd_systemd_start_timeout()
        self.assertEqual(result, 90)
        mock_cluster_shell.return_value.get_stdout_or_raise_error.assert_called_once_with(sbd.SBDTimeout.SHOW_SBD_START_TIMEOUT_CMD, None)
        mock_get_systemd_timeout_start_in_sec.assert_called_once_with("1min 30s")

    @patch('logging.Logger.error')
    @patch('crmsh.sbd.ServiceManager')
    def test_is_fencing_watchdog_timeout_valid_sbd_inactive_zero(self, mock_service_manager, mock_logger_error):
        mock_service_manager.return_value.service_is_active.return_value = False
        self.assertTrue(sbd.SBDTimeout.is_fencing_watchdog_timeout_valid("fencing-watchdog-timeout", 0))
        mock_logger_error.assert_not_called()

    @patch('logging.Logger.error')
    @patch('crmsh.sbd.ServiceManager')
    def test_is_fencing_watchdog_timeout_valid_sbd_inactive_nonzero(
            self, mock_service_manager, mock_logger_error
    ):
        mock_service_manager.return_value.service_is_active.return_value = False
        self.assertFalse(sbd.SBDTimeout.is_fencing_watchdog_timeout_valid("fencing-watchdog-timeout", 30))
        mock_logger_error.assert_called_once()

    @patch('logging.Logger.error')
    @patch('crmsh.sbd.SBDUtils.is_using_disk_based_sbd')
    @patch('crmsh.sbd.ServiceManager')
    def test_is_fencing_watchdog_timeout_valid_zero_disk_based(
            self, mock_service_manager, mock_is_disk_based, mock_logger_error
    ):
        mock_service_manager.return_value.service_is_active.return_value = True
        mock_is_disk_based.return_value = True
        for name in ("fencing-watchdog-timeout", "stonith-watchdog-timeout"):
            self.assertTrue(sbd.SBDTimeout.is_fencing_watchdog_timeout_valid(name, 0))
            self.assertFalse(sbd.SBDTimeout.is_fencing_watchdog_timeout_valid(name, 30))
        self.assertEqual(mock_logger_error.call_count, 2)

    @patch('logging.Logger.error')
    @patch('crmsh.sbd.SBDTimeout.get_sbd_watchdog_timeout')
    @patch('crmsh.sbd.SBDUtils.is_using_disk_based_sbd')
    @patch('crmsh.sbd.ServiceManager')
    def test_is_fencing_watchdog_timeout_valid_zero_diskless(
            self, mock_service_manager, mock_is_disk_based, mock_get_watchdog_timeout, mock_logger_error
    ):
        mock_service_manager.return_value.service_is_active.return_value = True
        mock_is_disk_based.return_value = False
        mock_get_watchdog_timeout.return_value = 15
        self.assertFalse(sbd.SBDTimeout.is_fencing_watchdog_timeout_valid("fencing-watchdog-timeout", 0))
        mock_logger_error.assert_called_once()

    @patch('logging.Logger.warning')
    @patch('crmsh.sbd.SBDTimeout.get_sbd_watchdog_timeout')
    @patch('crmsh.sbd.SBDUtils.is_using_disk_based_sbd')
    @patch('crmsh.sbd.ServiceManager')
    def test_is_fencing_watchdog_timeout_valid_negative_diskless(
            self, mock_service_manager, mock_is_disk_based, mock_get_watchdog_timeout, mock_logger_warning
    ):
        mock_service_manager.return_value.service_is_active.return_value = True
        mock_is_disk_based.return_value = False
        mock_get_watchdog_timeout.return_value = 15
        self.assertTrue(sbd.SBDTimeout.is_fencing_watchdog_timeout_valid("fencing-watchdog-timeout", -2))
        mock_logger_warning.assert_called_once()

    @patch('crmsh.corosync.token_and_consensus_timeout')
    def test_get_sbd_delay_start_expected_diskbased(self, mock_token_and_consensus_timeout):
        inst = sbd.SBDTimeout(diskless_sbd=False, quiet=False, corosync_cfg=Mock())
        inst.disk_based = True
        inst.pcmk_delay_max = 10
        inst.sbd_msgwait = 5
        mock_token_and_consensus_timeout.return_value = 10
        self.assertEqual(inst.get_sbd_delay_start_expected(), 25)

    @patch('crmsh.corosync.token_and_consensus_timeout')
    def test_get_sbd_delay_start_expected_diskless(self, mock_token_and_consensus_timeout):
        inst = sbd.SBDTimeout(diskless_sbd=True, quiet=False, corosync_cfg=Mock())
        inst.disk_based = False
        inst.sbd_watchdog_timeout = 5
        mock_token_and_consensus_timeout.return_value = 10
        self.assertEqual(inst.get_sbd_delay_start_expected(), 20)

    @patch('crmsh.sbd.SBDTimeout.get_fencing_timeout_expected')
    @patch('crmsh.sbd.SBDTimeout._load_configurations_from_runtime')
    def test_get_fencing_timeout(self, mock_load_configurations_from_runtime, mock_get_sbd_delay_start_expected):
        mock_get_sbd_delay_start_expected.return_value = 10
        res = sbd.SBDTimeout.get_fencing_timeout(Mock())
        self.assertEqual(res, 10)
        mock_load_configurations_from_runtime.assert_called_once()
        mock_get_sbd_delay_start_expected.assert_called_once()

    @patch('logging.Logger.debug')
    @patch('crmsh.corosync.token_and_consensus_timeout')
    def test_get_fencing_timeout_expected_diskbased(self, mock_token_and_consensus_timeout, mock_logger_debug):
        inst = sbd.SBDTimeout(diskless_sbd=False, quiet=False, corosync_cfg=Mock())
        inst.disk_based = True
        inst.sbd_msgwait = 5
        mock_token_and_consensus_timeout.return_value = 10
        result = inst.get_fencing_timeout_expected()
        self.assertEqual(result, 70)

    @patch('logging.Logger.debug')
    @patch('crmsh.corosync.token_and_consensus_timeout')
    def test_get_fencing_timeout_expected_diskless(self, mock_token_and_consensus_timeout, mock_logger_debug):
        inst = sbd.SBDTimeout(diskless_sbd=True, quiet=False, corosync_cfg=Mock())
        inst.disk_based = False
        inst.sbd_watchdog_timeout = 5
        inst.fencing_watchdog_timeout = 20
        mock_token_and_consensus_timeout.return_value = 20
        result = inst.get_fencing_timeout_expected()
        self.assertEqual(result, 80)

    def test_load_configurations_from_runtime_aborts_on_two_node_with_qdevice(self):
        cfg = corosync.CorosyncConfig.from_template()
        cfg.nodes.add(name="node1", addrs={0: "10.0.0.1"}, nodeid=1)
        cfg.nodes.add(name="node2", addrs={0: "10.0.0.2"}, nodeid=2)
        cfg.two_node = True
        cfg.configure_qdevice(
            host="qnetd", port=5403, algorithm="ffsplit", tie_breaker="lowest", tls="on"
        )
        inst = sbd.SBDTimeout(diskless_sbd=True, quiet=True, corosync_cfg=cfg)
        with self.assertRaises(utils.TerminateSubCommand):
            inst._load_configurations_from_runtime()

    @patch('crmsh.sbd.SBDTimeout.get_sbd_systemd_start_timeout_expected', return_value=10)
    @patch('crmsh.sbd.SBDUtils.get_sbd_value_from_config', return_value="no")
    @patch('crmsh.utils.detect_virt', return_value=False)
    @patch('crmsh.sbd.SBDTimeout.get_fencing_watchdog_timeout_expected', return_value=10)
    @patch('crmsh.sbd.SBDTimeout.get_sbd_watchdog_timeout', return_value=5)
    @patch('crmsh.sbd.SBDUtils.get_sbd_device_from_config', return_value=[])
    @patch('crmsh.sbd.SBDUtils.get_crashdump_watchdog_timeout', return_value=0)
    def test_load_configurations_from_runtime_uses_effective_two_node(self, *_mocks):
        cfg = corosync.CorosyncConfig.from_template()
        cfg.nodes.add(name="node1", addrs={0: "10.0.0.1"}, nodeid=1)
        cfg.nodes.add(name="node2", addrs={0: "10.0.0.2"}, nodeid=2)
        cfg.nodes.add(name="node3", addrs={0: "10.0.0.3"}, nodeid=3)
        cfg.two_node = True
        inst = sbd.SBDTimeout(diskless_sbd=True, quiet=True, corosync_cfg=cfg)
        inst._load_configurations_from_runtime()
        self.assertFalse(inst.is_two_node)


class TestSBDConfigChecker(unittest.TestCase):

    def setUp(self):
        self.instance_check = sbd.SBDConfigChecker(Mock(), fix=False)
        self.instance_fix = sbd.SBDConfigChecker(Mock(), fix=True)
        self.quiet_logger_error_patcher = patch('crmsh.sbd.log.QuietLoggerAdapter.error')
        self.mock_quiet_logger_error = self.quiet_logger_error_patcher.start()
        self.addCleanup(self.quiet_logger_error_patcher.stop)
        self.quiet_logger_warning_patcher = patch('crmsh.sbd.log.QuietLoggerAdapter.warning')
        self.mock_quiet_logger_warning = self.quiet_logger_warning_patcher.start()
        self.addCleanup(self.quiet_logger_warning_patcher.stop)

    @staticmethod
    def fake_get_current_terms(inst):
        inst.current_watchdog_timeout_term = "fencing-watchdog-timeout"
        inst.current_timeout_term = "fencing-timeout"
        inst.current_enabled_term = "fencing-enabled"

    @patch("logging.Logger.info")
    def test_log_and_return_skipped(self, mock_logger_info):
        self.assertTrue(self.instance_check.log_and_return(sbd.CheckResult.SKIPPED))
        mock_logger_info.assert_not_called()

    @patch('crmsh.sbd.SBDUtils.get_sbd_device_from_config')
    def test_check_multipath_config_no_device(self, mock_get_sbd_device_from_config):
        mock_get_sbd_device_from_config.return_value = []
        self.assertEqual(self.instance_check._check_multipath_config(), sbd.CheckResult.SUCCESS)

    @patch('crmsh.storage_utils.is_scsi_device')
    @patch('crmsh.storage_utils.get_scsi_timeout')
    def test_check_multipath_config_for_device_violations(self, mock_get_scsi_timeout, mock_is_scsi_device):
        mock_is_scsi_device.return_value = True
        mock_get_scsi_timeout.return_value = 30
        config = {
            "no_path_retry": "queue",
            "path_grouping_policy": "other",
            "path_checker": "tur",
            "detect_checker": "yes",
            "checker_timeout": 10,
        }
        self.assertEqual(
            self.instance_check._check_multipath_config_for_device("/dev/mapper/mpatha", config),
            sbd.CheckResult.ERROR
        )
        self.mock_quiet_logger_error.assert_has_calls([
            call("It's required that %s is set to %s for SBD device %s, now is \"%s\"", "no_path_retry", "\"fail\" or 0", "/dev/mapper/mpatha", "queue"),
            call("It's required that %s is set to %s for SBD device %s, now is \"%s\"", "path_grouping_policy", "\"failover\"", "/dev/mapper/mpatha", "other"),
            call("It's required that %s is set to %s for SBD device %s, now is \"%s\"", "path_checker", "\"directio\"", "/dev/mapper/mpatha", "tur"),
            call("It's required that %s is set to %s for SBD device %s, now is \"%s\"", "detect_checker", "\"no\"", "/dev/mapper/mpatha", "yes"),
            call("It's required that checker_timeout is not smaller than SCSI timeout(%d) for SBD device %s, now is %d", 30, "/dev/mapper/mpatha", 10),
        ])

    @patch('crmsh.storage_utils.is_scsi_device')
    @patch('crmsh.storage_utils.get_scsi_timeout')
    def test_check_multipath_config_for_device_not_scsi(self, mock_get_scsi_timeout, mock_is_scsi_device):
        mock_is_scsi_device.return_value = False
        config = {
            "no_path_retry": "queue",
            "path_grouping_policy": "failover",
            "path_checker": "directio",
            "detect_checker": "no",
            "checker_timeout": 10,
        }
        self.assertEqual(
            self.instance_check._check_multipath_config_for_device("/dev/mapper/mpatha", config),
            sbd.CheckResult.ERROR
        )
        mock_get_scsi_timeout.assert_not_called()
        self.mock_quiet_logger_error.assert_called_once_with(
            "It's required that %s is set to %s for SBD device %s, now is \"%s\"",
            "no_path_retry", "\"fail\" or 0", "/dev/mapper/mpatha", "queue")

    @patch('crmsh.storage_utils.get_scsi_timeout')
    def test_check_multipath_config_for_device_ok(self, mock_get_scsi_timeout):
        mock_get_scsi_timeout.return_value = 30
        config = {
            "no_path_retry": "0",
            "path_grouping_policy": "failover",
            "path_checker": "directio",
            "detect_checker": "no",
            "checker_timeout": None,
        }
        self.assertEqual(
            self.instance_check._check_multipath_config_for_device("/dev/mapper/mpatha", config),
            sbd.CheckResult.SUCCESS
        )
        self.mock_quiet_logger_error.assert_not_called()

    @patch('crmsh.storage_utils.get_scsi_timeout')
    def test_check_multipath_config_for_device_unknown(self, mock_get_scsi_timeout):
        mock_get_scsi_timeout.return_value = 30
        config = {
            "no_path_retry": None,
            "path_grouping_policy": None,
            "path_checker": None,
            "detect_checker": None,
            "checker_timeout": None,
        }
        self.assertEqual(
            self.instance_check._check_multipath_config_for_device("/dev/mapper/mpatha", config),
            sbd.CheckResult.SUCCESS
        )
        self.mock_quiet_logger_error.assert_not_called()

    @patch('crmsh.storage_utils.get_multipath_config')
    @patch('crmsh.sbd.SBDUtils.get_sbd_device_from_config')
    def test_check_multipath_config(self, mock_get_sbd_device_from_config, mock_get_multipath_config):
        mock_get_sbd_device_from_config.return_value = ["/dev/mapper/mpatha"]
        mock_get_multipath_config.return_value = {
            "no_path_retry": "0",
            "path_grouping_policy": "failover",
            "path_checker": "directio",
            "detect_checker": "no",
            "checker_timeout": None,
        }
        with patch('crmsh.storage_utils.get_scsi_timeout', return_value=30):
            self.assertEqual(self.instance_check._check_multipath_config(), sbd.CheckResult.SUCCESS)

    @patch('crmsh.storage_utils.get_multipath_config')
    @patch('crmsh.sbd.SBDUtils.get_sbd_device_from_config')
    def test_check_multipath_config_non_multipath_device(self, mock_get_sbd_device_from_config, mock_get_multipath_config):
        mock_get_sbd_device_from_config.return_value = ["/dev/sda1"]
        mock_get_multipath_config.return_value = None
        self.assertEqual(self.instance_check._check_multipath_config(), sbd.CheckResult.SUCCESS)


    @patch('logging.Logger.info')
    def test_log_and_return_success(self, mock_logger_info):
        self.assertTrue(self.instance_check.log_and_return(sbd.CheckResult.SUCCESS))
        mock_logger_info.assert_called_once_with("SBD: Check SBD-related configurations: OK.")

    @patch('logging.Logger.info')
    @patch('logging.Logger.error')
    def test_log_and_return_error(self, mock_logger_error, mock_logger_info):
        self.assertFalse(self.instance_check.log_and_return(sbd.CheckResult.ERROR))
        mock_logger_info.assert_called_once_with("Please run \"crm cluster health sbd --fix\" to fix the above error on the running cluster")
        mock_logger_error.assert_called_once_with("SBD: Check SBD-related configurations: FAIL.")

    @patch('logging.Logger.info')
    @patch('logging.Logger.error')
    def test_log_and_return_error_not_fixable(self, mock_logger_error, mock_logger_info):
        self.assertFalse(self.instance_check.log_and_return(sbd.CheckResult.ERROR, fixable=False))
        mock_logger_info.assert_not_called()
        mock_logger_error.assert_called_once_with("SBD: Check SBD-related configurations: FAIL.")

    @patch('logging.Logger.info')
    def test_log_and_return_warning(self, mock_logger_info):
        self.assertTrue(self.instance_check.log_and_return(sbd.CheckResult.WARNING, fix_flag=True))
        mock_logger_info.assert_called_once_with("SBD: Check SBD-related configurations: OK.")

    @patch('logging.Logger.info')
    @patch('logging.Logger.error')
    def test_log_and_return_error_with_indexes(self, mock_logger_error, mock_logger_info):
        self.assertFalse(self.instance_check.log_and_return(
            sbd.CheckResult.ERROR,
            fixable_issues=[(1, "warning"), (2, "error")],
            manual_issues=[(3, "error"), (4, "error")],
        ))
        mock_logger_info.assert_has_calls([
            call('Fixable by "crm cluster health sbd --fix": WARNING [1], ERROR [2]'),
            call('Must be fixed manually: ERROR [3], [4]'),
        ])
        self.assertEqual(mock_logger_info.call_count, 2)
        mock_logger_error.assert_called_once_with("SBD: Check SBD-related configurations: FAIL.")

    @patch('logging.Logger.info')
    @patch('logging.Logger.error')
    def test_log_and_return_error_with_indexes_fix_flag(self, mock_logger_error, mock_logger_info):
        self.assertFalse(self.instance_check.log_and_return(
            sbd.CheckResult.ERROR, fix_flag=True, fixable_issues=[(1, "error")], manual_issues=[(2, "error")]
        ))
        mock_logger_info.assert_called_once_with('Must be fixed manually: ERROR [2]')
        mock_logger_error.assert_called_once_with("SBD: Check SBD-related configurations: FAIL.")

    @patch('logging.Logger.info')
    @patch('logging.Logger.error')
    def test_log_and_return_error_manual_only(self, mock_logger_error, mock_logger_info):
        self.assertFalse(self.instance_check.log_and_return(
            sbd.CheckResult.ERROR, fixable=False, manual_issues=[(1, "error")]
        ))
        mock_logger_info.assert_called_once_with('Must be fixed manually: ERROR [1]')

    @patch('logging.Logger.info')
    def test_log_and_return_warning_with_indexes(self, mock_logger_info):
        self.assertTrue(self.instance_check.log_and_return(
            sbd.CheckResult.WARNING, fixable_issues=[(1, "warning")]
        ))
        mock_logger_info.assert_has_calls([
            call('Fixable by "crm cluster health sbd --fix": WARNING [1]'),
            call('SBD: Check SBD-related configurations: OK.'),
        ])

    def test_format_issue_indexes(self):
        for issues, expected in (
            ([(1, "error")], "ERROR [1]"),
            ([(1, "error"), (2, "error")], "ERROR [1], [2]"),
            ([(1, "warning")], "WARNING [1]"),
            ([(1, "warning"), (2, "error"), (3, "error")], "WARNING [1], ERROR [2], [3]"),
            ([(1, "error"), (2, "warning"), (3, "error")], "ERROR [1], WARNING [2], ERROR [3]"),
        ):
            with self.subTest(issues=issues):
                self.assertEqual(sbd.SBDConfigChecker._format_issue_indexes(issues), expected)

    def test_issue_index_filter(self):
        def make_records():
            return [
                logging.LogRecord("crmsh.sbd", level, __file__, 1, "msg %s", ("arg",), None)
                for level in (logging.ERROR, logging.WARNING, logging.INFO, logging.ERROR)
            ]

        filter_inst = sbd.IssueIndexFilter()
        records = make_records()
        for record in records:
            self.assertTrue(filter_inst.filter(record))
        self.assertEqual(
            [record.getMessage() for record in records],
            ["[1] msg arg", "msg arg", "msg arg", "[2] msg arg"]
        )
        self.assertEqual(filter_inst.issues, [(1, "error"), (2, "error")])

        filter_inst = sbd.IssueIndexFilter()
        filter_inst.index_warnings = True
        records = make_records()
        for record in records:
            self.assertTrue(filter_inst.filter(record))
        self.assertEqual(
            [record.getMessage() for record in records],
            ["[1] msg arg", "[2] msg arg", "msg arg", "[3] msg arg"]
        )
        self.assertEqual(filter_inst.issues, [(1, "error"), (2, "warning"), (3, "error")])

    @patch("crmsh.watchdog.Watchdog.warn_if_using_softdog")
    @patch('crmsh.sbd.SBDManager.warn_diskless_sbd')
    @patch('crmsh.utils.list_cluster_nodes_except_me')
    @patch('crmsh.utils.check_all_nodes_reachable')
    @patch('crmsh.sbd.SBDUtils.diskbased_sbd_configured', new=Mock(return_value=True))
    @patch('crmsh.sbd.ServiceManager')
    def test_check_and_fix_issue_indexes(self, mock_service_manager, mock_check_all_nodes_reachable, mock_list_cluster_nodes_except_me, mock_warn_diskless_sbd, mock_warn_if_using_softdog):
        mock_service_manager.return_value.service_is_active = Mock(return_value=True)
        self.instance_check._check_config_consistency = Mock(return_value=True)
        self.instance_check.sbd_timeout._load_configurations_from_runtime = Mock()
        self.instance_check._get_current_terms = Mock(side_effect=self.fake_get_current_terms(self.instance_check))

        def fixable_warning_check():
            sbd.logger.warning("fixable warning")
            return sbd.CheckResult.WARNING

        def fixable_error_check():
            sbd.logger.error("fixable error")
            return sbd.CheckResult.ERROR

        def manual_check():
            sbd.logger.error("manual error a")
            sbd.logger.warning("manual warning")
            sbd.logger.error("manual error b")
            return sbd.CheckResult.ERROR

        self.instance_check._check_and_fix_items = Mock(return_value=[
            ("fixable warning item", fixable_warning_check, Mock(), False, []),
            ("ok item", Mock(return_value=sbd.CheckResult.SUCCESS), Mock(), False, []),
            ("fixable error item", fixable_error_check, Mock(), False, []),
            ("manual item", manual_check, None, False, []),
        ])

        with self.assertLogs("crmsh.sbd", level="WARNING") as logs:
            res = self.instance_check.check_and_fix()

        self.assertEqual(res, sbd.CheckResult.ERROR)
        self.assertEqual(logs.output, [
            "WARNING:crmsh.sbd:[1] fixable warning",
            "ERROR:crmsh.sbd:[2] fixable error",
            "ERROR:crmsh.sbd:[3] manual error a",
            "WARNING:crmsh.sbd:manual warning",
            "ERROR:crmsh.sbd:[4] manual error b",
        ])
        self.assertEqual(self.instance_check.fixable_issues, [(1, "warning"), (2, "error")])
        self.assertEqual(self.instance_check.manual_issues, [(3, "error"), (4, "error")])
        self.assertTrue(self.instance_check.has_fixable_issue)

    @patch('crmsh.sbd.utils.get_all_configured_deprecated_properties')
    @patch('crmsh.sbd.utils.DeprecatedTermTranslator')
    def test_check_deprecated_property_warning(self, mock_translator, mock_get_deprecated):
        deprecated_props = [
            'stonith-watchdog-timeout',
            'stonith-timeout',
            'stonith-enabled',
        ]
        mock_get_deprecated.return_value = deprecated_props
        translator_insts = [Mock(), Mock(), Mock()]
        translator_insts[0].check.return_value = True
        translator_insts[1].check.return_value = False
        translator_insts[2].check.return_value = True
        mock_translator.side_effect = translator_insts

        res = self.instance_check._check_deprecated_property()

        self.assertEqual(res, sbd.CheckResult.WARNING)
        mock_get_deprecated.assert_called_once_with()
        self.assertEqual(mock_translator.call_args_list, [
            call('stonith-watchdog-timeout', quiet=False),
            call('stonith-timeout', quiet=False),
            call('stonith-enabled', quiet=False),
        ])
        for translator_inst in translator_insts:
            translator_inst.check.assert_called_once_with()

    @patch('crmsh.sbd.utils.get_all_configured_deprecated_properties')
    @patch('crmsh.sbd.utils.DeprecatedTermTranslator')
    def test_fix_deprecated_property(self, mock_translator, mock_get_deprecated):
        deprecated_props = [
            'stonith-watchdog-timeout',
            'stonith-timeout',
            'stonith-enabled',
        ]
        mock_get_deprecated.return_value = deprecated_props
        translator_insts = [Mock(), Mock(), Mock()]
        mock_translator.side_effect = translator_insts

        self.instance_fix._fix_deprecated_property()

        mock_get_deprecated.assert_called_once_with()
        self.assertEqual(mock_translator.call_args_list, [
            call('stonith-watchdog-timeout', quiet=False),
            call('stonith-timeout', quiet=False),
            call('stonith-enabled', quiet=False),
        ])
        for translator_inst in translator_insts:
            translator_inst.fix.assert_called_once_with()

    @patch('crmsh.sbd.SBDUtils.diskless_sbd_configured')
    @patch('crmsh.sbd.SBDUtils.diskbased_sbd_configured')
    @patch('crmsh.sbd.ServiceManager')
    def test_check_and_fix_sbd_not_active(self, mock_service_manager, mock_diskbased_sbd_configured, mock_diskless_sbd_configured):
        mock_diskbased_sbd_configured.return_value = True
        self.instance_check.fix = True
        mock_service_manager_inst = Mock()
        mock_service_manager.return_value = mock_service_manager_inst
        mock_service_manager_inst.service_is_active = Mock(return_value=False)
        with self.assertRaises(sbd.FixAborted) as context:
            self.instance_check.check_and_fix()
        self.assertTrue("sbd.service is not active" in str(context.exception))
        mock_service_manager_inst.service_is_active.assert_called_with(constants.SBD_SERVICE)

    @patch('logging.Logger.warning')
    @patch('crmsh.sbd.SBDUtils.diskless_sbd_configured')
    @patch('crmsh.sbd.SBDUtils.diskbased_sbd_configured')
    @patch('crmsh.sbd.ServiceManager')
    def test_check_and_fix_sbd_not_configured(self, mock_service_manager, mock_diskbased_sbd_configured, mock_diskless_sbd_configured, mock_logger_warning):
        mock_diskbased_sbd_configured.return_value = False
        mock_diskless_sbd_configured.return_value = False
        mock_service_manager.return_value.service_is_active.return_value = False
        for fix in (False, True):
            mock_logger_warning.reset_mock()
            self.instance_check.fix = fix
            self.assertEqual(sbd.CheckResult.SKIPPED, self.instance_check.check_and_fix())
            mock_logger_warning.assert_called_once_with("Neither disk-based nor diskless SBD is configured, skip checking and fixing SBD timeout issues")

    @patch('crmsh.utils.list_cluster_nodes_except_me')
    @patch('crmsh.utils.check_all_nodes_reachable')
    @patch('crmsh.sbd.SBDUtils.diskbased_sbd_configured', new=Mock(return_value=True))
    @patch('crmsh.sbd.ServiceManager')
    def test_check_and_fix_sbd_inconsistent(self, mock_service_manager, mock_check_all_nodes_reachable, mock_list_cluster_nodes_except_me):
        mock_service_manager_inst = Mock()
        mock_service_manager.return_value = mock_service_manager_inst
        mock_service_manager_inst.service_is_active = Mock(return_value=True)
        self.instance_check._check_config_consistency = Mock(return_value=False)
        with self.assertRaises(sbd.FixAborted):
            self.instance_check.check_and_fix()
        mock_service_manager_inst.service_is_active.assert_called_once_with(constants.SBD_SERVICE)
        self.instance_check._check_config_consistency.assert_called_once()

    @patch('crmsh.sbd.SBDConfigChecker._check_deprecated_property')
    @patch("crmsh.watchdog.Watchdog.warn_if_using_softdog")
    @patch('crmsh.sbd.SBDManager.warn_diskless_sbd')
    @patch('crmsh.utils.list_cluster_nodes_except_me')
    @patch('crmsh.utils.check_all_nodes_reachable')
    @patch('crmsh.sbd.SBDUtils.diskbased_sbd_configured', new=Mock(return_value=True))
    @patch('crmsh.sbd.ServiceManager')
    def test_check_and_fix_not_fix(self, mock_service_manager, mock_check_all_nodes_reachable, mock_list_cluster_nodes_except_me, mock_warn_diskless_sbd, mock_warn_if_using_softdog, mock_check_deprecated_property):
        mock_service_manager_inst = Mock()
        mock_service_manager.return_value = mock_service_manager_inst
        mock_service_manager_inst.service_is_active = Mock(return_value=True)
        self.instance_check._check_config_consistency = Mock(return_value=True)
        self.instance_check.sbd_timeout._load_configurations_from_runtime = Mock()

        self.instance_check._check_sbd_disk_metadata = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_check._check_sbd_device_metadata_consistency = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_check._check_sbd_watchdog_timeout = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_check._check_fence_sbd = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_check._check_fence_sbd_parameters = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_check._check_sbd_delay_start = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_check._check_sbd_systemd_start_timeout = Mock(return_value=sbd.CheckResult.ERROR)
        self.instance_check._check_fencing_watchdog_timeout = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_check._check_fencing_timeout = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_check._check_fencing_enabled = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_check._check_sbd_delay_start_unset_dropin = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_check._check_sbd_service_is_enabled = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_check._check_sbd_pacemaker_in_sysconfig = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_check._check_sbd_sync_resource_startup = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_check._get_current_terms = Mock(side_effect=self.fake_get_current_terms(self.instance_check))

        res = self.instance_check.check_and_fix()
        self.assertEqual(res, sbd.CheckResult.ERROR)

        mock_service_manager_inst.service_is_active.assert_called_once_with(constants.SBD_SERVICE)
        self.instance_check._check_config_consistency.assert_called_once()
        self.instance_check.sbd_timeout._load_configurations_from_runtime.assert_called_once()
        self.instance_check._check_sbd_disk_metadata.assert_called_once()
        mock_warn_if_using_softdog.assert_called_once_with()

    @patch('crmsh.utils.list_cluster_nodes_except_me')
    @patch('crmsh.utils.check_all_nodes_reachable')
    @patch('crmsh.sbd.SBDUtils.diskbased_sbd_configured', new=Mock(return_value=True))
    @patch('crmsh.sbd.ServiceManager')
    def test_check_and_fix_fix_failure(self, mock_service_manager, mock_check_all_nodes_reachable, mock_list_cluster_nodes_except_me):
        mock_service_manager_inst = Mock()
        mock_service_manager.return_value = mock_service_manager_inst
        mock_service_manager_inst.service_is_active = Mock(return_value=True)
        self.instance_fix._check_config_consistency = Mock(return_value=True)
        self.instance_fix.sbd_timeout._load_configurations_from_runtime = Mock()
        self.instance_fix._check_sbd_device_metadata_consistency = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_fix._check_sbd_disk_metadata = Mock(side_effect=[sbd.CheckResult.ERROR, sbd.CheckResult.ERROR])
        self.instance_fix._fix_sbd_disk_metadata = Mock()
        self.instance_fix._get_current_terms = Mock(side_effect=self.fake_get_current_terms(self.instance_fix))

        with self.assertRaises(sbd.FixFailure) as context:
            self.instance_fix.check_and_fix()
        self.assertTrue("Failed to fix SBD disk metadata" in str(context.exception))

    @patch("crmsh.watchdog.Watchdog.warn_if_using_softdog")
    @patch('crmsh.sbd.SBDManager.warn_diskless_sbd')
    @patch('crmsh.utils.list_cluster_nodes_except_me')
    @patch('crmsh.utils.check_all_nodes_reachable')
    @patch('crmsh.sbd.SBDUtils.diskbased_sbd_configured', new=Mock(return_value=True))
    @patch('crmsh.sbd.ServiceManager')
    def test_check_and_fix_item_without_fix_method(self, mock_service_manager, mock_check_all_nodes_reachable, mock_list_cluster_nodes_except_me, mock_warn_diskless_sbd, mock_warn_if_using_softdog):
        mock_service_manager.return_value.service_is_active = Mock(return_value=True)
        self.instance_fix._check_config_consistency = Mock(return_value=True)
        self.instance_fix.sbd_timeout._load_configurations_from_runtime = Mock()
        self.instance_fix._get_current_terms = Mock(side_effect=self.fake_get_current_terms(self.instance_fix))
        check_method = Mock(return_value=sbd.CheckResult.ERROR)
        self.instance_fix._check_and_fix_items = Mock(return_value=[("no fix item", check_method, None, False, [])])

        res = self.instance_fix.check_and_fix()

        self.assertEqual(res, sbd.CheckResult.ERROR)
        check_method.assert_called_once_with()
        self.assertFalse(self.instance_fix.has_fixable_issue)

    @patch("crmsh.watchdog.Watchdog.warn_if_using_softdog")
    @patch('crmsh.sbd.SBDManager.warn_diskless_sbd')
    @patch('crmsh.utils.list_cluster_nodes_except_me')
    @patch('crmsh.utils.check_all_nodes_reachable')
    @patch('crmsh.sbd.SBDUtils.diskbased_sbd_configured', new=Mock(return_value=True))
    @patch('crmsh.sbd.ServiceManager')
    def test_check_and_fix_item_without_fix_method_not_quiet(self, mock_service_manager, mock_check_all_nodes_reachable, mock_list_cluster_nodes_except_me, mock_warn_diskless_sbd, mock_warn_if_using_softdog):
        mock_service_manager.return_value.service_is_active = Mock(return_value=True)
        self.instance_fix._check_config_consistency = Mock(return_value=True)
        self.instance_fix.sbd_timeout._load_configurations_from_runtime = Mock()
        self.instance_fix._get_current_terms = Mock(side_effect=self.fake_get_current_terms(self.instance_fix))
        quiet_states = []
        def check_method():
            quiet_states.append(self.instance_fix.sbd_timeout.quiet)
            return sbd.CheckResult.ERROR
        self.instance_fix.sbd_timeout.quiet = True
        self.instance_fix._check_and_fix_items = Mock(return_value=[("no fix item", check_method, None, False, [])])

        self.instance_fix.check_and_fix()

        self.assertEqual(quiet_states, [False])
        self.assertTrue(self.instance_fix.sbd_timeout.quiet)

    @patch('crmsh.sbd.SBDConfigChecker._check_deprecated_property')
    @patch("crmsh.watchdog.Watchdog.warn_if_using_softdog")
    @patch('crmsh.sbd.SBDManager.warn_diskless_sbd')
    @patch('crmsh.utils.list_cluster_nodes_except_me')
    @patch('crmsh.utils.check_all_nodes_reachable')
    @patch('crmsh.sbd.SBDUtils.diskbased_sbd_configured', new=Mock(return_value=True))
    @patch('crmsh.sbd.ServiceManager')
    def test_check_and_fix_fix_success(self, mock_service_manager, mock_check_all_nodes_reachable, mock_list_cluster_nodes_except_me, mock_warn_diskless_sbd, mock_warn_if_using_softdog, mock_check_deprecated_property):
        mock_service_manager_inst = Mock()
        mock_service_manager.return_value = mock_service_manager_inst
        mock_service_manager_inst.service_is_active = Mock(return_value=True)
        mock_check_deprecated_property.return_value = sbd.CheckResult.SUCCESS
        self.instance_fix._check_config_consistency = Mock(return_value=True)
        self.instance_fix.sbd_timeout._load_configurations_from_runtime = Mock()

        self.instance_fix._check_sbd_disk_metadata = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_fix._check_sbd_device_metadata_consistency = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_fix._check_sbd_watchdog_timeout = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_fix._check_fence_sbd = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_fix._check_fence_sbd_parameters = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_fix._check_sbd_delay_start = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_fix._check_sbd_systemd_start_timeout = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_fix._check_fencing_watchdog_timeout = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_fix._check_fencing_timeout = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_fix._check_fencing_enabled = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_fix._check_sbd_delay_start_unset_dropin = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_fix._check_sbd_service_is_enabled = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_fix._check_sbd_pacemaker_in_sysconfig = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_fix._check_sbd_sync_resource_startup = Mock(return_value=sbd.CheckResult.SUCCESS)
        self.instance_fix._get_current_terms = Mock(side_effect=self.fake_get_current_terms(self.instance_fix))

        res = self.instance_fix.check_and_fix()
        self.assertEqual(res, sbd.CheckResult.SUCCESS)

        mock_service_manager_inst.service_is_active.assert_has_calls([call(constants.SBD_SERVICE), call(constants.PCMK_SERVICE)])
        self.instance_fix._check_config_consistency.assert_called_once()
        self.instance_fix.sbd_timeout._load_configurations_from_runtime.assert_called_once()
        self.instance_fix._check_sbd_disk_metadata.assert_called_once()
        self.instance_fix._check_sbd_watchdog_timeout.assert_called_once()
        self.instance_fix._check_fence_sbd_parameters.assert_called_once()
        self.instance_fix._check_sbd_delay_start.assert_called_once()
        self.instance_fix._check_sbd_systemd_start_timeout.assert_called_once()
        self.instance_fix._check_fencing_watchdog_timeout.assert_called_once()
        self.instance_fix._check_fencing_timeout.assert_called_once()
        self.instance_fix._check_sbd_delay_start_unset_dropin.assert_called_once()

        mock_warn_if_using_softdog.assert_called_once_with()

    @patch('logging.Logger.error')
    @patch('logging.Logger.warning')
    @patch('crmsh.utils.remote_diff_this')
    @patch('crmsh.corosync.conf')
    @patch('crmsh.utils.this_node')
    def test_check_config_consistency(self, mock_this_node, mock_corosync_conf, mock_remote_diff_this, mock_logger_warning, mock_logger_error):
        mock_this_node.return_value = 'node1'
        mock_corosync_conf.return_value = "corosync.conf"
        mock_remote_diff_this.side_effect = ["diff data1", "diff data2"]
        self.instance_check.peer_node_list = ["node2", "node3"]

        self.assertFalse(self.instance_check._check_config_consistency())

        mock_logger_error.assert_has_calls([
            call('%s is not consistent across cluster nodes', "corosync.conf"),
            call('%s is not consistent across cluster nodes', sbd.SBDManager.SYSCONFIG_SBD),
        ])

    @patch('logging.Logger.warning')
    def test_check_config_consistency_skip(self, mock_logger_warning):
        self.instance_check.peer_node_list = []
        self.assertTrue(self.instance_check._check_config_consistency("no peer nodes"))
        mock_logger_warning.assert_called_once_with("Skipping configuration consistency check: %s", "no peer nodes")

    @patch('crmsh.sbd.SBDTimeout.get_sbd_metadata_expected')
    def test_check_sbd_disk_metadata_failure(self, mock_get_sbd_metadata_expected):
        self.instance_check.sbd_timeout.disk_based = True
        mock_get_sbd_metadata_expected.return_value = (15, 30)
        self.instance_check.sbd_timeout.sbd_watchdog_timeout = 10
        self.assertEqual(self.instance_check._check_sbd_disk_metadata(), sbd.CheckResult.ERROR)
        self.mock_quiet_logger_error.assert_called_once_with("It's required that SBD watchdog timeout(now %d) >= %d", 10, 15)

    @patch('crmsh.sbd.SBDTimeout.get_sbd_metadata_expected')
    def test_check_sbd_disk_metadata_failure_msgwait(self, mock_get_sbd_metadata_expected):
        self.instance_check.sbd_timeout.disk_based = True
        mock_get_sbd_metadata_expected.return_value = (10, 25)
        self.instance_check.sbd_timeout.sbd_watchdog_timeout = 10
        self.instance_check.sbd_timeout.sbd_msgwait = 20
        self.assertEqual(self.instance_check._check_sbd_disk_metadata(), sbd.CheckResult.ERROR)
        self.mock_quiet_logger_error.assert_called_once_with("It's required that SBD msgwait(now %d) >= %d", 20, 25)

    @patch('crmsh.sbd.SBDTimeout.get_sbd_metadata_expected')
    def test_check_sbd_disk_metadata_success(self, mock_get_sbd_metadata_expected):
        self.instance_check.sbd_timeout.disk_based = True
        mock_get_sbd_metadata_expected.return_value = (10, 20)
        self.instance_check.sbd_timeout.sbd_watchdog_timeout = 10
        self.instance_check.sbd_timeout.sbd_msgwait = 20
        self.assertEqual(self.instance_check._check_sbd_disk_metadata(), sbd.CheckResult.SUCCESS)

    @patch('crmsh.sh.cluster_shell')
    @patch('logging.Logger.info')
    def test_fix_sbd_disk_metadata(self, mock_logger_info, mock_cluster_shell):
        self.instance_fix.sbd_msgwait_expected = 10
        self.instance_fix.sbd_watchdog_timeout_expected = 5
        mock_cluster_shell_inst = Mock()
        mock_cluster_shell.return_value = mock_cluster_shell_inst
        mock_cluster_shell_inst.subprocess_run_without_input.return_value = Mock(returncode=0)
        self.instance_fix._fix_sbd_disk_metadata()
        mock_logger_info.assert_called_once_with("Adjusting sbd msgwait to %d, watchdog timeout to %d", 10, 5)
        mock_cluster_shell_inst.subprocess_run_without_input.assert_called_once_with(
            None,
            None,
            "crm sbd configure msgwait-timeout=10 watchdog-timeout=5"
        )

    @patch('crmsh.utils.fatal')
    @patch('crmsh.sh.cluster_shell')
    @patch('logging.Logger.info')
    def test_fix_sbd_disk_metadata_failure(self, mock_logger_info, mock_cluster_shell, mock_fatal):
        self.instance_fix.sbd_msgwait_expected = 10
        self.instance_fix.sbd_watchdog_timeout_expected = 5
        mock_cluster_shell_inst = Mock()
        mock_cluster_shell.return_value = mock_cluster_shell_inst
        mock_cluster_shell_inst.subprocess_run_without_input.return_value = Mock(returncode=1)
        self.instance_fix._fix_sbd_disk_metadata()
        mock_fatal.assert_called_once_with(
            'Command "crm sbd configure msgwait-timeout=10 watchdog-timeout=5" failed with exit status 1'
        )

    @patch('crmsh.sh.cluster_shell')
    @patch('crmsh.options.force', True)
    @patch('logging.Logger.info')
    def test_fix_sbd_disk_metadata_with_force(self, mock_logger_info, mock_cluster_shell):
        # When crm was invoked with -F/--force, the nested crm sbd configure
        # subprocess must inherit -F too, otherwise it aborts when resources
        # are still running and not in maintenance mode.
        self.instance_fix.sbd_msgwait_expected = 10
        self.instance_fix.sbd_watchdog_timeout_expected = 5
        mock_cluster_shell_inst = Mock()
        mock_cluster_shell.return_value = mock_cluster_shell_inst
        mock_cluster_shell_inst.subprocess_run_without_input.return_value = Mock(returncode=0)
        self.instance_fix._fix_sbd_disk_metadata()
        mock_cluster_shell_inst.subprocess_run_without_input.assert_called_once_with(
            None,
            None,
            "crm -F sbd configure msgwait-timeout=10 watchdog-timeout=5"
        )

    @patch('crmsh.sbd.SBDTimeout.get_sbd_watchdog_timeout_expected')
    def test_check_sbd_watchdog_timeout_failure(self, mock_get_sbd_watchdog_timeout_expected):
        self.instance_check.sbd_timeout.disk_based = False
        mock_get_sbd_watchdog_timeout_expected.return_value = 10
        self.instance_check.sbd_timeout.sbd_watchdog_timeout = 3
        self.assertEqual(self.instance_check._check_sbd_watchdog_timeout(), sbd.CheckResult.ERROR)
        self.mock_quiet_logger_error.assert_called_once_with("It's required that SBD_WATCHDOG_TIMEOUT(now %d) >= %d", 3, 10)

    @patch('crmsh.sbd.SBDTimeout.get_sbd_watchdog_timeout_expected')
    def test_check_sbd_watchdog_timeout_success(self, mock_get_sbd_watchdog_timeout_expected):
        self.instance_check.sbd_timeout.disk_based = False
        mock_get_sbd_watchdog_timeout_expected.return_value = 10
        self.instance_check.sbd_timeout.sbd_watchdog_timeout = 10
        self.assertEqual(self.instance_check._check_sbd_watchdog_timeout(), sbd.CheckResult.SUCCESS)

    @patch('crmsh.sbd.SBDManager.update_sbd_configuration')
    def test_fix_sbd_watchdog_timeout(self, mock_update_sbd_configuration):
        self.instance_fix.sbd_watchdog_timeout_expected = 10
        self.instance_fix._fix_sbd_watchdog_timeout()
        mock_update_sbd_configuration.assert_called_once_with({"SBD_WATCHDOG_TIMEOUT": "10"})

    def test_check_sbd_delay_start_failure(self):
        self.instance_check.sbd_timeout.sbd_delay_start_value_expected = "100"
        self.instance_check.sbd_timeout.sbd_delay_start_value_from_config = "30"
        self.assertEqual(self.instance_check._check_sbd_delay_start(), sbd.CheckResult.ERROR)
        self.mock_quiet_logger_error.assert_called_once_with("It's required that SBD_DELAY_START is set to %s, now is %s", "100", "30")

    def test_check_sbd_delay_start_success(self):
        self.instance_check.sbd_timeout.sbd_delay_start_value_expected = "50"
        self.instance_check.sbd_timeout.sbd_delay_start_value_from_config = "50"
        self.assertTrue(self.instance_check._check_sbd_delay_start())

    def test_check_sbd_delay_start_warning(self):
        self.instance_check.sbd_timeout.sbd_delay_start_value_expected = "70"
        self.instance_check.sbd_timeout.sbd_delay_start_value_from_config = "80"
        self.assertEqual(self.instance_check._check_sbd_delay_start(), sbd.CheckResult.WARNING)
        self.mock_quiet_logger_warning.assert_called_once_with("It's recommended that SBD_DELAY_START is set to %s, now is %s", "70", "80")

    @patch('crmsh.sbd.SBDManager.update_sbd_configuration')
    def test_fix_sbd_delay_start(self, mock_update_sbd_configuration):
        self.instance_fix.sbd_timeout.sbd_delay_start_value_expected = "80"
        self.instance_fix._fix_sbd_delay_start()
        mock_update_sbd_configuration.assert_called_once_with({"SBD_DELAY_START": "80"})

    @patch('crmsh.sbd.SBDConfigChecker._return_helper')
    @patch('crmsh.sbd.SBDTimeout.get_sbd_systemd_start_timeout')
    @patch('crmsh.utils.this_node')
    def test_check_sbd_systemd_start_timeout(self, mock_this_node, mock_get_sbd_systemd_start_timeout, mock_return_helper):
        mock_this_node.return_value = 'node1'
        self.instance_check.sbd_timeout.sbd_systemd_start_timeout_expected = 60
        self.instance_check.peer_node_list = ['node2', 'node3']
        self.instance_check.quiet = False
        mock_get_sbd_systemd_start_timeout.side_effect = [60, 50, 70]
        mock_return_helper.return_value = sbd.CheckResult.ERROR

        self.assertEqual(self.instance_check._check_sbd_systemd_start_timeout(), sbd.CheckResult.ERROR)

        self.mock_quiet_logger_error.assert_called_once_with(
            "It's required that systemd start timeout for sbd.service is set to %ds, now is %ds on node %s", 60, 50, 'node2'
        )
        self.mock_quiet_logger_warning.assert_called_once_with(
            "It's recommended that systemd start timeout for sbd.service is set to %ds, now is %ds on node %s", 60, 70, 'node3'
        )

    @patch('crmsh.utils.cluster_run_cmd')
    @patch('crmsh.bootstrap.sync_path')
    @patch('crmsh.utils.str2file')
    @patch('os.path.join')
    @patch('crmsh.utils.mkdirp')
    @patch('logging.Logger.info')
    def test_fix_sbd_systemd_start_timeout(self, mock_logger_info, mock_mkdirp, mock_os_path_join, mock_str2file, mock_sync_path, mock_cluster_run_cmd):
        mock_os_path_join.return_value = f"{sbd.SBDManager.SBD_SYSTEMD_DELAY_START_DIR}/sbd_delay_start.conf"
        self.instance_fix.sbd_timeout.sbd_systemd_start_timeout_expected = 120
        self.instance_fix._fix_sbd_systemd_start_timeout()
        mock_logger_info.assert_called_once_with("Adjusting systemd start timeout for sbd.service to %ds", 120)

    @patch('crmsh.utils.get_property')
    def test_check_fencing_watchdog_timeout_disk_based_failure(self, mock_get_property):
        self.instance_check.current_watchdog_timeout_term = "fencing-watchdog-timeout"
        self.instance_check.sbd_timeout.disk_based = True
        mock_get_property.return_value = 5
        self.assertEqual(self.instance_check._check_fencing_watchdog_timeout(), sbd.CheckResult.WARNING)
        self.mock_quiet_logger_warning.assert_called_once_with("It's recommended that %s is not set when using disk-based SBD", "fencing-watchdog-timeout")

    @patch('crmsh.utils.get_property')
    def test_check_fencing_watchdog_timeout_disk_less_failure(self, mock_get_property):
        self.instance_check.current_watchdog_timeout_term = "fencing-watchdog-timeout"
        self.instance_check.sbd_timeout.disk_based = False
        self.instance_check.sbd_timeout.fencing_watchdog_timeout = 15
        mock_get_property.return_value = ""
        self.assertEqual(self.instance_check._check_fencing_watchdog_timeout(), sbd.CheckResult.ERROR)
        self.mock_quiet_logger_error.assert_called_once_with("It's required that %s is set to %d, now is not set", "fencing-watchdog-timeout", 15)

    @patch('crmsh.utils.get_property')
    def test_check_fencing_watchdog_timeout_success(self, mock_get_property):
        self.instance_check.current_watchdog_timeout_term = "fencing-watchdog-timeout"
        self.instance_check.sbd_timeout.disk_based = False
        self.instance_check.sbd_timeout.fencing_watchdog_timeout = 20
        mock_get_property.return_value = 25
        self.assertTrue(self.instance_check._check_fencing_watchdog_timeout())

    @patch('crmsh.utils.delete_property')
    @patch('logging.Logger.info')
    def test_fix_fencing_watchdog_timeout_disk_based_success(self, mock_logger_info, mock_delete_property):
        self.instance_fix.current_watchdog_timeout_term = "fencing-watchdog-timeout"
        self.instance_fix.sbd_timeout.disk_based = True
        self.instance_fix._fix_fencing_watchdog_timeout()
        mock_logger_info.assert_called_once_with("Removing %s property", "fencing-watchdog-timeout")
        mock_delete_property.assert_called_once_with('fencing-watchdog-timeout')

    @patch('crmsh.utils.set_property')
    @patch('logging.Logger.info')
    def test_fix_fencing_watchdog_timeout_disk_less_success(self, mock_logger_info, mock_set_property):
        self.instance_fix.current_watchdog_timeout_term = "fencing-watchdog-timeout"
        self.instance_fix.sbd_timeout.disk_based = False
        self.instance_fix.sbd_timeout.fencing_watchdog_timeout = 15
        self.instance_fix._fix_fencing_watchdog_timeout()
        mock_logger_info.assert_called_once_with("Adjusting %s to %d", "fencing-watchdog-timeout", 15)
        mock_set_property.assert_called_once_with('fencing-watchdog-timeout', 15)

    @patch('crmsh.utils.get_property')
    def test_check_fencing_timeout_failure(self, mock_get_property):
        self.instance_check.current_timeout_term = "fencing-timeout"
        self.instance_check.sbd_timeout.get_fencing_timeout_expected = Mock(return_value=60)
        mock_get_property.return_value = 30
        self.assertEqual(self.instance_check._check_fencing_timeout(), sbd.CheckResult.ERROR)
        self.mock_quiet_logger_error.assert_called_once_with("It's required that %s is set to %d, now is %d", "fencing-timeout", 60, 30)

    @patch('crmsh.utils.get_property')
    def test_check_fencing_timeout_warning(self, mock_get_property):
        self.instance_check.current_timeout_term = "fencing-timeout"
        self.instance_check.sbd_timeout.get_fencing_timeout_expected = Mock(return_value=80)
        mock_get_property.return_value = 90
        self.assertEqual(self.instance_check._check_fencing_timeout(), sbd.CheckResult.WARNING)
        self.mock_quiet_logger_warning.assert_called_once_with("It's recommended that %s is set to %d, now is %d", "fencing-timeout", 80, 90)

    @patch('crmsh.utils.get_property')
    def test_check_fencing_timeout_success(self, mock_get_property):
        self.instance_check.current_timeout_term = "fencing-timeout"
        self.instance_check.sbd_timeout.get_fencing_timeout_expected = Mock(return_value=50)
        mock_get_property.return_value = 50
        self.assertTrue(self.instance_check._check_fencing_timeout())

    @patch('crmsh.utils.set_property')
    @patch('logging.Logger.info')
    def test_fix_fencing_timeout(self, mock_logger_info, mock_set_property):
        self.instance_fix.current_timeout_term = "fencing-timeout"
        self.instance_fix.sbd_timeout.get_fencing_timeout_expected = Mock(return_value=70)
        self.instance_fix._fix_fencing_timeout()
        mock_logger_info.assert_called_once_with("Adjusting %s to %d", "fencing-timeout", 70)
        mock_set_property.assert_called_once_with('fencing-timeout', 70)

    @patch('crmsh.sbd.SBDTimeout.is_sbd_delay_start')
    def test_check_sbd_delay_start_unset_dropin_not_set_delay_start(self, mock_is_sbd_delay_start):
        mock_is_sbd_delay_start.return_value = False
        self.assertEqual(self.instance_check._check_sbd_delay_start_unset_dropin(), sbd.CheckResult.SUCCESS)

    @patch('crmsh.sbd.SBDConfigChecker._return_helper')
    @patch('crmsh.utils.this_node')
    @patch('crmsh.sh.cluster_shell')
    @patch('crmsh.sbd.SBDTimeout.is_sbd_delay_start')
    def test_check_sbd_delay_start_unset_dropin(self, mock_is_sbd_delay_start, mock_cluster_shell, mock_this_node, mock_return_helper):
        mock_is_sbd_delay_start.return_value = True
        mock_this_node.return_value = 'node1'
        mock_cluster_shell_inst = Mock()
        mock_cluster_shell.return_value = mock_cluster_shell_inst
        self.instance_check.peer_node_list = ['node2']
        self.instance_check.quiet = False
        mock_cluster_shell_inst.get_rc_and_error.side_effect = [(0, None), (1, None)]
        mock_return_helper.return_value = sbd.CheckResult.WARNING

        self.assertEqual(self.instance_check._check_sbd_delay_start_unset_dropin(), sbd.CheckResult.WARNING)

        self.mock_quiet_logger_warning.assert_called_once_with("Runtime drop-in file %s to unset SBD_DELAY_START is missing on node %s", sbd.SBDManager.SBD_SYSTEMD_DELAY_START_DISABLE_FILE, 'node2')

    @patch('crmsh.sbd.SBDManager.unset_sbd_delay_start')
    @patch('logging.Logger.info')
    def test_fix_sbd_delay_start_unset_dropin(self, mock_logger_info, mock_unset_sbd_delay_start):
        self.instance_check._fix_sbd_delay_start_unset_dropin()
        mock_logger_info.assert_called_once_with("Createing runtime drop-in file %s to unset SBD_DELAY_START", sbd.SBDManager.SBD_SYSTEMD_DELAY_START_DISABLE_FILE)

    @patch('crmsh.sbd.SBDUtils.get_sbd_value_from_config')
    def test_get_sbd_opts_list(self, mock_get_sbd_value_from_config):
        for value, expected in (
            (None, []),
            ("", []),
            ("-S 1 -P", ["-S", "1", "-P"]),
            ("-S 1 'unbalanced", ["-S", "1", "'unbalanced"]),
        ):
            with self.subTest(value=value):
                mock_get_sbd_value_from_config.return_value = value
                self.assertEqual(sbd.SBDUtils.get_sbd_opts_list(), expected)

    @patch('crmsh.sbd.SBDUtils.get_sbd_value_from_config')
    def test_is_sbd_pacemaker_enabled(self, mock_get_sbd_value_from_config):
        for opts, value, expected in (
            (None, None, True),
            (None, "yes", True),
            (None, "true", True),
            (None, "no", False),
            (None, "false", False),
            ("-S 1 -P", "no", True),
            ("-S 1 -PP", "yes", False),
            ("-S 1", "no", False),
            ("-S 1", "yes", True),
        ):
            with self.subTest(opts=opts, value=value):
                mock_get_sbd_value_from_config.side_effect = [opts, value]
                self.assertEqual(sbd.SBDUtils.is_sbd_pacemaker_enabled(), expected)

    @patch('crmsh.sbd.SBDUtils.get_sbd_value_from_config')
    def test_check_sbd_pacemaker_in_sysconfig(self, mock_get_sbd_value_from_config):
        for value in ("yes", "true"):
            with self.subTest(value=value):
                mock_get_sbd_value_from_config.side_effect = [None, value]
                self.assertEqual(self.instance_check._check_sbd_pacemaker_in_sysconfig(), sbd.CheckResult.SUCCESS)

    @patch('crmsh.sbd.SBDUtils.get_sbd_value_from_config')
    def test_check_sbd_pacemaker_in_sysconfig_warning(self, mock_get_sbd_value_from_config):
        mock_get_sbd_value_from_config.side_effect = [None, "no"]
        self.assertEqual(self.instance_check._check_sbd_pacemaker_in_sysconfig(), sbd.CheckResult.WARNING)
        self.mock_quiet_logger_warning.assert_any_call(
            "In %s, SBD_PACEMAKER is set to %s, please set it to yes",
            sbd.SBDManager.SYSCONFIG_SBD, "no"
        )

    @patch('crmsh.sbd.SBDUtils.get_sbd_value_from_config')
    def test_check_sbd_pacemaker_in_sysconfig_not_set(self, mock_get_sbd_value_from_config):
        mock_get_sbd_value_from_config.side_effect = [None, None]
        self.assertEqual(self.instance_check._check_sbd_pacemaker_in_sysconfig(), sbd.CheckResult.SUCCESS)

    @patch('crmsh.sbd.SBDUtils.get_sbd_value_from_config')
    def test_check_sbd_pacemaker_in_sysconfig_uppercase_warning(self, mock_get_sbd_value_from_config):
        mock_get_sbd_value_from_config.side_effect = [None, "YES"]
        self.assertEqual(self.instance_check._check_sbd_pacemaker_in_sysconfig(), sbd.CheckResult.WARNING)

    @patch('crmsh.sbd.SBDUtils.get_sbd_value_from_config')
    def test_check_sbd_pacemaker_in_sysconfig_sbd_opts_p(self, mock_get_sbd_value_from_config):
        mock_get_sbd_value_from_config.return_value = "-S 1 -P"
        self.assertEqual(self.instance_check._check_sbd_pacemaker_in_sysconfig(), sbd.CheckResult.SUCCESS)

    @patch('crmsh.sbd.SBDUtils.get_sbd_value_from_config')
    def test_check_sbd_pacemaker_in_sysconfig_sbd_opts_pp(self, mock_get_sbd_value_from_config):
        mock_get_sbd_value_from_config.return_value = "-S 1 -PP"
        self.assertEqual(self.instance_check._check_sbd_pacemaker_in_sysconfig(), sbd.CheckResult.WARNING)
        self.mock_quiet_logger_warning.assert_any_call(
            "In %s, SBD_OPTS contains -PP, which disables SBD_PACEMAKER, please use -P to enable it",
            sbd.SBDManager.SYSCONFIG_SBD
        )

    @patch('crmsh.sbd.SBDUtils.get_sbd_value_from_config')
    def test_check_sbd_pacemaker_in_sysconfig_diskless_error(self, mock_get_sbd_value_from_config):
        self.instance_check.sbd_timeout.disk_based = False
        mock_get_sbd_value_from_config.side_effect = [None, "no"]
        self.assertEqual(self.instance_check._check_sbd_pacemaker_in_sysconfig(), sbd.CheckResult.ERROR)
        self.mock_quiet_logger_error.assert_called_once_with(
            "It's required that SBD_PACEMAKER is set to yes in %s for diskless SBD, now is %s",
            sbd.SBDManager.SYSCONFIG_SBD, "no"
        )
        self.mock_quiet_logger_warning.assert_not_called()

    @patch('crmsh.sbd.SBDUtils.get_sbd_value_from_config')
    def test_check_sbd_pacemaker_in_sysconfig_diskless_sbd_opts_pp_error(self, mock_get_sbd_value_from_config):
        self.instance_check.sbd_timeout.disk_based = False
        mock_get_sbd_value_from_config.return_value = "-S 1 -PP"
        self.assertEqual(self.instance_check._check_sbd_pacemaker_in_sysconfig(), sbd.CheckResult.ERROR)
        self.mock_quiet_logger_error.assert_called_once_with(
            "It's required that SBD_PACEMAKER is enabled for diskless SBD, now is disabled by -PP in SBD_OPTS of %s",
            sbd.SBDManager.SYSCONFIG_SBD
        )

    @patch('crmsh.sbd.SBDUtils.get_sbd_value_from_config')
    def test_check_sbd_pacemaker_in_sysconfig_diskless_enabled(self, mock_get_sbd_value_from_config):
        self.instance_check.sbd_timeout.disk_based = False
        mock_get_sbd_value_from_config.side_effect = [None, "yes"]
        self.assertEqual(self.instance_check._check_sbd_pacemaker_in_sysconfig(), sbd.CheckResult.SUCCESS)
        self.mock_quiet_logger_error.assert_not_called()

    def test_check_and_fix_items_sbd_pacemaker_not_fixed(self):
        self.fake_get_current_terms(self.instance_check)
        items = {item[0]: item for item in self.instance_check._check_and_fix_items()}
        _, check_method, fix_method, ssh_required, _ = items["SBD_PACEMAKER"]
        self.assertEqual(check_method, self.instance_check._check_sbd_pacemaker_in_sysconfig)
        self.assertIsNone(fix_method)
        self.assertFalse(ssh_required)

    def test_check_and_fix_items_sbd_pacemaker_fixed_for_diskless(self):
        self.fake_get_current_terms(self.instance_check)
        self.instance_check.sbd_timeout.disk_based = False
        items = {item[0]: item for item in self.instance_check._check_and_fix_items()}
        _, _, fix_method, ssh_required, _ = items["SBD_PACEMAKER"]
        self.assertEqual(fix_method, self.instance_check._fix_sbd_pacemaker)
        self.assertTrue(ssh_required)

    @patch('crmsh.sbd.SBDConfigChecker._fix_sbd_sync_resource_startup')
    @patch('crmsh.sbd.SBDManager.update_sbd_configuration')
    @patch('crmsh.sbd.SBDUtils.get_sbd_value_from_config')
    @patch('crmsh.sbd.SBDUtils.get_sbd_opts_list')
    def test_fix_sbd_pacemaker(self, mock_get_sbd_opts_list, mock_get_value, mock_update, mock_fix_sync):
        mock_get_sbd_opts_list.return_value = ["-S", "1"]
        for sync_value, fix_sync_expected in ((None, False), ("yes", False), ("no", True)):
            with self.subTest(sync_value=sync_value):
                mock_get_value.return_value = sync_value
                mock_update.reset_mock()
                mock_fix_sync.reset_mock()
                self.instance_check._fix_sbd_pacemaker()
                mock_update.assert_called_once_with({"SBD_PACEMAKER": "yes"})
                self.assertEqual(mock_fix_sync.called, fix_sync_expected)

    @patch('crmsh.sbd.SBDConfigChecker._fix_sbd_sync_resource_startup')
    @patch('crmsh.sbd.SBDManager.update_sbd_configuration')
    @patch('crmsh.sbd.SBDUtils.get_sbd_opts_list')
    def test_fix_sbd_pacemaker_remove_pp(self, mock_get_sbd_opts_list, mock_update, mock_fix_sync):
        mock_get_sbd_opts_list.return_value = ["-C", "10", "-PP", "-Z"]
        self.instance_check._fix_sbd_pacemaker()
        mock_update.assert_called_once_with({"SBD_PACEMAKER": "yes", "SBD_OPTS": "-C 10 -Z"})

    def test_check_and_fix_items_sync_resource_startup_first(self):
        self.fake_get_current_terms(self.instance_check)
        items = self.instance_check._check_and_fix_items()
        self.assertEqual(sbd.SBDCheckItem.SBD_SYNC_RESOURCE_STARTUP, 0)
        name, check_method, fix_method, ssh_required, prereq_checks = items[0]
        self.assertEqual(name, "SBD_SYNC_RESOURCE_STARTUP")
        self.assertEqual(check_method, self.instance_check._check_sbd_sync_resource_startup)
        self.assertEqual(fix_method, self.instance_check._fix_sbd_sync_resource_startup)

    @patch('crmsh.sbd.SBDUtils.get_sbd_value_from_config')
    @patch('crmsh.sbd.SBDUtils.is_sbd_pacemaker_enabled')
    def test_check_sbd_sync_resource_startup(self, mock_is_pacemaker_enabled, mock_get_sbd_value_from_config):
        for pacemaker_enabled, value, expected in (
            (True, "yes", sbd.CheckResult.SUCCESS),
            (True, "true", sbd.CheckResult.SUCCESS),
            (True, "", sbd.CheckResult.SUCCESS),
            (True, None, sbd.CheckResult.SUCCESS),
            (True, "no", sbd.CheckResult.WARNING),
            (True, "false", sbd.CheckResult.WARNING),
            (False, "no", sbd.CheckResult.SUCCESS),
            (False, "false", sbd.CheckResult.SUCCESS),
            (False, "yes", sbd.CheckResult.ERROR),
            (False, "true", sbd.CheckResult.ERROR),
            (False, "", sbd.CheckResult.ERROR),
            (False, None, sbd.CheckResult.ERROR),
        ):
            with self.subTest(pacemaker_enabled=pacemaker_enabled, value=value):
                mock_is_pacemaker_enabled.return_value = pacemaker_enabled
                mock_get_sbd_value_from_config.return_value = value
                self.assertEqual(self.instance_check._check_sbd_sync_resource_startup(), expected)

    @patch('crmsh.sbd.SBDManager.update_sbd_configuration')
    @patch('crmsh.sbd.SBDUtils.get_sbd_value_from_config')
    def test_fix_diskless_sbd_pacemaker_disabled(self, mock_get_value, mock_update):
        self.fake_get_current_terms(self.instance_fix)
        self.instance_fix.sbd_timeout.disk_based = False
        for sync_value in ("yes", "no"):
            with self.subTest(sync_value=sync_value):
                config = {"SBD_PACEMAKER": "no", "SBD_SYNC_RESOURCE_STARTUP": sync_value}
                mock_get_value.side_effect = config.get
                mock_update.side_effect = config.update
                items = {item[0]: item for item in self.instance_fix._check_and_fix_items()}
                _, check_sync, _, _, _ = items["SBD_SYNC_RESOURCE_STARTUP"]
                self.assertEqual(check_sync(), sbd.CheckResult.SUCCESS)
                _, check_pacemaker, fix_pacemaker, _, _ = items["SBD_PACEMAKER"]
                self.assertEqual(check_pacemaker(), sbd.CheckResult.ERROR)
                fix_pacemaker()
                self.assertEqual(config, {"SBD_PACEMAKER": "yes", "SBD_SYNC_RESOURCE_STARTUP": "yes"})

    @patch('crmsh.sbd.SBDUtils.get_sbd_value_from_config', new=Mock(return_value="yes"))
    @patch('crmsh.sbd.SBDUtils.is_sbd_pacemaker_enabled', new=Mock(return_value=False))
    def test_check_sbd_sync_resource_startup_error_message(self):
        self.instance_check._check_sbd_sync_resource_startup()
        self.mock_quiet_logger_error.assert_called_once_with(
            "It's required that SBD_SYNC_RESOURCE_STARTUP is set to no in %s when SBD_PACEMAKER is disabled, "
            "now is %s, otherwise sbd.service fails to start",
            sbd.SBDManager.SYSCONFIG_SBD, "yes"
        )

    @patch('crmsh.sbd.SBDUtils.get_sbd_value_from_config', new=Mock(return_value="no"))
    @patch('crmsh.sbd.SBDUtils.is_sbd_pacemaker_enabled', new=Mock(return_value=True))
    def test_check_sbd_sync_resource_startup_warning_message(self):
        self.instance_check._check_sbd_sync_resource_startup()
        self.mock_quiet_logger_warning.assert_called_once_with(
            "It's recommended that SBD_SYNC_RESOURCE_STARTUP is set to yes in %s when SBD_PACEMAKER is enabled, now is %s",
            sbd.SBDManager.SYSCONFIG_SBD, "no"
        )

    @patch('crmsh.sbd.SBDManager.update_sbd_configuration')
    @patch('crmsh.sbd.SBDUtils.is_sbd_pacemaker_enabled')
    def test_fix_sbd_sync_resource_startup(self, mock_is_pacemaker_enabled, mock_update_sbd_configuration):
        for pacemaker_enabled, expected in ((True, "yes"), (False, "no")):
            with self.subTest(pacemaker_enabled=pacemaker_enabled):
                mock_is_pacemaker_enabled.return_value = pacemaker_enabled
                mock_update_sbd_configuration.reset_mock()
                self.instance_fix._fix_sbd_sync_resource_startup()
                mock_update_sbd_configuration.assert_called_once_with({"SBD_SYNC_RESOURCE_STARTUP": expected})

    def test_check_fence_sbd_diskless(self):
        self.instance_check.sbd_timeout.disk_based = False
        self.assertEqual(self.instance_check._check_fence_sbd(), sbd.CheckResult.SUCCESS)

    @patch('crmsh.sbd.SBDConfigChecker._return_helper')
    @patch('crmsh.utils.this_node')
    @patch('crmsh.sbd.ServiceManager')
    def test_check_sbd_service_is_enabled(self, mock_ServiceManager, mock_this_node, mock_return_helper):
        mock_this_node.return_value = 'node1'
        mock_service_manager_inst = Mock()
        mock_ServiceManager.return_value = mock_service_manager_inst
        self.instance_check.peer_node_list = ['node2']
        self.instance_check.quiet = False
        mock_service_manager_inst.service_is_enabled.side_effect = [True, False]
        mock_return_helper.return_value = sbd.CheckResult.ERROR
        self.assertEqual(self.instance_check._check_sbd_service_is_enabled(), sbd.CheckResult.ERROR)
        self.mock_quiet_logger_error.assert_called_once_with("%s is not enabled on node %s", constants.SBD_SERVICE, 'node2')

    @patch('logging.Logger.info')
    @patch('crmsh.sbd.ServiceManager')
    def test_fix_sbd_service_is_enabled(self, mock_ServiceManager, mock_logger_info):
        mock_service_manager_inst = Mock()
        mock_ServiceManager.return_value = mock_service_manager_inst
        self.instance_fix.service_disabled_node_list = ['node2']
        mock_service_manager_inst.enable_service = Mock()
        self.instance_fix._fix_sbd_service_is_enabled()
        mock_logger_info.assert_called_once_with("Enabling %s on node %s", constants.SBD_SERVICE, 'node2')

    @patch('crmsh.xmlutil.CrmMonXMLParser')
    def test_check_fence_sbd_not_configured(self, mock_CrmMonXMLParser):
        self.instance_check.sbd_timeout.disk_based = True
        self.instance_check.quiet = False
        mock_parser_instance = Mock()
        mock_CrmMonXMLParser.return_value = mock_parser_instance
        mock_parser_instance.not_connected.return_value = False
        mock_parser_instance.is_resource_configured.return_value = False
        self.assertEqual(self.instance_check._check_fence_sbd(), sbd.CheckResult.ERROR)
        self.mock_quiet_logger_error.assert_called_once_with("Fence agent %s is not configured", sbd.SBDManager.SBD_RA)

    @patch('crmsh.cibquery.get_primitives_with_ra')
    @patch('crmsh.cibquery.ResourceAgent')
    @patch('crmsh.xmlutil.text2elem')
    @patch('crmsh.sh.cluster_shell')
    @patch('crmsh.xmlutil.CrmMonXMLParser')
    def test_check_fence_sbd_not_configured_cluster_offline(self, mock_CrmMonXMLParser, mock_cluster_shell, mock_text2elem, mock_ResourceAgent, mock_get_primitives_with_ra):
        self.instance_check.sbd_timeout.disk_based = True
        self.instance_check.quiet = False
        mock_parser_instance = Mock()
        mock_CrmMonXMLParser.return_value = mock_parser_instance
        mock_parser_instance.not_connected.return_value = True
        mock_cluster_shell_inst = Mock()
        mock_cluster_shell.return_value = mock_cluster_shell_inst
        mock_cluster_shell_inst.get_stdout_or_raise_error.return_value = "<cib></cib>"
        mock_text2elem.return_value = "cib_elem"
        mock_resource_agent_instance = Mock()
        mock_ResourceAgent.return_value = mock_resource_agent_instance
        mock_get_primitives_with_ra.return_value = []
        self.assertEqual(self.instance_check._check_fence_sbd(), sbd.CheckResult.ERROR)
        self.mock_quiet_logger_error.assert_called_once_with("Fence agent %s is not configured", sbd.SBDManager.SBD_RA)

    @patch('crmsh.cibquery.get_primitives_with_ra')
    @patch('crmsh.cibquery.ResourceAgent')
    @patch('crmsh.xmlutil.text2elem')
    @patch('crmsh.sh.cluster_shell')
    @patch('crmsh.xmlutil.CrmMonXMLParser')
    def test_check_fence_sbd_success_cluster_offline(self, mock_CrmMonXMLParser, mock_cluster_shell, mock_text2elem, mock_ResourceAgent, mock_get_primitives_with_ra):
        self.instance_check.sbd_timeout.disk_based = True
        mock_parser_instance = Mock()
        mock_CrmMonXMLParser.return_value = mock_parser_instance
        mock_parser_instance.not_connected.return_value = True
        mock_cluster_shell_inst = Mock()
        mock_cluster_shell.return_value = mock_cluster_shell_inst
        mock_cluster_shell_inst.get_stdout_or_raise_error.return_value = "<cib></cib>"
        mock_text2elem.return_value = "cib_elem"
        mock_resource_agent_instance = Mock()
        mock_ResourceAgent.return_value = mock_resource_agent_instance
        mock_get_primitives_with_ra.return_value = ['fence_sbd_0']
        self.assertEqual(self.instance_check._check_fence_sbd(), sbd.CheckResult.SUCCESS)

    @patch('crmsh.utils.is_cluster_in_maintenance_mode')
    @patch('crmsh.xmlutil.CrmMonXMLParser')
    def test_check_fence_sbd_not_started(self, mock_CrmMonXMLParser, mock_is_cluster_in_maintenance_mode):
        self.instance_check.sbd_timeout.disk_based = True
        self.instance_check.quiet = False
        mock_is_cluster_in_maintenance_mode.return_value = False
        mock_parser_instance = Mock()
        mock_CrmMonXMLParser.return_value = mock_parser_instance
        mock_parser_instance.not_connected.return_value = False
        mock_parser_instance.is_resource_configured.return_value = True
        mock_parser_instance.is_resource_started.return_value = False
        self.assertEqual(self.instance_check._check_fence_sbd(), sbd.CheckResult.ERROR)
        self.mock_quiet_logger_error.assert_called_once_with("Fence agent %s is not started", sbd.SBDManager.SBD_RA)

    @patch('crmsh.xmlutil.CrmMonXMLParser')
    def test_check_fence_sbd_success(self, mock_CrmMonXMLParser):
        self.instance_check.sbd_timeout.disk_based = True
        mock_parser_instance = Mock()
        mock_CrmMonXMLParser.return_value = mock_parser_instance
        mock_parser_instance.not_connected.return_value = False
        mock_parser_instance.is_resource_configured.return_value = True
        mock_parser_instance.is_resource_started.return_value = True
        self.assertEqual(self.instance_check._check_fence_sbd(), sbd.CheckResult.SUCCESS)

    @patch('crmsh.sbd.time.sleep')
    @patch('crmsh.bootstrap.adjust_pcmk_delay_max')
    @patch('logging.Logger.info')
    @patch('crmsh.sbd._run_sbd_side_effect_command')
    @patch('crmsh.xmlutil.CrmMonXMLParser')
    def test_fix_fence_sbd_not_configured(self, mock_CrmMonXMLParser, mock_run_sbd_side_effect_command, mock_logger_info, mock_adjust_pcmk_delay_max, mock_sleep):
        mock_parser_instance = Mock()
        mock_CrmMonXMLParser.return_value = mock_parser_instance
        mock_parser_instance.is_resource_configured.return_value = False
        self.instance_fix.sbd_timeout.is_two_node = True
        self.instance_fix._fix_fence_sbd()
        mock_logger_info.assert_called_once_with("Configuring fence agent %s", sbd.SBDManager.SBD_RA)
        mock_run_sbd_side_effect_command.assert_has_calls([
            call("crm configure primitive fencing-sbd stonith:fence_sbd"),
            call(f"crm resource param fencing-sbd set pcmk_delay_max {constants.PCMK_DELAY_MAX}s"),
        ])

    @patch('crmsh.sbd.time.sleep')
    @patch('logging.Logger.info')
    @patch('crmsh.sbd._run_sbd_side_effect_command')
    @patch('crmsh.xmlutil.CrmMonXMLParser')
    def test_fix_fence_sbd_not_started(self, mock_CrmMonXMLParser, mock_run_sbd_side_effect_command, mock_logger_info, mock_sleep):
        mock_parser_instance = Mock()
        mock_CrmMonXMLParser.return_value = mock_parser_instance
        mock_parser_instance.is_resource_configured.return_value = True
        mock_parser_instance.is_resource_started.return_value = False
        mock_parser_instance.get_resource_id_list_via_type.return_value = ['fence_sbd_0']
        self.instance_fix._fix_fence_sbd()
        mock_logger_info.assert_called_once_with("Starting fence agent %s", 'fence_sbd_0')
        mock_run_sbd_side_effect_command.assert_called_once_with("crm resource start fence_sbd_0")

    @patch('crmsh.utils.is_boolean_false')
    @patch('crmsh.utils.get_property')
    def test_check_fencing_enabled_success(self, mock_get_property, mock_is_boolean_false):
        self.instance_check.current_enabled_term = "fencing-enabled"
        mock_get_property.return_value = "true"
        mock_is_boolean_false.return_value = False
        self.assertEqual(self.instance_check._check_fencing_enabled(), sbd.CheckResult.SUCCESS)

    @patch('crmsh.utils.is_boolean_false')
    @patch('crmsh.utils.get_property')
    def test_check_fencing_enabled_failure(self, mock_get_property, mock_is_boolean_false):
        mock_get_property.return_value = "false"
        mock_is_boolean_false.return_value = True
        self.instance_check.current_enabled_term = "fencing-enabled"
        self.assertEqual(self.instance_check._check_fencing_enabled(), sbd.CheckResult.ERROR)
        self.mock_quiet_logger_error.assert_called_once_with("It's required that %s is set to true, now is false", "fencing-enabled")

    @patch('logging.Logger.info')
    @patch('crmsh.utils.set_property')
    def test_fix_fencing_enabled(self, mock_set_property, mock_logger_info):
        self.instance_fix.current_enabled_term = "fencing-enabled"
        self.instance_fix._fix_fencing_enabled()
        mock_logger_info.assert_called_once_with("Setting %s to true", "fencing-enabled")
        mock_set_property.assert_called_once_with('fencing-enabled', 'true')

    @patch('crmsh.sbd._run_sbd_side_effect_command')
    def test_fix_fence_sbd_parameters(self, mock_run_sbd_side_effect_command):
        self.instance_fix.sbd_timeout.fence_sbd_parameters = [
            {"id": "stonith-sbd", "crashdump": "false", "pcmk_delay_max": ""}
        ]
        self.instance_fix.sbd_timeout.crashdump_watchdog_timeout = 15
        self.instance_fix.sbd_timeout.is_two_node = True

        self.instance_fix._fix_fence_sbd_parameters()

        mock_run_sbd_side_effect_command.assert_has_calls([
            call("crm resource param stonith-sbd set crashdump 1"),
            call(f"crm resource param stonith-sbd set pcmk_delay_max {constants.PCMK_DELAY_MAX}s"),
        ])

class TestSBDManager(unittest.TestCase):

    def _make_bootstrap_ctx(self, sbd_devices=None, diskless_sbd=False, yes_to_all=False, cluster_is_running=False, type="join", watchdog=""):
        mock_bootstrap_ctx = Mock(
            cluster_is_running=cluster_is_running,
            diskless_sbd=diskless_sbd
        )
        mock_bootstrap_ctx.args = Mock(
            sbd_devices=sbd_devices or [],
            diskless_sbd=diskless_sbd,
            yes_to_all=yes_to_all,
            type=type,
            watchdog=watchdog
        )
        return mock_bootstrap_ctx

    def test_convert_timeout_dict_to_opt_str(self):
        timeout_dict = {'watchdog': 5, 'msgwait': 10}
        result = SBDManager.convert_timeout_dict_to_opt_str(timeout_dict)
        self.assertEqual(result, '-1 5 -4 10')

    @patch('logging.Logger.info')
    @patch('crmsh.sbd.ServiceManager')
    @patch('crmsh.utils.list_cluster_nodes')
    def test_enable_sbd_service(self, mock_list_cluster_nodes, mock_ServiceManager, mock_logger_info):
        mock_bootstrap_ctx = self._make_bootstrap_ctx(cluster_is_running=True)
        sbdmanager_instance = SBDManager(bootstrap_context=mock_bootstrap_ctx)
        mock_list_cluster_nodes.return_value = ['node1', 'node2']
        mock_ServiceManager.return_value.service_is_enabled.side_effect = [False, False]
        sbdmanager_instance.enable_sbd_service()
        mock_logger_info.assert_has_calls([
            call("Enable %s on node %s", constants.SBD_SERVICE, 'node1'),
            call("Enable %s on node %s", constants.SBD_SERVICE, 'node2')
        ])

    @patch('crmsh.bootstrap.prompt_for_string')
    def test_prompt_for_sbd_device_diskless(self, mock_prompt_for_string):
        mock_prompt_for_string.return_value = "none"
        sbdmanager_instance = SBDManager()
        result = sbdmanager_instance._prompt_for_sbd_device()
        self.assertEqual(result, [])

    @patch('crmsh.bootstrap.confirm')
    @patch('logging.Logger.warning')
    @patch('crmsh.sbd.SBDUtils.has_sbd_device_already_initialized')
    @patch('logging.Logger.error')
    @patch('crmsh.sbd.SBDUtils.verify_sbd_device')
    @patch('crmsh.utils.re_split_string')
    @patch('crmsh.bootstrap.prompt_for_string')
    def test_prompt_for_sbd_device(self, mock_prompt_for_string, mock_re_split_string, mock_verify_sbd_device, mock_logger_error, mock_has_sbd_device_already_initialized, mock_logger_warning, mock_confirm):
        mock_prompt_for_string.side_effect = ["/dev/dev1", "/dev/dev2", "/dev/dev3;/dev/dev4"]
        mock_re_split_string.side_effect = [["/dev/dev1"], ["/dev/dev2"], ["/dev/dev3", "/dev/dev4"]]
        mock_verify_sbd_device.side_effect = [ValueError("Not a block device"), None, None]
        mock_has_sbd_device_already_initialized.side_effect = [False, True, False]
        mock_confirm.side_effect = [False, True]
        sbdmanager_instance = SBDManager()
        result = sbdmanager_instance._prompt_for_sbd_device()
        self.assertEqual(result, ["/dev/dev3", "/dev/dev4"])

    @patch('crmsh.sbd.ServiceManager')
    def test_get_sbd_device_interactive_yes_to_all(self, mock_ServiceManager):
        mock_bootstrap_ctx = self._make_bootstrap_ctx(yes_to_all=True)
        sbdmanager_instance = SBDManager(bootstrap_context=mock_bootstrap_ctx)
        sbdmanager_instance._warn_and_raise_no_sbd = Mock()
        sbdmanager_instance._warn_and_raise_no_sbd.side_effect = SBDManager.NotConfigSBD
        with self.assertRaises(SBDManager.NotConfigSBD):
            sbdmanager_instance.get_sbd_device_interactive()
        sbdmanager_instance._warn_and_raise_no_sbd.assert_called_once()

    @patch('crmsh.bootstrap.confirm')
    @patch('logging.Logger.info')
    @patch('crmsh.sbd.ServiceManager')
    def test_get_sbd_device_interactive_not_wish(self, mock_ServiceManager, mock_logger_info, mock_confirm):
        mock_bootstrap_ctx = self._make_bootstrap_ctx(yes_to_all=False)
        mock_confirm.return_value = False
        sbdmanager_instance = SBDManager(bootstrap_context=mock_bootstrap_ctx)
        sbdmanager_instance._warn_and_raise_no_sbd = Mock()
        sbdmanager_instance._warn_and_raise_no_sbd.side_effect = SBDManager.NotConfigSBD
        with self.assertRaises(SBDManager.NotConfigSBD):
            sbdmanager_instance.get_sbd_device_interactive()
        mock_logger_info.assert_called_once_with(SBDManager.SBD_STATUS_DESCRIPTION)
        sbdmanager_instance._warn_and_raise_no_sbd.assert_called_once()

    @patch('crmsh.utils.fatal')
    @patch('crmsh.utils.package_is_installed')
    @patch('crmsh.bootstrap.confirm')
    @patch('logging.Logger.info')
    @patch('crmsh.sbd.ServiceManager')
    def test_get_sbd_device_interactive_not_installed(self, mock_ServiceManager, mock_logger_info, mock_confirm, mock_package_is_installed, mock_fatal):
        mock_bootstrap_ctx = self._make_bootstrap_ctx(yes_to_all=False)
        mock_confirm.return_value = True
        mock_package_is_installed.return_value = False
        mock_fatal.side_effect = ValueError("SBD is not installed")
        sbdmanager_instance = SBDManager(bootstrap_context=mock_bootstrap_ctx)
        with self.assertRaises(ValueError):
            sbdmanager_instance.get_sbd_device_interactive()
        mock_logger_info.assert_called_once_with(SBDManager.SBD_STATUS_DESCRIPTION)
        mock_fatal.assert_called_once_with(SBDManager.SBD_NOT_INSTALLED_MSG)

    @patch('crmsh.sbd.SBDUtils.get_sbd_device_from_config')
    @patch('crmsh.utils.package_is_installed')
    @patch('crmsh.bootstrap.confirm')
    @patch('logging.Logger.info')
    @patch('crmsh.sbd.ServiceManager')
    def test_get_sbd_device_interactive_not_overwrite(self, mock_ServiceManager, mock_logger_info, mock_confirm, mock_package_is_installed, mock_get_sbd_device_from_config):
        mock_bootstrap_ctx = self._make_bootstrap_ctx(yes_to_all=False)
        mock_confirm.return_value = True
        mock_package_is_installed.return_value = True
        mock_get_sbd_device_from_config.return_value = ['/dev/sbd_device']
        sbdmanager_instance = SBDManager(bootstrap_context=mock_bootstrap_ctx)
        sbdmanager_instance._wants_to_overwrite = Mock()
        sbdmanager_instance._wants_to_overwrite.return_value = False
        self.assertEqual(sbdmanager_instance.get_sbd_device_interactive(), [])
        mock_logger_info.assert_called_once_with(SBDManager.SBD_STATUS_DESCRIPTION)
        sbdmanager_instance._wants_to_overwrite.assert_called_once_with(['/dev/sbd_device'])

    @patch('crmsh.sbd.SBDUtils.get_sbd_device_from_config')
    @patch('crmsh.utils.package_is_installed')
    @patch('crmsh.bootstrap.confirm')
    @patch('logging.Logger.info')
    @patch('crmsh.sbd.ServiceManager')
    def test_get_sbd_device_interactive(self, mock_ServiceManager, mock_logger_info, mock_confirm, mock_package_is_installed, mock_get_sbd_device_from_config):
        mock_bootstrap_ctx = self._make_bootstrap_ctx(yes_to_all=False)
        mock_confirm.return_value = True
        mock_package_is_installed.return_value = True
        mock_get_sbd_device_from_config.return_value = []
        sbdmanager_instance = SBDManager(bootstrap_context=mock_bootstrap_ctx)
        sbdmanager_instance._wants_to_overwrite = Mock()
        sbdmanager_instance._prompt_for_sbd_device = Mock()
        sbdmanager_instance._prompt_for_sbd_device.return_value = ['/dev/sbd_device']
        self.assertEqual(sbdmanager_instance.get_sbd_device_interactive(), ['/dev/sbd_device'])
        mock_logger_info.assert_called_once_with(SBDManager.SBD_STATUS_DESCRIPTION)
        sbdmanager_instance._wants_to_overwrite.assert_not_called()
        sbdmanager_instance._prompt_for_sbd_device.assert_called_once()

    @patch('crmsh.sbd.SBDUtils.verify_sbd_device')
    @patch('crmsh.sbd.SBDUtils.check_devices_metadata_consistent')
    @patch('crmsh.bootstrap.confirm')
    @patch('crmsh.sbd.ServiceManager')
    def test_wants_to_overwrite_exception(self, mock_ServiceManager, mock_confirm, mock_check_devices_metadata_consistent, mock_verify_sbd_device):
        sbdmanager_instance = SBDManager()
        mock_confirm.return_value = False
        mock_check_devices_metadata_consistent.return_value = False
        with self.assertRaises(utils.TerminateSubCommand):
            sbdmanager_instance._wants_to_overwrite(['/dev/sbd_device'])

    @patch('logging.Logger.warning')
    def test_warn_and_raise_no_sbd(self, mock_logger_warning):
        sbdmanager_instance = SBDManager()
        with self.assertRaises(SBDManager.NotConfigSBD):
            sbdmanager_instance._warn_and_raise_no_sbd()
        mock_logger_warning.assert_called_once_with('%s', SBDManager.NO_SBD_WARNING)

    @patch('crmsh.corosync.query_quorum_info')
    @patch('logging.Logger.warning')
    @patch('crmsh.sbd.SBDUtils.is_using_diskless_sbd')
    def test_warn_diskless_sbd(self, mock_is_using_sbd, mock_logger_warning, mock_quorum_info):
        mock_is_using_sbd.return_value = True
        mock_quorum_info.return_value = Mock(expected_votes=2, total_votes=2)
        sbd.SBDManager.warn_diskless_sbd()
        mock_logger_warning.assert_called_once_with('%s', SBDManager.DISKLESS_SBD_WARNING)

    @patch('crmsh.sbd.SBDUtils.verify_sbd_device')
    @patch('crmsh.sbd.SBDUtils.check_devices_metadata_consistent')
    @patch('crmsh.bootstrap.confirm')
    @patch('crmsh.sbd.ServiceManager')
    def test_wants_to_overwrite_return_false(self, mock_ServiceManager, mock_confirm, mock_check_devices_metadata_consistent, mock_verify_sbd_device):
        sbdmanager_instance = SBDManager()
        mock_confirm.return_value = False
        mock_check_devices_metadata_consistent.return_value = True
        result = sbdmanager_instance._wants_to_overwrite(['/dev/sbd_device'])
        self.assertFalse(result)

    @patch('crmsh.sbd.SBDUtils.check_devices_metadata_consistent')
    @patch('crmsh.bootstrap.confirm')
    @patch('crmsh.sbd.ServiceManager')
    def test_wants_to_overwrite_return_true(self, mock_ServiceManager, mock_confirm, mock_check_devices_metadata_consistent):
        mock_confirm.return_value = True
        sbdmanager_instance = SBDManager()
        result = sbdmanager_instance._wants_to_overwrite(['/dev/sbd_device'])
        self.assertTrue(result)

    @patch('crmsh.sbd.SBDUtils.handle_input_sbd_devices')
    @patch('crmsh.sbd.ServiceManager')
    def test_get_sbd_device_from_bootstrap_return(self, mock_ServiceManager, mock_handle_input_sbd_devices):
        mock_bootstrap_ctx = self._make_bootstrap_ctx(sbd_devices=[], diskless_sbd=False)
        sbdmanager_instance = SBDManager(bootstrap_context=mock_bootstrap_ctx)
        sbdmanager_instance.get_sbd_device_interactive = Mock()
        sbdmanager_instance.get_sbd_device_interactive.return_value = []
        sbdmanager_instance.get_sbd_device_from_bootstrap()
        mock_handle_input_sbd_devices.assert_not_called()

    @patch('crmsh.sbd.SBDUtils.get_sbd_device_metadata')
    @patch('crmsh.sbd.SBDUtils.handle_input_sbd_devices')
    @patch('crmsh.sbd.ServiceManager')
    def test_get_sbd_device_from_bootstrap(self, mock_ServiceManager, mock_handle_input_sbd_devices, mock_get_sbd_device_metadata):
        mock_bootstrap_ctx = self._make_bootstrap_ctx(sbd_devices=['/dev/sda1', '/dev/sda2'], diskless_sbd=False)
        mock_handle_input_sbd_devices.return_value = (['/dev/sda1'], ['/dev/sda2'])
        mock_get_sbd_device_metadata.return_value = {'uuid': '1234-5678'}
        sbdmanager_instance = SBDManager(bootstrap_context=mock_bootstrap_ctx)
        sbdmanager_instance.get_sbd_device_from_bootstrap()
        mock_handle_input_sbd_devices.assert_called_once_with(['/dev/sda1', '/dev/sda2'])
        mock_get_sbd_device_metadata.assert_called_once_with('/dev/sda2', timeout_only=True)

    @patch('crmsh.sbd.ServiceManager')
    def test_init_and_deploy_sbd_not_config_sbd(self, mock_ServiceManager):
        mock_bootstrap_ctx = self._make_bootstrap_ctx()
        sbdmanager_instance = SBDManager(bootstrap_context=mock_bootstrap_ctx)
        sbdmanager_instance.get_sbd_device_from_bootstrap = Mock(side_effect=SBDManager.NotConfigSBD)
        sbdmanager_instance._load_attributes_from_bootstrap = Mock()
        sbdmanager_instance.init_and_deploy_sbd()
        mock_ServiceManager.return_value.disable_service.assert_called_once_with(constants.SBD_SERVICE)
        sbdmanager_instance._load_attributes_from_bootstrap.assert_not_called()

    @patch('crmsh.utils.able_to_restart_cluster')
    @patch('crmsh.corosync.CorosyncConfig.load')
    @patch('crmsh.utils.leverage_maintenance_mode')
    @patch('crmsh.bootstrap.adjust_properties')
    @patch('crmsh.bootstrap.restart_cluster')
    @patch('crmsh.sbd.ServiceManager')
    def test_init_and_deploy_sbd(self, mock_ServiceManager, mock_restart_cluster, mock_adjust_properties, mock_leverage_maintenance_mode, mock_cfg_load, mock_able_to_restart_cluster):

        mock_bootstrap_ctx = self._make_bootstrap_ctx(cluster_is_running=True)
        sbdmanager_instance = SBDManager(bootstrap_context=mock_bootstrap_ctx)
        sbdmanager_instance.get_sbd_device_from_bootstrap = Mock()
        sbdmanager_instance._load_attributes_from_bootstrap = Mock()

        mock_sbd_service_inst = Mock()
        mock_ServiceManager.return_value = mock_sbd_service_inst

        enable_value = True
        cm = Mock()
        cm.__enter__ = Mock(return_value=enable_value)
        cm.__exit__ = Mock(return_value=True)
        mock_leverage_maintenance_mode.return_value = cm
        mock_able_to_restart_cluster.return_value = True

        sbdmanager_instance.initialize_sbd = Mock()
        sbdmanager_instance.update_configuration = Mock()
        sbdmanager_instance.enable_sbd_service = Mock()

        sbdmanager_instance.init_and_deploy_sbd(restart_first=True)

        mock_able_to_restart_cluster.assert_called_once_with(True)
        mock_restart_cluster.assert_called_once()
        mock_adjust_properties.assert_called_once()

    @patch('os.path.exists')
    @patch('crmsh.sbd.ServiceManager')
    def test_join_sbd_return(self, mock_ServiceManager, mock_exists):
        mock_exists.return_value = False
        mock_ServiceManager.return_value.disable_service = Mock()
        sbdmanager_instance = SBDManager()
        sbdmanager_instance.join_sbd("peer_host")
        mock_exists.assert_called_once_with(sbd.SBDManager.SYSCONFIG_SBD)
        mock_ServiceManager.return_value.disable_service.assert_called_once_with(constants.SBD_SERVICE)

    @patch('crmsh.utils.package_is_installed')
    @patch('logging.Logger.info')
    @patch('crmsh.sbd.SBDUtils.verify_sbd_device')
    @patch('crmsh.sbd.SBDUtils.get_sbd_device_from_config')
    @patch('crmsh.watchdog.Watchdog')
    @patch('os.path.exists')
    @patch('crmsh.sbd.ServiceManager')
    def test_join_sbd_diskbased(self, mock_ServiceManager, mock_exists, mock_Watchdog, mock_get_sbd_device_from_config, mock_verify_sbd_device, mock_logger_info, mock_package_is_installed):
        mock_package_is_installed.side_effect = [True, True]
        mock_exists.return_value = True
        mock_ServiceManager.return_value.service_is_enabled.return_value = True
        mock_Watchdog.return_value.join_watchdog = Mock()
        mock_get_sbd_device_from_config.return_value = ['/dev/sbd_device']

        sbdmanager_instance = SBDManager()
        sbdmanager_instance.enable_sbd_service = Mock()
        sbdmanager_instance.join_sbd("peer_host")

        mock_logger_info.assert_called_once_with("Got SBD configuration")

    @patch('crmsh.utils.package_is_installed')
    @patch('logging.Logger.info')
    @patch('crmsh.sbd.SBDUtils.get_sbd_device_from_config')
    @patch('crmsh.watchdog.Watchdog')
    @patch('os.path.exists')
    @patch('crmsh.sbd.ServiceManager')
    def test_join_sbd_diskless(self, mock_ServiceManager, mock_exists, mock_Watchdog, mock_get_sbd_device_from_config, mock_logger_info, mock_package_is_installed):
        mock_exists.return_value = True
        mock_package_is_installed.return_value = True
        mock_ServiceManager.return_value.service_is_enabled.return_value = True
        mock_Watchdog.return_value.join_watchdog = Mock()
        mock_get_sbd_device_from_config.return_value = []

        sbdmanager_instance = SBDManager()
        sbdmanager_instance._warn_diskless_sbd = Mock()
        sbdmanager_instance.enable_sbd_service = Mock()
        sbdmanager_instance.join_sbd("peer_host")

        mock_logger_info.assert_called_once_with("Got diskless SBD configuration")

    @patch('crmsh.sbd.SBDManager.update_configuration')
    def test_update_sbd_configuration(self, mock_update_configuration):
        SBDManager.update_sbd_configuration({'key': 'value'})
        mock_update_configuration.assert_called_once()

    @patch('crmsh.utils.sysconfig_set')
    @patch('crmsh.sbd.ServiceManager')
    def test_update_configuration_return(self, mock_ServiceManager, mock_sysconfig_set):
        sbdmanager_instance = SBDManager()
        sbdmanager_instance.update_configuration()
        mock_sysconfig_set.assert_not_called()

    @patch('crmsh.bootstrap.sync_path')
    @patch('crmsh.utils.sysconfig_set')
    @patch('logging.Logger.info')
    @patch('crmsh.utils.copy_local_file')
    @patch('crmsh.sbd.ServiceManager')
    def test_update_configuration(self, mock_ServiceManager, mock_copy_local_file, mock_logger_info, mock_sysconfig_set, mock_sync_file):
        sbdmanager_instance = SBDManager(update_dict={'key': 'value'})
        sbdmanager_instance.overwrite_sysconfig = True
        sbdmanager_instance.update_configuration()
        mock_logger_info.assert_has_calls([
            call("Update %s in %s: %s", 'key', sbd.SBDManager.SYSCONFIG_SBD, 'value'),
        ])

    @patch('logging.Logger.info')
    def test_initialize_sbd_diskless(self, mock_logger_info):
        sbdmanager_instance = SBDManager(diskless_sbd=True)
        sbdmanager_instance._warn_diskless_sbd = Mock()
        sbdmanager_instance.initialize_sbd()
        mock_logger_info.assert_called_once_with("Configuring diskless SBD")

    @patch('crmsh.sbd.SBDUtils.compare_device_uuid')
    @patch('crmsh.utils.list_cluster_nodes_except_me')
    @patch('crmsh.sbd.ServiceManager')
    @patch('logging.Logger.debug')
    @patch('crmsh.sbd.sh.cluster_shell')
    @patch('crmsh.sbd.SBDManager.convert_timeout_dict_to_opt_str')
    @patch('logging.Logger.info')
    def test_initialize_sbd_diskbased(self, mock_logger_info, mock_convert_timeout_dict_to_opt_str, mock_cluster_shell, mock_logger_debug, mock_ServiceManager, mock_list_cluster_nodes_except_me, mock_compare_device_uuid):
        mock_list_cluster_nodes_except_me.return_value = ['node2']
        mock_ServiceManager_inst = Mock()
        mock_ServiceManager.return_value = mock_ServiceManager_inst
        mock_ServiceManager_inst.service_is_active.return_value = True
        sbdmanager_instance = SBDManager(device_list_to_init=['/dev/sbd_device'], timeout_dict={'watchdog': 5, 'msgwait': 10})
        sbdmanager_instance.initialize_sbd()
        mock_logger_info.assert_has_calls([
            call("Configuring disk-based SBD"),
            call("Initializing SBD device %s", '/dev/sbd_device')
        ])

    @patch('crmsh.sbd.SBDManager.convert_timeout_dict_to_opt_str')
    def test_initialize_sbd_return(self, mock_convert_timeout_dict_to_opt_str):
        sbdmanager_instance = SBDManager()
        sbdmanager_instance.initialize_sbd()
        mock_convert_timeout_dict_to_opt_str.assert_not_called()

    @patch('crmsh.utils.cluster_run_cmd')
    @patch('crmsh.sbd.SBDTimeout.is_sbd_delay_start')
    @patch('crmsh.sbd.ServiceManager')
    def test_unset_sbd_delay_start(self, mock_ServiceManager, mock_is_sbd_delay_start, mock_cluster_run_cmd):
        mock_is_sbd_delay_start.return_value = True
        mock_ServiceManager_inst = Mock()
        mock_ServiceManager.return_value = mock_ServiceManager_inst
        mock_ServiceManager_inst.service_is_enabled.return_value = True
        sbdmanager_instance = SBDManager()
        sbdmanager_instance.unset_sbd_delay_start(['node1', 'node2'])
        cmd = f"mkdir -p {sbd.SBDManager.SBD_SYSTEMD_DELAY_START_DISABLE_DIR} && " \
                f"echo -e '[Service]\\nUnsetEnvironment=SBD_DELAY_START' > {sbd.SBDManager.SBD_SYSTEMD_DELAY_START_DISABLE_FILE} && " \
                "systemctl daemon-reload"
        mock_cluster_run_cmd.assert_called_once_with(cmd, ['node1', 'node2'])

class TestOutterFunctions(unittest.TestCase):
    """
    Unitary tests for crmsh.sbd outter functions
    """
    @patch('crmsh.utils.ext_cmd')
    @patch('logging.Logger.info')
    @patch('crmsh.sbd.xmlutil.CrmMonXMLParser')
    def test_cleanup_existing_sbd_resource(self, mock_CrmMonXMLParser, mock_logger_info, mock_ext_cmd):
        mock_CrmMonXMLParser.return_value.is_resource_configured.return_value = True
        mock_CrmMonXMLParser.return_value.get_resource_id_list_via_type.return_value = ['sbd_resource']
        mock_CrmMonXMLParser.return_value.is_resource_started.return_value = True
        sbd.cleanup_existing_sbd_resource()
        mock_logger_info.assert_has_calls([
            call("Stop sbd resource '%s'(%s)", 'sbd_resource', sbd.SBDManager.SBD_RA),
            call("Remove sbd resource '%s'", 'sbd_resource')
        ])

    @patch('logging.Logger.info')
    @patch('crmsh.sh.cluster_shell')
    def test_cleanup_sbd_configurations(self, mock_cluster_shell, mock_logger_info):
        mock_cluster_shell_inst = Mock()
        mock_cluster_shell.return_value = mock_cluster_shell_inst
        mock_cluster_shell_inst.get_stdout_or_raise_error = Mock()
        sbd.cleanup_sbd_configurations()
        mock_cluster_shell_inst.get_stdout_or_raise_error.assert_has_calls([
            call(f"test -f {sbd.SBDManager.SYSCONFIG_SBD} && mv {sbd.SBDManager.SYSCONFIG_SBD} {sbd.SBDManager.SYSCONFIG_SBD}.bak || exit 0", host=None),
            call(f"test -d {sbd.SBDManager.SBD_SYSTEMD_DELAY_START_DIR} && rm -rf {sbd.SBDManager.SBD_SYSTEMD_DELAY_START_DIR} && systemctl daemon-reload || exit 0", host=None),
            call(f"test -d {sbd.SBDManager.SBD_SYSTEMD_DELAY_START_DISABLE_DIR} && rm -rf {sbd.SBDManager.SBD_SYSTEMD_DELAY_START_DISABLE_DIR} && systemctl daemon-reload || exit 0", host=None),
        ])

    @patch('crmsh.sbd.cleanup_sbd_configurations')
    @patch('crmsh.utils.cleanup_fencing_related_properties')
    @patch('crmsh.sbd.sh.cluster_shell')
    @patch('logging.Logger.info')
    @patch('crmsh.sbd.ServiceManager')
    @patch('crmsh.utils.list_cluster_nodes')
    @patch('crmsh.sbd.cleanup_existing_sbd_resource')
    def test_purge_sbd_from_cluster(self, mock_cleanup_existing_sbd_resource, mock_list_cluster_nodes, mock_ServiceManager, mock_logger_info, mock_cluster_shell, mock_cleanup_fencing_related_properties, mock_rm_sbd_configuration_files):
        mock_list_cluster_nodes.return_value = ['node1', 'node2']
        mock_ServiceManager.return_value.service_is_enabled.side_effect = [True, True]
        fencing_data = """fencing-sbd
1 fence device found
        """
        mock_cluster_shell.return_value.get_stdout_or_raise_error.return_value = fencing_data
        sbd.purge_sbd_from_cluster()
        mock_logger_info.assert_has_calls([
            call("Disable %s on node %s", constants.SBD_SERVICE, 'node1'),
            call("Disable %s on node %s", constants.SBD_SERVICE, 'node2'),
        ])
        mock_cleanup_fencing_related_properties.assert_called_once()
        mock_rm_sbd_configuration_files.assert_has_calls([call("node1"), call("node2")])
