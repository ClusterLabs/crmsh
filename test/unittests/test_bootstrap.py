"""
Unitary tests for crmsh/bootstrap.py

:author: xinliang
:organization: SUSE Linux GmbH
:contact: XLiang@suse.de

:since: 2019-10-21
"""

# pylint:disable=C0103,C0111,W0212,W0611

import subprocess
import unittest
import yaml
import socket

import crmsh.sh
import crmsh.ssh_key
import crmsh.user_of_host
import crmsh.utils
from crmsh.ui_node import NodeMgmt

try:
    from unittest import mock
except ImportError:
    import mock

from crmsh import bootstrap, cibquery, corosync, network_utils
from crmsh import constants
from crmsh import qdevice
from crmsh import sbd


def test_profiles_cannot_override_secauth(tmp_path, caplog):
    config_file = tmp_path / "corosync.conf"
    config_file.write_text(bootstrap.corosync.COROSYNC_CONF_TEMPLATE)
    profiles = {"corosync.totem.secauth": "off", "corosync.totem.token": 5000}

    with mock.patch.object(bootstrap, "_global_variables", mock.Mock(profiles_dict=profiles)), \
            mock.patch.object(bootstrap.corosync, "conf", return_value=str(config_file)):
        bootstrap.adjust_corosync_parameters_according_to_profiles()

    config = bootstrap.corosync.CorosyncConfig.load(str(config_file))
    assert config.dom["totem"]["secauth"] == "on"
    assert config.dom["totem"]["token"] == "5000"
    assert "Ignoring profile setting corosync.totem.secauth: off: secauth is required" in caplog.text


def test_profiles_secauth_on_allowed(tmp_path, caplog):
    config_file = tmp_path / "corosync.conf"
    config_file.write_text(bootstrap.corosync.COROSYNC_CONF_TEMPLATE)
    profiles = {"corosync.totem.secauth": "on"}

    with mock.patch.object(bootstrap, "_global_variables", mock.Mock(profiles_dict=profiles)), \
            mock.patch.object(bootstrap.corosync, "conf", return_value=str(config_file)):
        bootstrap.adjust_corosync_parameters_according_to_profiles()

    config = bootstrap.corosync.CorosyncConfig.load(str(config_file))
    assert config.dom["totem"]["secauth"] == "on"
    assert "Ignoring profile setting" not in caplog.text


def test_profiles_cannot_disable_crypto_hash(tmp_path, caplog):
    config_file = tmp_path / "corosync.conf"
    config_file.write_text(bootstrap.corosync.COROSYNC_CONF_TEMPLATE)
    profiles = {"corosync.totem.crypto_hash": "none", "corosync.totem.token": 5000}

    with mock.patch.object(bootstrap, "_global_variables", mock.Mock(profiles_dict=profiles)), \
            mock.patch.object(bootstrap.corosync, "conf", return_value=str(config_file)):
        bootstrap.adjust_corosync_parameters_according_to_profiles()

    config = bootstrap.corosync.CorosyncConfig.load(str(config_file))
    assert "crypto_hash" not in config.dom["totem"]
    assert config.dom["totem"]["token"] == "5000"
    assert "Ignoring profile setting corosync.totem.crypto_hash: none: message authentication is required" in caplog.text


def test_profiles_valid_crypto_hash_allowed(tmp_path, caplog):
    config_file = tmp_path / "corosync.conf"
    config_file.write_text(bootstrap.corosync.COROSYNC_CONF_TEMPLATE)
    profiles = {"corosync.totem.crypto_hash": "sha256"}

    with mock.patch.object(bootstrap, "_global_variables", mock.Mock(profiles_dict=profiles)), \
            mock.patch.object(bootstrap.corosync, "conf", return_value=str(config_file)):
        bootstrap.adjust_corosync_parameters_according_to_profiles()

    config = bootstrap.corosync.CorosyncConfig.load(str(config_file))
    assert config.dom["totem"]["crypto_hash"] == "sha256"
    assert "Ignoring profile setting" not in caplog.text


class TestGlobalVariables(unittest.TestCase):
    """
    Unitary tests for crmsh.bootstrap.GlobalVariables
    """

    @classmethod
    def setUpClass(cls):
        """
        Global setUp.
        """

    def setUp(self):
        """
        Test setUp.
        """
        self.args_inst = bootstrap.Arguments()
        self.patcher_getuser = mock.patch('crmsh.userdir.getuser', return_value='root')
        self.patcher_get_sudoer = mock.patch('crmsh.userdir.get_sudoer', return_value=None)
        self.patcher_getuser.start()
        self.patcher_get_sudoer.start()
        self.addCleanup(self.patcher_getuser.stop)
        self.addCleanup(self.patcher_get_sudoer.stop)
        self.ctx_inst = bootstrap.GlobalVariables(self.args_inst)

    def tearDown(self):
        """
        Test tearDown.
        """

    @classmethod
    def tearDownClass(cls):
        """
        Global tearDown.
        """

    @mock.patch('crmsh.utils.fatal')
    def test_validate_network_options_max_link(self, mock_error):
        self.ctx_inst.args.admin_ip = None
        self.ctx_inst.args.type = "init"
        self.ctx_inst.args.transport = "knet"
        self.ctx_inst.args.nic_addr_list = [f"eth{x}" for x in range(10)]
        mock_error.side_effect = SystemExit
        with self.assertRaises(SystemExit):
            self.ctx_inst._validate_network_options()
        mock_error.assert_called_once_with("Maximum number of interfaces is 8")

    def test_set_args(self):
        options = mock.Mock(yes_to_all=True, ipv6=False)
        args_inst = bootstrap.Arguments.set_args(options)
        self.assertEqual(args_inst.yes_to_all, True)
        self.assertEqual(args_inst.ipv6, False)

    def test_ipv6_initialization_and_override(self):
        args_inst = bootstrap.Arguments()
        args_inst.ipv6 = False
        ctx = bootstrap.GlobalVariables(args_inst)
        self.assertEqual(ctx.ipv6, False)
        self.assertEqual(args_inst.ipv6, False)

        # Override on ctx should not modify args
        ctx.ipv6 = True
        self.assertEqual(ctx.ipv6, True)
        self.assertEqual(args_inst.ipv6, False)

    @mock.patch('crmsh.qdevice.QDevice')
    def test_populate_qdevice_return(self, mock_qdevice):
        self.ctx_inst._populate_qdevice()
        mock_qdevice.assert_not_called()

    @mock.patch('crmsh.qdevice.QDevice')
    def test_populate_qdevice(self, mock_qdevice):
        args = crmsh.bootstrap.Arguments()
        ctx = crmsh.bootstrap.GlobalVariables(args)
        ctx.args.qnetd_addr_input = "node3"
        ctx.args.qnetd_port = 123
        ctx.args.stage = ""
        ctx._populate_qdevice()
        mock_qdevice.assert_called_once_with(qnetd_addr='node3', port=123, ssh_user=None, algo=None, tie_breaker=None, tls=None, cmds=None, mode=None, is_stage=False)

    @mock.patch('crmsh.qdevice.QDevice')
    def test_populate_qdevice_with_user(self, mock_qdevice):
        args = crmsh.bootstrap.Arguments()
        ctx = crmsh.bootstrap.GlobalVariables(args)
        ctx.args.qnetd_addr_input = "alice@node3"
        ctx.args.qnetd_port = 123
        ctx.args.stage = ""
        ctx._populate_qdevice()
        mock_qdevice.assert_called_once_with(qnetd_addr='node3', port=123, ssh_user='alice', algo=None, tie_breaker=None, tls=None, cmds=None, mode=None, is_stage=False)

    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.sbd.SBDUtils.is_sbd_pacemaker_enabled')
    @mock.patch('crmsh.sbd.SBDUtils.is_using_diskless_sbd')
    def test_validate_stage_qdevice_diskless_sbd_pacemaker_disabled(self, mock_diskless, mock_pacemaker, mock_fatal):
        mock_fatal.side_effect = SystemExit
        mock_diskless.return_value = True
        mock_pacemaker.return_value = False
        ctx = crmsh.bootstrap.GlobalVariables(crmsh.bootstrap.Arguments())
        ctx.args.type = "init"
        ctx.args.stage = "qdevice"
        ctx.cluster_is_running = True
        with self.assertRaises(SystemExit):
            ctx._validate_stage()
        mock_fatal.assert_called_once_with(
            "SBD_PACEMAKER=yes is required for diskless SBD, but it is disabled in /etc/sysconfig/sbd, can't run 'qdevice' stage. "
            "Please run \"crm cluster health sbd --fix\" to fix it"
        )

    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.sbd.SBDUtils.is_sbd_pacemaker_enabled')
    @mock.patch('crmsh.sbd.SBDUtils.is_using_diskless_sbd')
    def test_validate_stage_qdevice_diskless_sbd_pacemaker_enabled(self, mock_diskless, mock_pacemaker, mock_fatal):
        mock_diskless.return_value = True
        mock_pacemaker.return_value = True
        ctx = crmsh.bootstrap.GlobalVariables(crmsh.bootstrap.Arguments())
        ctx.args.type = "init"
        ctx.args.stage = "qdevice"
        ctx.cluster_is_running = True
        ctx._validate_stage()
        mock_fatal.assert_not_called()

    @mock.patch('crmsh.utils.package_is_installed')
    @mock.patch('crmsh.utils.fatal')
    def test_validate_sbd_option_error_together(self, mock_error, mock_installed):
        mock_installed.return_value = True
        mock_error.side_effect = SystemExit
        args = crmsh.bootstrap.Arguments()
        ctx = crmsh.bootstrap.GlobalVariables(args)
        ctx.args.sbd_devices = ["/dev/sda1"]
        ctx.args.diskless_sbd = True
        with self.assertRaises(SystemExit):
            ctx._validate_sbd_option()
        mock_error.assert_called_once_with("Can't use -s and -S options together")

    @mock.patch('crmsh.utils.list_cluster_nodes')
    @mock.patch('crmsh.utils.check_all_nodes_reachable')
    @mock.patch('crmsh.corosync.query_quorum_info')
    @mock.patch('crmsh.utils.package_is_installed')
    @mock.patch('crmsh.utils.fatal')
    def test_validate_sbd_option_error_sbd_stage_no_option(self, mock_error, mock_installed, mock_quorum_info, mock_check_all, mock_list):
        mock_list.return_value = ["node1"]
        mock_quorum_info.return_value = mock.Mock(quorate=True)
        mock_installed.return_value = True
        mock_error.side_effect = SystemExit
        crmsh.options.force = False
        args = crmsh.bootstrap.Arguments()
        ctx = crmsh.bootstrap.GlobalVariables(args)
        ctx.args.stage = "sbd"
        ctx.args.yes_to_all = True
        with self.assertRaises(SystemExit):
            ctx._validate_sbd_option()
        mock_error.assert_called_once_with("Stage sbd should specify sbd device by -s or diskless sbd by -S option")

    @mock.patch('crmsh.utils.list_cluster_nodes')
    @mock.patch('crmsh.utils.check_all_nodes_reachable')
    @mock.patch('crmsh.corosync.query_quorum_info')
    @mock.patch('crmsh.utils.package_is_installed')
    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.service_manager.ServiceManager.service_is_active')
    def test_validate_sbd_option_error_sbd_stage_service(self, mock_active, mock_error, mock_installed, mock_quorum_info, mock_check_all, mock_list):
        mock_list.return_value = ["node1"]
        mock_quorum_info.return_value = mock.Mock(quorate=True)
        mock_installed.return_value = True
        mock_error.side_effect = SystemExit
        args = crmsh.bootstrap.Arguments()
        ctx = crmsh.bootstrap.GlobalVariables(args)
        ctx.args.stage = "sbd"
        ctx.args.diskless_sbd = True
        mock_active.return_value = True
        with self.assertRaises(SystemExit):
            ctx._validate_sbd_option()
        mock_error.assert_called_once_with("Can't configure stage sbd: sbd.service already running! Please use crm option '-F' if need to redeploy")
        mock_active.assert_called_once_with("sbd.service")

    @mock.patch('crmsh.corosync.query_quorum_info')
    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.utils.list_cluster_nodes')
    @mock.patch('crmsh.utils.package_is_installed')
    @mock.patch('crmsh.utils.check_all_nodes_reachable')
    def test_validate_sbd_option_error_sbd_stage(self, mock_check_all, mock_installed, mock_list, mock_fatal, mock_quorum_info):
        mock_quorum_info.return_value = mock.Mock(quorate=True)
        mock_fatal.side_effect = ValueError
        mock_list.return_value = ["node1", "node2"]
        mock_installed.side_effect = [True, False]
        args = crmsh.bootstrap.Arguments()
        ctx = crmsh.bootstrap.GlobalVariables(args)
        ctx.args.stage = "sbd"
        ctx.args.diskless_sbd = True
        with self.assertRaises(ValueError):
            ctx._validate_sbd_option()
        mock_check_all.assert_called_once_with("setup SBD")
        mock_installed.assert_has_calls([
            mock.call("sbd", "node1"),
            mock.call("sbd", "node2")
        ])

    @mock.patch('crmsh.corosync.query_quorum_info')
    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.utils.package_is_installed')
    @mock.patch('crmsh.utils.list_cluster_nodes')
    @mock.patch('crmsh.utils.check_all_nodes_reachable')
    def test_validate_sbd_option_sbd_package_not_installed(self, mock_check_all, mock_list, mock_installed, mock_fatal, mock_quorum_info):
        mock_quorum_info.return_value = mock.Mock(quorate=True)
        mock_fatal.side_effect = ValueError
        mock_list.return_value = ["node1", "node2"]
        mock_installed.return_value = False
        args = crmsh.bootstrap.Arguments()
        ctx = crmsh.bootstrap.GlobalVariables(args)
        ctx.args.stage = "sbd"
        ctx.args.diskless_sbd = True

        with self.assertRaises(ValueError):
            ctx._validate_sbd_option()

        mock_check_all.assert_called_once_with("setup SBD")
        mock_installed.assert_called_once_with("sbd", "node1")
        mock_fatal.assert_called_once_with(sbd.SBDManager.SBD_NOT_INSTALLED_MSG + " on node1")

    @mock.patch('crmsh.utils.list_cluster_nodes')
    @mock.patch('crmsh.utils.check_all_nodes_reachable')
    @mock.patch('crmsh.corosync.query_quorum_info')
    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.utils.package_is_installed')
    @mock.patch('crmsh.sbd.SBDUtils.verify_sbd_device')
    def test_validate_sbd_option_fence_sbd_package_not_installed(self, mock_verify, mock_installed, mock_fatal, mock_quorum_info, mock_check_all, mock_list):
        mock_quorum_info.return_value = mock.Mock(quorate=True)
        mock_list.return_value = ["node1"]
        mock_fatal.side_effect = ValueError
        mock_installed.side_effect = [True, False]
        args = crmsh.bootstrap.Arguments()
        ctx = crmsh.bootstrap.GlobalVariables(args)
        ctx.args.sbd_devices = ["/dev/sda1"]
        ctx.args.stage = "sbd"

        with self.assertRaises(ValueError):
            ctx._validate_sbd_option()

        mock_installed.assert_has_calls([
            mock.call("sbd", "node1"),
            mock.call("fence-agents-sbd", "node1")
        ])
        mock_fatal.assert_called_once_with(sbd.SBDManager.FENCE_SBD_NOT_INSTALLED_MSG + " on node1")

    @mock.patch('crmsh.utils.fatal')
    @mock.patch('socket.gethostbyname')
    @mock.patch('crmsh.network_utils.InterfacesInfo.ip_in_local')
    def test_validate_cluster_node_same_name(self, mock_ip_in_local, mock_gethost, mock_fatal):
        args = crmsh.bootstrap.Arguments()
        ctx = crmsh.bootstrap.GlobalVariables(args)
        ctx.args.cluster_node = "me"
        ctx.args.type = "join"
        mock_fatal.side_effect = SystemExit
        mock_gethost.return_value = ("10.10.10.41", None)
        mock_ip_in_local.return_value = True
        with self.assertRaises(SystemExit):
            ctx._validate_cluster_node()
        mock_fatal.assert_called_once_with("\"me\" is the local node. Please specify peer node's hostname or IP address")

    @mock.patch('crmsh.utils.fatal')
    @mock.patch('socket.gethostbyname')
    def test_validate_cluster_node_unknown_name(self, mock_gethost, mock_fatal):
        args = crmsh.bootstrap.Arguments()
        ctx = crmsh.bootstrap.GlobalVariables(args)
        ctx.args.cluster_node = "xxxx"
        ctx.args.type = "join"
        mock_fatal.side_effect = SystemExit
        mock_gethost.side_effect = socket.gaierror("gethostbyname error")
        with self.assertRaises(SystemExit):
            ctx._validate_cluster_node()
        mock_fatal.assert_called_once_with('"xxxx": gethostbyname error')

    @mock.patch('logging.Logger.warning')
    @mock.patch('crmsh.bootstrap.Validation.valid_admin_ip')
    @mock.patch('crmsh.utils.package_is_installed')
    def test_validate(self, mock_installed, mock_admin_ip, mock_warning):
        mock_installed.side_effect = [True, True]
        args = crmsh.bootstrap.Arguments()
        ctx = crmsh.bootstrap.GlobalVariables(args)
        ctx.args.admin_ip = "10.10.10.123"
        ctx.qdevice_inst = mock.Mock()
        ctx._validate_sbd_option = mock.Mock()
        ctx._validate_nodes_option = mock.Mock()
        ctx.validate()
        mock_admin_ip.assert_called_once_with("10.10.10.123")
        ctx.qdevice_inst.valid_qdevice_options.assert_called_once_with(callback=mock.ANY, corosync_nics=mock.ANY)
        ctx._validate_sbd_option.assert_called_once_with()

    @mock.patch('logging.Logger.info')
    def test_load_specific_profile_return(self, mock_status):
        res = self.ctx_inst.load_specific_profile(None)
        assert res == {}
        mock_status.assert_not_called()

    @mock.patch('logging.Logger.warning')
    def test_load_specific_profile_not_exist(self, mock_status):
        self.ctx_inst.profiles_data = {"name": "test"}
        res = self.ctx_inst.load_specific_profile("newname")
        assert res == {}
        mock_status.assert_called_once_with("\"%s\" profile does not exist in %s", "newname", bootstrap.PROFILES_FILE)

    @mock.patch('logging.Logger.info')
    def test_load_specific_profile(self, mock_status):
        self.ctx_inst.profiles_data = {"name": "test"}
        res = self.ctx_inst.load_specific_profile("name")
        assert res == "test"
        mock_status.assert_called_once_with("Loading \"%s\" profile from %s", "name", bootstrap.PROFILES_FILE)

    @mock.patch('logging.Logger.info')
    @mock.patch('crmsh.utils.detect_cloud')
    @mock.patch('os.uname')
    def test_detect_platform_s390(self, mock_uname, mock_cloud, mock_status):
        mock_uname.return_value = mock.Mock(machine="s390")
        res = self.ctx_inst.detect_platform()
        self.assertEqual(res, bootstrap.GlobalVariables.S390_PROFILE_NAME)
        mock_uname.assert_called_once_with()
        mock_cloud.assert_not_called()
        mock_status.assert_called_once_with("Detected \"{}\" platform".format(res))

    @mock.patch('logging.Logger.info')
    @mock.patch('crmsh.utils.detect_cloud')
    @mock.patch('os.uname')
    def test_detect_platform(self, mock_uname, mock_cloud, mock_status):
        mock_uname.return_value = mock.Mock(machine="xxx")
        mock_cloud.return_value = "azure"
        res = self.ctx_inst.detect_platform()
        self.assertEqual(res, "azure")
        mock_uname.assert_called_once_with()
        mock_cloud.assert_called_once_with()
        mock_status.assert_called_once_with("Detected \"{}\" platform".format(res))

    @mock.patch('os.path.exists')
    @mock.patch('crmsh.bootstrap.GlobalVariables.detect_platform')
    def test_load_profiles_file_not_exist(self, mock_platform, mock_exists):
        mock_platform.return_value = "s390"
        mock_exists.return_value = False
        self.ctx_inst.load_profiles()
        mock_platform.assert_called_once_with()
        mock_exists.assert_called_once_with(bootstrap.PROFILES_FILE)

    @mock.patch('yaml.load')
    @mock.patch('builtins.open', new_callable=mock.mock_open, read_data="")
    @mock.patch('os.path.exists')
    @mock.patch('crmsh.bootstrap.GlobalVariables.detect_platform')
    def test_load_profiles_file_empty(self, mock_platform, mock_exists, mock_open_file, mock_load):
        mock_platform.return_value = "s390"
        mock_exists.return_value = True
        mock_load.return_value = ""
        self.ctx_inst.load_profiles()
        mock_platform.assert_called_once_with()
        mock_exists.assert_called_once_with(bootstrap.PROFILES_FILE)
        mock_open_file.assert_called_once_with(bootstrap.PROFILES_FILE)
        mock_load.assert_called_once_with(mock_open_file.return_value, Loader=yaml.SafeLoader)

    @mock.patch('crmsh.bootstrap.GlobalVariables.load_specific_profile')
    @mock.patch('yaml.load')
    @mock.patch('builtins.open', new_callable=mock.mock_open, read_data="")
    @mock.patch('os.path.exists')
    @mock.patch('crmsh.bootstrap.GlobalVariables.detect_platform')
    def test_load_profiles_file(self, mock_platform, mock_exists, mock_open_file, mock_load, mock_load_specific):
        mock_platform.return_value = "s390"
        mock_exists.return_value = True
        mock_load.return_value = "data"
        mock_load_specific.side_effect = [
                {"name": "xin", "age": 18},
                {"name": "wang"}
                ]

        self.ctx_inst.load_profiles()
        assert self.ctx_inst.profiles_dict == {"name": "wang", "age": 18}

        mock_platform.assert_called_once_with()
        mock_exists.assert_called_once_with(bootstrap.PROFILES_FILE)
        mock_open_file.assert_called_once_with(bootstrap.PROFILES_FILE)
        mock_load.assert_called_once_with(mock_open_file.return_value, Loader=yaml.SafeLoader)
        mock_load_specific.assert_has_calls([
            mock.call(bootstrap.GlobalVariables.DEFAULT_PROFILE_NAME),
            mock.call("s390")
            ])

    @mock.patch('crmsh.userdir.get_sudoer')
    @mock.patch('crmsh.userdir.getuser')
    def test_populate_user_without_args_without_sudoer(self, mock_getuser: mock.MagicMock, mock_get_sudoer: mock.MagicMock):
        mock_getuser.return_value = 'root'
        mock_get_sudoer.return_value = None
        args = bootstrap.Arguments()
        context = bootstrap.GlobalVariables(args)
        context.args.cluster_node = None
        context.args.user_at_node_list = None
        context.populate_user()
        self.assertEqual('root', context.current_user)

    @mock.patch('crmsh.userdir.get_sudoer')
    @mock.patch('crmsh.userdir.getuser')
    def test_populate_user_without_args_with_sudoer(self, mock_getuser: mock.MagicMock, mock_get_sudoer: mock.MagicMock):
        mock_getuser.return_value = 'root'
        mock_get_sudoer.return_value = 'alice'
        args = bootstrap.Arguments()
        context = bootstrap.GlobalVariables(args)
        context.args.cluster_node = None
        context.args.user_at_node_list = None
        context.populate_user()
        self.assertEqual('root', context.current_user)

    @mock.patch('crmsh.userdir.get_sudoer')
    @mock.patch('crmsh.userdir.getuser')
    def test_populate_user_cluster_node_without_user_without_sudoer(self, mock_getuser: mock.MagicMock, mock_get_sudoer: mock.MagicMock):
        mock_getuser.return_value = 'root'
        mock_get_sudoer.return_value = None
        args = bootstrap.Arguments()
        context = bootstrap.GlobalVariables(args)
        context.args.cluster_node = 'node1'
        context.args.user_at_node_list = None
        context.populate_user()
        self.assertEqual('root', context.current_user)

    @mock.patch('crmsh.userdir.get_sudoer')
    @mock.patch('crmsh.userdir.getuser')
    def test_populate_user_cluster_node_with_user_without_sudoer(self, mock_getuser: mock.MagicMock, mock_get_sudoer: mock.MagicMock):
        mock_getuser.return_value = 'root'
        mock_get_sudoer.return_value = None
        args = bootstrap.Arguments()
        context = bootstrap.GlobalVariables(args)
        context.args.cluster_node = 'alice@node1'
        context.args.user_at_node_list = None
        with self.assertRaises(ValueError):
            context.populate_user()
        context.args.cluster_node = 'root@node1'
        context.args.user_at_node_list = None
        context.populate_user()
        self.assertEqual('root', context.current_user)

    @mock.patch('crmsh.userdir.get_sudoer')
    @mock.patch('crmsh.userdir.getuser')
    def test_populate_user_cluster_node_without_user_with_sudoer(self, mock_getuser: mock.MagicMock, mock_get_sudoer: mock.MagicMock):
        mock_getuser.return_value = 'root'
        mock_get_sudoer.return_value = 'bob'
        args = bootstrap.Arguments()
        context = bootstrap.GlobalVariables(args)
        context.args.cluster_node = 'node1'
        context.args.user_at_node_list = None
        context.populate_user()
        self.assertEqual('root', context.current_user)

    @mock.patch('crmsh.userdir.get_sudoer')
    @mock.patch('crmsh.userdir.getuser')
    def test_populate_user_cluster_node_with_user_with_sudoer(self, mock_getuser: mock.MagicMock, mock_get_sudoer: mock.MagicMock):
        mock_getuser.return_value = 'root'
        mock_get_sudoer.return_value = 'bob'
        args = bootstrap.Arguments()
        context = bootstrap.GlobalVariables(args)
        context.args.cluster_node = 'alice@node1'
        context.args.user_at_node_list = None
        context.populate_user()
        self.assertEqual('bob', context.current_user)
        context.args.cluster_node = 'root@node1'
        context.args.user_at_node_list = None
        context.populate_user()
        self.assertEqual('root', context.current_user)

    @mock.patch('crmsh.userdir.get_sudoer')
    @mock.patch('crmsh.userdir.getuser')
    def test_populate_user_node_list_without_user_without_sudoer(self, mock_getuser: mock.MagicMock, mock_get_sudoer: mock.MagicMock):
        mock_getuser.return_value = 'root'
        mock_get_sudoer.return_value = None
        args = bootstrap.Arguments()
        context = bootstrap.GlobalVariables(args)
        context.args.user_at_node_list = ['node1', 'node2']
        context.args.cluster_node = None
        context.populate_user()
        self.assertEqual('root', context.current_user)

    @mock.patch('crmsh.userdir.get_sudoer')
    @mock.patch('crmsh.userdir.getuser')
    def test_populate_user_node_list_with_user_without_sudoer(self, mock_getuser: mock.MagicMock, mock_get_sudoer: mock.MagicMock):
        mock_getuser.return_value = 'root'
        mock_get_sudoer.return_value = None
        args = bootstrap.Arguments()
        context = bootstrap.GlobalVariables(args)
        context.args.user_at_node_list = ['alice@node1', 'alice@node2']
        context.args.cluster_node = None
        with self.assertRaises(ValueError):
            context.populate_user()
        context.args.user_at_node_list = ['root@node1', 'root@node2']
        context.args.cluster_node = None
        context.populate_user()
        self.assertEqual('root', context.current_user)

    @mock.patch('crmsh.userdir.get_sudoer')
    @mock.patch('crmsh.userdir.getuser')
    def test_populate_user_node_list_without_user_with_sudoer(self, mock_getuser: mock.MagicMock, mock_get_sudoer: mock.MagicMock):
        mock_getuser.return_value = 'root'
        mock_get_sudoer.return_value = 'bob'
        args = bootstrap.Arguments()
        context = bootstrap.GlobalVariables(args)
        context.args.user_at_node_list = ['node1', 'node2']
        context.args.cluster_node = None
        context.populate_user()
        self.assertEqual('root', context.current_user)

    @mock.patch('crmsh.userdir.get_sudoer')
    @mock.patch('crmsh.userdir.getuser')
    def test_populate_user_node_list_with_user_with_sudoer(self, mock_getuser: mock.MagicMock, mock_get_sudoer: mock.MagicMock):
        mock_getuser.return_value = 'root'
        mock_get_sudoer.return_value = 'bob'
        args = bootstrap.Arguments()
        context = bootstrap.GlobalVariables(args)
        context.args.user_at_node_list = ['alice@node1', 'root@node2']
        context.args.cluster_node = None
        with self.assertRaises(ValueError):
            context.populate_user()
        context.args.user_at_node_list = ['alice@node1', 'alice@node2']
        context.args.cluster_node = None
        context.populate_user()
        self.assertEqual('bob', context.current_user)
        context.args.user_at_node_list = ['root@node1', 'root@node2']
        context.args.cluster_node = None
        context.populate_user()
        self.assertEqual('root', context.current_user)


class TestBootstrap(unittest.TestCase):
    """
    Unitary tests for crmsh/bootstrap.py
    """

    @mock.patch('crmsh.bootstrap.wait_for_cluster')
    @mock.patch('crmsh.bootstrap.start_pacemaker', return_value=True)
    @mock.patch('crmsh.bootstrap.invoke')
    @mock.patch('crmsh.bootstrap.ShellUtils')
    @mock.patch('crmsh.bootstrap.ServiceManager')
    @mock.patch('crmsh.bootstrap.logger')
    @mock.patch('crmsh.bootstrap._global_variables')
    def test_init_cluster_local_hawk_service(self, mock_globals, mock_logger,
                                           mock_service_manager, mock_shell,
                                           mock_invoke, mock_start, mock_wait):
        mock_globals.default_ip_list = ['192.0.2.1']
        mock_globals.args.type = 'join'
        mock_shell.return_value.get_stdout.return_value = (0, 'hacluster P')
        manager = mock_service_manager.return_value
        manager.service_is_active.return_value = False
        cases = [
            ({'hawk-apiserver.service'}, 'hawk-apiserver.service', []),
            ({'hawk-apiserver.service', 'hawk.service', 'hawk-backend.service'},
             'hawk-apiserver.service', ['hawk.service', 'hawk-backend.service']),
            ({'hawk.service'}, 'hawk.service', []),
            (set(), None, []),
        ]
        for available, selected, stopped in cases:
            with self.subTest(available=available):
                manager.reset_mock()
                mock_logger.reset_mock()
                manager.service_is_available.side_effect = lambda service: service in available
                bootstrap.init_cluster_local()
                expected_calls = [mock.call.stop_service(service, disable=True)
                                  for service in stopped]
                if selected:
                    expected_calls.append(mock.call.start_service(selected, enable=True))
                    mock_logger.warning.assert_not_called()
                else:
                    mock_logger.warning.assert_called_once_with(
                        'Hawk not installed - not configuring web management interface.')
                self.assertEqual([
                    call for call in manager.mock_calls
                    if call[0] in ('stop_service', 'start_service')
                ], expected_calls)

    @classmethod
    def setUpClass(cls):
        """
        Global setUp.
        """

    def setUp(self):
        """
        Test setUp.
        """
        self.qdevice_with_ip = qdevice.QDevice("10.10.10.123")

    def tearDown(self):
        """
        Test tearDown.
        """

    @classmethod
    def tearDownClass(cls):
        """
        Global tearDown.
        """

    @mock.patch('crmsh.service_manager.ServiceManager.start_service')
    @mock.patch('crmsh.sbd.SBDManager.unset_sbd_delay_start')
    def test_start_pacemaker(self, mock_unset_delay_start,  mock_start):
        bootstrap._global_variables = None
        node_list = ["node1", "node2", "node3", "node4", "node5", "node6"]
        bootstrap.start_pacemaker(node_list)
        mock_start.assert_has_calls([
            mock.call("corosync.service", remote_addr="node1"),
            mock.call("corosync.service", remote_addr="node2"),
            mock.call("corosync.service", remote_addr="node3"),
            mock.call("corosync.service", remote_addr="node4"),
            mock.call("corosync.service", remote_addr="node5"),
            mock.call("corosync.service", remote_addr="node6"),
            mock.call("pacemaker.service", enable=False, node_list=node_list)
            ])

    @mock.patch('crmsh.bootstrap.change_user_shell')
    @mock.patch('crmsh.bootstrap.configure_ssh_key')
    @mock.patch('crmsh.service_manager.ServiceManager.start_service')
    def test_init_ssh(self, mock_start_service, mock_config_ssh, mock_change_user_shell):
        bootstrap._global_variables = mock.Mock(current_user='alice', args=mock.Mock(user_at_node_list=[], use_ssh_agent=False))
        bootstrap.init_ssh()
        mock_start_service.assert_called_once_with("sshd.service", enable=True)
        mock_config_ssh.assert_has_calls([
            mock.call("alice"),
            mock.call("hacluster"),
        ])
        mock_change_user_shell.assert_called_once_with("hacluster")

    @mock.patch('crmsh.bootstrap.confirm')
    @mock.patch('logging.Logger.info')
    @mock.patch('crmsh.bootstrap.is_nologin')
    def test_change_user_shell_return(self, mock_nologin, mock_status, mock_confirm):
        bootstrap._global_variables = mock.Mock(args=mock.Mock(yes_to_all=False))
        mock_nologin.return_value = True
        mock_confirm.return_value = False

        bootstrap.change_user_shell("hacluster")

        mock_nologin.assert_called_once_with("hacluster", None)
        mock_confirm.assert_called_once_with("Continue?")

    @mock.patch('crmsh.sh.ClusterShell.get_stdout_or_raise_error')
    @mock.patch('crmsh.bootstrap.is_nologin')
    def test_change_user_shell(self, mock_nologin, mock_invoke):
        bootstrap._global_variables = mock.Mock(args=mock.Mock(yes_to_all=True))
        mock_nologin.return_value = True

        bootstrap.change_user_shell("hacluster")

        mock_nologin.assert_called_once_with("hacluster", None)
        mock_invoke.assert_called_once_with("usermod -s /bin/bash hacluster", None)

    def test_generate_ssh_key_pair_on_remote(self):
        mock_shell = mock.Mock(crmsh.sh.LocalShell)
        mock_shell.su_subprocess_run.return_value = mock.Mock(returncode=0, stdout=b'')
        bootstrap.generate_ssh_key_pair_on_remote(mock_shell, 'local_sudoer', 'remote_host', 'remote_sudoer', 'remote_user')
        mock_shell.su_subprocess_run.assert_has_calls([
            mock.call(
                'local_sudoer',
                'ssh -o StrictHostKeyChecking=no remote_sudoer@remote_host sudo -H -u remote_user /bin/sh',
                input=f'''
set -e
key_types=({ ' '.join(crmsh.ssh_key.KeyFileManager.KNOWN_KEY_TYPES) })
for key_type in "${{key_types[@]}}"; do
    priv_key_file=~/.ssh/id_${{key_type}}
    if [ -f "$priv_key_file" ]; then
        pub_key_file=$priv_key_file.pub
        break
    fi
done

if [ -z "$pub_key_file" ]; then
    key_type={crmsh.ssh_key.KeyFileManager.DEFAULT_KEY_TYPE}
    priv_key_file=~/.ssh/id_${{key_type}}
    ssh-keygen -q -t $key_type -f $priv_key_file -C "Cluster internal on $(hostname)" -N ''
    pub_key_file=$priv_key_file.pub
fi

[ -f "$pub_key_file" ] || ssh-keygen -y -f $priv_key_file > $pub_key_file
'''.encode('utf-8'),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            ),
            mock.call(
                'local_sudoer',
                'ssh -o StrictHostKeyChecking=no remote_sudoer@remote_host sudo -H -u remote_user /bin/sh',
                input=f'''
key_types=({ ' '.join(crmsh.ssh_key.KeyFileManager.KNOWN_KEY_TYPES) })
for key_type in "${{key_types[@]}}"; do
    priv_key_file=~/.ssh/id_${{key_type}}
    if [ -f "$priv_key_file" ]; then
        pub_key_file=$priv_key_file.pub
        cat $pub_key_file
        break
    fi
done
'''.encode('utf-8'),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ),
        ])

    @mock.patch('crmsh.sh.LocalShell.get_stdout_or_raise_error')
    @mock.patch('crmsh.utils.detect_file')
    @mock.patch('crmsh.bootstrap.key_files')
    @mock.patch('crmsh.bootstrap.change_user_shell')
    def _test_configure_ssh_key(self, mock_change_shell, mock_key_files, mock_detect, mock_su):
        mock_key_files.return_value = {"private": "/test/.ssh/id_rsa", "public": "/test/.ssh/id_rsa.pub", "authorized": "/test/.ssh/authorized_keys"}
        mock_detect.side_effect = [True, True, False]

        bootstrap.configure_ssh_key("test")

        mock_change_shell.assert_called_once_with("test")
        mock_key_files.assert_called_once_with("test")
        mock_detect.assert_has_calls([
            mock.call("/test/.ssh/id_rsa"),
            mock.call("/test/.ssh/id_rsa.pub"),
            mock.call("/test/.ssh/authorized_keys")
            ])
        mock_su.assert_called_once_with('test', 'touch /test/.ssh/authorized_keys')

    @mock.patch('crmsh.ssh_key.AuthorizedKeyManager.add')
    @mock.patch('crmsh.ssh_key.KeyFileManager.ensure_key_pair_exists_for_user')
    @mock.patch('crmsh.bootstrap.change_user_shell')
    def test_configure_ssh_key(self, mock_change_user_shell, mock_ensure_key_pair, mock_add):
        public_key = crmsh.ssh_key.InMemoryPublicKey('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJh4fv0ULZFXo9nWS/Li8g/t1yFqXjFEFECPe/O7KfPQ')
        mock_ensure_key_pair.return_value = (True, [public_key])
        bootstrap.configure_ssh_key('alice')
        mock_change_user_shell.assert_called_once_with('alice')
        mock_ensure_key_pair.assert_called_once_with(None, 'alice')
        mock_add.assert_called_once_with(None, 'alice', public_key)

    @mock.patch('crmsh.utils.fatal')
    def test_join_ssh_no_seed_host(self, mock_error):
        mock_error.side_effect = ValueError
        with self.assertRaises(ValueError):
            bootstrap.join_ssh(None, None)
        mock_error.assert_called_once_with("No existing IP/hostname specified (use -c option)")


    @mock.patch('crmsh.bootstrap.setup_passwordless_with_other_nodes')
    @mock.patch('crmsh.bootstrap.swap_public_ssh_key_for_secondary_user')
    @mock.patch('crmsh.sh.cluster_shell')
    @mock.patch('crmsh.bootstrap.change_user_shell')
    @mock.patch('crmsh.bootstrap.configure_ssh_key')
    @mock.patch('crmsh.bootstrap.get_node_canonical_hostname')
    @mock.patch('crmsh.bootstrap.detect_cluster_service_on_node')
    @mock.patch('crmsh.utils.HostUserConfig')
    @mock.patch('crmsh.ssh_key.AuthorizedKeyManager')
    @mock.patch('crmsh.sh.SSHShell')
    @mock.patch('crmsh.bootstrap.ssh_copy_id_no_raise')
    @mock.patch('crmsh.sh.LocalShell')
    @mock.patch('os.environ')
    @mock.patch('crmsh.service_manager.ServiceManager')
    def test_join_ssh(
            self,
            mock_service_manager,
            mock_environ,
            mock_local_shell,
            mock_ssh_copy_id_no_raise,
            mock_ssh_shell,
            mock_authorized_key_manager,
            mock_host_user_config,
            mock_detect_cluster_service_on_node,
            mock_get_node_canonical_hostname,
            mock_configure_ssh_key,
            mock_change_user_shell,
            mock_cluster_shell_fn,
            mock_swap_public_ssh_key_for_secondary_user,
            mock_setup_passwordless_with_other_nodes,
    ):
        bootstrap._global_variables = mock.Mock(args=mock.Mock(stage=None))
        ssh_key = mock.Mock(crmsh.ssh_key.InMemoryPublicKey)
        ssh_key.fingerprint.return_value = 'foo'
        mock_environ.get.return_value = '/nonexist'
        mock_ssh_shell.return_value.subprocess_run_without_input.return_value = mock.Mock(returncode=0)
        mock_get_node_canonical_hostname.return_value = 'host1'
        crmsh.bootstrap.join_ssh_impl('alice', 'node1', 'bob', [ssh_key])
        mock_environ.get.assert_called_with('SSH_AUTH_SOCK')
        mock_local_shell.assert_called_with(additional_environ={'SSH_AUTH_SOCK': '/nonexist'})
        mock_ssh_copy_id_no_raise.assert_not_called()
        mock_ssh_shell.assert_has_calls([
            mock.call(mock_local_shell.return_value, 'alice'),
            mock.call(mock_local_shell.return_value, 'alice'),
        ])
        mock_authorized_key_manager.assert_called_once_with(mock_ssh_shell.return_value)
        mock_authorized_key_manager.return_value.add.assert_has_calls([
            mock.call('node1', 'bob', ssh_key),
            mock.call(None, 'bob', ssh_key),
        ])
        mock_ssh_shell.return_value.subprocess_run_without_input.assert_called_once_with(
            'node1', 'bob', 'sudo true',
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        mock_host_user_config.return_value.add.assert_called_with('bob', 'host1')
        mock_configure_ssh_key.assert_called_once_with('hacluster')
        mock_change_user_shell.assert_called_once_with('hacluster')
        mock_swap_public_ssh_key_for_secondary_user.assert_called_once_with(
            mock_cluster_shell_fn.return_value, 'node1', 'hacluster',
        )

    @mock.patch('crmsh.bootstrap.ssh_copy_id_no_raise')
    @mock.patch('crmsh.sh.LocalShell')
    @mock.patch('crmsh.service_manager.ServiceManager')
    @mock.patch('crmsh.userdir.get_sudoer', return_value=None)
    def test_join_ssh_impl_no_key_fails(
            self,
            mock_get_sudoer,
            mock_service_manager,
            mock_local_shell,
            mock_ssh_copy_id_no_raise,
    ):
        bootstrap._global_variables = mock.Mock(args=mock.Mock(stage=None))
        mock_ssh_copy_id_no_raise.return_value = mock.Mock(returncode=1)

        with self.assertRaisesRegex(ValueError, "Failed to login to bob@node1"):
            crmsh.bootstrap.join_ssh_impl('alice', 'node1', 'bob', [])

        mock_local_shell.assert_called_with(additional_environ={'SSH_AUTH_SOCK': ''})
        mock_ssh_copy_id_no_raise.assert_called_once_with('alice', 'bob', 'node1', mock_local_shell.return_value)

    @mock.patch('crmsh.bootstrap.generate_ssh_key_pair_on_remote')
    @mock.patch('crmsh.bootstrap.setup_passwordless_with_other_nodes')
    @mock.patch('crmsh.bootstrap.swap_public_ssh_key_for_secondary_user')
    @mock.patch('crmsh.sh.cluster_shell')
    @mock.patch('crmsh.bootstrap.change_user_shell')
    @mock.patch('crmsh.bootstrap.configure_ssh_key')
    @mock.patch('crmsh.bootstrap.get_node_canonical_hostname')
    @mock.patch('crmsh.bootstrap.detect_cluster_service_on_node')
    @mock.patch('crmsh.utils.HostUserConfig')
    @mock.patch('crmsh.ssh_key.AuthorizedKeyManager')
    @mock.patch('crmsh.sh.SSHShell')
    @mock.patch('crmsh.bootstrap.ssh_copy_id_no_raise')
    @mock.patch('crmsh.sh.LocalShell')
    @mock.patch('crmsh.service_manager.ServiceManager')
    def test_join_ssh_impl_no_key(
            self,
            mock_service_manager,
            mock_local_shell,
            mock_ssh_copy_id_no_raise,
            mock_ssh_shell,
            mock_authorized_key_manager,
            mock_host_user_config,
            mock_detect_cluster_service_on_node,
            mock_get_node_canonical_hostname,
            mock_configure_ssh_key,
            mock_change_user_shell,
            mock_cluster_shell_fn,
            mock_swap_public_ssh_key_for_secondary_user,
            mock_setup_passwordless_with_other_nodes,
            mock_generate_ssh_key_pair_on_remote,
    ):
        bootstrap._global_variables = mock.Mock(args=mock.Mock(stage=None))
        in_memory_key = mock.Mock(spec=crmsh.ssh_key.InMemoryPublicKey)
        mock_ssh_copy_id_no_raise.return_value = mock.Mock(returncode=0, public_keys=[in_memory_key])
        mock_ssh_shell.return_value.subprocess_run_without_input.return_value = mock.Mock(returncode=0)
        mock_get_node_canonical_hostname.return_value = 'host1'
        crmsh.bootstrap.join_ssh_impl('alice', 'node1', 'bob', [])
        mock_ssh_copy_id_no_raise.assert_called_once()
        mock_generate_ssh_key_pair_on_remote.assert_not_called()
        mock_authorized_key_manager.return_value.add.assert_called_once_with(None, 'alice', in_memory_key)

    @mock.patch('crmsh.ssh_key.AuthorizedKeyManager.add')
    @mock.patch('crmsh.ssh_key.KeyFile.public_key')
    @mock.patch('crmsh.ssh_key.KeyFileManager.ensure_key_pair_exists_for_user')
    @mock.patch('crmsh.ssh_key.KeyFileManager.list_public_key_for_user')
    @mock.patch('logging.Logger.info')
    def test_swap_public_ssh_key_for_secondary_user(
            self,
            mock_log_info,
            mock_list_public_key_for_user,
            mock_ensure_key_pair_exists_for_user,
            mock_public_key,
            mock_authorized_key_manager_add,
    ):
        mock_shell = mock.Mock(
            crmsh.sh.ClusterShell,
            local_shell=mock.Mock(crmsh.sh.LocalShell),
            user_of_host=mock.Mock(crmsh.user_of_host.UserOfHost),
        )
        mock_list_public_key_for_user.return_value = ['~/.ssh/id_rsa', '~/.ssh/id_ed25519']
        mock_ensure_key_pair_exists_for_user.return_value = (True, [
            crmsh.ssh_key.InMemoryPublicKey('foo'),
            crmsh.ssh_key.InMemoryPublicKey('bar'),
        ])
        mock_public_key.return_value = 'public_key'
        crmsh.bootstrap.swap_public_ssh_key_for_secondary_user(mock_shell, 'node1', 'alice')
        mock_list_public_key_for_user.assert_called_once_with(None, 'alice')
        mock_ensure_key_pair_exists_for_user.assert_called_once_with('node1', 'alice')
        mock_authorized_key_manager_add.assert_has_calls([
            mock.call(None, 'alice', crmsh.ssh_key.InMemoryPublicKey('foo')),
            mock.call('node1', 'alice', crmsh.ssh_key.KeyFile('~/.ssh/id_rsa')),
        ])
        mock_log_info.assert_called_with("A new ssh keypair is generated for user %s@%s.", 'alice', 'node1')

    @mock.patch('crmsh.utils.this_node')
    def test_bootstrap_add_return(self, mock_this_node):
        ctx = mock.Mock()
        ctx.args = mock.Mock(user_at_node_list=[], use_ssh_agent=False)
        bootstrap.bootstrap_add(ctx)
        mock_this_node.assert_not_called()

    @mock.patch('crmsh.sh.ClusterShell.subprocess_run_without_input')
    @mock.patch('logging.Logger.info')
    @mock.patch('crmsh.utils.this_node')
    def test_bootstrap_add(self, mock_this_node, mock_info, mock_run):
        mock_interfaces_inst = mock.Mock(input_nic_list=["eth1", "eth2"])
        ctx = mock.Mock(
            current_user="alice", nic_list=["eth1"],
            interfaces_inst=mock_interfaces_inst,
        )
        ctx.args = mock.Mock(
            user_at_node_list=["bob@node2", "carol@node3"],
            use_ssh_agent=True,
        )
        mock_this_node.return_value = "node1"
        mock_run.return_value = mock.Mock(returncode=0)
        bootstrap.bootstrap_add(ctx)
        mock_info.assert_has_calls([
            mock.call("Adding node node2 to cluster"),
            mock.call("Running command on node2: crm cluster join -y  -i eth1 -i eth2 -c alice@node1"),
            mock.call("Adding node node3 to cluster"),
            mock.call("Running command on node3: crm cluster join -y  -i eth1 -i eth2 -c alice@node1")
            ])

    @mock.patch('crmsh.sh.ClusterShell.subprocess_run_without_input')
    @mock.patch('logging.Logger.info')
    @mock.patch('crmsh.utils.this_node')
    def test_bootstrap_add_no_ssh_agent(self, mock_this_node, mock_info, mock_run):
        mock_interfaces_inst = mock.Mock(input_nic_list=["eth1", "eth2"])
        ctx = mock.Mock(
            current_user="alice", nic_list=["eth1"],
            interfaces_inst=mock_interfaces_inst,
        )
        ctx.args = mock.Mock(
            user_at_node_list=["bob@node2", "carol@node3"],
            use_ssh_agent=False,
        )
        mock_this_node.return_value = "node1"
        mock_run.return_value = mock.Mock(returncode=0)
        bootstrap.bootstrap_add(ctx)
        mock_info.assert_has_calls([
            mock.call("Adding node node2 to cluster"),
            mock.call("Running command on node2: crm cluster join -y  -i eth1 -i eth2 --no-use-ssh-agent -c alice@node1"),
            mock.call("Adding node node3 to cluster"),
            mock.call("Running command on node3: crm cluster join -y  -i eth1 -i eth2 --no-use-ssh-agent -c alice@node1")
        ])

    @mock.patch("crmsh.utils.fatal")
    @mock.patch("crmsh.sh.ClusterShell.subprocess_run_without_input")
    @mock.patch("logging.Logger.info")
    @mock.patch("crmsh.utils.this_node")
    def test_bootstrap_add_failed(self, mock_this_node, mock_info, mock_run, mock_fatal):
        ctx = mock.Mock(current_user="alice", interfaces_inst=mock.Mock(input_nic_list=[]))
        ctx.args = mock.Mock(user_at_node_list=["node2"], use_ssh_agent=True)
        mock_this_node.return_value = "node1"
        mock_run.return_value = mock.Mock(returncode=1)
        bootstrap.bootstrap_add(ctx)
        mock_fatal.assert_called_once()


    @mock.patch('crmsh.bootstrap.swap_key_for_hacluster')
    @mock.patch('crmsh.bootstrap.swap_public_ssh_key')
    @mock.patch('crmsh.bootstrap.change_user_shell')
    @mock.patch('crmsh.bootstrap._merge_ssh_authorized_keys')
    @mock.patch('crmsh.bootstrap.ssh_copy_id_no_raise')
    @mock.patch('crmsh.utils.user_of')
    @mock.patch('crmsh.bootstrap._fetch_core_hosts')
    @mock.patch('crmsh.utils.this_node')
    @mock.patch('crmsh.utils.HostUserConfig')
    @mock.patch('crmsh.cibquery.get_cluster_nodes')
    @mock.patch('crmsh.user_of_host.UserOfHost')
    @mock.patch('lxml.etree.fromstring')
    @mock.patch('crmsh.sh.ClusterShell')
    @mock.patch('crmsh.sh.LocalShell')
    @mock.patch('os.environ')
    @mock.patch('crmsh.bootstrap._global_variables', current_user='carol', use_ssh_agent=True)
    def test_setup_passwordless_with_other_nodes_failed_fetch_node_list(
            self,
            mock_context,
            mock_env,
            mock_local_shell,
            mock_cluster_shell,
            mock_lxml_etree_fromstring,
            mock_user_of_host,
            mock_get_cluster_nodes,
            mock_host_user_config,
            mock_this_node,
            mock_fetch_core_hosts,
            mock_user_of,
            mock_ssh_copy_id,
            mock_merge_ssh_authorized_keys,
            mock_change_user_shell,
            mock_swap_public_ssh_key,
            mock_swap_key_for_hacluster,
    ):
        mock_context.args = mock.Mock(use_ssh_agent=True)
        mock_env.get.return_value = ''
        mock_cluster_shell.return_value.get_rc_stdout_stderr_without_input.return_value = (255, '', 'foo')
        with self.assertRaises(ValueError) as e:
            bootstrap.setup_passwordless_with_other_nodes('node1')
        self.assertEqual("Can't fetch cluster nodes list from node1: foo", str(e.exception))
        mock_local_shell.assert_called_once_with(additional_environ={'SSH_AUTH_SOCK': ''})
        mock_cluster_shell.assert_called_once_with(mock_local_shell.return_value, mock_user_of_host.instance.return_value, True, True)
        mock_get_cluster_nodes.assert_not_called()

    @mock.patch('crmsh.bootstrap.swap_key_for_hacluster')
    @mock.patch('crmsh.bootstrap.swap_public_ssh_key')
    @mock.patch('crmsh.bootstrap.change_user_shell')
    @mock.patch('crmsh.bootstrap._merge_ssh_authorized_keys')
    @mock.patch('crmsh.bootstrap.ssh_copy_id_no_raise')
    @mock.patch('crmsh.utils.user_of')
    @mock.patch('crmsh.bootstrap._fetch_core_hosts')
    @mock.patch('crmsh.utils.this_node')
    @mock.patch('crmsh.utils.HostUserConfig')
    @mock.patch('crmsh.cibquery.get_cluster_nodes')
    @mock.patch('crmsh.user_of_host.UserOfHost')
    @mock.patch('lxml.etree.fromstring')
    @mock.patch('crmsh.sh.ClusterShell')
    @mock.patch('crmsh.sh.LocalShell')
    @mock.patch('os.environ')
    @mock.patch('crmsh.bootstrap._global_variables', current_user='carol', use_ssh_agent=True)
    def test_setup_passwordless_with_other_nodes_failed_fetch_hostname(
            self,
            mock_context,
            mock_env,
            mock_local_shell,
            mock_cluster_shell,
            mock_lxml_etree_fromstring,
            mock_user_of_host,
            mock_get_cluster_nodes,
            mock_host_user_config,
            mock_this_node,
            mock_fetch_core_hosts,
            mock_user_of,
            mock_ssh_copy_id,
            mock_merge_ssh_authorized_keys,
            mock_change_user_shell,
            mock_swap_public_ssh_key,
            mock_swap_key_for_hacluster,
    ):
        # conditions
        mock_context.args = mock.Mock(use_ssh_agent=True)
        mock_env.get.return_value = ''
        mock_cluster_shell.return_value.get_rc_stdout_stderr_without_input.side_effect = [
            (0, '', ''),
            (1, '', 'foo'),
        ]
        mock_get_cluster_nodes.return_value = [cibquery.ClusterNode(1, 'node1'), cibquery.ClusterNode(2, 'node2')]
        mock_this_node.return_value = 'node3'
        mock_fetch_core_hosts.return_value = (['alice', 'bob'], ['node1', 'node2'])
        with self.assertRaises(ValueError) as e:
            bootstrap.setup_passwordless_with_other_nodes('node1')
        self.assertEqual("Can't fetch hostname of node1: foo", str(e.exception))
        # assertions
        mock_local_shell.assert_called_once_with(additional_environ={'SSH_AUTH_SOCK': ''})
        mock_cluster_shell.assert_called_once_with(mock_local_shell.return_value, mock_user_of_host.instance.return_value, True, True)
        mock_host_user_config.return_value.add.assert_has_calls([
            mock.call('carol', 'node3'),
            mock.call('alice', 'node1'),
            mock.call('bob', 'node2'),
        ])
        mock_host_user_config.return_value.save_local.assert_called_once_with()
        mock_ssh_copy_id.assert_not_called()

    @mock.patch('crmsh.bootstrap.swap_key_for_hacluster')
    @mock.patch('crmsh.bootstrap.swap_public_ssh_key')
    @mock.patch('crmsh.bootstrap.change_user_shell')
    @mock.patch('crmsh.bootstrap._merge_ssh_authorized_keys')
    @mock.patch('crmsh.bootstrap.ssh_copy_id_no_raise')
    @mock.patch('crmsh.utils.user_of')
    @mock.patch('crmsh.bootstrap._fetch_core_hosts')
    @mock.patch('crmsh.utils.this_node')
    @mock.patch('crmsh.utils.HostUserConfig')
    @mock.patch('crmsh.cibquery.get_cluster_nodes')
    @mock.patch('crmsh.user_of_host.UserOfHost')
    @mock.patch('lxml.etree.fromstring')
    @mock.patch('crmsh.sh.ClusterShell')
    @mock.patch('crmsh.sh.LocalShell')
    @mock.patch('os.environ')
    @mock.patch('crmsh.bootstrap._global_variables', current_user='carol', use_ssh_agent=True)
    def test_setup_passwordless_with_other_nodes(
            self,
            mock_context,
            mock_env,
            mock_local_shell,
            mock_cluster_shell,
            mock_lxml_etree_fromstring,
            mock_user_of_host,
            mock_get_cluster_nodes,
            mock_host_user_config,
            mock_this_node,
            mock_fetch_core_hosts,
            mock_user_of,
            mock_ssh_copy_id,
            mock_merge_ssh_authorized_keys,
            mock_change_user_shell,
            mock_swap_public_ssh_key,
            mock_swap_key_for_hacluster,
    ):
        # conditions
        mock_context.args = mock.Mock(use_ssh_agent=True)
        mock_env.get.return_value = ''
        mock_cluster_shell.return_value.get_rc_stdout_stderr_without_input.return_value = (0, 'node1', '')
        mock_get_cluster_nodes.return_value = [cibquery.ClusterNode(1, 'node1'), cibquery.ClusterNode(2, 'node2')]
        mock_this_node.return_value = 'node3'
        mock_fetch_core_hosts.return_value = (['alice', 'bob'], ['node1', 'node2'])
        mock_user_of.return_value = 'foo'
        mock_ssh_copy_id.return_value = mock.Mock(returncode = 0)
        bootstrap.setup_passwordless_with_other_nodes('node1')
        # assertions
        mock_local_shell.assert_called_once_with(additional_environ={'SSH_AUTH_SOCK': ''})
        mock_cluster_shell.assert_called_once_with(mock_local_shell.return_value, mock_user_of_host.instance.return_value, True, True)
        mock_host_user_config.return_value.add.assert_has_calls([
            mock.call('carol', 'node3'),
            mock.call('alice', 'node1'),
            mock.call('bob', 'node2'),
        ])
        mock_host_user_config.return_value.save_local.assert_called()
        mock_ssh_copy_id.assert_called_once_with('carol', 'foo', 'node2', mock_local_shell.return_value)
        mock_merge_ssh_authorized_keys.assert_called_once_with(mock_cluster_shell.return_value, mock_user_of_host.instance.return_value, ['node3', 'node1', 'node2'])
        mock_change_user_shell.assert_called_once_with('hacluster', 'node2')
        mock_swap_public_ssh_key.assert_called_once_with('node2', 'hacluster', 'hacluster', 'carol', 'foo', mock_local_shell.return_value)
        mock_swap_key_for_hacluster.assert_called_once_with(['node1', 'node2'])
        mock_host_user_config.return_value.save_remote.assert_called_once_with(['node1', 'node2'])

    @mock.patch('crmsh.sh.ClusterShell.get_rc_stdout_stderr_without_input')
    def test_get_node_canonical_hostname(self, mock_run):
        mock_run.return_value = (0, "Node1", None)

        peer_node = bootstrap.get_node_canonical_hostname('node1')
        self.assertEqual('Node1', peer_node)
        mock_run.assert_called_once_with('node1', 'crm_node --name')

    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.sh.ClusterShell.get_rc_stdout_stderr_without_input')
    def test_get_node_canonical_hostname_error(self, mock_run, mock_error):
        mock_run.return_value = (1, None, "error")
        mock_error.side_effect = SystemExit

        with self.assertRaises(SystemExit):
            bootstrap.get_node_canonical_hostname('node1')

        mock_run.assert_called_once_with("node1", "crm_node --name")
        mock_error.assert_called_once_with("error")

    @mock.patch('crmsh.utils.this_node')
    @mock.patch('crmsh.bootstrap.get_node_canonical_hostname')
    @mock.patch('crmsh.xmlutil.CrmMonXMLParser.is_node_online')
    def test_is_online_local_offline(self, mock_is_online, mock_get_hostname, mock_this_node):
        bootstrap._global_variables = mock.Mock(args=mock.Mock(cluster_node='node2'))
        mock_this_node.return_value = "node1"
        mock_is_online.return_value = False

        assert bootstrap.is_online() is False

        mock_this_node.assert_called_once_with()
        mock_get_hostname.assert_not_called()
        mock_is_online.assert_called_once_with("node1")

    @mock.patch('crmsh.utils.this_node')
    @mock.patch('crmsh.bootstrap.get_node_canonical_hostname')
    @mock.patch('crmsh.xmlutil.CrmMonXMLParser.is_node_online')
    def test_is_online_on_init_node(self, mock_is_online, mock_get_hostname, mock_this_node):
        bootstrap._global_variables = mock.Mock(args=mock.Mock(cluster_node=None))
        mock_this_node.return_value = "node1"
        mock_is_online.return_value = True

        assert bootstrap.is_online() is True

        mock_this_node.assert_called_once_with()
        mock_get_hostname.assert_not_called()
        mock_is_online.assert_called_once_with("node1")

    @mock.patch('crmsh.sh.cluster_shell')
    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.service_manager.ServiceManager.stop_service')
    @mock.patch('crmsh.bootstrap.sync_path')
    @mock.patch('crmsh.corosync.conf')
    @mock.patch('shutil.copy')
    @mock.patch('crmsh.utils.this_node')
    @mock.patch('crmsh.bootstrap.get_node_canonical_hostname')
    @mock.patch('crmsh.xmlutil.CrmMonXMLParser')
    def test_is_online_peer_offline(self, mock_parser, mock_get_hostname, mock_this_node,
            mock_copy, mock_corosync_conf, mock_sync, mock_stop_service, mock_error, mock_cluster_shell):
        bootstrap._global_variables = mock.Mock(args=mock.Mock(cluster_node='node1'))
        bootstrap._global_variables.get_corosync_conf_orig.return_value = "/tmp/crmsh_tempfile"
        mock_parser_inst = mock.Mock()
        mock_parser.return_value = mock_parser_inst
        mock_parser_inst.is_node_online.side_effect = [True, False]
        mock_this_node.return_value = "node2"
        mock_get_hostname.return_value = "node1"
        mock_corosync_conf.side_effect = [ "/etc/corosync/corosync.conf",
                "/etc/corosync/corosync.conf"]

        bootstrap.is_online()

        mock_this_node.assert_called_once_with()
        mock_get_hostname.assert_called_once_with('node1')
        mock_corosync_conf.assert_has_calls([
            mock.call(),
            mock.call()
            ])
        mock_copy.assert_called_once_with(bootstrap._global_variables.get_corosync_conf_orig.return_value, "/etc/corosync/corosync.conf")
        mock_sync.assert_called_once_with("/etc/corosync/corosync.conf", "node1")
        mock_stop_service.assert_called_once_with("corosync")
        mock_error.assert_called_once_with("Cannot see peer node \"node1\", please check the communication IP")

    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.service_manager.ServiceManager.stop_service')
    @mock.patch('crmsh.bootstrap.sync_path')
    @mock.patch('crmsh.corosync.conf')
    @mock.patch('shutil.copy')
    @mock.patch('crmsh.utils.this_node')
    @mock.patch('crmsh.bootstrap.get_node_canonical_hostname')
    @mock.patch('crmsh.xmlutil.CrmMonXMLParser.is_node_online')
    def test_is_online_both_online(self, mock_is_online, mock_get_hostname, mock_this_node,
            mock_copy, mock_corosync_conf, mock_csync2, mock_stop_service, mock_error):
        bootstrap._global_variables = mock.Mock(args=mock.Mock(cluster_node='node2'))
        mock_is_online.side_effect = [True, True]
        mock_this_node.return_value = "node2"
        mock_get_hostname.return_value = "node2"

        assert bootstrap.is_online() is True

        mock_this_node.assert_called_once_with()
        mock_get_hostname.assert_called_once_with('node2')
        mock_corosync_conf.assert_not_called()
        mock_copy.assert_not_called()
        mock_csync2.assert_not_called()
        mock_stop_service.assert_not_called()
        mock_error.assert_not_called()

    @mock.patch('crmsh.bootstrap.invokerc')
    @mock.patch('crmsh.bootstrap.invoke')
    def test_csync2_update_no_conflicts(self, mock_invoke, mock_invokerc):
        mock_invokerc.return_value = True
        bootstrap.csync2_update("/etc/corosync.conf")
        mock_invoke.assert_called_once_with("csync2 -rm /etc/corosync.conf")
        mock_invokerc.assert_called_once_with("csync2 -rxv /etc/corosync.conf")

    @mock.patch('logging.Logger.warning')
    @mock.patch('crmsh.bootstrap.invokerc')
    @mock.patch('crmsh.bootstrap.invoke')
    def test_csync2_update(self, mock_invoke, mock_invokerc, mock_warn):
        mock_invokerc.side_effect = [False, False]
        bootstrap.csync2_update("/etc/corosync.conf")
        mock_invoke.assert_has_calls([
            mock.call("csync2 -rm /etc/corosync.conf"),
            mock.call("csync2 -rf /etc/corosync.conf")
            ])
        mock_invokerc.assert_has_calls([
            mock.call("csync2 -rxv /etc/corosync.conf"),
            mock.call("csync2 -rxv /etc/corosync.conf")
            ])
        mock_warn.assert_called_once_with("/etc/corosync.conf was not synced")

    @mock.patch('crmsh.network_utils.InterfacesInfo')
    def test_init_network_input_nic_list(self, mock_interface_info):
        bootstrap._global_variables = mock.Mock(ipv6=None, args=mock.Mock(ipv6=None, nic_addr_list=['eth1', 'eth2']))
        mock_interface_info_inst = mock.Mock()
        mock_interface_info.return_value = mock_interface_info_inst
        mock_interface_info_inst.input_nic_list = ["eth1", "eth2"]
        mock_interface_info_inst.input_addr_list = ["10.10.10.1", "20.20.20.1"]

        bootstrap.init_network()

        self.assertEqual(bootstrap._global_variables.default_nic, "eth1")
        self.assertEqual(bootstrap._global_variables.default_ip_list, mock_interface_info_inst.input_addr_list)

    @mock.patch('crmsh.network_utils.InterfacesInfo')
    def test_init_network_input(self, mock_interface_info):
        bootstrap._global_variables = mock.Mock(ipv6=None, args=mock.Mock(ipv6=None, nic_addr_list=[]))
        bootstrap.init_network()

    @mock.patch('crmsh.utils.HostUserConfig')
    @mock.patch('crmsh.ssh_key.AuthorizedKeyManager')
    @mock.patch('crmsh.sh.cluster_shell')
    @mock.patch('crmsh.ssh_key.InMemoryPublicKey')
    @mock.patch('crmsh.ssh_key.fetch_public_key_content_list')
    @mock.patch('crmsh.utils.this_node')
    @mock.patch('crmsh.bootstrap.ssh_copy_id_no_raise')
    @mock.patch('crmsh.network_utils.check_ssh_passwd_need')
    @mock.patch('crmsh.bootstrap.UserOfHost.instance')
    @mock.patch('crmsh.bootstrap._select_user_pair_for_ssh_for_secondary_components')
    def test_setup_passwordless_ssh_for_qnetd_add_keys(self, mock_select, mock_user_of_host, mock_check_passwd, mock_ssh_copy_id, mock_this_node, mock_remote_public_key_from, mock_in_memory_public_key, mock_cluster_shell, mock_authorized_key_manager, mock_host_user_config_class):
        bootstrap._global_variables = mock.Mock(args=mock.Mock(qnetd_addr_input='user@qnetd-node'))
        mock_select.side_effect = [("bob", "bob", "qnetd-node"), ("bob", "bob", "node2")]
        mock_user_of_host_instance = mock.Mock()
        mock_user_of_host.return_value = mock_user_of_host_instance
        mock_check_passwd.return_value = True
        mock_ssh_copy_id.return_value = mock.Mock(returncode=0)
        mock_this_node.return_value = "node1"
        mock_remote_public_key_from.return_value = ["public_key"]
        mock_in_memory_public_key.return_value = "public_key"
        mock_authorized_key_manager_instance = mock.Mock()
        mock_authorized_key_manager.return_value = mock_authorized_key_manager_instance
        mock_host_user_config_instance = mock.Mock()
        mock_host_user_config_class.return_value = mock_host_user_config_instance

        bootstrap._setup_passwordless_ssh_for_qnetd(["node1", "node2"])

        mock_select.assert_has_calls([
            mock.call(bootstrap._global_variables.args.qnetd_addr_input),
            mock.call('node2')
            ])

    @mock.patch('crmsh.service_manager.ServiceManager.disable_service')
    @mock.patch('crmsh.bootstrap.configure_qdevice_interactive')
    def test_init_qdevice_no_config(self, mock_configure, mock_disable):
        bootstrap._global_variables = mock.Mock(qdevice_inst=None, args=mock.Mock())
        bootstrap.init_qdevice()
        mock_configure.assert_called_once_with()
        mock_disable.assert_called_once_with("corosync-qdevice.service")

    @mock.patch('crmsh.bootstrap.do_init_qdevice')
    @mock.patch('crmsh.utils.able_to_restart_cluster')
    @mock.patch('crmsh.utils.leverage_maintenance_mode')
    @mock.patch('crmsh.qdevice.evaluate_qdevice_quorum_effect')
    @mock.patch('logging.Logger.info')
    def test_init_qdevice_unable_to_restart_cluster(self, mock_info, mock_evaluate_qdevice_quorum_effect, mock_leverage_maintenance_mode,
            mock_able_to_restart_cluster, mock_do_init_qdevice):
        bootstrap._global_variables = mock.Mock(qdevice_inst=self.qdevice_with_ip, args=mock.Mock(stage='qdevice'))
        mock_evaluate_qdevice_quorum_effect.return_value = qdevice.QdevicePolicy.QDEVICE_RESTART_LATER
        enable_value = True
        cm = mock.Mock()
        cm.__enter__ = mock.Mock(return_value=enable_value)
        cm.__exit__ = mock.Mock(return_value=False)
        mock_leverage_maintenance_mode.return_value = cm
        mock_able_to_restart_cluster.return_value = False

        bootstrap.init_qdevice()

        mock_info.assert_called_once_with("Configure Qdevice/Qnetd:")
        mock_able_to_restart_cluster.assert_called_once_with(True)
        mock_do_init_qdevice.assert_not_called()

    @mock.patch('crmsh.bootstrap.do_init_qdevice')
    @mock.patch('crmsh.utils.able_to_restart_cluster')
    @mock.patch('crmsh.utils.leverage_maintenance_mode')
    @mock.patch('crmsh.qdevice.evaluate_qdevice_quorum_effect')
    @mock.patch('logging.Logger.info')
    def test_init_qdevice_able_to_restart_cluster(self, mock_info, mock_evaluate_qdevice_quorum_effect, mock_leverage_maintenance_mode,
            mock_able_to_restart_cluster, mock_do_init_qdevice):
        bootstrap._global_variables = mock.Mock(qdevice_inst=self.qdevice_with_ip, args=mock.Mock(stage='qdevice'))
        mock_evaluate_qdevice_quorum_effect.return_value = qdevice.QdevicePolicy.QDEVICE_RESTART_LATER
        enable_value = True
        cm = mock.Mock()
        cm.__enter__ = mock.Mock(return_value=enable_value)
        cm.__exit__ = mock.Mock(return_value=False)
        mock_leverage_maintenance_mode.return_value = cm
        mock_able_to_restart_cluster.return_value = True

        bootstrap.init_qdevice()

        mock_info.assert_called_once_with("Configure Qdevice/Qnetd:")
        mock_able_to_restart_cluster.assert_called_once_with(True)
        mock_do_init_qdevice.assert_called_once_with(True)

    @mock.patch('crmsh.bootstrap.confirm')
    @mock.patch('crmsh.corosync.CorosyncConfig.load')
    @mock.patch('crmsh.bootstrap._setup_passwordless_ssh_for_qnetd')
    @mock.patch('crmsh.qdevice.get_node_list')
    def test_do_init_qdevice_already_configured(self, mock_list_nodes, mock_setup_passwordless_ssh_for_qnetd, mock_load, mock_confirm):
        bootstrap._global_variables = mock.Mock(qdevice_inst=self.qdevice_with_ip, args=mock.Mock(stage='qdevice'))
        mock_list_nodes.return_value = ["node1"]
        mock_load.return_value.is_qdevice_configured.return_value = True
        mock_confirm.return_value = False
        bootstrap._global_variables.qdevice_inst.start_qdevice_service = mock.Mock()

        bootstrap.do_init_qdevice(True)

        mock_list_nodes.assert_called_once_with(True)
        mock_load.return_value.is_qdevice_configured.assert_called_once_with()
        mock_confirm.assert_called_once_with("Qdevice is already configured - overwrite?")
        mock_setup_passwordless_ssh_for_qnetd.assert_called_once_with(["node1"])
        bootstrap._global_variables.qdevice_inst.start_qdevice_service.assert_called_once_with()

    @mock.patch('crmsh.bootstrap.adjust_properties')
    @mock.patch('crmsh.corosync.CorosyncConfig.load')
    @mock.patch('crmsh.bootstrap._setup_passwordless_ssh_for_qnetd')
    @mock.patch('crmsh.qdevice.get_node_list')
    def test_do_init_qdevice(self, mock_list_nodes, mock_setup_passwordless_ssh_for_qnetd,
            mock_load, mock_adjust_properties):
        bootstrap._global_variables = mock.Mock(qdevice_inst=self.qdevice_with_ip, args=mock.Mock(stage='qdevice'))
        mock_list_nodes.return_value = ["node1"]
        mock_load.return_value.is_qdevice_configured.return_value = False
        self.qdevice_with_ip.set_cluster_name = mock.Mock()
        self.qdevice_with_ip.validate_and_start_qnetd = mock.Mock()
        self.qdevice_with_ip.certificate_and_config_qdevice = mock.Mock()
        bootstrap._global_variables.qdevice_inst.start_qdevice_service = mock.Mock()

        bootstrap.do_init_qdevice(True)

        mock_list_nodes.assert_called_once_with(True)
        mock_load.return_value.is_qdevice_configured.assert_called_once_with()
        mock_setup_passwordless_ssh_for_qnetd.assert_called_once_with(["node1"])
        self.qdevice_with_ip.set_cluster_name.assert_called_once_with()
        self.qdevice_with_ip.validate_and_start_qnetd.assert_called_once_with()
        self.qdevice_with_ip.certificate_and_config_qdevice.assert_called_once_with()
        bootstrap._global_variables.qdevice_inst.start_qdevice_service.assert_called_once_with()

    @mock.patch('crmsh.bootstrap.prompt_for_string')
    def test_configure_qdevice_interactive_return(self, mock_prompt):
        bootstrap._global_variables = mock.Mock(args=mock.Mock(yes_to_all=True))
        bootstrap.configure_qdevice_interactive()
        mock_prompt.assert_not_called()

    @mock.patch('logging.Logger.info')
    @mock.patch('crmsh.bootstrap.confirm')
    def test_configure_qdevice_interactive_not_confirm(self, mock_confirm, mock_info):
        bootstrap._global_variables = mock.Mock(args=mock.Mock(yes_to_all=False))
        mock_confirm.return_value = False
        bootstrap.configure_qdevice_interactive()
        mock_confirm.assert_called_once_with("Do you want to configure QDevice?")

    @mock.patch('logging.Logger.error')
    @mock.patch('crmsh.utils.package_is_installed')
    @mock.patch('logging.Logger.info')
    @mock.patch('crmsh.bootstrap.confirm')
    def test_configure_qdevice_interactive_not_installed(self, mock_confirm, mock_info, mock_installed, mock_error):
        bootstrap._global_variables = mock.Mock(args=mock.Mock(yes_to_all=False))
        mock_confirm.side_effect = [True, False]
        mock_installed.return_value = False
        bootstrap.configure_qdevice_interactive()
        mock_confirm.assert_has_calls([
            mock.call("Do you want to configure QDevice?"),
            mock.call("Please install the package manually and press 'y' to continue")
            ])

    @mock.patch('crmsh.qdevice.QDevice')
    @mock.patch('crmsh.bootstrap.prompt_for_string')
    @mock.patch('crmsh.utils.package_is_installed')
    @mock.patch('logging.Logger.info')
    @mock.patch('crmsh.bootstrap.confirm')
    def test_configure_qdevice_interactive(self, mock_confirm, mock_info, mock_installed, mock_prompt, mock_qdevice):
        mock_qdevice.QNETD_DEFAULT_PORT = 5403
        bootstrap._global_variables = mock.Mock(args=mock.Mock(yes_to_all=False))
        mock_confirm.return_value = True
        mock_installed.return_value = True
        mock_prompt.side_effect = ["alice@qnetd-node", 5403, "ffsplit", "lowest", "on", None]
        mock_qdevice_inst = mock.Mock()
        mock_qdevice.return_value = mock_qdevice_inst

        bootstrap.configure_qdevice_interactive()
        mock_confirm.assert_called_once_with("Do you want to configure QDevice?")
        mock_prompt.assert_has_calls([
            mock.call("HOST or IP of the QNetd server to be used"),
            mock.call("TCP port of QNetd server", default="5403",
                valid_func=mock.ANY),
            mock.call("QNetd decision ALGORITHM (ffsplit/lms)", default="ffsplit",
                valid_func=mock.ANY),
            mock.call("QNetd TIE_BREAKER (lowest/highest/valid node id)", default="lowest",
                valid_func=mock.ANY),
            mock.call("Whether using TLS on QDevice (on/off/required)", default="on",
                valid_func=mock.ANY),
            mock.call("Heuristics COMMAND to run with absolute path; For multiple commands, use \";\" to separate",
                valid_func=mock.ANY,
                allow_empty=True)
            ])
        mock_qdevice.assert_called_once_with('qnetd-node', port=5403, ssh_user='alice', algo='ffsplit', tie_breaker='lowest', tls='on', cmds=None, mode=None, is_stage=False)

    @mock.patch('crmsh.qdevice.QDevice.check_qnetd_corosync_interface')
    @mock.patch('crmsh.bootstrap.corosync.CorosyncConfig.load')
    @mock.patch('crmsh.qdevice.QDevice.check_qnetd_addr')
    @mock.patch('crmsh.bootstrap.prompt_for_string')
    @mock.patch('crmsh.utils.package_is_installed')
    @mock.patch('crmsh.bootstrap.confirm')
    def test_configure_qdevice_interactive_reprompt_on_override_decline(
        self, mock_confirm, mock_installed, mock_prompt, mock_check_addr, mock_load, mock_check_interface
    ):
        bootstrap._global_variables = mock.Mock(args=mock.Mock(yes_to_all=False), default_nic="eth0")
        mock_confirm.return_value = True
        mock_installed.return_value = True
        mock_prompt.side_effect = ["alice@qnetd-1", "alice@qnetd-2", 5403, "ffsplit", "lowest", "on", None]
        mock_load.return_value.local_interfaces.return_value = ["eth0"]
        mock_check_interface.side_effect = [False, True]

        bootstrap.configure_qdevice_interactive()

        self.assertEqual(mock_check_interface.call_count, 2)
        mock_check_interface.assert_has_calls([
            mock.call("qnetd-1", ["eth0"], callback=mock.ANY),
            mock.call("qnetd-2", ["eth0"], callback=mock.ANY),
        ])

    @mock.patch('crmsh.qdevice.QDevice.check_qnetd_corosync_interface')
    @mock.patch('crmsh.bootstrap.corosync.CorosyncConfig.load')
    @mock.patch('crmsh.qdevice.QDevice.check_qnetd_addr')
    @mock.patch('crmsh.bootstrap.prompt_for_string')
    @mock.patch('crmsh.utils.package_is_installed')
    @mock.patch('crmsh.bootstrap.confirm')
    def test_configure_qdevice_interactive_stage_qdevice_reprompt(
        self, mock_confirm, mock_installed, mock_prompt, mock_check_addr, mock_load, mock_check_interface
    ):
        bootstrap._global_variables = mock.Mock(args=mock.Mock(yes_to_all=False, stage="qdevice"), default_nic="eth0")
        mock_confirm.return_value = True
        mock_installed.return_value = True
        mock_prompt.side_effect = ["qnetd-1", "qnetd-2", 5403, "ffsplit", "lowest", "on", None]
        mock_load.return_value.local_interfaces.return_value = ["eth0"]
        mock_check_interface.side_effect = [False, True]

        bootstrap.configure_qdevice_interactive()

        self.assertEqual(mock_check_interface.call_count, 2)

    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.corosync.CorosyncConfig.load')
    def test_remove_qdevice_no_configured(self, mock_load, mock_error):
        mock_load.return_value.is_qdevice_configured.return_value = False
        mock_error.side_effect = SystemExit

        with self.assertRaises(SystemExit):
            bootstrap.remove_qdevice()

        mock_load.return_value.is_qdevice_configured.assert_called_once_with()
        mock_error.assert_called_once_with("No QDevice configuration in this cluster")

    @mock.patch('crmsh.bootstrap.confirm')
    @mock.patch('crmsh.corosync.CorosyncConfig.load')
    def test_remove_qdevice_not_confirmed(self, mock_load, mock_confirm):
        mock_load.return_value.is_qdevice_configured.return_value = True
        mock_confirm.return_value = False

        bootstrap.remove_qdevice()

        mock_load.return_value.is_qdevice_configured.assert_called_once_with()
        mock_confirm.assert_called_once_with("Removing QDevice service and configuration from cluster: Are you sure?")

    @mock.patch('crmsh.sh.cluster_shell')
    @mock.patch('crmsh.bootstrap.adjust_properties')
    @mock.patch('crmsh.bootstrap.sync_path')
    @mock.patch('crmsh.qdevice.QDevice.remove_certification_files_on_qnetd')
    @mock.patch('crmsh.qdevice.QDevice.remove_qdevice_db')
    @mock.patch('crmsh.qdevice.QDevice.remove_qdevice_config')
    @mock.patch('crmsh.log.LoggerUtils.status_long')
    @mock.patch('crmsh.bootstrap.invoke')
    @mock.patch('logging.Logger.info')
    @mock.patch('crmsh.qdevice.evaluate_qdevice_quorum_effect')
    @mock.patch('crmsh.utils.check_all_nodes_reachable')
    @mock.patch('crmsh.bootstrap.confirm')
    @mock.patch('crmsh.corosync.CorosyncConfig.load')
    def test_remove_qdevice_reload(self, mock_load, mock_confirm, mock_reachable, mock_evaluate,
            mock_status, mock_invoke, mock_status_long, mock_remove_config, mock_remove_db,
            mock_remove_files, mock_sync, mock_adjust_priority, mock_cluster_shell):
        mock_load.return_value.is_qdevice_configured.return_value = True
        mock_confirm.return_value = True
        mock_evaluate.return_value = qdevice.QdevicePolicy.QDEVICE_RELOAD
        mock_cluster_shell_inst = mock.Mock()
        mock_cluster_shell.return_value = mock_cluster_shell_inst

        bootstrap.remove_qdevice()

        mock_load.return_value.is_qdevice_configured.assert_called_once_with()
        mock_load.return_value.sync_two_node.assert_called_once_with()
        mock_load.return_value.save.assert_called_once_with()
        mock_confirm.assert_called_once_with("Removing QDevice service and configuration from cluster: Are you sure?")
        mock_reachable.assert_called_once_with("removing QDevice from the cluster")
        mock_evaluate.assert_called_once_with(qdevice.QDEVICE_REMOVE)
        mock_status.assert_has_calls([
            mock.call("Disable corosync-qdevice.service"),
            mock.call("Stopping corosync-qdevice.service")
            ])
        mock_invoke.assert_has_calls([
            mock.call("crm cluster run 'systemctl disable corosync-qdevice'"),
            mock.call("crm cluster run 'systemctl stop corosync-qdevice'"),
            ] )
        mock_status_long.assert_called_once_with("Removing QDevice configuration from cluster")
        mock_remove_config.assert_called_once_with()
        mock_remove_db.assert_called_once_with()
        mock_cluster_shell_inst.get_stdout_or_raise_error.assert_called_once_with("corosync-cfgtool -R", None)

    @mock.patch('crmsh.sh.ShellUtils.get_stdout_stderr')
    @mock.patch('crmsh.log.LoggerUtils.log_only_to_file')
    def test_invoke(self, mock_log, mock_run):
        mock_run.return_value = (0, "output", "error")
        res = bootstrap.invoke("cmd --option")
        self.assertEqual(res, (True, "output", "error"))
        mock_log.assert_has_calls([
            mock.call('invoke: cmd --option'),
            mock.call('stdout: output'),
            mock.call('stderr: error')
            ])

    @mock.patch('crmsh.bootstrap.invoke')
    def test_invokerc(self, mock_invoke):
        mock_invoke.return_value = (True, None, None)
        res = bootstrap.invokerc("cmd")
        self.assertEqual(res, True)
        mock_invoke.assert_called_once_with("cmd")

    @mock.patch('crmsh.utils.cluster_run_cmd')
    @mock.patch('os.path.isfile')
    @mock.patch('crmsh.bootstrap.get_files_to_sync')
    def test_sync_files_to_disk(self, mock_get_files, mock_isfile, mock_cluster_cmd):
        mock_get_files.return_value = ["file1", "file2"]
        mock_isfile.side_effect = [True, True]
        bootstrap.sync_files_to_disk()
        mock_isfile.assert_has_calls([mock.call("file1"), mock.call("file2")])
        mock_cluster_cmd.assert_has_calls([
            mock.call("test -f file1"),
            mock.call("test -f file2"),
            mock.call("sync file1 file2")
        ])

    @mock.patch('logging.Logger.debug')
    @mock.patch('crmsh.sh.ClusterShell.get_stdout_or_raise_error')
    @mock.patch('crmsh.cibconfig.cib_factory_instance')
    def test_adjust_pcmk_delay_2node(self, mock_cib_inst, mock_run, mock_debug):
        inst = mock.Mock()
        mock_cib_inst.return_value = inst
        inst.refresh = mock.Mock()
        inst.fence_id_list_without_pcmk_delay = mock.Mock()
        inst.fence_id_list_without_pcmk_delay.return_value = ["res_1"]
        bootstrap.adjust_pcmk_delay_max(True)
        mock_run.assert_called_once_with("crm resource param res_1 set pcmk_delay_max {}s".format(constants.PCMK_DELAY_MAX))

    @mock.patch('logging.Logger.debug')
    @mock.patch('crmsh.sh.ClusterShell.get_stdout_or_raise_error')
    @mock.patch('crmsh.cibconfig.cib_factory_instance')
    def test_adjust_pcmk_delay(self, mock_cib_inst, mock_run, mock_debug):
        inst = mock.Mock()
        mock_cib_inst.return_value = inst
        inst.refresh = mock.Mock()
        inst.fence_id_list_with_pcmk_delay = mock.Mock()
        inst.fence_id_list_with_pcmk_delay.return_value = ["res_1"]
        bootstrap.adjust_pcmk_delay_max(False)
        mock_run.assert_called_once_with("crm resource param res_1 delete pcmk_delay_max")

    @mock.patch('crmsh.utils.set_property')
    @mock.patch('crmsh.bootstrap.get_fencing_timeout_generally_expected')
    def test_adjust_fencing_timeout(self, mock_get_timeout, mock_set):
        mock_get_timeout.return_value = 30
        bootstrap.adjust_fencing_timeout()
        mock_set.assert_called_once_with("fencing-timeout", 30, conditional=True)

    @mock.patch('crmsh.utils.set_property')
    def test_adjust_priority_in_rsc_defaults_2node(self, mock_set):
        bootstrap.adjust_priority_in_rsc_defaults(True)
        mock_set.assert_called_once_with('priority', 1, property_type='rsc_defaults', conditional=True)

    @mock.patch('crmsh.utils.set_property')
    def test_adjust_priority_in_rsc_defaults(self, mock_set):
        bootstrap.adjust_priority_in_rsc_defaults(False)
        mock_set.assert_called_once_with('priority', 0, property_type='rsc_defaults')

    @mock.patch('crmsh.utils.set_property')
    @mock.patch('crmsh.utils.get_pcmk_delay_max_configured_value')
    def test_adjust_priority_fencing_delay(self, mock_get_pcmk_delay, mock_set):
        mock_get_pcmk_delay.return_value = 30
        bootstrap.adjust_priority_fencing_delay(True)
        mock_set.assert_called_once_with("priority-fencing-delay", 60, conditional=True)

    @mock.patch('crmsh.utils.set_property')
    @mock.patch('crmsh.utils.get_pcmk_delay_max_configured_value')
    def test_adjust_priority_fencing_delay_no_pcmk_delay(self, mock_get_pcmk_delay, mock_set):
        mock_get_pcmk_delay.return_value = 0
        bootstrap.adjust_priority_fencing_delay(False)
        mock_set.assert_called_once_with("priority-fencing-delay", 0)

    @mock.patch('crmsh.service_manager.ServiceManager.service_is_active')
    def test_adjust_properties_no_service(self, mock_is_active):
        mock_is_active.return_value = False
        bootstrap.adjust_properties(mock.Mock())
        mock_is_active.assert_called_once_with("pacemaker.service")

    @mock.patch('crmsh.bootstrap.adjust_priority_fencing_delay')
    @mock.patch('crmsh.bootstrap.adjust_priority_in_rsc_defaults')
    @mock.patch('crmsh.bootstrap.adjust_fencing_timeout')
    @mock.patch('crmsh.bootstrap.adjust_pcmk_delay_max')
    @mock.patch('crmsh.service_manager.ServiceManager.service_is_active')
    def test_adjust_properties(self, mock_is_active, mock_adj_pcmk, mock_adj_fencing, mock_adj_priority, mock_adj_fence):
        mock_is_active.side_effect = [True, False]
        cfg = corosync.CorosyncConfig.from_template()
        cfg.nodes.add(name="node1", addrs={0: "10.0.0.1"}, nodeid=1)
        cfg.nodes.add(name="node2", addrs={0: "10.0.0.2"}, nodeid=2)
        cfg.two_node = True
        bootstrap.adjust_properties(cfg)
        mock_is_active.assert_has_calls([
            mock.call("pacemaker.service"),
            mock.call("sbd.service")
        ])
        mock_adj_pcmk.assert_called_once_with(True)
        mock_adj_fencing.assert_called_once_with()
        mock_adj_priority.assert_called_once_with(True)
        mock_adj_fence.assert_called_once_with(True)

    @mock.patch('crmsh.bootstrap.logger.warning')
    @mock.patch('crmsh.bootstrap.adjust_priority_fencing_delay')
    @mock.patch('crmsh.bootstrap.adjust_priority_in_rsc_defaults')
    @mock.patch('crmsh.bootstrap.adjust_fencing_timeout')
    @mock.patch('crmsh.bootstrap.adjust_pcmk_delay_max')
    @mock.patch('crmsh.service_manager.ServiceManager.service_is_active')
    def test_adjust_properties_two_node_disabled_on_2node_warns(
        self, mock_is_active, mock_adj_pcmk, mock_adj_fencing, mock_adj_priority, mock_adj_fence, mock_warn
    ):
        mock_is_active.side_effect = [True, False]
        cfg = corosync.CorosyncConfig.from_template()
        cfg.nodes.add(name="node1", addrs={0: "10.0.0.1"}, nodeid=1)
        cfg.nodes.add(name="node2", addrs={0: "10.0.0.2"}, nodeid=2)
        cfg.two_node = False
        bootstrap.adjust_properties(cfg)
        mock_warn.assert_called_once()
        mock_adj_pcmk.assert_called_once_with(False)
        mock_adj_priority.assert_called_once_with(False)
        mock_adj_fence.assert_called_once_with(False)

    @mock.patch('crmsh.bootstrap.logger.warning')
    @mock.patch('crmsh.bootstrap.adjust_priority_fencing_delay')
    @mock.patch('crmsh.bootstrap.adjust_priority_in_rsc_defaults')
    @mock.patch('crmsh.bootstrap.adjust_fencing_timeout')
    @mock.patch('crmsh.bootstrap.adjust_pcmk_delay_max')
    @mock.patch('crmsh.service_manager.ServiceManager.service_is_active')
    def test_adjust_properties_two_node_enabled_on_3node_warns(
        self, mock_is_active, mock_adj_pcmk, mock_adj_fencing, mock_adj_priority, mock_adj_fence, mock_warn
    ):
        mock_is_active.side_effect = [True, False]
        cfg = corosync.CorosyncConfig.from_template()
        cfg.nodes.add(name="node1", addrs={0: "10.0.0.1"}, nodeid=1)
        cfg.nodes.add(name="node2", addrs={0: "10.0.0.2"}, nodeid=2)
        cfg.nodes.add(name="node3", addrs={0: "10.0.0.3"}, nodeid=3)
        cfg.two_node = True
        bootstrap.adjust_properties(cfg)
        mock_warn.assert_called_once()
        mock_adj_pcmk.assert_called_once_with(False)
        mock_adj_priority.assert_called_once_with(False)
        mock_adj_fence.assert_called_once_with(False)

    @mock.patch('crmsh.utils.fatal', side_effect=ValueError("invalid two_node"))
    @mock.patch('crmsh.service_manager.ServiceManager.service_is_active', return_value=True)
    def test_adjust_properties_two_node_with_qdevice_aborts(self, mock_is_active, mock_fatal):
        cfg = corosync.CorosyncConfig.from_template()
        cfg.nodes.add(name="node1", addrs={0: "10.0.0.1"}, nodeid=1)
        cfg.nodes.add(name="node2", addrs={0: "10.0.0.2"}, nodeid=2)
        cfg.two_node = True
        cfg.configure_qdevice(
            host="qnetd", port=5403, algorithm="ffsplit", tie_breaker="lowest", tls="on"
        )
        with self.assertRaises(ValueError):
            bootstrap.adjust_properties(cfg)
        mock_fatal.assert_called_once()

    @mock.patch('crmsh.utils.cluster_copy_path')
    @mock.patch('crmsh.xmlutil.CrmMonXMLParser')
    def test_sync_path_peer(self, mock_parser, mock_cluster_copy):
        mock_parser_inst = mock.Mock()
        mock_parser.return_value = mock_parser_inst
        mock_parser_inst.get_node_list.return_value = ["node1", "node2"]
        bootstrap.sync_path("/file1", peer_node="node3")
        mock_parser.assert_called_once_with("node3")
        mock_parser_inst.get_node_list.assert_called_once_with(online=True, node_type="member")
        mock_cluster_copy.assert_called_once_with("/file1", nodes=["node1", "node2"])

    @mock.patch('crmsh.sh.cluster_shell')
    def test_get_failed_services(self, mock_cluster_shell):
        mock_cluster_shell_inst = mock.Mock()
        mock_cluster_shell.return_value = mock_cluster_shell_inst
        mock_cluster_shell_inst.get_rc_stdout_stderr_without_input.side_effect = [
            (1, None, None),
            (0, None, None),
            (1, None, None)
        ]

        res = bootstrap.get_failed_services()
        self.assertEqual(res, [constants.SBD_SERVICE])
        mock_cluster_shell.assert_called_once_with()
        mock_cluster_shell_inst.get_rc_stdout_stderr_without_input.assert_has_calls([
            mock.call(None, f"systemctl is-failed {constants.COROSYNC_SERVICE}"),
            mock.call(None, f"systemctl is-failed {constants.SBD_SERVICE}"),
            mock.call(None, f"systemctl is-failed {constants.PCMK_SERVICE}")
        ])

    @mock.patch('crmsh.bootstrap.utils.ask')
    def test_confirm_default_forward(self, mock_ask):
        # FIXME: antipattern: variable cannot be mocked in unit tests
        original_force = crmsh.options.force
        original_global_vars = bootstrap._global_variables
        try:
            crmsh.options.force = False
            bootstrap._global_variables = mock.Mock(args=mock.Mock(yes_to_all=False))
            bootstrap.confirm("Proceed", default=True)
            mock_ask.assert_called_once_with("Proceed", default=True)
        finally:
            crmsh.options.force = original_force
            bootstrap._global_variables = original_global_vars

    @mock.patch('crmsh.bootstrap.drop_last_history')
    @mock.patch('crmsh.bootstrap.enable_completion')
    @mock.patch('crmsh.bootstrap.disable_completion')
    @mock.patch('crmsh.bootstrap.utils.ask')
    def test_confirm_cleanup_on_exception(self, mock_ask, mock_disable, mock_enable, mock_drop):
        original_force = crmsh.options.force
        original_global_vars = bootstrap._global_variables
        try:
            crmsh.options.force = False
            bootstrap._global_variables = mock.Mock(args=mock.Mock(yes_to_all=False))
            mock_ask.side_effect = crmsh.utils.TerminateSubCommand
            with self.assertRaises(crmsh.utils.TerminateSubCommand):
                bootstrap.confirm("Proceed")
            mock_disable.assert_called_once()
            mock_enable.assert_called_once()
            mock_drop.assert_called_once()
        finally:
            crmsh.options.force = original_force
            bootstrap._global_variables = original_global_vars

    @mock.patch('crmsh.bootstrap.confirm')
    def test_bootstrap_qdevice_validation_callback_ask_override(self, mock_confirm):
        cb = bootstrap.BootstrapQDeviceValidationCallback()
        mock_confirm.return_value = True
        res = cb.ask_override("Override?", default=True)
        self.assertTrue(res)
        mock_confirm.assert_called_once_with("Override?", default=True)


class TestValidation(unittest.TestCase):
    """
    Unitary tests for class bootstrap.Validation
    """
    @classmethod
    def setUpClass(cls):
        """
        Global setUp.
        """

    def setUp(self):
        """
        Test setUp.
        """
        self.validate_inst = bootstrap.Validation("10.10.10.1")
        self.validate_port_inst_in_use = bootstrap.Validation("4567", ["4568"])
        self.validate_port_inst_out_of_range = bootstrap.Validation("456766")

    def tearDown(self):
        """
        Test tearDown.
        """

    @classmethod
    def tearDownClass(cls):
        """
        Global tearDown.
        """

    def test_is_local_addr(self):
        with self.assertRaises(ValueError) as err:
            self.validate_inst._is_local_addr(["20.20.20.1", "20.20.20.2"])
        self.assertEqual("Address must be a local address (one of ['20.20.20.1', '20.20.20.2'])", str(err.exception))

    def test_is_valid_port_in_use(self):
        with self.assertRaises(ValueError) as err:
            self.validate_port_inst_in_use._is_valid_port()
        self.assertEqual("Port 4567 is already in use by corosync. Leave a gap between multiple rings.", str(err.exception))

    def test_is_valid_port_out_of_range(self):
        with self.assertRaises(ValueError) as err:
            self.validate_port_inst_out_of_range._is_valid_port()
        self.assertEqual("Valid port range should be 1025-65535", str(err.exception))

    @mock.patch('crmsh.bootstrap.Validation._is_local_addr')
    def test_valid_ucast_ip(self, mock_local_addr):
        interfaces_inst = mock.Mock(ip_list=["10.10.10.2", "10.10.10.3"])
        bootstrap._global_variables = mock.Mock(interfaces_inst=interfaces_inst, args=mock.Mock())
        bootstrap.Validation.valid_ucast_ip("10.10.10.1")
        mock_local_addr.assert_called_once_with(["10.10.10.2", "10.10.10.3"])

    @mock.patch('crmsh.bootstrap.Validation._is_valid_port')
    def test_valid_port(self, mock_port):
        bootstrap.Validation.valid_port("10.10.10.1")
        mock_port.assert_called_once_with()

    @mock.patch('crmsh.bootstrap.invokerc')
    @mock.patch('crmsh.network_utils.IP.is_ipv6')
    def test_valid_admin_ip_in_use(self, mock_ipv6, mock_invoke):
        mock_ipv6.return_value = False
        mock_invoke.return_value = True

        with self.assertRaises(ValueError) as err:
            self.validate_inst.valid_admin_ip("10.10.10.1")
        self.assertEqual("Address already in use: 10.10.10.1", str(err.exception))

        mock_ipv6.assert_called_once_with("10.10.10.1")
        mock_invoke.assert_called_once_with("ping -c 1 10.10.10.1")

    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.service_manager.ServiceManager.service_is_active')
    @mock.patch('crmsh.bootstrap.init')
    @mock.patch('crmsh.bootstrap.GlobalVariables')
    def test_bootstrap_remove_cluster_is_active(self, mock_context, mock_init, mock_active,
            mock_error):
        mock_context_inst = mock.Mock(qdevice=False, args=mock.Mock(cluster_node=None))
        mock_context.return_value = mock_context_inst
        mock_active.return_value = False
        mock_error.side_effect = SystemExit

        with self.assertRaises(SystemExit):
             bootstrap.bootstrap_remove(mock_context_inst)

        mock_init.assert_called_once_with()
        mock_active.assert_called_once_with("corosync.service")
        mock_error.assert_called_once_with("Cluster is not active - can't execute removing action")

    @mock.patch('crmsh.bootstrap.remove_qdevice')
    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.service_manager.ServiceManager.service_is_active')
    @mock.patch('crmsh.bootstrap.init')
    @mock.patch('crmsh.bootstrap.GlobalVariables')
    def test_bootstrap_remove_qdevice(self, mock_context, mock_init, mock_active,
            mock_error, mock_qdevice):
        mock_context_inst = mock.Mock(qdevice=True, args=mock.Mock(cluster_node=None))
        mock_context.return_value = mock_context_inst
        mock_active.return_value = [True, True]

        bootstrap.bootstrap_remove(mock_context_inst)

        mock_init.assert_called_once_with()
        mock_active.assert_has_calls([
            mock.call("corosync.service"),
            ])
        mock_error.assert_not_called()
        mock_qdevice.assert_called_once_with()

    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.service_manager.ServiceManager.service_is_active')
    @mock.patch('crmsh.bootstrap.init')
    @mock.patch('crmsh.bootstrap.GlobalVariables')
    def test_bootstrap_remove_qdevice_cluster_node(self, mock_context, mock_init, mock_active, mock_error):
        mock_context_inst = mock.Mock(qdevice=True, args=mock.Mock(cluster_node='node1'))
        mock_context.return_value = mock_context_inst
        mock_error.side_effect = SystemExit

        with self.assertRaises(SystemExit):
            bootstrap.bootstrap_remove(mock_context_inst)

        mock_init.assert_called_once_with()
        mock_active.assert_not_called()
        mock_error.assert_called_once_with("Either remove node or qdevice")

    @mock.patch('crmsh.bootstrap.prompt_for_string')
    @mock.patch('logging.Logger.info')
    @mock.patch('crmsh.bootstrap.remove_qdevice')
    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.service_manager.ServiceManager.service_is_active')
    @mock.patch('crmsh.bootstrap.init')
    @mock.patch('crmsh.bootstrap.GlobalVariables')
    def test_bootstrap_remove_no_cluster_node(self, mock_context, mock_init, mock_active,
            mock_error, mock_qdevice, mock_status, mock_prompt):
        mock_context_inst = mock.Mock(args=mock.Mock(yes_to_all=False, cluster_node=None, qdevice_rm_flag=None))
        mock_context.return_value = mock_context_inst
        mock_active.return_value = [True, True]
        mock_prompt.return_value = None
        mock_error.side_effect = SystemExit

        with self.assertRaises(SystemExit):
            bootstrap.bootstrap_remove(mock_context_inst)

        mock_init.assert_called_once_with()
        mock_active.assert_has_calls([
            mock.call("corosync.service"),
            ])
        mock_qdevice.assert_not_called()
        mock_status.assert_called_once_with('Remove This Node from Cluster:\n  You will be asked for the IP address or name of an existing node,\n  which will be removed from the cluster. This command must be\n  executed from a different node in the cluster.\n')
        mock_prompt.assert_called_once_with("IP address or hostname of cluster node (e.g.: 192.168.1.1)", ".+")
        mock_error.assert_called_once_with("No existing IP/hostname specified (use -c option)")

    @mock.patch('crmsh.utils.check_all_nodes_reachable')
    @mock.patch('crmsh.bootstrap.confirm')
    @mock.patch('crmsh.bootstrap.get_node_canonical_hostname')
    @mock.patch('crmsh.bootstrap.remove_qdevice')
    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.service_manager.ServiceManager.service_is_active')
    @mock.patch('crmsh.bootstrap.init')
    @mock.patch('crmsh.bootstrap.GlobalVariables')
    def test_bootstrap_remove_no_confirm(self, mock_context, mock_init, mock_active,
            mock_error, mock_qdevice, mock_hostname, mock_confirm, mock_check_all_nodes):
        crmsh.options.force = False
        mock_context_inst = mock.Mock(args=mock.Mock(cluster_node='node1', force=False, qdevice_rm_flag=None))
        mock_context.return_value = mock_context_inst
        mock_active.return_value = [True, True]
        mock_hostname.return_value = "node1"
        mock_confirm.return_value = False

        bootstrap.bootstrap_remove(mock_context_inst)

        mock_init.assert_called_once_with()
        mock_active.assert_has_calls([
            mock.call("corosync.service"),
            ])
        mock_qdevice.assert_not_called()
        mock_error.assert_not_called()
        mock_hostname.assert_called_once_with('node1')
        mock_confirm.assert_called_once_with('Removing node "node1" from the cluster: Are you sure?')
        mock_check_all_nodes.assert_called_once_with("removing a node from the cluster")

    @mock.patch('crmsh.utils.check_all_nodes_reachable')
    @mock.patch('crmsh.utils.this_node')
    @mock.patch('crmsh.bootstrap.confirm')
    @mock.patch('crmsh.bootstrap.get_node_canonical_hostname')
    @mock.patch('crmsh.bootstrap.remove_qdevice')
    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.service_manager.ServiceManager.service_is_active')
    @mock.patch('crmsh.bootstrap.init')
    @mock.patch('crmsh.bootstrap.GlobalVariables')
    def test_bootstrap_remove_self_need_force(self, mock_context, mock_init, mock_active,
                                              mock_error, mock_qdevice, mock_hostname, mock_confirm, mock_this_node, mock_check_all_nodes):
        mock_context_inst = mock.Mock(args=mock.Mock(cluster_node='node1', force=False, qdevice_rm_flag=None))
        mock_context.return_value = mock_context_inst
        mock_active.return_value = [True, True]
        mock_hostname.return_value = "node1"
        mock_confirm.return_value = True
        mock_this_node.return_value = "node1"
        mock_error.side_effect = SystemExit

        with self.assertRaises(SystemExit):
            bootstrap.bootstrap_remove(mock_context_inst)

        mock_init.assert_called_once_with()
        mock_active.assert_has_calls([
            mock.call("corosync.service"),
            ])
        mock_qdevice.assert_not_called()
        mock_hostname.assert_called_once_with('node1')
        mock_confirm.assert_called_once_with('Removing node "node1" from the cluster: Are you sure?')
        mock_this_node.assert_called_once_with()
        mock_error.assert_called_once_with("Removing self requires --force")

    @mock.patch('crmsh.utils.check_all_nodes_reachable')
    @mock.patch('crmsh.bootstrap.bootstrap_finished')
    @mock.patch('crmsh.bootstrap.remove_self')
    @mock.patch('crmsh.utils.this_node')
    @mock.patch('crmsh.bootstrap.confirm')
    @mock.patch('crmsh.bootstrap.get_node_canonical_hostname')
    @mock.patch('crmsh.bootstrap.remove_qdevice')
    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.service_manager.ServiceManager.service_is_active')
    @mock.patch('crmsh.bootstrap.init')
    @mock.patch('crmsh.bootstrap.GlobalVariables')
    def test_bootstrap_remove_self(self, mock_context, mock_init, mock_active,
                                   mock_error, mock_qdevice, mock_hostname, mock_confirm, mock_this_node, mock_self, mock_finished, mock_check_all_nodes):
        mock_context_inst = mock.Mock(args=mock.Mock(cluster_node='node1', force=True, qdevice_rm_flag=None))
        mock_context.return_value = mock_context_inst
        mock_active.return_value = [True, True]
        mock_hostname.return_value = "node1"
        mock_this_node.return_value = "node1"

        bootstrap.bootstrap_remove(mock_context_inst)

        mock_init.assert_called_once_with()
        mock_active.assert_has_calls([
            mock.call("corosync.service"),
            ])
        mock_qdevice.assert_not_called()
        mock_hostname.assert_called_once_with('node1')
        mock_confirm.assert_not_called()
        mock_this_node.assert_called_once_with()
        mock_error.assert_not_called()
        mock_self.assert_called_once_with(True)
        mock_check_all_nodes.assert_called_once_with("removing a node from the cluster")

    @mock.patch('crmsh.utils.check_all_nodes_reachable')
    @mock.patch('crmsh.xmlutil.CrmMonXMLParser')
    @mock.patch('crmsh.utils.this_node')
    @mock.patch('crmsh.bootstrap.confirm')
    @mock.patch('crmsh.bootstrap.get_node_canonical_hostname')
    @mock.patch('crmsh.bootstrap.remove_qdevice')
    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.service_manager.ServiceManager.service_is_active')
    @mock.patch('crmsh.bootstrap.init')
    @mock.patch('crmsh.bootstrap.GlobalVariables')
    def test_bootstrap_remove_not_in_cluster(self, mock_context, mock_init, mock_active,
            mock_error, mock_qdevice, mock_hostname, mock_confirm, mock_this_node, mock_crm_mon_parser, mock_check_all_nodes):
        mock_context_inst = mock.Mock(args=mock.Mock(cluster_node='node2', force=True, qdevice_rm_flag=None))
        mock_context.return_value = mock_context_inst
        mock_active.return_value = [True, True]
        mock_hostname.return_value = "node2"
        mock_this_node.return_value = "node1"
        mock_crm_mon_parser_inst = mock.Mock()
        mock_crm_mon_parser.return_value = mock_crm_mon_parser_inst
        mock_crm_mon_parser_inst.get_node_list.return_value = ["node1", "node3"]
        mock_error.side_effect = SystemExit

        with self.assertRaises(SystemExit):
            bootstrap.bootstrap_remove(mock_context_inst)

        mock_init.assert_called_once_with()
        mock_active.assert_has_calls([
            mock.call("corosync.service"),
            ])
        mock_qdevice.assert_not_called()
        mock_hostname.assert_called_once_with('node2')
        mock_confirm.assert_not_called()
        mock_this_node.assert_called_once_with()
        mock_error.assert_called_once_with("Node node2 is not configured in cluster! (valid nodes: node1, node3)")
        mock_check_all_nodes.assert_called_once_with("removing a node from the cluster")

    @mock.patch('crmsh.utils.check_all_nodes_reachable')
    @mock.patch('crmsh.bootstrap.remove_node_from_cluster')
    @mock.patch('crmsh.xmlutil.CrmMonXMLParser')
    @mock.patch('crmsh.utils.this_node')
    @mock.patch('crmsh.bootstrap.confirm')
    @mock.patch('crmsh.bootstrap.get_node_canonical_hostname')
    @mock.patch('crmsh.bootstrap.remove_qdevice')
    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.service_manager.ServiceManager.service_is_active')
    @mock.patch('crmsh.bootstrap.init')
    @mock.patch('crmsh.bootstrap.GlobalVariables')
    def test_bootstrap_remove(self, mock_context, mock_init, mock_active,
            mock_error, mock_qdevice, mock_hostname, mock_confirm, mock_this_node,
            mock_crm_mon_parser, mock_remove, mock_check_all_nodes):
        mock_context_inst = mock.Mock(args=mock.Mock(cluster_node='node2', qdevice_rm_flag=None, force=True))
        mock_context.return_value = mock_context_inst
        mock_active.side_effect = [True, True]
        mock_hostname.return_value = "node2"
        mock_this_node.return_value = "node1"
        mock_crm_mon_parser_inst = mock.Mock()
        mock_crm_mon_parser.return_value = mock_crm_mon_parser_inst
        mock_crm_mon_parser_inst.get_node_list.return_value = ["node1", "node2"]

        bootstrap.bootstrap_remove(mock_context_inst)

        mock_init.assert_called_once_with()
        mock_active.assert_has_calls([
            mock.call("corosync.service"),
            mock.call("pacemaker.service", "node2")
            ])
        mock_qdevice.assert_not_called()
        mock_hostname.assert_called_once_with('node2')
        mock_confirm.assert_not_called()
        mock_error.assert_not_called()
        mock_remove.assert_called_once_with('node2')
        mock_check_all_nodes.assert_called_once_with("removing a node from the cluster")

    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.sh.ClusterShell.get_rc_stdout_stderr_without_input')
    @mock.patch('crmsh.utils.list_cluster_nodes')
    @mock.patch('crmsh.utils.this_node')
    def test_remove_self_other_nodes(self, mock_this_node, mock_list, mock_run, mock_error):
        mock_this_node.return_value = 'node1'
        mock_list.return_value = ["node1", "node2"]
        mock_run.return_value = (1, '', 'err')
        mock_error.side_effect = SystemExit

        with self.assertRaises(SystemExit):
            bootstrap._global_variables = mock.Mock(args=mock.Mock(cluster_node='node1', yes_to_all=True))
            bootstrap.remove_self()

        mock_list.assert_called_once_with()
        mock_run.assert_called_once_with("node2", "crm cluster remove -y -c node1")
        mock_error.assert_called_once_with("Failed to remove this node from node2: err")

    @mock.patch('crmsh.sbd.cleanup_sbd_configurations')
    @mock.patch('os.path.exists')
    @mock.patch('crmsh.sh.ClusterShell.get_stdout_or_raise_error')
    def test_rm_configuration_files(self, mock_run, mock_exists, mock_rm_sbd):
        bootstrap._global_variables = mock.Mock(rm_list=['file1', 'file2'], args=mock.Mock())
        mock_exists.return_value = True
        bootstrap.rm_configuration_files()
        mock_run.assert_has_calls([
            mock.call('rm -f file1 file2', None),
            ])
        mock_rm_sbd.assert_called_once_with(None)

    @mock.patch('crmsh.network_utils.sh.cluster_shell')
    def test_get_cluster_node_ips_failure(self, mock_cluster_shell):
        mock_shell_inst = mock.Mock()
        mock_cluster_shell.return_value = mock_shell_inst
        mock_shell_inst.get_rc_stdout_stderr_without_input.return_value = (1, "", "")
        self.assertEqual([], network_utils.get_cluster_node_ips('node1'))
        mock_shell_inst.get_rc_stdout_stderr_without_input.assert_called_once_with('node1', 'ip -j addr show')

    @mock.patch('crmsh.network_utils.sh.cluster_shell')
    def test_get_cluster_node_ips_success(self, mock_cluster_shell):
        mock_shell_inst = mock.Mock()
        mock_cluster_shell.return_value = mock_shell_inst
        json_out = '[{"ifname":"eth0","flags":[],"addr_info":[{"local":"10.10.10.1","prefixlen":24}]}]'
        mock_shell_inst.get_rc_stdout_stderr_without_input.return_value = (0, json_out, "")
        self.assertEqual(["10.10.10.1"], network_utils.get_cluster_node_ips('node1'))
        mock_shell_inst.get_rc_stdout_stderr_without_input.assert_called_once_with('node1', 'ip -j addr show')

    @mock.patch('crmsh.service_manager.ServiceManager.disable_service')
    @mock.patch('crmsh.service_manager.ServiceManager.service_is_enabled')
    @mock.patch('crmsh.utils.this_node')
    @mock.patch('crmsh.service_manager.ServiceManager.stop_service')
    @mock.patch('logging.Logger.info')
    @mock.patch('crmsh.service_manager.ServiceManager.service_is_active')
    def test_stop_and_disable_services(self, mock_active, mock_status, mock_stop, mock_this_node, mock_enabled, mock_disable):
        mock_active.side_effect = [True, True, True, True]
        mock_enabled.side_effect = [True, True]
        mock_this_node.side_effect = ['node1', 'node1', 'node1', 'node1', 'node1', 'node1']
        bootstrap.stop_and_disable_services()
        mock_active.assert_has_calls([
            mock.call("corosync-qdevice.service", remote_addr=None),
            mock.call("corosync.service", remote_addr=None),
            mock.call("hawk-apiserver.service", remote_addr=None),
            mock.call("hawk.service", remote_addr=None),
            ])
        mock_status.assert_has_calls([
            mock.call('Stopping and disable %s on node %s', 'corosync-qdevice.service', 'node1'),
            mock.call('Stopping and disable %s on node %s', 'corosync.service', 'node1'),
            mock.call('Stopping and disable %s on node %s', 'hawk-apiserver.service', 'node1'),
            mock.call('Stopping and disable %s on node %s', 'hawk.service', 'node1'),
            mock.call('Disable %s on node %s', 'pacemaker.service', 'node1'),
            mock.call('Disable %s on node %s', 'sbd.service', 'node1'),
            ])
        mock_stop.assert_has_calls([
            mock.call("corosync-qdevice.service", disable=True, remote_addr=None),
            mock.call("corosync.service", disable=True, remote_addr=None),
            mock.call("hawk-apiserver.service", disable=True, remote_addr=None),
            mock.call("hawk.service", disable=True, remote_addr=None),
            ])

    @mock.patch.object(NodeMgmt, 'call_delnode')
    @mock.patch('crmsh.bootstrap.rm_configuration_files')
    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.bootstrap.invoke')
    @mock.patch('logging.Logger.info')
    @mock.patch('crmsh.bootstrap.stop_and_disable_services')
    @mock.patch('crmsh.network_utils.get_cluster_node_ips')
    @mock.patch('crmsh.utils.get_nodeid_from_name')
    @mock.patch('crmsh.xmlutil.CrmMonXMLParser')
    def test_remove_node_from_cluster_rm_node_failed(self, mock_crm_mon_parser, mock_get_nodeid, mock_get_ips, mock_stop, mock_status, mock_invoke, mock_error, mock_rm_conf_files, mock_call_delnode):
        mock_crm_mon_parser_inst = mock.Mock()
        mock_crm_mon_parser.return_value = mock_crm_mon_parser_inst
        mock_crm_mon_parser_inst.is_node_remote.return_value = False
        mock_get_nodeid.return_value = '1'
        mock_get_ips.return_value = ['192.0.2.100']
        mock_call_delnode.return_value = False
        mock_error.side_effect = SystemExit

        with self.assertRaises(SystemExit):
            bootstrap._global_variables = mock.Mock(rm_list=['file1', 'file2'], args=mock.Mock())
            bootstrap.remove_node_from_cluster('node1')

        mock_get_nodeid.assert_called_once_with('node1')
        mock_get_ips.assert_not_called()
        mock_status.assert_called_once_with("Removing node %s from CIB", "node1")
        mock_stop.assert_called_once_with(remote_addr="node1")
        mock_invoke.assert_not_called()
        mock_call_delnode.assert_called_once_with("node1")
        mock_error.assert_called_once_with("Failed to remove node1.")

    @mock.patch('crmsh.utils.HostUserConfig')
    @mock.patch('crmsh.sh.cluster_shell')
    @mock.patch('crmsh.bootstrap.FirewallManager')
    @mock.patch.object(NodeMgmt, 'call_delnode')
    @mock.patch('crmsh.service_manager.ServiceManager.service_is_active')
    @mock.patch('crmsh.bootstrap.rm_configuration_files')
    @mock.patch('crmsh.bootstrap.adjust_properties')
    @mock.patch('crmsh.bootstrap.sync_path')
    @mock.patch('crmsh.corosync.CorosyncConfig.load')
    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.bootstrap.invoke')
    @mock.patch('logging.Logger.info')
    @mock.patch('crmsh.bootstrap.stop_and_disable_services')
    @mock.patch('crmsh.network_utils.get_cluster_node_ips')
    @mock.patch('crmsh.utils.get_nodeid_from_name')
    @mock.patch('crmsh.xmlutil.CrmMonXMLParser')
    def test_remove_node_from_cluster_hostname(self, mock_crm_mon_parser, mock_get_nodeid, mock_get_ips, mock_stop, mock_status,
            mock_invoke, mock_error, mock_corosync_load, mock_csync2,
            mock_adjust_priority, mock_rm_conf_files, mock_is_active, mock_cal_delnode, mock_firewall, mock_cluster_shell, mock_host_user_config):
        mock_crm_mon_parser_inst = mock.Mock()
        mock_crm_mon_parser.return_value = mock_crm_mon_parser_inst
        mock_crm_mon_parser_inst.is_node_remote.return_value = False
        mock_get_nodeid.return_value = "1"
        mock_get_ips.return_value = ["10.10.10.1"]
        mock_cal_delnode.return_value = True
        mock_invoke.side_effect = [(True, None, None)]
        mock_cfg = mock.Mock()
        mock_corosync_load.return_value = mock_cfg
        mock_cfg.nodes.list.return_value = [mock.Mock()]
        mock_cfg.nodes.remove.return_value = mock.Mock()
        mock_is_active.return_value = False
        mock_firewall_inst = mock.Mock()
        mock_firewall.return_value = mock_firewall_inst
        mock_firewall_inst.remove_service = mock.Mock()
        mock_cluster_shell_inst = mock.Mock()
        mock_cluster_shell.return_value = mock_cluster_shell_inst

        bootstrap._global_variables = mock.Mock(rm_list=['file1', 'file2'], args=mock.Mock(cluster_node='node1'))
        bootstrap.remove_node_from_cluster('node1')

        mock_get_nodeid.assert_called_once_with('node1')
        mock_get_ips.assert_not_called()
        mock_status.assert_has_calls([
            mock.call("Removing node %s from CIB", "node1"),
            mock.call("Propagating configuration changes across the remaining nodes")
            ])
        mock_stop.assert_called_once_with(remote_addr="node1")
        mock_cal_delnode.assert_called_once_with("node1")
        mock_cluster_shell_inst.get_stdout_or_raise_error.assert_called_once_with("corosync-cfgtool -R", None)
        mock_error.assert_not_called()
        mock_cfg.nodes.remove.assert_called_once_with(name="node1")
        mock_cfg.save.assert_called_once_with()
        mock_csync2.assert_called_once_with("/etc/corosync/corosync.conf")

    @mock.patch('crmsh.utils.HostUserConfig')
    @mock.patch('crmsh.sh.cluster_shell')
    @mock.patch('crmsh.bootstrap.FirewallManager')
    @mock.patch.object(NodeMgmt, 'call_delnode')
    @mock.patch('crmsh.service_manager.ServiceManager.service_is_active')
    @mock.patch('crmsh.bootstrap.rm_configuration_files')
    @mock.patch('crmsh.bootstrap.adjust_properties')
    @mock.patch('crmsh.bootstrap.sync_path')
    @mock.patch('crmsh.corosync.CorosyncConfig.load')
    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.bootstrap.invoke')
    @mock.patch('logging.Logger.info')
    @mock.patch('crmsh.bootstrap.stop_and_disable_services')
    @mock.patch('crmsh.network_utils.get_cluster_node_ips')
    @mock.patch('crmsh.utils.get_nodeid_from_name')
    @mock.patch('crmsh.xmlutil.CrmMonXMLParser')
    def test_remove_node_from_cluster_by_nodeid(self, mock_crm_mon_parser, mock_get_nodeid, mock_get_ips, mock_stop, mock_status,
            mock_invoke, mock_error, mock_corosync_load, mock_csync2,
            mock_adjust_priority, mock_rm_conf_files, mock_is_active, mock_cal_delnode, mock_firewall, mock_cluster_shell, mock_host_user_config):
        mock_crm_mon_parser_inst = mock.Mock()
        mock_crm_mon_parser.return_value = mock_crm_mon_parser_inst
        mock_crm_mon_parser_inst.is_node_remote.return_value = False
        mock_get_nodeid.return_value = "1"
        mock_get_ips.return_value = ["10.10.10.1"]
        mock_cal_delnode.return_value = True
        mock_invoke.side_effect = [(True, None, None)]
        mock_cfg = mock.Mock()
        mock_corosync_load.return_value = mock_cfg
        mock_cfg.nodes.list.return_value = [mock.Mock()]
        mock_cfg.nodes.remove.side_effect = [None, mock.Mock()]
        mock_is_active.return_value = False
        mock_firewall_inst = mock.Mock()
        mock_firewall.return_value = mock_firewall_inst
        mock_firewall_inst.remove_service = mock.Mock()
        mock_cluster_shell_inst = mock.Mock()
        mock_cluster_shell.return_value = mock_cluster_shell_inst

        bootstrap._global_variables = mock.Mock(rm_list=['file1', 'file2'], args=mock.Mock(cluster_node='node1'))
        bootstrap.remove_node_from_cluster('node1')

        mock_get_nodeid.assert_called_once_with('node1')
        mock_get_ips.assert_not_called()
        mock_cfg.nodes.remove.assert_has_calls([
            mock.call(name="node1"),
            mock.call(nodeid="1"),
        ])
        mock_cfg.save.assert_called_once_with()
        mock_csync2.assert_called_once_with("/etc/corosync/corosync.conf")

    @mock.patch('crmsh.network_utils.get_cluster_node_ips')
    @mock.patch('crmsh.utils.HostUserConfig')
    @mock.patch('crmsh.sh.cluster_shell')
    @mock.patch('crmsh.bootstrap.FirewallManager')
    @mock.patch.object(NodeMgmt, 'call_delnode')
    @mock.patch('crmsh.service_manager.ServiceManager.service_is_active')
    @mock.patch('crmsh.bootstrap.rm_configuration_files')
    @mock.patch('crmsh.bootstrap.adjust_properties')
    @mock.patch('crmsh.bootstrap.sync_path')
    @mock.patch('crmsh.corosync.CorosyncConfig.load')
    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.bootstrap.invoke')
    @mock.patch('logging.Logger.info')
    @mock.patch('crmsh.bootstrap.stop_and_disable_services')
    @mock.patch('crmsh.utils.get_nodeid_from_name')
    @mock.patch('crmsh.xmlutil.CrmMonXMLParser')
    def test_remove_node_from_cluster_fallback_success(self, mock_crm_mon_parser, mock_get_nodeid, mock_stop, mock_status,
            mock_invoke, mock_error, mock_corosync_load, mock_csync2,
            mock_adjust_priority, mock_rm_conf_files, mock_is_active, mock_cal_delnode, mock_firewall, mock_cluster_shell, mock_host_user_config,
            mock_get_ips):
        mock_crm_mon_parser_inst = mock.Mock()
        mock_crm_mon_parser.return_value = mock_crm_mon_parser_inst
        mock_crm_mon_parser_inst.is_node_remote.return_value = False
        mock_get_nodeid.return_value = "1"
        mock_get_ips.return_value = ["10.10.10.2"]
        mock_cfg = mock.Mock()
        mock_corosync_load.return_value = mock_cfg
        mock_cfg.nodes.list.return_value = [mock.Mock()]
        mock_cfg.nodes.remove.side_effect = [None, None, mock.Mock()]
        mock_is_active.return_value = False
        mock_firewall_inst = mock.Mock()
        mock_firewall.return_value = mock_firewall_inst
        mock_firewall_inst.remove_service = mock.Mock()
        mock_cluster_shell_inst = mock.Mock()
        mock_cluster_shell.return_value = mock_cluster_shell_inst

        bootstrap._global_variables = mock.Mock(rm_list=['file1', 'file2'], args=mock.Mock(cluster_node='node1'))
        bootstrap.remove_node_from_cluster('node1')

        mock_get_ips.assert_called_once_with("node1")
        mock_cfg.nodes.remove.assert_has_calls([
            mock.call(name="node1"),
            mock.call(nodeid="1"),
            mock.call(addrs=["10.10.10.2", "node1"]),
        ])
        mock_cfg.save.assert_called_once_with()
        mock_error.assert_not_called()

    @mock.patch('crmsh.network_utils.get_cluster_node_ips')
    @mock.patch('crmsh.utils.HostUserConfig')
    @mock.patch('crmsh.sh.cluster_shell')
    @mock.patch('crmsh.bootstrap.FirewallManager')
    @mock.patch.object(NodeMgmt, 'call_delnode')
    @mock.patch('crmsh.service_manager.ServiceManager.service_is_active')
    @mock.patch('crmsh.bootstrap.rm_configuration_files')
    @mock.patch('crmsh.bootstrap.adjust_properties')
    @mock.patch('crmsh.bootstrap.sync_path')
    @mock.patch('crmsh.corosync.CorosyncConfig.load')
    @mock.patch('crmsh.utils.fatal')
    @mock.patch('crmsh.bootstrap.invoke')
    @mock.patch('logging.Logger.info')
    @mock.patch('crmsh.bootstrap.stop_and_disable_services')
    @mock.patch('crmsh.utils.get_nodeid_from_name')
    @mock.patch('crmsh.xmlutil.CrmMonXMLParser')
    def test_remove_node_from_cluster_del_node_failed(self, mock_crm_mon_parser, mock_get_nodeid, mock_stop, mock_status,
            mock_invoke, mock_error, mock_corosync_load, mock_csync2,
            mock_adjust_priority, mock_rm_conf_files, mock_is_active, mock_cal_delnode, mock_firewall, mock_cluster_shell, mock_host_user_config,
            mock_get_ips):
        mock_crm_mon_parser_inst = mock.Mock()
        mock_crm_mon_parser.return_value = mock_crm_mon_parser_inst
        mock_crm_mon_parser_inst.is_node_remote.return_value = False
        mock_get_nodeid.return_value = None
        mock_get_ips.return_value = []
        mock_cfg = mock.Mock()
        mock_corosync_load.return_value = mock_cfg
        mock_cfg.nodes.list.return_value = [mock.Mock()]
        mock_cfg.nodes.remove.return_value = None
        mock_error.side_effect = SystemExit

        bootstrap._global_variables = mock.Mock(rm_list=['file1', 'file2'], args=mock.Mock(cluster_node='node1'))
        with self.assertRaises(SystemExit):
            bootstrap.remove_node_from_cluster('node1')

        mock_get_ips.assert_called_once_with("node1")
        mock_cfg.nodes.remove.assert_has_calls([
            mock.call(name="node1"),
            mock.call(addrs=["node1"]),
        ])
        mock_cfg.save.assert_not_called()
        mock_error.assert_called_once_with("Failed to remove node node1 from corosync configuration")


class TestFirewallManager(unittest.TestCase):

    @mock.patch('crmsh.utils.this_node')
    @mock.patch('crmsh.utils.package_is_installed')
    @mock.patch('crmsh.sh.cluster_shell')
    def setUp(self, mock_shell, mock_installed, mock_this_node):
        mock_shell_inst = mock.Mock()
        mock_shell.return_value = mock_shell_inst
        mock_shell_inst.get_rc_stdout_stderr_without_input.return_value = (0, '', '')
        mock_installed.return_value = True
        mock_this_node.return_value = "node1"
        self.firewall_manager_inst = bootstrap.FirewallManager()

    @mock.patch('logging.Logger.warning')
    def test_service_is_available_false(self, mock_warning):
        self.firewall_manager_inst.shell.get_rc_stdout_stderr_without_input.return_value = (1, '', '')
        self.assertFalse(self.firewall_manager_inst._service_is_available())
        mock_warning.assert_called_once_with('Firewalld service %s is not available %s', 'high-availability', 'on node1')

    def test_service_is_available_true(self):
        self.firewall_manager_inst.shell.get_rc_stdout_stderr_without_input.return_value = (0, '', '')
        self.assertTrue(self.firewall_manager_inst._service_is_available())

    def test_add_service_not_available(self):
        self.firewall_manager_inst._service_is_available = mock.Mock(return_value=False)
        self.firewall_manager_inst.shell.get_rc_stdout_stderr_without_input = mock.Mock()
        self.firewall_manager_inst.add_service()
        self.firewall_manager_inst._service_is_available.assert_called_once_with()
        self.firewall_manager_inst.shell.get_rc_stdout_stderr_without_input.assert_not_called()

    @mock.patch('logging.Logger.error')
    def test_add_service_error(self, mock_error):
        self.firewall_manager_inst._service_is_available = mock.Mock(return_value=True)
        self.firewall_manager_inst.shell.get_rc_stdout_stderr_without_input.return_value = (1, '', 'error')
        self.firewall_manager_inst.add_service()
        mock_error.assert_called_once_with('Failed to add firewalld service %s %s: %s', 'high-availability', 'on node1', 'error')

    @mock.patch('logging.Logger.info')
    def test_add_service_success(self, mock_info):
        self.firewall_manager_inst._service_is_available = mock.Mock(return_value=True)
        self.firewall_manager_inst.shell.get_rc_stdout_stderr_without_input.side_effect = [(0, '', ''), (0, '', '')]
        self.firewall_manager_inst.add_service()
        mock_info.assert_called_once_with('Added firewalld service %s %s', 'high-availability', 'on node1')
        self.firewall_manager_inst.shell.get_rc_stdout_stderr_without_input.assert_has_calls([
            mock.call(None, 'firewall-cmd --permanent --add-service=high-availability'),
            mock.call(None, 'firewall-cmd --add-service=high-availability')
        ])

    def test_remove_service_not_available(self):
        self.firewall_manager_inst._service_is_available = mock.Mock(return_value=False)
        self.firewall_manager_inst.shell.get_rc_stdout_stderr_without_input = mock.Mock()
        self.firewall_manager_inst.remove_service()
        self.firewall_manager_inst._service_is_available.assert_called_once_with()
        self.firewall_manager_inst.shell.get_rc_stdout_stderr_without_input.assert_not_called()

    @mock.patch('logging.Logger.error')
    def test_remove_service_error(self, mock_error):
        self.firewall_manager_inst._service_is_available = mock.Mock(return_value=True)
        self.firewall_manager_inst.shell.get_rc_stdout_stderr_without_input.return_value = (1, '', 'error')
        self.firewall_manager_inst.remove_service()
        mock_error.assert_called_once_with('Failed to remove firewalld service %s %s: %s', 'high-availability', 'on node1', 'error')

    @mock.patch('logging.Logger.info')
    def test_remove_service_success(self, mock_info):
        self.firewall_manager_inst._service_is_available = mock.Mock(return_value=True)
        self.firewall_manager_inst.shell.get_rc_stdout_stderr_without_input.side_effect = [(0, '', ''), (0, '', '')]
        self.firewall_manager_inst.remove_service()
        mock_info.assert_called_once_with('Removed firewalld service %s %s', 'high-availability', 'on node1')
        self.firewall_manager_inst.shell.get_rc_stdout_stderr_without_input.assert_has_calls([
            mock.call(None, 'firewall-cmd --permanent --remove-service=high-availability'),
            mock.call(None, 'firewall-cmd --remove-service=high-availability')
        ])

    @staticmethod
    def test_firewalld_stage_finished_not_installed():
        firewall_manager_inst = mock.Mock()
        firewall_manager_inst.firewalld_installed = False
        res = bootstrap.FirewallManager.firewalld_stage_finished()
        assert res is True

    @staticmethod
    def test_firewalld_stage_finished():
        firewall_manager_inst = mock.Mock()
        firewall_manager_inst.firewalld_installed = True
        firewall_manager_inst._service_is_available = mock.Mock(return_value=True)
        firewall_manager_inst.shell.get_rc_stdout_stderr_without_input.return_value = (0, 'server1 high-availability server2', '')
        res = bootstrap.FirewallManager.firewalld_stage_finished()
        assert res is True


class TestJoinCluster(unittest.TestCase):

    def _run_join_cluster(self, mock_cfg, second_cfg=None, fatal_side_effect=None):
        bootstrap._global_variables = mock.Mock(
            default_ip_list=['10.10.10.2'],
            args=mock.Mock(yes_to_all=True, use_ssh_agent=False),
        )
        bootstrap._global_variables.get_corosync_conf_orig.return_value = '/tmp/corosync.conf.orig'
        load_side_effect = [mock_cfg, second_cfg or mock_cfg]
        with mock.patch('crmsh.bootstrap.get_files_to_sync', return_value=[]), \
                mock.patch('crmsh.bootstrap.retrieve_files'), \
                mock.patch('crmsh.corosync.CorosyncConfig.load', side_effect=load_side_effect), \
                mock.patch('crmsh.sh.cluster_shell'), \
                mock.patch('shutil.copy'), \
                mock.patch('crmsh.bootstrap.init_network'), \
                mock.patch('crmsh.bootstrap.detect_mountpoint'), \
                mock.patch('os.path.exists', return_value=True), \
                mock.patch('crmsh.bootstrap.prompt_for_string', return_value='10.10.10.2'), \
                mock.patch('crmsh.bootstrap.invoke'), \
                mock.patch('crmsh.utils.this_node', return_value='node2'), \
                mock.patch('crmsh.bootstrap.sync_path'), \
                mock.patch('crmsh.corosync.reload'), \
                mock.patch('crmsh.bootstrap.init_cluster_local'), \
                mock.patch('crmsh.utils.get_property', return_value=None), \
                mock.patch('crmsh.bootstrap.sync_files_to_disk'), \
                mock.patch('crmsh.bootstrap.adjust_properties'), \
                mock.patch('crmsh.bootstrap.ServiceManager'), \
                mock.patch('logging.Logger.warning') as mock_warning, \
                mock.patch('crmsh.utils.fatal', side_effect=fatal_side_effect) as mock_fatal:
            bootstrap.join_cluster('node1', 'root')
            return mock_warning, mock_fatal

    def test_join_cluster_skips_add_when_local_node_already_configured(self):
        first_cfg = mock.Mock()
        first_cfg.is_qdevice_configured.return_value = False
        first_cfg.is_ipv6 = False
        first_cfg.links.active_linknumbers.return_value = [0]
        first_cfg.nodes.local.return_value = bootstrap.corosync.Node(
            nodeid=2, name='node2', addrs={0: '10.10.10.2'}
        )
        second_cfg = mock.Mock()

        mock_warning, mock_fatal = self._run_join_cluster(first_cfg, second_cfg=second_cfg)

        first_cfg.nodes.add.assert_not_called()
        first_cfg.save.assert_not_called()
        second_cfg.sync_two_node.assert_called_once_with()
        second_cfg.save.assert_called_once_with()
        mock_warning.assert_called_once()
        mock_fatal.assert_not_called()

    def test_join_cluster_fatal_on_duplicate_address(self):
        first_cfg = mock.Mock()
        first_cfg.is_qdevice_configured.return_value = False
        first_cfg.is_ipv6 = False
        first_cfg.links.active_linknumbers.return_value = [0]
        first_cfg.nodes.local.return_value = None
        first_cfg.nodes.add.side_effect = bootstrap.corosync.DuplicateAddressError('10.10.10.1', 2, 1)

        with self.assertRaises(SystemExit):
            self._run_join_cluster(first_cfg, fatal_side_effect=SystemExit)

        first_cfg.nodes.add.assert_called_once_with(name='node2', addrs={0: '10.10.10.2'})
        first_cfg.save.assert_not_called()
