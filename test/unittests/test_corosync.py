# Copyright (C) 2013 Kristoffer Gronlund <kgronlund@suse.com>
# See COPYING for license information.
#
# unit tests for parse.py

import copy
import unittest
import pytest
from unittest import mock
from crmsh import corosync


def test_query_status_exception():
    with pytest.raises(ValueError) as err:
        corosync.query_status("test")
    assert str(err.value) == "Wrong type \"test\" to query status"


@mock.patch('crmsh.corosync.CorosyncConfig.load')
def test_query_qdevice_status_exception(mock_load):
    mock_load.return_value = corosync.CorosyncConfig({}, None)
    with pytest.raises(ValueError) as err:
        corosync.query_qdevice_status()
    assert str(err.value) == "QDevice/QNetd not configured!"
    mock_load.assert_called_once_with()


def test_is_qdevice_configured():
    assert corosync.CorosyncConfig({
        "quorum": {
            "device": {
                "model": "net"
            }
        }
    }, None).is_qdevice_configured() is True

    assert corosync.CorosyncConfig({}, None).is_qdevice_configured() is False
    assert corosync.CorosyncConfig({"quorum": {}}, None).is_qdevice_configured() is False
    assert corosync.CorosyncConfig({"quorum": None}, None).is_qdevice_configured() is False
    assert corosync.CorosyncConfig({
        "quorum": {
            "device": {
                "model": "other"
            }
        }
    }, None).is_qdevice_configured() is False
    assert corosync.CorosyncConfig({
        "quorum": {
            "device": None
        }
    }, None).is_qdevice_configured() is False


@mock.patch('crmsh.sh.ClusterShell.get_stdout_or_raise_error')
@mock.patch('crmsh.corosync.CorosyncConfig.load')
def test_query_qdevice_status(mock_load, mock_run):
    mock_load.return_value = corosync.CorosyncConfig({"quorum": {"device": {"model": "net"}}}, None)
    corosync.query_qdevice_status()
    mock_run.assert_called_once_with("corosync-qdevice-tool -sv")


@mock.patch('subprocess.run')
@mock.patch("crmsh.corosync.query_ring_status")
def test_query_status_ring(mock_ring_status, mock_run):
    mock_run.return_value = mock.Mock(returncode=0)
    with mock.patch.dict(corosync.STATUS_FUNC_DICT, {'ring': mock_ring_status}):
        corosync.query_status("ring")
    mock_ring_status.assert_called_once_with()


@mock.patch('subprocess.run')
@mock.patch("crmsh.corosync.query_quorum_status")
def test_query_status_quorum(mock_quorum_status, mock_run):
    mock_run.return_value = mock.Mock(returncode=0)
    with mock.patch.dict(corosync.STATUS_FUNC_DICT, {'quorum': mock_quorum_status}):
        corosync.query_status("quorum")
    mock_quorum_status.assert_called_once_with()


@mock.patch('subprocess.run')
@mock.patch("crmsh.corosync.query_qnetd_status")
def test_query_status_qnetd(mock_qnetd_status, mock_run):
    mock_run.return_value = mock.Mock(returncode=0)
    with mock.patch.dict(corosync.STATUS_FUNC_DICT, {'qnetd': mock_qnetd_status}):
        corosync.query_status("qnetd")
    mock_qnetd_status.assert_called_once_with()


@mock.patch('subprocess.run')
@mock.patch('crmsh.utils.term_render')
def test_query_status_all(mock_render, mock_run):
    mock_run.return_value = mock.Mock(returncode=0)
    mock_render.side_effect = lambda x: x

    # Mock all status functions
    mock_funcs = {st: mock.Mock(return_value=f"{st} data") for st in corosync.COROSYNC_STATUS_TYPES}

    with mock.patch.dict(corosync.STATUS_FUNC_DICT, mock_funcs):
        corosync.query_status()

    for st, m in mock_funcs.items():
        m.assert_called_once()
    mock_run.assert_called_once_with(["crm_node", "-l"])


@mock.patch('subprocess.run')
def test_query_status_crm_node_fail(mock_run):
    mock_run.return_value = mock.Mock(returncode=1)
    with pytest.raises(ValueError) as err:
        corosync.query_status()
    assert str(err.value) == "Failed to query nodes status"


@mock.patch('subprocess.run')
def test_query_status_value_error_continue(mock_run):
    mock_run.return_value = mock.Mock(returncode=0)

    # Mock status functions: 'ring' fails with ValueError, 'quorum' succeeds
    mock_ring = mock.Mock(side_effect=ValueError("ring error"))
    mock_quorum = mock.Mock(return_value="quorum data")

    mock_funcs = {
        'ring': mock_ring,
        'quorum': mock_quorum
    }

    # Need to make sure COROSYNC_STATUS_TYPES includes 'ring' and 'quorum'
    with mock.patch.dict(corosync.STATUS_FUNC_DICT, mock_funcs):
        with mock.patch('crmsh.corosync.COROSYNC_STATUS_TYPES', ('ring', 'quorum')):
            corosync.query_status()

    mock_ring.assert_called_once()
    mock_quorum.assert_called_once()


@mock.patch('subprocess.run')
def test_query_status_single_fail_fast(mock_run):
    mock_run.return_value = mock.Mock(returncode=0)
    mock_ring = mock.Mock(side_effect=ValueError("ring error"))

    with mock.patch.dict(corosync.STATUS_FUNC_DICT, {'ring': mock_ring}):
        with pytest.raises(ValueError) as err:
            corosync.query_status("ring")
        assert str(err.value) == "ring error"


def test_query_status_except():
    with pytest.raises(ValueError) as err:
        corosync.query_status("xxx")
    assert str(err.value) == "Wrong type \"xxx\" to query status"


@mock.patch("crmsh.sh.ShellUtils.get_stdout_stderr")
def test_query_ring_status_except(mock_run):
    mock_run.return_value = (1, None, "error")
    with pytest.raises(ValueError) as err:
        corosync.query_ring_status()
    assert str(err.value) == "error"
    mock_run.assert_called_once_with("corosync-cfgtool -s")


@mock.patch("crmsh.sh.ShellUtils.get_stdout_stderr")
def test_query_ring_status(mock_run):
    mock_run.return_value = (0, "data", None)
    corosync.query_ring_status()
    mock_run.assert_called_once_with("corosync-cfgtool -s")


@mock.patch("crmsh.sh.ShellUtils.get_stdout_stderr")
def test_query_quorum_status_except(mock_run):
    mock_run.return_value = (1, None, "error")
    with pytest.raises(ValueError) as err:
        corosync.query_quorum_status()
    assert str(err.value) == "error"
    mock_run.assert_called_once_with("corosync-quorumtool -s")


@mock.patch("crmsh.sh.ShellUtils.get_stdout_stderr")
def test_query_quorum_status(mock_run):
    mock_run.return_value = (0, "data", None)
    corosync.query_quorum_status()
    mock_run.assert_called_once_with("corosync-quorumtool -s")


@mock.patch("crmsh.sh.ShellUtils.get_stdout_stderr")
def test_query_quorum_status_no_quorum(mock_run):
    mock_run.return_value = (2, "no quorum", None)
    corosync.query_quorum_status()
    mock_run.assert_called_once_with("corosync-quorumtool -s")


@mock.patch("crmsh.corosync.CorosyncConfig.load")
def test_query_qnetd_status_no_qdevice(mock_load):
    mock_load.return_value = corosync.CorosyncConfig({}, None)
    with pytest.raises(ValueError) as err:
        corosync.query_qnetd_status()
    assert str(err.value) == "QDevice/QNetd not configured!"
    mock_load.assert_called_once_with()


@mock.patch("crmsh.corosync.CorosyncConfig.load")
def test_query_qnetd_status_no_cluster_name(mock_load):
    mock_load.return_value = corosync.CorosyncConfig({"quorum": {"device": {"model": "net"}}}, None)
    with pytest.raises(ValueError) as err:
        corosync.query_qnetd_status()
    assert str(err.value) == "cluster_name not configured!"
    mock_load.assert_called_once_with()


@mock.patch("crmsh.corosync.CorosyncConfig.load")
def test_query_qnetd_status_no_host(mock_load):
    mock_load.return_value = corosync.CorosyncConfig({
        "totem": {"cluster_name": "hacluster"},
        "quorum": {"device": {"model": "net"}},
    }, None)
    with pytest.raises(ValueError) as err:
        corosync.query_qnetd_status()
    assert str(err.value) == "host for qnetd not configured!"
    mock_load.assert_called_once_with()


@mock.patch('crmsh.utils.user_pair_for_ssh')
@mock.patch("crmsh.parallax.parallax_call")
@mock.patch("crmsh.corosync.CorosyncConfig.load")
def test_query_qnetd_status_copy_id_failed(mock_load,
        mock_parallax_call, mock_user_pair_for_ssh):
    mock_user_pair_for_ssh.return_value = "alice", "root"
    mock_parallax_call.side_effect = ValueError("Failed on 10.10.10.123: foo")
    mock_load.return_value = corosync.CorosyncConfig({
        "totem": {"cluster_name": "hacluster"},
        "quorum": {"device": {"model": "net", "net": {"host": "10.10.10.123"}}},
    }, None)
    with pytest.raises(ValueError) as err:
        corosync.query_qnetd_status()
    assert err.value.args[0] == "Failed on 10.10.10.123: foo"
    mock_load.assert_called_once_with()


@mock.patch('crmsh.utils.user_pair_for_ssh')
@mock.patch("crmsh.parallax.parallax_call")
@mock.patch("crmsh.corosync.CorosyncConfig.load")
def test_query_qnetd_status_copy(mock_load,
        mock_parallax_call, mock_user_pair_for_ssh):
    mock_user_pair_for_ssh.return_value = "alice", "root"
    mock_load.return_value = corosync.CorosyncConfig({
        "totem": {"cluster_name": "hacluster"},
        "quorum": {"device": {"model": "net", "net": {"host": "10.10.10.123"}}},
    }, None)
    mock_parallax_call.return_value = [("node1", (0, "data", None)), ]

    corosync.query_qnetd_status()

    mock_load.assert_called_once_with()
    mock_parallax_call.assert_called_once_with(["10.10.10.123"], "corosync-qnetd-tool -lv -c hacluster")


@mock.patch('crmsh.sh.ClusterShell.get_stdout_or_raise_error')
def test_reload(mock_run):
    corosync.reload()
    mock_run.assert_called_once_with("corosync-cfgtool -R", None)


@mock.patch('crmsh.sh.ClusterShell.get_stdout_or_raise_error')
def test_reload_remote(mock_run):
    corosync.reload("node2")
    mock_run.assert_called_once_with("corosync-cfgtool -R", "node2")


@mock.patch('crmsh.corosync._get_runtime_config_value')
def test_token_and_consensus_timeout(mock_get_value):
    mock_get_value.side_effect = ["10000", None]
    assert corosync.token_and_consensus_timeout() == 22


@mock.patch('crmsh.corosync.CorosyncConfig.load')
@mock.patch('crmsh.sh.ClusterShell.get_stdout_or_raise_error')
def test_get_runtime_config_value_raise(mock_run, mock_load):
    mock_run.side_effect = ValueError
    mock_load.return_value = corosync.CorosyncConfig({}, None)
    assert corosync._get_runtime_config_value("xxx") is None
    mock_run.assert_called_once_with("corosync-cmapctl runtime.config.xxx")
    mock_load.assert_called_once_with()


@mock.patch('crmsh.sh.ClusterShell.get_stdout_or_raise_error')
def test_get_runtime_config_value(mock_run):
    mock_run.return_value = "totem.token = 10000"
    assert corosync._get_runtime_config_value("totem.token") == "10000"
    mock_run.assert_called_once_with("corosync-cmapctl runtime.config.totem.token")


class TestLinkLoadOptions(unittest.TestCase):
    def test_load_int(self):
        link = corosync.Link()
        link.load_options({'mcastport': '1234'})
        self.assertEqual(1234, link.mcastport)
        self.assertIsNone(link.knet_link_priority)
        self.assertIsNone(link.knet_transport)

    def test_load_int_invalid(self):
        link = corosync.Link()
        with self.assertRaises(ValueError):
            link.load_options({'mcastport': 'sctp'})

    def test_load_str(self):
        link = corosync.Link()
        link.load_options({'knet_transport': 'sctp'})
        self.assertIsNone(link.mcastport)
        self.assertIsNone(link.knet_link_priority)
        self.assertEqual('sctp', link.knet_transport)


class TestLinkManagerShowLinks(unittest.TestCase):
    def test_non_knet(self):
        lm = corosync.CorosyncConfig({'totem': {'transport': 'udpu'}}, None).links
        with self.assertRaises(AssertionError):
            lm.links()

    def test_link_without_options(self):
        lm = corosync.CorosyncConfig({
            'totem': {
                'interface': [{
                    'linknumber': '0',
                    'knet_link_priority': '1',
                }, {
                    'linknumber': '2',
                    'knet_link_priority': '10',
                    'knet_transport': 'sctp',
                }]
            },
            'nodelist': {
                'node': [{
                    'nodeid': '1',
                    'name': 'node1',
                    'ring0_addr': '192.0.2.1',
                    'ring3_addr': '192.0.2.101',
                    'ring2_addr': '192.0.2.201',
                }, {
                    'nodeid': '3',
                    'name': 'node3',
                    'ring0_addr': '192.0.2.3',
                    'ring3_addr': '192.0.2.103',
                    'ring2_addr': '192.0.2.203',
                }, {
                    'nodeid': '2',
                    'name': 'node2',
                    'ring0_addr': '192.0.2.2',
                    'ring3_addr': '192.0.2.102',
                    'ring2_addr': '192.0.2.202',
                }]
            }
        }, None).links
        links = lm.links()
        self.assertEqual(8, len(links))
        self.assertTrue(all(links[i] is None for i in [1, 4, 5, 6, 7]))
        self.assertEqual(3, links[3].linknumber)
        self.assertEqual(3, len(links[3].nodes))
        self.assertEqual(1, links[3].nodes[0].nodeid)
        self.assertEqual(2, links[3].nodes[1].nodeid)
        self.assertEqual(3, links[3].nodes[2].nodeid)
        self.assertEqual(1, links[0].knet_link_priority)
        self.assertIsNone(links[3].knet_link_priority)
        self.assertEqual(10, links[2].knet_link_priority)
        self.assertEqual('sctp', links[2].knet_transport)

    def test_only_one_node(self):
        lm = corosync.CorosyncConfig({
            'nodelist': {
                'node': [{
                    'nodeid': '1',
                    'name': 'node1',
                    'ring0_addr': '192.0.2.1',
                }]
            }
        }, None).links
        links = lm.links()
        self.assertEqual(8, len(links))
        self.assertTrue(all(links[i] is None for i in range(1, 8)))
        self.assertEqual(0, links[0].linknumber)
        self.assertEqual(1, len(links[0].nodes))
        self.assertEqual(1, links[0].nodes[0].nodeid)
        self.assertIsNone(links[0].knet_link_priority)


class TestLinkManagerUpdateLink(unittest.TestCase):
    ORIGINAL = {
        'totem': {
            'interface': [{
                'linknumber': '0',
                'knet_link_priority': '1',
            }, {
                'linknumber': '2',
                'knet_link_priority': '10',
                'knet_transport': 'sctp',
            }]
        },
        'nodelist': {
            'node': [{
                'nodeid': '1',
                'name': 'node1',
                'ring0_addr': '192.0.2.1',
                'ring1_addr': '192.0.2.101',
                'ring2_addr': '192.0.2.201',
            }, {
                'nodeid': '3',
                'name': 'node3',
                'ring0_addr': '192.0.2.3',
                'ring1_addr': '192.0.2.103',
                'ring2_addr': '192.0.2.203',
            }, {
                'nodeid': '2',
                'name': 'node2',
                'ring0_addr': '192.0.2.2',
                'ring1_addr': '192.0.2.102',
                'ring2_addr': '192.0.2.202',
            }]
        }
    }

    def setUp(self):
        self.cfg = corosync.CorosyncConfig(copy.deepcopy(self.ORIGINAL), None)
        self.lm = self.cfg.links

    def test_update_and_add_new_option(self):
        self.lm.update_link(0, {'knet_transport': 'sctp', 'knet_link_priority': '2'})
        dom = self.cfg.dom
        self.assertEqual(2, len(dom['totem']['interface']))
        self.assertDictEqual({
            'linknumber': '0',
            'knet_link_priority': '2',
            'knet_transport': 'sctp'
        }, dom['totem']['interface'][0])
        self.assertDictEqual(self.ORIGINAL['totem']['interface'][1], dom['totem']['interface'][1])
        self.assertDictEqual(self.ORIGINAL['nodelist'], dom['nodelist'])

    def test_add_new_interface_section(self):
        self.lm.update_link(1, {'knet_link_priority': '2'})
        dom = self.cfg.dom
        self.assertEqual(3, len(dom['totem']['interface']))
        self.assertDictEqual({
            'linknumber': '1',
            'knet_link_priority': '2',
        }, dom['totem']['interface'][2])
        self.assertDictEqual(self.ORIGINAL['totem']['interface'][0], dom['totem']['interface'][0])
        self.assertDictEqual(self.ORIGINAL['totem']['interface'][1], dom['totem']['interface'][1])
        self.assertDictEqual(self.ORIGINAL['nodelist'], dom['nodelist'])

    def test_remove_option(self):
        self.lm.update_link(2, {'knet_transport': None})
        dom = self.cfg.dom
        self.assertEqual(2, len(dom['totem']['interface']))
        self.assertEqual('2', dom['totem']['interface'][1]['linknumber'])
        self.assertNotIn('knet_transport', dom['totem']['interface'][1])
        self.assertDictEqual(self.ORIGINAL['nodelist'], dom['nodelist'])

    def test_remove_interface_section(self):
        self.lm.update_link(0, {'knet_link_priority': None})
        dom = self.cfg.dom
        self.assertEqual(1, len(dom['totem']['interface']))
        self.assertEqual('2', dom['totem']['interface'][0]['linknumber'])
        self.assertDictEqual(self.ORIGINAL['nodelist'], dom['nodelist'])

    def test_add_non_unsupported_option(self):
        with self.assertRaises(ValueError):
            self.lm.update_link(0, {'knet_link_priority': '2', 'foo': 'bar'})
        self.assertDictEqual({
            'linknumber': '0',
            'knet_link_priority': '1',
        }, self.cfg.dom['totem']['interface'][0])
        with self.assertRaises(ValueError):
            self.lm.update_link(0, {'linknumber': '1'})
        with self.assertRaises(ValueError):
            self.lm.update_link(0, {'nodes': [{'foo': 'bar'}]})

    def test_remove_non_unsupported_option(self):
        with self.assertRaises(ValueError):
            self.lm.update_link(0, {'knet_link_priority': '2', 'foo': None})
        self.assertDictEqual({
            'linknumber': '0',
            'knet_link_priority': '1',
        }, self.cfg.dom['totem']['interface'][0])
        with self.assertRaises(ValueError):
            self.lm.update_link(0, {'linknumber': None})
        with self.assertRaises(ValueError):
            self.lm.update_link(0, {'nodes': None})

    def test_update_non_existing_link(self):
        with self.assertRaises(ValueError):
            self.lm.update_link(3, dict())


class TestLinkManagerUpdateNodeAddr(unittest.TestCase):
    ORIGINAL = {
        'nodelist': {
            'node': [{
                'nodeid': '1',
                'name': 'node1',
                'ring0_addr': '192.0.2.1',
                'ring1_addr': '192.0.2.101',
                'ring2_addr': '192.0.2.201',
            }, {
                'nodeid': '3',
                'name': 'node3',
                'ring0_addr': '192.0.2.3',
                'ring1_addr': '192.0.2.103',
                'ring2_addr': '192.0.2.203',
            }, {
                'nodeid': '2',
                'name': 'node2',
                'ring0_addr': '192.0.2.2',
                'ring1_addr': '192.0.2.102',
                'ring2_addr': '192.0.2.202',
            }]
        }
    }

    def setUp(self):
        self.cfg = corosync.CorosyncConfig(copy.deepcopy(self.ORIGINAL), None)
        self.lm = self.cfg.links

    def test_update_addr(self):
        self.lm.update_node_addr(
            1,
            {
                1: "192.0.2.65",
                2: "192.0.2.66",
                3: "192.0.2.67",
            }
        )
        self.assertEqual('1', self.cfg.dom['nodelist']['node'][0]['nodeid'])
        self.assertEqual('3', self.cfg.dom['nodelist']['node'][1]['nodeid'])
        self.assertEqual('2', self.cfg.dom['nodelist']['node'][2]['nodeid'])
        self.assertEqual('192.0.2.65', self.cfg.dom['nodelist']['node'][0]['ring1_addr'])
        self.assertEqual('192.0.2.67', self.cfg.dom['nodelist']['node'][1]['ring1_addr'])
        self.assertEqual('192.0.2.66', self.cfg.dom['nodelist']['node'][2]['ring1_addr'])

    def test_update_unchanged_addr(self):
        self.lm.update_node_addr(
            1,
            {
                1: "192.0.2.101",
                2: "192.0.2.102",
                3: "192.0.2.103",
            }
        )
        self.assertListEqual(self.ORIGINAL['nodelist']['node'], self.cfg.dom['nodelist']['node'])

    def test_update_duplicated_addr(self):
        with self.assertRaises(corosync.DuplicateAddressError):
            self.lm.update_node_addr(1, {1: "192.0.2.1"})
        with self.assertRaises(corosync.DuplicateAddressError):
            self.lm.update_node_addr(1, {1: "192.0.2.2"})
        with self.assertRaises(corosync.DuplicateAddressError):
            self.lm.update_node_addr(1, {1: "192.0.2.102"})
        with self.assertRaises(corosync.DuplicateAddressError):
            self.lm.update_node_addr(
                1,
                {
                    1: "192.0.2.65",
                    2: "192.0.2.66",
                    3: "192.0.2.65",
                }
            )
        with self.assertRaises(corosync.DuplicateAddressError):
            self.lm.update_node_addr(
                1,
                {
                    1: "fd00:a0::1",
                    2: "fd00:a0::2",
                    3: "fd00:00a0:0000:0000:0000:0000:0000:0001",
                }
            )

    def test_update_unknown_node(self):
        with self.assertRaises(ValueError):
            self.lm.update_node_addr(
                1,
                {
                    1: "192.0.2.65",
                    4: "192.0.2.66",
                }
            )
        self.assertEqual('1', self.cfg.dom['nodelist']['node'][0]['nodeid'])
        self.assertEqual('192.0.2.101', self.cfg.dom['nodelist']['node'][0]['ring1_addr'])

    def test_update_unknown_link(self):
        with self.assertRaises(ValueError):
            self.lm.update_node_addr(
                3,
                {
                    1: "192.0.2.65",
                    2: "192.0.2.66",
                    3: "192.0.2.67",
                }
            )
        self.assertDictEqual(self.ORIGINAL, self.cfg.dom)


class TestLinkManagerRemoveLink(unittest.TestCase):
    ORIGINAL = {
        'totem': {
            'interface': [{
                'linknumber': '0',
                'knet_link_priority': '1',
            }, {
                'linknumber': '2',
                'knet_link_priority': '10',
                'knet_transport': 'sctp',
            }]
        },
        'nodelist': {
            'node': [{
                'nodeid': '1',
                'name': 'node1',
                'ring0_addr': '192.0.2.1',
                'ring1_addr': '192.0.2.101',
                'ring2_addr': '192.0.2.201',
            }, {
                'nodeid': '3',
                'name': 'node3',
                'ring0_addr': '192.0.2.3',
                'ring1_addr': '192.0.2.103',
                'ring2_addr': '192.0.2.203',
            }, {
                'nodeid': '2',
                'name': 'node2',
                'ring0_addr': '192.0.2.2',
                'ring1_addr': '192.0.2.102',
                'ring2_addr': '192.0.2.202',
            }]
        }
    }

    def setUp(self):
        self.cfg = corosync.CorosyncConfig(copy.deepcopy(self.ORIGINAL), None)
        self.lm = self.cfg.links

    def test_remove(self):
        self.lm.remove_link(1)
        self.assertEqual(2, len(self.cfg.dom['totem']['interface']))
        self.assertEqual('0', self.cfg.dom['totem']['interface'][0]['linknumber'])
        self.assertEqual('2', self.cfg.dom['totem']['interface'][1]['linknumber'])
        self.assertEqual(3, len(self.cfg.dom['nodelist']['node']))
        self.assertNotIn('ring1_addr', self.cfg.dom['nodelist']['node'][0])
        self.assertNotIn('ring1_addr', self.cfg.dom['nodelist']['node'][1])
        self.assertNotIn('ring1_addr', self.cfg.dom['nodelist']['node'][2])
        self.assertEqual('192.0.2.201', self.cfg.dom['nodelist']['node'][0]['ring2_addr'])
        self.assertEqual('192.0.2.203', self.cfg.dom['nodelist']['node'][1]['ring2_addr'])
        self.assertEqual('192.0.2.202', self.cfg.dom['nodelist']['node'][2]['ring2_addr'])

    def test_remove_unknown_link(self):
        with self.assertRaises(ValueError):
            self.lm.remove_link(3)

    def test_remove_last_link(self):
        self.lm.remove_link(1)
        self.lm.remove_link(0)
        self.assertEqual(1, len(self.cfg.dom['totem']['interface']))
        self.assertIn('ring2_addr', self.cfg.dom['nodelist']['node'][0])
        self.assertIn('ring2_addr', self.cfg.dom['nodelist']['node'][1])
        self.assertIn('ring2_addr', self.cfg.dom['nodelist']['node'][2])
        with self.assertRaises(ValueError):
            self.lm.remove_link(2)


@mock.patch('crmsh.cibquery.get_node_name_by_id')
@mock.patch('lxml.etree.fromstring')
@mock.patch('crmsh.sh.LocalShell')
class TestLinkManagerGetNodeNames(unittest.TestCase):
    def test_get_name_from_nodelist(self, mock_shell, mock_fromstring, mock_get_node_name):
        nodelist = [
            {'name': 'node1', 'nodeid': '1'},
            {'name': 'node2', 'nodeid': '2'},
        ]
        names = corosync.LinkManager._get_node_names(nodelist)
        self.assertEqual(['node1', 'node2'], names)
        mock_shell.assert_not_called()
        mock_fromstring.assert_not_called()
        mock_get_node_name.assert_not_called()

    def test_get_name_from_cib(self, mock_shell, mock_fromstring, mock_get_node_name):
        mock_shell_inst = mock.Mock()
        mock_shell.return_value = mock_shell_inst
        mock_shell_inst.get_stdout_or_raise_error.return_value = '<cib/>'
        mock_fromstring.return_value = 'cib_element'
        mock_get_node_name.side_effect = ['node1', 'node2']
        nodelist = [
            {'nodeid': '1'},
            {'nodeid': '2'},
        ]
        names = corosync.LinkManager._get_node_names(nodelist)
        self.assertEqual(['node1', 'node2'], names)
        mock_shell_inst.get_stdout_or_raise_error.assert_called_once_with(None, 'crm configure show xml')
        mock_fromstring.assert_called_once_with('<cib/>')
        mock_get_node_name.assert_has_calls([
            mock.call('cib_element', '1'),
            mock.call('cib_element', '2'),
        ])

    def test_get_name_mixed(self, mock_shell, mock_fromstring, mock_get_node_name):
        mock_shell_inst = mock.Mock()
        mock_shell.return_value = mock_shell_inst
        mock_shell_inst.get_stdout_or_raise_error.return_value = '<cib/>'
        mock_fromstring.return_value = 'cib_element'
        mock_get_node_name.return_value = 'node2'
        nodelist = [
            {'name': 'node1', 'nodeid': '1'},
            {'nodeid': '2'},
        ]
        names = corosync.LinkManager._get_node_names(nodelist)
        self.assertEqual(['node1', 'node2'], names)
        mock_shell_inst.get_stdout_or_raise_error.assert_called_once_with(None, 'crm configure show xml')
        mock_fromstring.assert_called_once_with('<cib/>')
        mock_get_node_name.assert_called_once_with('cib_element', '2')


@mock.patch('crmsh.corosync.LinkManager.update_link')
@mock.patch('crmsh.corosync.LinkManager._LinkManager__upsert_node_addr_impl')
@mock.patch('crmsh.corosync.LinkManager.links')
class TestLinkManagerAddLink(unittest.TestCase):
    def test_unspecified_node(self, mock_links, mock_upsert_node, mock_update_link):
        mock_links.return_value = [None] * 8
        mock_links.return_value[0] = corosync.Link(0, [
            corosync.LinkNode(1, 'node1', '192.0.2.101'),
            corosync.LinkNode(2, 'node2', '192.0.2.102'),
        ])
        lm = corosync.CorosyncConfig(dict(), None).links
        with self.assertRaises(corosync.MissingNodesError):
            lm.add_link({1: '192.0.2.201'}, dict())
        mock_upsert_node.assert_not_called()
        mock_update_link.assert_not_called()

    def test_unknown_node(self, mock_links, mock_upsert_node, mock_update_link):
        mock_links.return_value = [None] * 8
        mock_links.return_value[0] = corosync.Link(0, [
            corosync.LinkNode(1, 'node1', '192.0.2.101'),
        ])
        mock_upsert_node.side_effect = ValueError()
        lm = corosync.CorosyncConfig(dict(), None).links
        with self.assertRaises(ValueError):
            lm.add_link({1: '192.0.2.201', 2: '192.0.2.202'}, dict())
        mock_upsert_node.assert_called_once()
        mock_update_link.assert_not_called()


F2 = """
nodelist {
    node {
        ring0_addr: 10.16.35.101
        nodeid: 1
    }
    node {
        ring0_addr: 10.16.35.102
        nodeid: 2
    }
    node {
        ring0_addr: 10.16.35.103
    }
    node {
        ring0_addr: 10.16.35.104
    }
    node {
        ring0_addr: 10.16.35.105
    }
}
"""


def _make_corosync_cfg(nodes=None, transport='knet'):
    dom = {
        'totem': {'version': '2', 'secauth': 'on', 'transport': transport},
        'quorum': {'provider': 'corosync_votequorum'},
    }
    if nodes is not None:
        dom['nodelist'] = {'node': nodes}
    return corosync.CorosyncConfig(dom, None)


@mock.patch("crmsh.utils.this_node")
def test_node_manager_local(mock_this_node):
    mock_this_node.return_value = "node1"
    cfg = _make_corosync_cfg([
        {"name": "node1", "ring0_addr": "192.168.1.10", "ring1_addr": "10.0.0.10"},
        {"name": "node2", "ring0_addr": "192.168.1.20", "ring1_addr": "10.0.0.20"},
    ])
    local = cfg.nodes.local()
    assert local is not None
    assert local.addrs == {0: "192.168.1.10", 1: "10.0.0.10"}


@mock.patch("crmsh.network_utils.InterfacesInfo.ip_in_local")
@mock.patch("crmsh.utils.this_node")
def test_node_manager_local_fallback(mock_this_node, mock_ip_in_local):
    mock_this_node.return_value = "local_hostname"
    cfg = _make_corosync_cfg([
        {"ring0_addr": "192.168.1.10"},
        {"ring0_addr": "192.168.1.20"},
    ])
    mock_ip_in_local.side_effect = lambda ip: ip == "192.168.1.10"
    local = cfg.nodes.local()
    assert local is not None
    assert local.addrs == {0: "192.168.1.10"}


class TestCorosyncConfigAndNodeManager(unittest.TestCase):
    def test_from_template_and_properties(self):
        cfg = corosync.CorosyncConfig.from_template()
        self.assertEqual("knet", cfg.transport)
        self.assertIsNone(cfg.cluster_name)
        self.assertIsNone(cfg.ip_version)
        self.assertFalse(cfg.is_ipv6)
        self.assertEqual("/var/log/cluster/corosync.log", cfg.logfile)
        self.assertIsNone(cfg.qdevice_host)
        self.assertFalse(cfg.is_qdevice_configured())

        cfg.cluster_name = "hacluster"
        cfg.transport = "knet"
        cfg.ip_version = "ipv6"
        cfg.two_node = True
        cfg.set_totem_option("token", 5000)

        self.assertEqual("hacluster", cfg.cluster_name)
        self.assertEqual("ipv6", cfg.ip_version)
        self.assertTrue(cfg.is_ipv6)
        self.assertEqual(1, cfg.dom["quorum"]["two_node"])
        self.assertEqual(5000, cfg.dom["totem"]["token"])

        with self.assertRaises(ValueError):
            cfg.set_totem_option("interface", [])
        with self.assertRaises(ValueError):
            cfg.set_totem_option("a.b", 1)

    def test_node_add_list_get_remove(self):
        cfg = corosync.CorosyncConfig.from_template()
        self.assertEqual([], cfg.nodes.list())
        self.assertEqual(1, cfg.nodes.free_nodeid())

        n1 = cfg.nodes.add("node1", {0: "192.0.2.1", 1: "192.0.2.101"})
        self.assertEqual(1, n1.nodeid)
        self.assertEqual("node1", n1.name)
        self.assertEqual({0: "192.0.2.1", 1: "192.0.2.101"}, n1.addrs)
        self.assertEqual(2, cfg.nodes.free_nodeid())

        n2 = cfg.nodes.add("node2", {0: "192.0.2.2", 1: "192.0.2.102"})
        self.assertEqual(2, n2.nodeid)
        self.assertEqual(2, len(cfg.nodes.list()))
        self.assertEqual(n1, cfg.nodes.get(name="node1"))
        self.assertEqual(n2, cfg.nodes.get(nodeid=2))
        self.assertEqual(n2, cfg.nodes.get(addr="192.0.2.102"))

        removed = cfg.nodes.remove(name="node1")
        self.assertEqual(n1, removed)
        self.assertEqual([n2], cfg.nodes.list())
        self.assertEqual(1, cfg.nodes.free_nodeid())

    def test_node_add_sparse_links_after_link_removal(self):
        cfg = _make_corosync_cfg([
            {"nodeid": "1", "name": "node1", "ring0_addr": "192.0.2.1", "ring1_addr": "192.0.2.101"},
            {"nodeid": "2", "name": "node2", "ring0_addr": "192.0.2.2", "ring1_addr": "192.0.2.102"},
        ])
        cfg.links.remove_link(0)
        self.assertEqual([1], cfg.links.active_linknumbers())

        with self.assertRaises(corosync.MissingLinksError) as ctx:
            cfg.nodes.add("node3", {0: "192.0.2.3"})
        self.assertEqual([1], ctx.exception.linknumbers)

        with self.assertRaises(corosync.UnexpectedLinksError) as ctx2:
            cfg.nodes.add("node3", {0: "192.0.2.3", 1: "192.0.2.103"})
        self.assertEqual([0], ctx2.exception.linknumbers)

        n3 = cfg.nodes.add("node3", {1: "192.0.2.103"})
        self.assertEqual(3, n3.nodeid)
        self.assertEqual({1: "192.0.2.103"}, n3.addrs)

    def test_node_add_duplicate_checks(self):
        cfg = corosync.CorosyncConfig.from_template()
        cfg.nodes.add("node1", {0: "fd00:a0::1"}, nodeid=1)

        with self.assertRaises(corosync.DuplicateNodeError):
            cfg.nodes.add("node1", {0: "fd00:a0::2"})

        with self.assertRaises(corosync.DuplicateNodeError):
            cfg.nodes.add("node2", {0: "fd00:a0::2"}, nodeid=1)

        with self.assertRaises(corosync.DuplicateAddressError):
            cfg.nodes.add("node2", {0: "fd00:00a0:0000:0000:0000:0000:0000:0001"})

    def test_node_remove_by_non_ring0_addr_and_set_name(self):
        cfg = _make_corosync_cfg([
            {"nodeid": "1", "ring0_addr": "192.0.2.1", "ring2_addr": "192.0.2.201"},
            {"nodeid": "2", "ring0_addr": "192.0.2.2", "ring2_addr": "192.0.2.202"},
        ])
        self.assertTrue(cfg.nodes.set_name(1, "node1"))
        self.assertFalse(cfg.nodes.set_name(99, "nobody"))
        self.assertEqual("node1", cfg.nodes.get(nodeid=1).name)

        removed = cfg.nodes.remove(addrs=["192.0.2.202"])
        self.assertIsNotNone(removed)
        self.assertEqual(2, removed.nodeid)
        self.assertEqual(1, len(cfg.nodes.list()))

        self.assertIsNone(cfg.nodes.remove(name="nonexistent"))
        self.assertIsNone(cfg.nodes.remove(nodeid=99))
        self.assertIsNotNone(cfg.nodes.remove(nodeid=1))
        self.assertEqual([], cfg.nodes.list())

    def test_node_parsing_malformed_ints_and_remove_preserves_quorum_votes(self):
        cfg = _make_corosync_cfg([
            {"nodeid": "abc", "name": "bad", "ring0_addr": "192.0.2.1", "quorum_votes": ""},
            {"nodeid": "2", "name": "weighted", "ring0_addr": "192.0.2.2", "quorum_votes": "3"},
        ])
        nodes = cfg.nodes.list()
        self.assertEqual(2, len(nodes))
        self.assertIsNone(nodes[0].nodeid)
        self.assertIsNone(nodes[0].quorum_votes)
        self.assertEqual(2, nodes[1].nodeid)
        self.assertEqual(3, nodes[1].quorum_votes)

        ip_map = cfg._canonical_ip_map()
        self.assertEqual((None, 0), ip_map[corosync._canonical_addr("192.0.2.1")])
        self.assertEqual((2, 0), ip_map[corosync._canonical_addr("192.0.2.2")])

        removed = cfg.nodes.remove(name="weighted")
        self.assertIsNotNone(removed)
        self.assertEqual(3, removed.quorum_votes)

    def test_qdevice_and_sync_two_node(self):
        cfg = _make_corosync_cfg([
            {"nodeid": "1", "name": "node1", "ring0_addr": "192.0.2.1"},
            {"nodeid": "2", "name": "node2", "ring0_addr": "192.0.2.2"},
        ])
        self.assertTrue(cfg.sync_two_node())
        self.assertTrue(cfg.two_node)

        cfg.configure_qdevice(
            host="10.0.0.10",
            port=5403,
            algorithm="ffsplit",
            tie_breaker="lowest",
            tls="on",
            votes=1,
            heuristics={"mode": "on", "exec_ping0": "/bin/true"},
        )
        self.assertTrue(cfg.is_qdevice_configured())
        self.assertEqual("10.0.0.10", cfg.qdevice_host)
        self.assertFalse(cfg.sync_two_node())
        self.assertFalse(cfg.two_node)

        cfg.remove_qdevice()
        self.assertFalse(cfg.is_qdevice_configured())
        self.assertIsNone(cfg.qdevice_host)
        self.assertTrue(cfg.sync_two_node())
        self.assertTrue(cfg.two_node)

        cfg.nodes.add("node3", {0: "192.0.2.3"})
        self.assertFalse(cfg.sync_two_node())
        self.assertFalse(cfg.two_node)

    def test_sync_two_node_non_nodelist_udp_multicast(self):
        cfg = corosync.CorosyncConfig.from_string(
            "totem {\n"
            "    version: 2\n"
            "    transport: udp\n"
            "    interface {\n"
            "        ringnumber: 0\n"
            "        bindnetaddr: 192.168.1.0\n"
            "        mcastaddr: 239.255.1.1\n"
            "        mcastport: 5405\n"
            "    }\n"
            "}\n"
            "quorum {\n"
            "    provider: corosync_votequorum\n"
            "    two_node: 1\n"
            "}\n"
        )
        # Without nodelist, expected_votes arg, or quorum.expected_votes, preserve two_node
        self.assertTrue(cfg.sync_two_node())
        self.assertTrue(cfg.two_node)

        # Adding QDevice disables two_node even without nodelist
        cfg.configure_qdevice(
            host="10.0.0.10",
            port=5403,
            algorithm="ffsplit",
            tie_breaker="lowest",
            tls="on",
            votes=1,
        )
        self.assertFalse(cfg.sync_two_node())
        self.assertFalse(cfg.two_node)

        # Removing QDevice with expected_votes=2 restores two_node
        cfg.remove_qdevice()
        self.assertTrue(cfg.sync_two_node(expected_votes=2))
        self.assertTrue(cfg.two_node)

        # Explicit expected_votes != 2 disables two_node
        self.assertFalse(cfg.sync_two_node(expected_votes=3))
        self.assertFalse(cfg.two_node)
        self.assertFalse(cfg.sync_two_node(expected_votes=1))
        self.assertFalse(cfg.two_node)

        # Falls back to quorum.expected_votes in corosync.conf when present
        cfg.dom["quorum"]["expected_votes"] = 2
        self.assertTrue(cfg.sync_two_node())
        self.assertTrue(cfg.two_node)
        cfg.dom["quorum"]["expected_votes"] = 3
        self.assertFalse(cfg.sync_two_node())
        self.assertFalse(cfg.two_node)


@mock.patch("crmsh.network_utils.get_nic_by_subnet_of_addr")
@mock.patch("crmsh.utils.this_node")
def test_local_interfaces(mock_this_node, mock_get_nic):
    mock_this_node.return_value = "node1"
    cfg = _make_corosync_cfg([
        {"name": "node1", "ring0_addr": "192.168.1.10", "ring1_addr": "10.0.0.10"},
    ])
    mock_get_nic.side_effect = ["eth0", "eth1"]
    res = cfg.local_interfaces()
    assert res == ["eth0", "eth1"]


def test_corosync_conf_template_secauth():
    cfg = corosync.CorosyncConfig.from_template()
    assert cfg.dom["totem"]["secauth"] == "on"


def test_corosync_config_two_node_property():
    cfg = corosync.CorosyncConfig.from_template()
    assert cfg.two_node is False
    cfg.two_node = True
    assert cfg.two_node is True
    cfg.two_node = False
    assert cfg.two_node is False


@mock.patch("crmsh.sh.ClusterShell.get_stdout_or_raise_error")
def test_query_quorum_info(mock_run):
    mock_run.return_value = """
Votequorum information
----------------------
Expected votes:   2
Highest expected: 2
Total votes:      1
Quorum:           1
Flags:            2Node Quorate WaitForAll
    """
    info = corosync.query_quorum_info()
    assert info == corosync.QuorumInfo(
        expected_votes=2, total_votes=1, quorum=1, quorate=True, two_node=True
    )
    mock_run.assert_called_once_with("corosync-quorumtool -s", None, success_exit_status={0, 2})


def test_parse_quorum_status_non_two_node():
    output = """
Votequorum information
----------------------
Expected votes:   3
Total votes:      3
Quorum:           2
Flags:            Quorate
    """
    info = corosync.parse_quorum_status(output)
    assert info == corosync.QuorumInfo(
        expected_votes=3, total_votes=3, quorum=2, quorate=True, two_node=False
    )


def test_is_effective_two_node_cases():
    # Normal 2-node cluster without QDevice, two_node: 1
    cfg = _make_corosync_cfg([
        {"name": "node1", "nodeid": "1", "ring0_addr": "10.0.0.1"},
        {"name": "node2", "nodeid": "2", "ring0_addr": "10.0.0.2"},
    ])
    cfg.two_node = True
    assert cfg.expected_two_node() is True
    assert cfg.is_effective_two_node() is True

    # Case 1: two_node: 0 in a 2-node cluster without QDevice -> safe majority semantics (False)
    cfg.two_node = False
    assert cfg.expected_two_node() is True
    assert cfg.is_effective_two_node() is False

    # Case 2: two_node: 1 in a 1-node cluster -> False
    cfg_1node = _make_corosync_cfg([
        {"name": "node1", "nodeid": "1", "ring0_addr": "10.0.0.1"},
    ])
    cfg_1node.two_node = True
    assert cfg_1node.expected_two_node() is False
    assert cfg_1node.is_effective_two_node() is False

    # Case 3: two_node: 1 in a 3-node cluster -> ignored by corosync (False)
    cfg_3node = _make_corosync_cfg([
        {"name": "node1", "nodeid": "1", "ring0_addr": "10.0.0.1"},
        {"name": "node2", "nodeid": "2", "ring0_addr": "10.0.0.2"},
        {"name": "node3", "nodeid": "3", "ring0_addr": "10.0.0.3"},
    ])
    cfg_3node.two_node = True
    assert cfg_3node.expected_two_node() is False
    assert cfg_3node.is_effective_two_node() is False

    # Case 4: two_node: 1 with QDevice configured -> invalid combination (raises CorosyncConfigError)
    cfg.two_node = True
    cfg.configure_qdevice(
        host="qnetd", port=5403, algorithm="ffsplit", tie_breaker="lowest", tls="on"
    )
    assert cfg.expected_two_node() is False
    with pytest.raises(corosync.CorosyncConfigError, match="QDevice"):
        cfg.is_effective_two_node()


def test_is_effective_two_node_non_nodelist():
    cfg = corosync.CorosyncConfig.from_string(
        "totem {\n"
        "    version: 2\n"
        "    transport: udp\n"
        "}\n"
        "quorum {\n"
        "    provider: corosync_votequorum\n"
        "    two_node: 1\n"
        "}\n"
    )
    # Indeterminate without expected_votes -> trusts two_node: 1
    assert cfg.expected_two_node() is None
    assert cfg.is_effective_two_node() is True
    # Explicit expected_votes=3 overrides to False
    assert cfg.expected_two_node(expected_votes=3) is False
    assert cfg.is_effective_two_node(expected_votes=3) is False
    # Explicit expected_votes=2 confirms True
    assert cfg.expected_two_node(expected_votes=2) is True
    assert cfg.is_effective_two_node(expected_votes=2) is True


@mock.patch("crmsh.sh.ShellUtils.get_stdout")
def test_query_runtime_members_ipv4_and_ipv6(mock_get_stdout):
    mock_get_stdout.return_value = (
        0,
        "runtime.members.1.ip (str) = r(0) ip(192.168.43.129) ip(10.0.0.1)\n"
        "runtime.members.2.ip (str) = r(0) ip(fd00::2)\n",
    )
    result = corosync.query_runtime_members()
    assert result == {1: ["192.168.43.129", "10.0.0.1"], 2: ["fd00::2"]}


@mock.patch("crmsh.sh.ShellUtils.get_stdout")
def test_query_runtime_members_failure(mock_get_stdout):
    mock_get_stdout.return_value = (1, "")
    assert corosync.query_runtime_members() == {}


def test_corosync_config_load_remembers_path_for_save(tmp_path):
    conf_file = tmp_path / "custom_corosync.conf"
    conf_file.write_text(corosync.COROSYNC_CONF_TEMPLATE, encoding="utf-8")

    cfg = corosync.CorosyncConfig.load(str(conf_file))
    cfg.cluster_name = "updated-cluster"
    cfg.save()

    reloaded = corosync.CorosyncConfig.load(str(conf_file))
    assert reloaded.cluster_name == "updated-cluster"


if __name__ == '__main__':
    unittest.main()
