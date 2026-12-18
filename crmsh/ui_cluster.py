# Copyright (C) 2008-2011 Dejan Muhamedagic <dmuhamedagic@suse.de>
# Copyright (C) 2013 Kristoffer Gronlund <kgronlund@suse.com>
# See COPYING for license information.
import logging
import os
import sys
import re
import argparse
import typing
import tempfile
import tarfile
import subprocess
import glob
import time
import json
import dataclasses
import functools
from argparse import ArgumentParser, RawDescriptionHelpFormatter

import crmsh.parallax
from . import command, sh, healthcheck, migration, storage_utils
from . import utils
from . import network_utils
from . import scripts
from . import completers as compl
from . import bootstrap
from . import corosync
from . import corosync_healthcheck
from . import term
from . import qdevice
from . import xmlutil
from . import cibconfig
from .prun import prun
from .service_manager import ServiceManager
from .sh import ShellUtils
from . import ui_utils
from . import constants
from . import sbd
from . import log
from .utils import TerminateSubCommand
import crmsh.options

logger = logging.getLogger(__name__)


def parse_options(parser, args):
    try:
        options, remaining_args = parser.parse_known_args(list(args))
    except Exception:
        return None, None
    if hasattr(options, 'help') and options.help:
        parser.print_help()
        raise TerminateSubCommand(success=True)
    utils.check_empty_option_value(options)
    return options, remaining_args


def script_printer():
    from .ui_script import ConsolePrinter
    return ConsolePrinter()


def script_args(args):
    from .ui_script import _nvpairs2parameters
    return _nvpairs2parameters(args)


def get_cluster_name():
    cluster_name = None
    if not ServiceManager(sh.ClusterShellAdaptorForLocalShell(sh.LocalShell())).service_is_active("corosync.service"):
        cluster_name = corosync.CorosyncConfig.load().cluster_name
    else:
        cluster_name = cibconfig.cib_factory_instance().get_property('cluster-name')
    return cluster_name


class ArgparseCustomizableAction(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        previous_value = getattr(namespace, self.dest, None)
        parsed_value = self.parse(parser, previous_value, value, option_string=None)
        self.validate(parser, parsed_value, option_string)
        setattr(namespace, self.dest, parsed_value)

    def parse(self, parser, previous_value, raw_value, option_string):
        """Parse one argument and return the parsed value.

        Arguments:
            previous_value: The previous value hold in the destinating attribute.
            raw_value: The string value to be parse.
            option_string: The command-line option string associated with this action.
        """
        raise NotImplementedError

    def validate(self, parser, parsed_value, option_string):
        pass


class ArgparseActionSplitAndAppendParseMixin(ArgparseCustomizableAction):
    """Parse `--foo a;b --foo "c d" --foo e` into ['a', 'b', 'c', 'd', 'e']"""
    def parse(self, parser, previous_value, raw_value, option_string):
        items = previous_value if previous_value is not None else []
        items.extend([x for x in re.split("[; ]", raw_value) if x])
        return items


class ArgparseActionUniqueListItemValidateMixin(ArgparseCustomizableAction):
    """Validate te uniqueness of parsed list items."""
    def validate(self, parser, parsed_value, option_string):
        if len(parsed_value) != len(set(parsed_value)):
            parser.error(f"Duplicated input for '{'/'.join(self.option_strings)}' option")


class CustomAppendAction(ArgparseActionSplitAndAppendParseMixin, ArgparseActionUniqueListItemValidateMixin):
    """
    Custom class for argparse append action:
    - Flatten the value like '-s "/dev/sda1;/dev/sda2"'
    - Detect duplicated input
    """
    pass


class ArgparseActionUniqueHostInListItemValidateMixin(ArgparseCustomizableAction):
    """Validate the uniqueness of hosts in a parsed list in the format of 'user@host'"""
    def validate(self, parser, parsed_value, option_string):
        known_hosts = set()
        for item in parsed_value:
            match = re.match("^(?:[^@]+@)?([^@]+)$", item)
            if match is None:
                parser.error("Malformed value for option {} [<user>@]<host>: {}.".format(
                    '/'.join(self.option_strings), parsed_value
                ))
            host = match.group(1)
            if host in known_hosts:
                parser.error("Duplicated host in option {}: {}".format(
                    '/'.join(self.option_strings), parsed_value
                ))
            known_hosts.add(host)


class ArgparseUserAtHostAppendAction(
    ArgparseActionSplitAndAppendParseMixin,
    ArgparseActionUniqueHostInListItemValidateMixin,
):
    pass


def _print_corosync_check_result(r):
    if r.is_skipped:
        print(f"[SKIP] {r.check_name}")
        if r.result_description:
            for line in r.result_description.splitlines():
                print(f"       {line}")
    elif r.returncode == 0:
        print(term.render(f"${{GREEN}}[PASS]${{NORMAL}} {r.check_name}"))
    else:
        print(term.render(f"${{RED}}[FAIL]${{NORMAL}} {r.check_name}"))
        if r.result_description:
            for line in r.result_description.splitlines():
                print(f"       {line}")
        if r.recommended_action:
            for line in r.recommended_action.splitlines():
                print(f"       Recommended Action: {line}")


class Cluster(command.UI):
    '''
    Whole cluster management.

    - Package installation
    - System configuration
    - Network troubleshooting
    - Perform other callouts/cluster-wide devops operations
    '''
    name = "cluster"

    def requires(self):
        return True

    def __init__(self):
        command.UI.__init__(self)
        # ugly hack to allow overriding the node list
        # for the cluster commands that operate before
        # there is an actual cluster
        self._inventory_nodes = None
        self._inventory_target = None

    @staticmethod
    def _resolve_target_nodes(node_args: typing.Sequence[str], all_nodes: bool) -> list[str]:
        """
        Resolve target cluster nodes for cluster lifecycle/run commands.

        Discovers known nodes from CIB (falling back to corosync.conf when CIB
        is unavailable), validates requested names or expands --all / defaults
        to the local node, and filters selected nodes by SSH reachability (plus
        mutual membership verification when CIB is present).
        """
        has_cib = True
        known_nodes = utils.list_cluster_nodes()
        if not known_nodes:
            has_cib = False
            if os.path.exists(corosync.conf()):
                cfg = corosync.CorosyncConfig.load()
                known_nodes = [n.addrs[min(n.addrs)] for n in cfg.nodes.list() if n.addrs]
        if not known_nodes:
            utils.fatal("Cannot get the member list of the cluster")
        selected = utils.select_target_nodes(node_args, all_nodes, known_nodes)
        if not node_args and not all_nodes:
            return selected
        return utils.filter_reachable_cluster_nodes(selected, verify_peer_membership=has_cib)

    @command.skill_level('administrator')
    def do_start(self, context, *args):
        '''
        Starts the cluster stack on all nodes or specific node(s)
        '''
        try:
            node_args, all_nodes, _ = ui_utils.parse_node_args("start", *args)
            node_list = self._resolve_target_nodes(node_args, all_nodes)
        except network_utils.NoSSHError as msg:
            logger.error('%s', msg)
            logger.info("Please try 'crm cluster start' on each node")
            return False

        service_check_list = ["pacemaker.service"]
        start_qdevice = False
        if corosync.CorosyncConfig.load().is_qdevice_configured():
            start_qdevice = True
            service_check_list.append("corosync-qdevice.service")

        service_manager = ServiceManager()
        for node in node_list[:]:
            if all([service_manager.service_is_active(srv, remote_addr=node) for srv in service_check_list]):
                logger.info("The cluster stack already started on {}".format(node))
                node_list.remove(node)
        if not node_list:
            return

        if start_qdevice:
            success_list = service_manager.start_service("corosync-qdevice", node_list=node_list)
            for node in node_list:
                if node not in success_list:
                    logger.error("Failed to start %s on %s", constants.COROSYNC_QDEVICE_SERVICE, node)

        success_flag = True
        success_list = bootstrap.start_pacemaker(node_list=node_list)
        for node in node_list:
            if node not in success_list:
                failed_services = bootstrap.get_failed_services(node)
                failed_services_str = f" Please check failed services: {', '.join(failed_services)}" if failed_services else ""
                logger.error("The cluster stack failed to start on %s.%s", node, failed_services_str)
                success_flag = False
                continue
            logger.info("The cluster stack started on %s", node)

        if start_qdevice and success_list:
            time.sleep(1)
            qdevice.QDevice.check_qdevice_vote()

        return success_flag

    @staticmethod
    def _node_ready_to_stop_cluster_service(node):
        """
        Check if the specific node is ready to stop cluster service

        If both corosync.service and pacemaker.service is active, return True
        If some services started, stop them first and return False
        """
        service_manager = ServiceManager()

        corosync_active = service_manager.service_is_active("corosync.service", remote_addr=node)
        sbd_active = service_manager.service_is_active("sbd.service", remote_addr=node)
        pacemaker_active = service_manager.service_is_active("pacemaker.service", remote_addr=node)

        if not corosync_active:
            if sbd_active:
                service_manager.stop_service("corosync", remote_addr=node)
                logger.info(f"The cluster stack stopped on {node}")
            else:
                logger.info(f"The cluster stack already stopped on {node}")
            return False

        elif not pacemaker_active:
            service_manager.stop_service("corosync", remote_addr=node)
            logger.info("The cluster stack stopped on {}".format(node))
            return False

        return True

    @staticmethod
    def _set_dlm(node=None):
        """
        When dlm running and quorum is lost, before stop cluster service, should set
        enable_quorum_fencing=0, enable_quorum_lockspace=0 for dlm config option
        """
        if storage_utils.is_dlm_running(node) and not utils.cluster_with_quorum(node):
            logger.debug("Quorum is lost; Set enable_quorum_fencing=0 and enable_quorum_lockspace=0 for dlm")
            storage_utils.set_dlm_option(peer=node, enable_quorum_fencing=0, enable_quorum_lockspace=0)

    @command.skill_level('administrator')
    def do_stop(self, context, *args):
        '''
        Stops the cluster stack on all nodes or specific node(s)
        '''
        try:
            node_args, all_nodes, _ = ui_utils.parse_node_args("stop", *args)
            node_list = self._resolve_target_nodes(node_args, all_nodes)
        except network_utils.NoSSHError as msg:
            logger.error('%s', msg)
            logger.info("Please try 'crm cluster stop' on each node")
            return False

        node_list = [n for n in node_list if self._node_ready_to_stop_cluster_service(n)]
        if not node_list:
            return
        logger.debug(f"stop node list: {node_list}")

        cluster_in_maintenance = utils.is_cluster_in_maintenance_mode()
        for node in node_list[:]:
            if cluster_in_maintenance and storage_utils.is_dlm_running(on_node=node):
                logger.info("The cluster is in maintenance mode and dlm is running on %s", node)
                logger.error("Stopping pacemaker/corosync will trigger unexpected node fencing when 'dlm_controld' is running in maintenance mode.")
                node_list.remove(node)
        if not node_list:
            return

        utils.wait_for_dc(node_list[0])

        self._set_dlm(node_list[0])

        service_manager = ServiceManager()
        # Stop pacemaker since it can make sure cluster has quorum until stop corosync
        node_list = service_manager.stop_service("pacemaker", node_list=node_list)
        # Then, stop qdevice if is active
        if service_manager.service_is_active("corosync-qdevice.service"):
            service_manager.stop_service("corosync-qdevice.service", node_list=node_list)
        # Last, stop corosync
        node_list = service_manager.stop_service("corosync", node_list=node_list)

        for node in node_list:
            logger.info("The cluster stack stopped on {}".format(node))

        return True

    @command.skill_level('administrator')
    def do_restart(self, context, *args):
        '''
        Restarts the cluster stack on all nodes or specific node(s)
        '''
        stop_rc = self.do_stop(context, *args)
        if stop_rc is False:
            return False
        return self.do_start(context, *args)

    @command.skill_level('administrator')
    def do_enable(self, context, *args):
        '''
        Enable the cluster services on this node
        '''
        node_args, all_nodes, now_flag = ui_utils.parse_node_args("enable", *args)
        node_list = self._resolve_target_nodes(node_args, all_nodes)
        service_manager = ServiceManager()
        node_list = service_manager.enable_service("pacemaker.service", node_list=node_list, now=now_flag)
        if service_manager.service_is_available("corosync-qdevice.service") and corosync.CorosyncConfig.load().is_qdevice_configured():
            service_manager.enable_service("corosync-qdevice.service", node_list=node_list, now=now_flag)

        action_msg = "enabled and started" if now_flag else "enabled"
        for node in node_list:
            logger.info("Cluster services %s on %s", action_msg, node)

    @command.skill_level('administrator')
    def do_disable(self, context, *args):
        '''
        Disable the cluster services on this node
        '''
        node_args, all_nodes, now_flag = ui_utils.parse_node_args("disable", *args)
        node_list = self._resolve_target_nodes(node_args, all_nodes)
        service_manager = ServiceManager()
        node_list = service_manager.disable_service("pacemaker.service", node_list=node_list, now=now_flag)
        service_manager.disable_service("corosync-qdevice.service", node_list=node_list, now=now_flag)

        action_msg = "stopped and disabled" if now_flag else "disabled"
        for node in node_list:
            logger.info("Cluster services %s on %s", action_msg, node)

    def _args_implicit(self, context, args, name):
        '''
        handle early non-nvpair arguments as
        values in an implicit list
        '''
        args = list(args)
        vals = []
        while args and args[0].find('=') == -1:
            vals.append(args[0])
            args = args[1:]
        if vals:
            return args + ['%s=%s' % (name, ','.join(vals))]
        return args

    @command.skill_level('administrator')
    def do_init(self, context, *args):
        '''
        Initialize a cluster.
        '''
        parser = ArgumentParser(description="""
Initialize a cluster from scratch. This command configures
a complete cluster, and can also add additional cluster
nodes to the initial one-node cluster using the --nodes
option.""", usage="init [options] [STAGE]", epilog="""

Stage can be one of:
    ssh         Create SSH keys for passwordless SSH between cluster nodes
    firewalld   Add high-availability service to firewalld
    csync2      Configure csync2
    corosync    Configure corosync
    cluster     Bring the cluster online
    sbd         Configure SBD (requires -s <dev>)
    ocfs2       Configure OCFS2 (requires -o <dev>) NOTE: this is a Technical Preview
    gfs2        Configure GFS2 (requires -g <dev>) NOTE: this is a Technical Preview
    admin       Create administration virtual IP (optional)
    sbd         Configure SBD (requires -s <dev>)
    qdevice     Configure qdevice and qnetd

Note:
  - If stage is not specified, the script will run through each stage
    in sequence, with prompts for required information.

Examples:
  # Setup the cluster on the current node
  crm cluster init -y

  # Setup the cluster with multiple nodes
  (NOTE: the current node will be part of the cluster even not listed in the -N option as below)
  crm cluster init -N node1 -N node2 -N node3 -y

  # Setup the cluster on the current node, with two network interfaces
  crm cluster init -i eth1 -i eth2 -y

  # Setup the cluster on the current node, with disk-based SBD
  crm cluster init -s <share disk> -y

  # Setup the cluster on the current node, with diskless SBD
  crm cluster init -S  -y

  # Setup the cluster on the current node, with QDevice
  crm cluster init --qnetd-hostname <qnetd addr> -y

  # Setup the cluster on the current node, with SBD+OCFS2
  crm cluster init -s <share disk1> -o <share disk2> -y

  # Setup the cluster on the current node, with SBD+GFS2
  crm cluster init -s <share disk1> -g <share disk2> -y

  # Setup the cluster on the current node, with SBD+OCFS2+Cluster LVM
  crm cluster init -s <share disk1> -o <share disk2> -o <share disk3> -C -y

  # Setup the cluster on the current node, with SBD+GFS2+Cluster LVM
  crm cluster init -s <share disk1> -g <share disk2> -g <share disk3> -C -y

  # Add SBD on a running cluster
  crm cluster init sbd -s <share disk> -y

  # Replace SBD device on a running cluster which already configured SBD
  crm -F cluster init sbd -s <share disk> -y

  # Add diskless SBD on a running cluster
  crm cluster init sbd -S -y

  # Add QDevice on a running cluster
  crm cluster init qdevice --qnetd-hostname <qnetd addr> -y

  # Add OCFS2+Cluster LVM on a running cluster
  crm cluster init ocfs2 -o <share disk1> -o <share disk2> -C -y

  # Add GFS2+Cluster LVM on a running cluster
  crm cluster init gfs2 -g <share disk1> -g <share disk2> -C -y
""", add_help=False, formatter_class=RawDescriptionHelpFormatter)

        parser.add_argument("-h", "--help", action="store_true", dest="help", help="Show this help message")
        parser.add_argument("-q", "--quiet", action="store_true", dest="quiet",
                            help="Be quiet (don't describe what's happening, just do it)")
        parser.add_argument("-y", "--yes", action="store_true", dest="yes_to_all",
                            help='Answer "yes" to all prompts (use with caution, this is destructive, especially those storage related configurations and stages.)')
        parser.add_argument("-n", "--name", metavar="NAME", dest="cluster_name", default="hacluster",
                            help='Set the name of the configured cluster.')
        parser.add_argument("-N", "--node", metavar="[USER@]HOST", dest="user_at_node_list", action=ArgparseUserAtHostAppendAction, default=[],
                            help='The member node of the cluster. Note: the current node is always get initialized during bootstrap in the beginning.')
        parser.add_argument("-S", "--enable-sbd", dest="diskless_sbd", action="store_true",
                            help="Enable SBD even if no SBD device is configured (diskless mode)")
        parser.add_argument("-w", "--watchdog", dest="watchdog", metavar="WATCHDOG",
                            help="Use the given watchdog device or driver name (only valid together with -s or -S option)")
        parser.add_argument("-x", "--skip-csync2-sync", dest="skip_csync2", action="store_true",
                            help="Skip csync2 initialization (default, deprecated)")
        parser.add_argument('--use-ssh-agent', action=argparse.BooleanOptionalAction, dest='use_ssh_agent', default=True,
                            help="Try to use an existing key from ssh-agent (default)")
        parser.add_argument("-F", "--force", dest="force", action="store_true", default=False,
                            help=constants.FORCE_HELP)

        network_group = parser.add_argument_group("Network configuration", "Options for configuring the network and messaging layer.")
        network_group.add_argument("-i", "--interface", dest="nic_addr_list", metavar="IF", action=CustomAppendAction, default=[], help=constants.INTERFACE_HELP)
        network_group.add_argument("-t", "--transport", dest="transport", metavar="TRANSPORT", default="knet", choices=['knet'],
                help="The transport mechanism. Only knet is supported")
        network_group.add_argument("-A", "--admin-ip", dest="admin_ip", metavar="IP",
                                   help="Configure IP address as an administration virtual IP")
        network_group.add_argument("-I", "--ipv6", action="store_true", dest="ipv6",
                                   help="Configure corosync use IPv6")

        qdevice_group = parser.add_argument_group("QDevice configuration", re.sub('  ', '', constants.QDEVICE_HELP_INFO) + "\n\nOptions for configuring QDevice and QNetd.")
        qdevice_group.add_argument("--qnetd-hostname", dest="qnetd_addr_input", metavar="[USER@]HOST",
                                   help="User and host of the QNetd server. The host can be specified in either hostname or IP address.")
        qdevice_group.add_argument("--qdevice-port", dest="qdevice_port", metavar="PORT", type=int,
                                   help=f"TCP PORT of QNetd server (default:{qdevice.QDevice.QNETD_DEFAULT_PORT}, deprecated, use --qnetd-port instead)")
        qdevice_group.add_argument("--qnetd-port", dest="qnetd_port", metavar="PORT", type=int,
                                   help=f"TCP PORT of QNetd server (default:{qdevice.QDevice.QNETD_DEFAULT_PORT})")
        qdevice_group.add_argument("--qdevice-algo", dest="qdevice_algo", metavar="ALGORITHM", choices=['ffsplit', 'lms'],
                                   help="QNetd decision ALGORITHM (ffsplit/lms, default:ffsplit)")
        qdevice_group.add_argument("--qdevice-tie-breaker", dest="qdevice_tie_breaker", metavar="TIE_BREAKER",
                                   help="QNetd TIE_BREAKER (lowest/highest/valid_node_id, default:lowest)")
        qdevice_group.add_argument("--qdevice-tls", dest="qdevice_tls", metavar="TLS", choices=['on', 'off', 'required'],
                                   help="Whether using TLS on QDevice (on/off/required, default:on)")
        qdevice_group.add_argument("--qdevice-heuristics", dest="qdevice_heuristics", metavar="COMMAND",
                                   help="COMMAND to run with absolute path. For multiple commands, use \";\" to separate (details about heuristics can see man 8 corosync-qdevice)")
        qdevice_group.add_argument("--qdevice-heuristics-mode", dest="qdevice_heuristics_mode", metavar="MODE", choices=['on', 'sync', 'off'],
                                   help="MODE of operation of heuristics (on/sync/off, default:sync)")

        storage_group = parser.add_argument_group("Storage configuration", "Options for configuring shared storage.")
        storage_group.add_argument("-s", "--sbd-device", dest="sbd_devices", metavar="DEVICE", action=CustomAppendAction, default=[],
                                   help="Block device to use for SBD fencing, use \";\" as separator or -s multiple times for multi path (up to 3 devices)")
        storage_group.add_argument("-o", "--ocfs2-device", dest="ocfs2_devices", metavar="DEVICE", action=CustomAppendAction, default=[],
                help="Block device to use for OCFS2; When using Cluster LVM2 to manage the shared storage, user can specify one or multiple raw disks, use \";\" as separator or -o multiple times for multi path (must specify -C option) NOTE: this is a Technical Preview")
        storage_group.add_argument("-g", "--gfs2-device", dest="gfs2_devices", metavar="DEVICE", action=CustomAppendAction, default=[],
                help="Block device to use for GFS2; When using Cluster LVM2 to manage the shared storage, user can specify one or multiple raw disks, use \";\" as separator or -g multiple times for multi path (must specify -C option) NOTE: this is a Technical Preview")
        storage_group.add_argument("-C", "--cluster-lvm2", action="store_true", dest="use_cluster_lvm2",
                help="Use Cluster LVM2 (only valid together with -o or -g option) NOTE: this is a Technical Preview")
        storage_group.add_argument("-m", "--mount-point", dest="mount_point", metavar="MOUNT", default="/srv/clusterfs",
                help="Mount point for OCFS2 or GFS2 device (default is /srv/clusterfs, only valid together with -o or -g option) NOTE: this is a Technical Preview")

        options, remaining_args = parse_options(parser, args)
        if options is None or remaining_args is None:
            return

        crmsh.options.force |= options.force

        stage = ""
        if len(remaining_args):
            stage = remaining_args[0]

        # if options.geo and options.name == "hacluster":
        #    parser.error("For a geo cluster, each cluster must have a unique name (use --name to set)")
        boot_args = bootstrap.Arguments.set_args(options)
        boot_context = bootstrap.GlobalVariables(boot_args)
        boot_context.ui_context = context
        boot_context.args.stage = stage
        boot_context.args.remaining_args = remaining_args
        boot_context.cluster_is_running = ServiceManager(sh.ClusterShellAdaptorForLocalShell(sh.LocalShell())).service_is_active("pacemaker.service")
        boot_context.args.type = "init"

        bootstrap.bootstrap_init(boot_context)
        bootstrap.bootstrap_add(boot_context)

        return True

    @command.skill_level('administrator')
    def do_join(self, context, *args):
        '''
        Join this node to an existing cluster
        '''
        parser = ArgumentParser(description="""
Join the current node to an existing cluster. The
current node cannot be a member of a cluster already.
Pass any node in the existing cluster as the argument
to the -c option.""",usage="join [options] [STAGE]", epilog="""

Stage can be one of:
    ssh         Obtain SSH keys from existing cluster node (requires -c <host>)
    firewalld   Add high-availability service to firewalld
    ssh_merge   Merge root's SSH known_hosts across all nodes
    cluster     Start the cluster on this node

If stage is not specified, each stage will be invoked in sequence.

Examples:
  # Join with a cluster node
  crm cluster join -c <node> -y

  # Join with a cluster node, with the same network interface used by that node
  crm cluster join -c <node> -i eth1 -i eth2 -y
""", add_help=False, formatter_class=RawDescriptionHelpFormatter)
        parser.add_argument("-h", "--help", action="store_true", dest="help", help="Show this help message")
        parser.add_argument("-q", "--quiet", help="Be quiet (don't describe what's happening, just do it)", action="store_true", dest="quiet")
        parser.add_argument("-y", "--yes", help='Answer "yes" to all prompts (use with caution)', action="store_true", dest="yes_to_all")
        parser.add_argument('--use-ssh-agent', action=argparse.BooleanOptionalAction, dest='use_ssh_agent', default=True,
                            help="Try to use an existing key from ssh-agent (default)")

        network_group = parser.add_argument_group("Network configuration", "Options for configuring the network and messaging layer.")
        network_group.add_argument(
            "-c", "--cluster-node", metavar="[USER@]HOST", dest="cluster_node",
            help="User and host to login to an existing cluster node. The host can be specified with either a hostname or an IP.",
        )
        network_group.add_argument("-i", "--interface", dest="nic_addr_list", metavar="IF", action=CustomAppendAction, default=[], help=constants.INTERFACE_HELP)
        options, args = parse_options(parser, args)
        if options is None or args is None:
            return

        stage = ""
        if len(args) == 1:
            stage = args[0]

        join_args = bootstrap.Arguments.set_args(options)
        join_context = bootstrap.GlobalVariables(join_args)
        join_context.ui_context = context
        join_context.args.stage = stage
        join_context.cluster_is_running = ServiceManager(sh.ClusterShellAdaptorForLocalShell(sh.LocalShell())).service_is_active("pacemaker.service")
        join_context.args.type = "join"

        bootstrap.bootstrap_join(join_context)

        return True

    @command.alias("delete")
    @command.completers_repeating(compl.exclude_completed(compl.nodes))
    @command.skill_level('administrator')
    def do_remove(self, context, *args):
        '''
        Remove the given node(s) from the cluster.
        '''
        parser = ArgumentParser(description="""
Remove one or more nodes from the cluster.

This command can remove the last node in the cluster,
thus effectively removing the whole cluster. To remove
the last node, pass --force argument to crm.
""",
                usage="remove [options] [<node> ...]", add_help=False, formatter_class=RawDescriptionHelpFormatter)
        parser.add_argument("-h", "--help", action="store_true", dest="help", help="Show this help message")
        parser.add_argument("-q", "--quiet", help="Be quiet (don't describe what's happening, just do it)", action="store_true", dest="quiet")
        parser.add_argument("-y", "--yes", help='Answer "yes" to all prompts (use with caution)', action="store_true", dest="yes_to_all")
        parser.add_argument("-c", "--cluster-node", dest="cluster_node", help="IP address or hostname of cluster node which will be deleted", metavar="HOST")
        parser.add_argument("-F", "--force", dest="force", help="Remove current node", action="store_true")
        parser.add_argument("--qdevice", dest="qdevice_rm_flag", help="Remove QDevice configuration and service from cluster", action="store_true")
        options, args = parse_options(parser, args)
        if options is None or args is None:
            return

        crmsh.options.force |= options.force

        if options.cluster_node is not None and options.cluster_node not in args:
            args = list(args) + [options.cluster_node]

        rm_args = bootstrap.Arguments.set_args(options)
        rm_context = bootstrap.GlobalVariables(rm_args)
        rm_context.ui_context = context

        if len(args) == 0:
            bootstrap.bootstrap_remove(rm_context)
        else:
            for node in args:
                rm_context.args.cluster_node = node
                bootstrap.bootstrap_remove(rm_context)
                print()
        return True

    @command.skill_level('administrator')
    def do_rename(self, context, new_name):
        '''
        Rename the cluster.
        '''
        service_manager = ServiceManager()
        if not service_manager.service_is_active("corosync.service"):
            context.fatal_error("Can't rename cluster when cluster service is stopped")
        if service_manager.service_is_active("corosync-qdevice.service"):
            logger.error("Can't rename cluster when QDevice service is running")
            suggestion = '''Please run `crm cluster remove --qdevice` on any node in the cluster to remove the QDevice configuration;
Then rename the cluster;
Finally run `crm cluster init qdevice` on any node in the cluster to re-deploy the QDevice.'''
            logger.info(suggestion)
            return

        cfg = corosync.CorosyncConfig.load()
        old_name = cfg.cluster_name
        if old_name and new_name == old_name:
            context.fatal_error("Expected a different cluster name")
        logger.info("Setting totem.cluster_name to %s in corosync.conf", new_name)
        cfg.cluster_name = new_name
        cfg.save()

        nodes = utils.list_cluster_nodes_except_me()
        if len(nodes) >= 1:
            logger.info("Syncing corosync.conf to other nodes in the cluster")
            corosync.push_configuration(nodes)

        logger.info("Setting cluster-name property to %s in CIB", new_name)
        utils.set_property("cluster-name", new_name)

        if xmlutil.CrmMonXMLParser().is_non_stonith_resource_running():
            context.info("To apply the change, restart the cluster service at convenient time")
        else:
            bootstrap.restart_cluster()


    def _parse_clustermap(self, clusters):
        '''
        Helper function to parse the cluster map into a dictionary:

        name=ip; name2=ip2 -> { name: ip, name2: ip2 }
        '''
        if clusters is None:
            return None
        try:
            return dict([re.split('[=:]+', o) for o in re.split('[ ,;]+', clusters)])
        except TypeError:
            return None
        except ValueError:
            return None

    @command.name("geo_init")
    @command.alias("geo-init")
    @command.skill_level('administrator')
    def do_geo_init(self, context, *args):
        '''
        Make this cluster a geo cluster.
        Needs some information to set up.

        * cluster map: "cluster-name=ip cluster-name=ip"
        * arbitrator IP / hostname (optional)
        * list of tickets (can be empty)
        '''
        parser = ArgumentParser(description="""
Create a new geo cluster with the current cluster as the
first member. Pass the complete geo cluster topology as
arguments to this command, and then use geo-join and
geo-init-arbitrator to add the remaining members to
the geo cluster.""",
        usage="geo-init [options]", epilog="""

Cluster Description

  This is a map of cluster names to IP addresses.
  Each IP address will be configured as a virtual IP
  representing that cluster in the geo cluster
  configuration.

  Example with two clusters named paris and amsterdam:

  --clusters "paris=192.168.10.10 amsterdam=192.168.10.11"

  Name clusters using the --name parameter to
  crm bootstrap init.
""", add_help=False, formatter_class=RawDescriptionHelpFormatter)
        parser.add_argument("-h", "--help", action="store_true", dest="help", help="Show this help message")
        parser.add_argument("-q", "--quiet", help="Be quiet (don't describe what's happening, just do it)", action="store_true", dest="quiet")
        parser.add_argument("-y", "--yes", help='Answer "yes" to all prompts (use with caution)', action="store_true", dest="yes_to_all")
        parser.add_argument(
            "-a", "--arbitrator", dest="arbitrator", metavar="[USER@]HOST",
            help="Geo cluster arbitrator",
        )
        parser.add_argument("-s", "--clusters", help="Geo cluster description (see details below)", dest="clusters", metavar="DESC")
        parser.add_argument("-t", "--tickets", help="Tickets to create (space-separated)", dest="tickets", metavar="LIST")
        options, args = parse_options(parser, args)
        if options is None or args is None:
            return

        if options.clusters is None:
            errs = []
            if options.clusters is None:
                errs.append("The --clusters argument is required.")
            parser.error(" ".join(errs))

        clustermap = self._parse_clustermap(options.clusters)
        if clustermap is None:
            parser.error("Invalid cluster description format")
        ticketlist = []
        if options.tickets is not None:
            try:
                ticketlist = [t for t in re.split('[ ,;]+', options.tickets)]
            except ValueError:
                parser.error("Invalid ticket list")

        geo_args = bootstrap.Arguments.set_args(options)
        geo_context = bootstrap.GlobalVariables(geo_args)
        geo_context.args.clusters = clustermap
        geo_context.args.tickets = ticketlist
        geo_context.ui_context = context

        bootstrap.bootstrap_init_geo(geo_context)
        return True

    @command.name("geo_join")
    @command.alias("geo-join")
    @command.skill_level('administrator')
    def do_geo_join(self, context, *args):
        '''
        Join this cluster to a geo configuration.
        '''
        parser = ArgumentParser(description="""
This command should be run from one of the nodes in a cluster
which is currently not a member of a geo cluster. The geo
cluster configuration will be fetched from the provided node,
and the cluster will be added to the geo cluster.

Note that each cluster in a geo cluster needs to have a unique
name set. The cluster name can be set using the --name argument
to init, or by configuring corosync with the cluster name in
an existing cluster.""",
                usage="geo-join [options]", add_help=False, formatter_class=RawDescriptionHelpFormatter)
        parser.add_argument("-h", "--help", action="store_true", dest="help", help="Show this help message")
        parser.add_argument("-q", "--quiet", help="Be quiet (don't describe what's happening, just do it)", action="store_true", dest="quiet")
        parser.add_argument("-y", "--yes", help='Answer "yes" to all prompts (use with caution)', action="store_true", dest="yes_to_all")
        parser.add_argument("-c", "--cluster-node", metavar="[USER@]HOST", help="An already-configured geo cluster or arbitrator", dest="cluster_node")
        parser.add_argument("-s", "--clusters", help="Geo cluster description (see geo-init for details)", dest="clusters", metavar="DESC")
        parser.add_argument('--use-ssh-agent', action=argparse.BooleanOptionalAction, dest='use_ssh_agent', default=True,
                            help="Try to use an existing key from ssh-agent (default)")
        options, args = parse_options(parser, args)
        if options is None or args is None:
            return
        errs = []
        if options.cluster_node is None:
            errs.append("The --cluster-node argument is required.")
        if options.clusters is None:
            errs.append("The --clusters argument is required.")
        if len(errs) > 0:
            parser.error(" ".join(errs))
        clustermap = self._parse_clustermap(options.clusters)
        if clustermap is None:
            parser.error("Invalid cluster description format")

        geo_args = bootstrap.Arguments.set_args(options)
        geo_context = bootstrap.GlobalVariables(geo_args)
        geo_context.args.clusters = clustermap
        geo_context.ui_context = context

        bootstrap.bootstrap_join_geo(geo_context)
        return True

    @command.name("geo_init_arbitrator")
    @command.alias("geo-init-arbitrator")
    @command.skill_level('administrator')
    def do_geo_init_arbitrator(self, context, *args):
        '''
        Make this node a geo arbitrator.
        '''
        parser = ArgumentParser(description="""
Configure the current node as a geo arbitrator. The command
requires an existing geo cluster or geo arbitrator from which
to get the geo cluster configuration.""",
                usage="geo-init-arbitrator [options]", add_help=False, formatter_class=RawDescriptionHelpFormatter)
        parser.add_argument("-h", "--help", action="store_true", dest="help", help="Show this help message")
        parser.add_argument("-q", "--quiet", help="Be quiet (don't describe what's happening, just do it)", action="store_true", dest="quiet")
        parser.add_argument("-y", "--yes", help='Answer "yes" to all prompts (use with caution)', action="store_true", dest="yes_to_all")
        parser.add_argument("-c", "--cluster-node", metavar="[USER@]HOST", help="An already-configured geo cluster", dest="cluster_node")
        parser.add_argument('--use-ssh-agent', action=argparse.BooleanOptionalAction, dest='use_ssh_agent', default=True,
                            help="Try to use an existing key from ssh-agent (default)")
        options, args = parse_options(parser, args)
        if options is None or args is None:
            return

        geo_args = bootstrap.Arguments.set_args(options)
        geo_context = bootstrap.GlobalVariables(geo_args)
        geo_context.ui_context = context

        bootstrap.bootstrap_arbitrator(geo_context)
        return True

    HEALTH_COMPONENTS = ['hawk2', 'sles16', 'sbd', 'corosync']
    @command.completers(compl.choice(HEALTH_COMPONENTS))
    def do_health(self, context, *args):
        '''
        Extensive health check.
        '''
        if not args:
            return Cluster._do_health_legacy()
        parser = argparse.ArgumentParser('health')
        subparsers = parser.add_subparsers(dest='component', required=True)
        for component in Cluster.HEALTH_COMPONENTS:
            subparsers.add_parser(component).add_argument('-f', '--fix', action='store_true')
        # crm's global parser only sees -F/--force before the subcommand,
        # so only the sbd component accepts it, and only after the component
        subparsers.choices['sbd'].add_argument('-F', '--force', action='store_true')
        try:
            parsed_args, remaining_args = parser.parse_known_args(args)
        except SystemExit:
            return False
        match parsed_args.component:
            case 'hawk2':
                if remaining_args:
                    logger.error('Unknown arguments: %s', ' '.join(remaining_args))
                    return False
                nodes = utils.list_cluster_nodes()
                if parsed_args.fix:
                    if not healthcheck.feature_full_check(healthcheck.PasswordlessPrimaryUserAuthenticationFeature(), nodes):
                        try:
                            healthcheck.feature_fix(
                                healthcheck.PasswordlessPrimaryUserAuthenticationFeature(),
                                nodes,
                                utils.ask,
                            )
                        except healthcheck.FixFailure:
                            logger.error('Cannot fix automatically.')
                            return False
                    try:
                        healthcheck.feature_fix(healthcheck.PasswordlessHaclusterAuthenticationFeature(), nodes, utils.ask)
                        logger.info("hawk2: passwordless ssh authentication: OK.")
                        return True
                    except healthcheck.FixFailure:
                        logger.error("hawk2: passwordless ssh authentication: FAIL.")
                        return False
                else:
                    if healthcheck.feature_full_check(healthcheck.PasswordlessHaclusterAuthenticationFeature(), nodes):
                        logger.info("hawk2: passwordless ssh authentication: OK.")
                        return True
                    else:
                        logger.error("hawk2: passwordless ssh authentication: FAIL.")
                        logger.warning('Please run "crm cluster health hawk2 --fix"')
                        return False

            case 'sbd':
                if remaining_args:
                    logger.error('Unknown arguments: %s', ' '.join(remaining_args))
                    return False
                crmsh.options.force |= parsed_args.force
                fix = parsed_args.fix
                checker = sbd.SBDConfigChecker(corosync.CorosyncConfig.load(), quiet=fix, fix=fix)
                try:
                    result = checker.check_and_fix()
                except sbd.FixFailure as e:
                    logger.error('%s', e)
                    return False
                except sbd.FixAborted as e:
                    logger.error('%s', e)
                    logger.error('SBD: Check SBD-related configurations: FAIL.')
                    return False
                return sbd.SBDConfigChecker.log_and_return(
                    result, fix, checker.has_fixable_issue, checker.fixable_issues, checker.manual_issues
                )

            case 'sles16':
                try:
                    if parsed_args.fix:
                        migration.migrate(['sles16'] + remaining_args)
                    else:
                        return 0 == migration.check(['sles16'] + remaining_args)
                except migration.MigrationFailure as e:
                    logger.error('%s', e)
                    return False

            case 'corosync':
                corosync_parser = argparse.ArgumentParser('corosync')
                corosync_parser.add_argument('--local', action='store_true')
                corosync_parser.add_argument('--json', action='store_true')
                try:
                    corosync_args = corosync_parser.parse_args(remaining_args)
                except SystemExit:
                    return False

                results = []
                for res in corosync_healthcheck.check_health(local_only=corosync_args.local):
                    results.append(res)
                    if not corosync_args.json:
                        _print_corosync_check_result(res)

                returncode = functools.reduce(lambda a, b: a | b, (r.returncode for r in results), 0)
                if corosync_args.json:
                    json_data = {
                        "returncode": returncode,
                        "results": [dataclasses.asdict(r) for r in results]
                    }
                    json.dump(json_data, sys.stdout, ensure_ascii=False)
                    sys.stdout.write('\n')

                return 0 == returncode

            case _:
                logger.error('Unknown component: %s', parsed_args.component)
                return False

    @staticmethod
    def _do_health_legacy():
        with tempfile.TemporaryDirectory(prefix='crm_cluster_health_') as tempdir:
            report_path = os.path.join(tempdir, 'report')
            logger.info("Collecting health report in %s", report_path)
            result = subprocess.run(['crm', 'report', report_path])
            if result.returncode != 0:
                logger.error("Failed to collect health report")
                return False

            tar_candidates = glob.glob(report_path + '.tar.*')
            if not tar_candidates:
                logger.error("No report archive found")
                return False
            logger.info("Dumping analysis from the report:")
            try:
                with tarfile.open(tar_candidates[0], 'r:*') as tar:
                    analysis_member = tar.getmember("report/analysis.txt")
                    with tar.extractfile(analysis_member) as analysis_file:
                        for line in analysis_file:
                            print(line.decode('utf-8'), end='')
            except (tarfile.TarError, FileNotFoundError, KeyError) as e:
                logger.error("Failed to extract analysis from the report: %s", e, exc_info=True)
                return False
        return True

    def do_status(self, context):
        '''
        Quick cluster health status. Corosync status, DRBD status...
        '''
        print("Name: {}\n".format(get_cluster_name()))
        print("Services:")
        for svc in ["corosync", "pacemaker"]:
            info = utils.service_info(svc)
            if info:
                print("%-16s %s" % (svc, info))
            else:
                print("%-16s unknown" % (svc))

        rc, outp = ShellUtils().get_stdout(['corosync-cfgtool', '-s'], shell=False)
        if rc == 0:
            print("")
            print(outp)
        else:
            print("Failed to get corosync status")

    @command.completers_repeating(compl.choice(['10', '60', '600']))
    def do_wait_for_startup(self, context, timeout='10'):
        "usage: wait_for_startup [<timeout>]"
        t0 = time.time()
        timeout = float(timeout)
        cmd = 'crm_mon -bD1 >/dev/null 2>&1'
        ret = utils.ext_cmd(cmd)
        while ret in (107, 64) and time.time() < t0 + timeout:
            time.sleep(1)
            ret = utils.ext_cmd(cmd)
        if ret != 0:
            context.fatal_error("Timed out waiting for cluster (rc = %s)" % (ret))

    @command.skill_level('expert')
    def do_run(self, context, cmd, *nodes):
        '''
        Execute the given command on all nodes/specific node(s), report outcome
        '''
        hosts = self._resolve_target_nodes(nodes, all_nodes=True)
        for host, result in prun.prun({x: cmd for x in hosts}).items():
            if isinstance(result, prun.PRunError):
                logger.error("[%s]: %s", host, result)
            else:
                if result.returncode != 0:
                    logger.error(
                        "[%s]: Exited with error code %s. Error output: %s",
                        host, result.returncode, utils.to_ascii(result.stderr),
                    )
                else:
                    if not result.stdout:
                        logger.info("[%s]", host)
                    else:
                        logger.info("[%s]\n%s", host, utils.to_ascii(result.stdout))

    def do_copy(self, context, local_path, *nodes):
        '''
        usage: copy <path> [nodes ...]
        Copy file/directory to other cluster nodes.
        If given no nodes as arguments, copy to all other cluster nodes.
        '''
        return utils.cluster_copy_path(local_path, nodes)

    def do_diff(self, context, filename, *nodes):
        "usage: diff <filename> [--checksum] [nodes...]. Diff file across cluster."
        nodes = list(nodes)
        this_node = utils.this_node()
        checksum = False
        if len(nodes) and nodes[0] == '--checksum':
            nodes = nodes[1:]
            checksum = True
        if not nodes:
            nodes = utils.list_cluster_nodes()
        if checksum:
            utils.remote_checksum(filename, nodes, this_node)
        elif len(nodes) == 1:
            utils.remote_diff_this(filename, nodes, this_node)
        elif this_node in nodes:
            nodes.remove(this_node)
            utils.remote_diff_this(filename, nodes, this_node)
        elif len(nodes):
            utils.remote_diff(filename, nodes)

    def do_crash_test(self, context, *args):
        """
        """
        from .crash_test import main
        sys.argv[1:] = args
        main.ctx.process_name = context.command_name
        main.run(main.ctx)
        return True
