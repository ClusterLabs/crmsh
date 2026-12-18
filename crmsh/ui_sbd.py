import logging
import typing
import re
import os
from pathlib import Path

from crmsh import sbd
from crmsh import corosync
from crmsh import storage_utils
from crmsh import watchdog
from crmsh import command
from crmsh import utils, network_utils
from crmsh import bootstrap
from crmsh import completers
from crmsh import sh
from crmsh import xmlutil
from crmsh import constants
from crmsh import options
from crmsh.service_manager import ServiceManager


logger = logging.getLogger(__name__)


def sbd_device_completer(completed_list: typing.List[str]) -> typing.List[str]:
    '''
    Completion for sbd device command
    '''
    if not sbd.SBDUtils.is_using_disk_based_sbd():
        return []
    if len(completed_list) == 2:
        return ["add", "remove"]
    if len(completed_list) > 2 and completed_list[1] != "remove":
        return []

    # completer for sbd device remove
    dev_list = sbd.SBDUtils.get_sbd_device_from_config()
    not_complete_list = [dev for dev in dev_list if dev not in completed_list[2:]]
    # not allow to remove the last device
    if len(not_complete_list) == 1:
        return []
    return not_complete_list


def sbd_configure_completer(completed_list: typing.List[str]) -> typing.List[str]:
    '''
    completion for sbd configure command
    '''
    service_manager = ServiceManager()
    pcmk_is_active = service_manager.service_is_active(constants.PCMK_SERVICE)
    sbd_is_active = service_manager.service_is_active(constants.SBD_SERVICE)
    if not pcmk_is_active or not sbd_is_active:
        return []

    is_diskbased = sbd.SBDUtils.is_using_disk_based_sbd()
    is_diskless = sbd.SBDUtils.is_using_diskless_sbd()
    show_types, timeout_types = (), ()
    if is_diskbased:
        show_types = SBD.SHOW_TYPES
        if sbd.SBDUtils.is_sbd_pacemaker_enabled():
            show_types = tuple(t for t in show_types if t != "disk_backstore")
        timeout_types = SBD.DISKBASED_TIMEOUT_TYPES
    elif is_diskless:
        show_types = SBD.DISKLESS_SHOW_TYPES
        timeout_types = SBD.DISKLESS_TIMEOUT_TYPES

    if completed_list[1] == "show":
        if len(completed_list) == 3:
            return [t for t in show_types if t not in completed_list]
        else:
            return []

    parameters_pool = []
    if completed_list[1] == '':
        parameters_pool = ["show"]
    parameters_pool.extend([f"{t}-timeout=" for t in timeout_types])
    parameters_pool.append("watchdog-device=")
    parameters_pool = [
        p
        for p in parameters_pool
        if not any(c.startswith(p) for c in completed_list)
    ]
    return parameters_pool


def _handle_force_option(args):
    _force = False
    if args and args[-1] in ("-F", "--force"):
        _force = True
        args = args[:-1]
    options.force |= _force
    return args


class SBD(command.UI):
    '''
    Class for sbd sub-level

    Includes commands:
    - sbd configure
    - sbd device
    - sbd status
    - sbd purge
    '''
    name = "sbd"
    DISKBASED_TIMEOUT_TYPES = (
        "watchdog", "allocate", "loop", "msgwait", "crashdump-watchdog"
    )
    DISKLESS_TIMEOUT_TYPES = ("watchdog", "crashdump-watchdog")
    SHOW_TYPES = ("disk_metadata", "disk_backstore", "sysconfig", "property")
    DISKLESS_SHOW_TYPES = ("sysconfig", "property")
    PCMK_ATTRS = (
        "have-watchdog",
        "fencing-timeout",
        "fencing-enabled",
        "fencing-watchdog-timeout",
        "stonith-timeout",
        "stonith-enabled",
        "stonith-watchdog-timeout"
    )
    PARSE_RE = re.compile(
        # To extract key, suffix and value from these possible arguments:
        # watchdog-timeout=30
        # crashdump-watchdog-timeout=120
        # watchdog-device=/dev/watchdog
        r'([\w-]+)-([\w]+)=([\w/]+)'
    )
    # re pattern to match "-C <number>" or "-C <number> -Z"
    SBD_OPTS_RE = r'-C\s+\d+(\s+-Z)?'

    class SyntaxError(Exception):
        pass

    def __init__(self):
        self.device_list_from_config: list[str] = None
        self.device_meta_dict_runtime: dict[str, int] = None
        self.watchdog_timeout_from_config: int = None
        self.crashdump_watchdog_timeout_from_config: int = None
        self.watchdog_device_from_config: str = None
        self.service_manager: ServiceManager = None
        self.cluster_shell: sh.cluster_shell = None
        self.cluster_nodes: list[str] = None

        command.UI.__init__(self)

    def _load_attributes(self):
        if not os.path.isfile(sbd.SBDManager.SYSCONFIG_SBD):
            logger.error("SBD configuration file %s not found", sbd.SBDManager.SYSCONFIG_SBD)
            raise utils.TerminateSubCommand
        self.device_list_from_config = sbd.SBDUtils.get_sbd_device_from_config()
        self.device_meta_dict_runtime = {}
        if self.device_list_from_config:
            self.device_meta_dict_runtime = sbd.SBDUtils.get_sbd_device_metadata(self.device_list_from_config[0], timeout_only=True)
        try:
            self.watchdog_timeout_from_config = sbd.SBDTimeout.get_sbd_watchdog_timeout()
        except Exception:
            self.watchdog_timeout_from_config = None
        self.watchdog_device_from_config = watchdog.Watchdog.get_watchdog_device_from_sbd_config()
        self.crashdump_watchdog_timeout_from_config = sbd.SBDUtils.get_crashdump_watchdog_timeout()

        self.service_manager = ServiceManager()
        self.cluster_shell = sh.cluster_shell()
        self.cluster_nodes = utils.list_cluster_nodes() or [utils.this_node()]
        self.cluster_nodes = network_utils.get_reachable_node_list(self.cluster_nodes)

    def requires(self) -> bool:
        '''
        Requirements check when entering sbd sub-level
        '''
        if not utils.package_is_installed("sbd"):
            logger.error('%s', sbd.SBDManager.SBD_NOT_INSTALLED_MSG)
            return False
        return True

    def _service_is_active(self, service: str) -> bool:
        if not self.service_manager.service_is_active(service):
            logger.error("%s is not active", service)
            return False
        return True

    @property
    def configure_usage(self) -> str:
        '''
        Build usage string for sbd configure command,
        including disk-based and diskless sbd cases
        '''
        timeout_types, show_types = (), ()
        if sbd.SBDUtils.is_using_disk_based_sbd():
            timeout_types, show_types = SBD.DISKBASED_TIMEOUT_TYPES, self.SHOW_TYPES
        elif sbd.SBDUtils.is_using_diskless_sbd():
            timeout_types, show_types = SBD.DISKLESS_TIMEOUT_TYPES, self.DISKLESS_SHOW_TYPES
        else:
            return ""

        timeout_usage_str = " ".join([f"[{t}-timeout=<integer>]" for t in timeout_types])
        show_usage = f"crm sbd configure show [{'|'.join(show_types)}]"
        return f"Usage:\n{show_usage}\ncrm sbd configure {timeout_usage_str} [watchdog-device=<device|driver>] [-F|--force]\n"

    def _show_sysconfig(self) -> None:
        '''
        Show pure content of /etc/sysconfig/sbd
        '''
        with open(sbd.SBDManager.SYSCONFIG_SBD) as f:
            content_list = [
                line.strip()
                for line in f.readlines()
                if not line.startswith("#") and line.strip()
            ]
        if content_list:
            logger.info("crm sbd configure show sysconfig")
        for line in content_list:
            if line.startswith("SBD_WATCHDOG_TIMEOUT") and bool(self.device_list_from_config):
                continue
            print(line)

    def _show_disk_metadata(self) -> None:
        '''
        Show sbd disk metadata for each configured device
        '''
        if self.device_list_from_config:
            logger.info("crm sbd configure show disk_metadata")
        for dev in self.device_list_from_config:
            print(sbd.SBDUtils.get_sbd_device_metadata_raw(dev))

    def _show_disk_backstore(self) -> None:
        """
        Show SBD and storage timeout values not covered by disk metadata.
        """
        if not self.device_list_from_config:
            logger.warning("No sbd disk configured")
            return
        logger.info("crm sbd configure show disk_backstore")
        dev = storage_utils.pick_backstore_device(self.device_list_from_config)
        if storage_utils.is_multipath_device(dev):
            max_polling_interval = storage_utils.get_multipath_max_polling_interval(dev)
            if max_polling_interval is not None:
                print(f"multipath max_polling_interval: {max_polling_interval}")
            checker_timeout = storage_utils.get_multipath_checker_timeout(dev)
            if checker_timeout is not None:
                print(f"multipath checker_timeout     : {checker_timeout}")
        if storage_utils.is_scsi_device(dev):
            print(f"SCSI timeout                  : {storage_utils.get_scsi_timeout(dev)}")
        print(f"SBD servant restart interval  : {sbd.SBDTimeout.get_sbd_servant_restart_interval()}")

    def _show_property(self) -> None:
        '''
        Show sbd-related properties from cluster and systemd
        '''
        out = self.cluster_shell.get_stdout_or_raise_error("crm configure show")

        logger.info("crm sbd configure show property")
        regex = f"({'|'.join(self.PCMK_ATTRS)})=(\\S+)"
        matches = re.findall(regex, out)
        for match in matches:
            print(f"{match[0]}={match[1]}")

        cmd = "crm configure show related:fence_sbd"
        out = self.cluster_shell.get_stdout_or_raise_error(cmd)
        if out:
            print()
            logger.info('%s', cmd)
            print(out)

        print()
        logger.info('%s', sbd.SBDTimeout.SHOW_SBD_START_TIMEOUT_CMD)
        systemd_start_timeout = sbd.SBDTimeout.get_sbd_systemd_start_timeout()
        print(f"TimeoutStartUSec={systemd_start_timeout}")

    def _configure_show(self, args) -> None:
        check_rc = sbd.CheckResult
        if len(args) > 2:
            raise self.SyntaxError("Invalid argument")
        elif len(args) == 2:
            match args[1]:
                case "disk_metadata":
                    self._show_disk_metadata()
                case "sysconfig":
                    self._show_sysconfig()
                case "disk_backstore":
                    self._show_disk_backstore()
                case "property":
                    self._show_property()
                case _:
                    raise self.SyntaxError(f"Unknown argument: {args[1]}")
        else:
            self._show_disk_metadata()
            if self.device_list_from_config:
                print()
                if not sbd.SBDUtils.is_sbd_pacemaker_enabled():
                    self._show_disk_backstore()
                    print()
            self._show_sysconfig()
            print()
            self._show_property()

        print()
        return SBD.check_sbd_health()

    @staticmethod
    def check_sbd_health() -> bool:
        checker = sbd.SBDConfigChecker(corosync.CorosyncConfig.load())
        try:
            check_rc = checker.check_and_fix()
        except sbd.FixAborted as e:
            logger.error('%s', e)
            return False
        return sbd.SBDConfigChecker.log_and_return(
            check_rc,
            fixable=checker.has_fixable_issue,
            fixable_issues=checker.fixable_issues,
            manual_issues=checker.manual_issues,
        )

    def _parse_args(self, args: tuple[str, ...]) -> dict[str, int|str]:
        '''
        Parse arguments and verify them
        '''
        parameter_dict = {}
        if self.device_list_from_config:
            timeout_types = self.DISKBASED_TIMEOUT_TYPES
        else:
            timeout_types = self.DISKLESS_TIMEOUT_TYPES

        corosync_cfg = corosync.CorosyncConfig.load()
        for arg in args:
            match = self.PARSE_RE.match(arg)
            if not match:
                raise self.SyntaxError(f"Invalid argument: {arg}")
            key, suffix, value = match.groups()
            # timeout related parameters
            if key in timeout_types and suffix and suffix == "timeout":
                if not value.isdigit():
                    raise self.SyntaxError(f"Invalid timeout value: {value}")
                min_value = sbd.SBDTimeout.get_timeout_minimum_value(
                    key,
                    corosync_cfg,
                    diskless=not bool(self.device_list_from_config)
                )
                if int(value) < min_value:
                    raise ValueError(f"The minimum value for {key}-timeout is {min_value}")
                parameter_dict[key] = int(value)
            # watchdog device parameter
            elif key == "watchdog" and suffix == "device":
                parameter_dict["watchdog-device"] = value
            else:
                raise self.SyntaxError(f"Unknown argument: {arg}")

        watchdog_device = parameter_dict.get("watchdog-device")
        parameter_dict["watchdog-device"] = watchdog.Watchdog.get_watchdog_device(watchdog_device)

        logger.debug("Parsed arguments: %s", parameter_dict)
        return parameter_dict

    @staticmethod
    def _adjust_timeout_dict(timeout_dict: dict) -> dict:
        watchdog_timeout = timeout_dict.get("watchdog")
        msgwait_timeout = timeout_dict.get("msgwait")
        if watchdog_timeout and msgwait_timeout and msgwait_timeout < 2*watchdog_timeout:
            logger.warning("It's recommended to set msgwait timeout >= 2*watchdog timeout")
            return timeout_dict
        if watchdog_timeout and not msgwait_timeout:
            timeout_dict["msgwait"] = 2*watchdog_timeout
            logger.info("No 'msgwait-timeout' specified in the command, use 2*watchdog timeout: %s", 2*watchdog_timeout)
            return timeout_dict
        if msgwait_timeout and not watchdog_timeout:
            watchdog_timeout = msgwait_timeout//2
            timeout_dict["watchdog"] = watchdog_timeout
            logger.info("No 'watchdog-timeout' specified in the command, use msgwait timeout/2: %s", watchdog_timeout)
            return timeout_dict
        return timeout_dict

    def _set_sbd_opts(self, crashdump_watchdog_timeout=None, restore=False, diskless=False) -> dict:
        update_dict = {}

        if restore:
            sbd_opts = sbd.SBDUtils.get_sbd_value_from_config("SBD_OPTS")
            if sbd_opts and re.search(self.SBD_OPTS_RE, sbd_opts):
                sbd_opts = re.sub(self.SBD_OPTS_RE, '', sbd_opts)
                update_dict["SBD_OPTS"] = ' '.join(sbd_opts.split())

        elif crashdump_watchdog_timeout:
            value_for_diskless = " -Z" if diskless else ""
            value_for_sbd_opts = f"-C {crashdump_watchdog_timeout}{value_for_diskless}"
            sbd_opts = sbd.SBDUtils.get_sbd_value_from_config("SBD_OPTS")
            if sbd_opts:
                sbd_opts = re.sub(self.SBD_OPTS_RE, '', sbd_opts)
            update_dict["SBD_OPTS"] = f"{' '.join(sbd_opts.split())} {value_for_sbd_opts}" if sbd_opts else value_for_sbd_opts

        return update_dict

    def _is_crashdump_configured(self) -> bool:
        sbd_timeout_action_configured = sbd.SBDUtils.get_sbd_value_from_config("SBD_TIMEOUT_ACTION")
        return sbd_timeout_action_configured and "crashdump" in sbd_timeout_action_configured

    def _check_kdump_service(self):
        no_kdump = False
        for node in self.cluster_nodes:
            if not self.service_manager.service_is_active("kdump.service", node):
                logger.warning("Kdump service is not active on %s", node)
                no_kdump = True
        if no_kdump:
            logger.warning("Kdump service is required for crashdump")

    def _should_configure_crashdump(
            self,
            crashdump_watchdog_timeout,
            watchdog_timeout,
            diskless=False
        ) -> bool:
        if not crashdump_watchdog_timeout and not self.crashdump_watchdog_timeout_from_config:
            return False
        ct_updated = crashdump_watchdog_timeout and \
                crashdump_watchdog_timeout != self.crashdump_watchdog_timeout_from_config
        watchdog_timeout_configured = self.watchdog_timeout_from_config if diskless \
                else self.device_meta_dict_runtime.get("watchdog")
        wt_updated = watchdog_timeout and watchdog_timeout != watchdog_timeout_configured
        return ct_updated or wt_updated

    def _configure_diskbase(self, parameter_dict: dict):
        '''
        Configure disk-based SBD based on input parameters and runtime config
        '''
        sbd.SBDUtils.verify_sbd_device(self.device_list_from_config, self.cluster_nodes)

        update_dict = {}
        watchdog_device = parameter_dict.get("watchdog-device")
        if watchdog_device != self.watchdog_device_from_config:
            update_dict["SBD_WATCHDOG_DEV"] = watchdog_device

        timeout_dict = {
            k: v for k, v in parameter_dict.items()
            if k in self.DISKBASED_TIMEOUT_TYPES and k != "crashdump-watchdog"
        }
        timeout_dict = self._adjust_timeout_dict(timeout_dict)
        # merge runtime timeout dict into parameter timeout dict without overwriting
        timeout_dict = {**self.device_meta_dict_runtime, **timeout_dict}

        configure_crashdump = False
        crashdump_watchdog_timeout = parameter_dict.get("crashdump-watchdog", self.crashdump_watchdog_timeout_from_config)
        if self._should_configure_crashdump(crashdump_watchdog_timeout, timeout_dict.get("watchdog")):
            configure_crashdump = True
            self._check_kdump_service()
            timeout_dict["msgwait"] = 2*timeout_dict["watchdog"] + crashdump_watchdog_timeout
            logger.info("Set msgwait-timeout to 2*watchdog-timeout + crashdump-watchdog-timeout: %s", timeout_dict["msgwait"])
            result_dict = self._set_sbd_opts(crashdump_watchdog_timeout)
            update_dict = {**update_dict, **result_dict}

        devices_consistent = sbd.SBDUtils.check_devices_metadata_consistent(self.device_list_from_config, quiet=True)
        if timeout_dict == self.device_meta_dict_runtime and not update_dict and devices_consistent:
            logger.info("No change in SBD configuration")
            return

        sbd_manager = sbd.SBDManager(
            device_list_to_init=self.device_list_from_config,
            timeout_dict=timeout_dict,
            update_dict=update_dict,
            crashdump_mode="set" if configure_crashdump else None
        )
        sbd_manager.init_and_deploy_sbd()
        
    def _configure_diskless(self, parameter_dict: dict):
        '''
        Configure diskless SBD based on input parameters and runtime config
        '''
        update_dict = {}

        watchdog_timeout = parameter_dict.get("watchdog")
        if watchdog_timeout and watchdog_timeout != self.watchdog_timeout_from_config:
            update_dict["SBD_WATCHDOG_TIMEOUT"] = str(watchdog_timeout)
        watchdog_device = parameter_dict.get("watchdog-device")
        if watchdog_device != self.watchdog_device_from_config:
            update_dict["SBD_WATCHDOG_DEV"] = watchdog_device

        configure_crashdump = False
        crashdump_watchdog_timeout = parameter_dict.get("crashdump-watchdog", self.crashdump_watchdog_timeout_from_config)
        if self._should_configure_crashdump(crashdump_watchdog_timeout, watchdog_timeout, diskless=True):
            configure_crashdump = True
            self._check_kdump_service()
            result_dict = self._set_sbd_opts(crashdump_watchdog_timeout, diskless=True)
            update_dict = {**update_dict, **result_dict}
        if not update_dict:
            logger.info("No change in SBD configuration")
            return

        restart_first = False
        if watchdog_timeout:
            expected_fencing_watchdog_timeout = sbd.SBDTimeout.get_fencing_watchdog_timeout_expected(
                crashdump_watchdog_timeout,
                watchdog_timeout
            )
            # If the expected fencing-watchdog-timeout is smaller than runtime SBD_WATCHDOG_TIMEOUT, restart cluster first
            if expected_fencing_watchdog_timeout < self.watchdog_timeout_from_config:
                restart_first = True

        sbd_manager = sbd.SBDManager(
            update_dict=update_dict,
            diskless_sbd=True,
            crashdump_mode="set" if configure_crashdump else None
        )
        sbd_manager.init_and_deploy_sbd(restart_first)

    def _device_add(self, devices_to_add: typing.List[str]):
        '''
        Implement sbd device add command, add devices to sbd configuration
        '''
        all_device_list = self.device_list_from_config + devices_to_add
        sbd.SBDUtils.verify_sbd_device(all_device_list, self.cluster_nodes)

        devices_to_init, _ = sbd.SBDUtils.handle_input_sbd_devices(
            devices_to_add,
            self.device_list_from_config
        )

        # The new devices may require larger timeouts (e.g. a multipath device
        # added to SCSI ones); initialize all devices once with the expected values
        timeout_dict = self.device_meta_dict_runtime
        expected_watchdog, expected_msgwait = sbd.SBDTimeout.get_sbd_metadata_expected(
            corosync.CorosyncConfig.load(), all_device_list
        )
        if expected_watchdog > timeout_dict.get("watchdog", 0) or expected_msgwait > timeout_dict.get("msgwait", 0):
            logger.info("Adjusting sbd msgwait to %d, watchdog timeout to %d", expected_msgwait, expected_watchdog)
            timeout_dict = {"watchdog": expected_watchdog, "msgwait": expected_msgwait}
            devices_to_init = all_device_list

        logger.info("Append devices: %s", ';'.join(devices_to_add))
        update_dict = {"SBD_DEVICE": ";".join(all_device_list)}
        sbd_manager = sbd.SBDManager(
            device_list_to_init=devices_to_init,
            update_dict=update_dict,
            timeout_dict=timeout_dict
        )
        sbd_manager.init_and_deploy_sbd()

    def _device_remove(self, devices_to_remove: typing.List[str]):
        '''
        Implement sbd device remove command, remove devices from sbd configuration
        '''
        sbd.SBDUtils.verify_sbd_device(self.device_list_from_config, self.cluster_nodes)

        config_device_by_path = {Path(dev).resolve(): dev for dev in self.device_list_from_config}
        devices_to_remove_from_config = []
        for dev in devices_to_remove:
            config_dev = config_device_by_path.get(Path(dev).resolve())
            if config_dev is None:
                raise ValueError(f"Device {dev} is not configured")
            devices_to_remove_from_config.append(config_dev)
        # To keep the order of devices during removal
        left_device_list = [dev for dev in self.device_list_from_config if dev not in devices_to_remove_from_config]
        if len(left_device_list) == 0:
            raise ValueError("Not allowed to remove all devices")

        logger.info("Remove devices: %s", ';'.join(devices_to_remove_from_config))
        update_dict = {"SBD_DEVICE": ";".join(left_device_list)}
        with utils.leverage_maintenance_mode() as enabled:
            if not utils.able_to_restart_cluster(enabled):
                return
            sbd.SBDManager.update_sbd_configuration(update_dict)
            bootstrap.restart_cluster()

    @command.completers_repeating(sbd_device_completer)
    def do_device(self, context, *args) -> bool:
        '''
        Implement sbd device command
        '''
        self._load_attributes()
        if not self._service_is_active(constants.PCMK_SERVICE):
            return False
        if not sbd.SBDUtils.is_using_disk_based_sbd():
            logger.error("Only works for disk-based SBD")
            logger.info("Please use 'crm cluster init sbd -s <dev1> [-s <dev2> [-s <dev3>]]' to configure the disk-based SBD first")
            return False

        args = _handle_force_option(args)
        try:
            if not args:
                raise self.SyntaxError("No argument")
            if args[0] not in ("add", "remove"):
                raise self.SyntaxError(f"Invalid argument: {args[0]}")
            if len(args) < 2:
                raise self.SyntaxError("No device specified")

            utils.check_all_nodes_reachable("configuring SBD device")

            logger.info("Configured sbd devices: %s", ';'.join(self.device_list_from_config))
            if len(args) == 2 and ";" in args[1]:
                device_list_from_args = args[1].split(";")
            else:
                device_list_from_args = list(args[1:])
            match args[0]:
                case "add":
                    self._device_add(device_list_from_args)
                case "remove":
                    self._device_remove(device_list_from_args)
            return True

        except self.SyntaxError as e:
            logger.error('%s', str(e))
            logger.info("Usage: crm sbd device <add|remove> <device>...")
            return False

    @command.completers_repeating(sbd_configure_completer)
    def do_configure(self, context, *args) -> bool:
        '''
        Implement sbd configure command
        '''
        args = _handle_force_option(args)
        try:
            self._load_attributes()
            if not args:
                raise self.SyntaxError("No argument")
            if args[0] == "show":
                return self._configure_show(args)
            for service in (constants.PCMK_SERVICE, constants.SBD_SERVICE):
                if not self._service_is_active(service):
                    return False

            utils.check_all_nodes_reachable("configuring SBD")

            parameter_dict = self._parse_args(args)
            if sbd.SBDUtils.is_using_disk_based_sbd():
                self._configure_diskbase(parameter_dict)
            elif sbd.SBDUtils.is_using_diskless_sbd():
                self._configure_diskless(parameter_dict)
            return True

        except self.SyntaxError as e:
            logger.error('%s', str(e))
            usage = self.configure_usage
            if usage:
                print(usage)
            return False

    def _purge_crashdump(self):
        '''
        Purge crashdump configuration from SBD by leveraging maintenance mode
        '''
        timeout_dict, update_dict = {}, {}
        if self.device_list_from_config:
            sbd.SBDUtils.verify_sbd_device(self.device_list_from_config, self.cluster_nodes)
            timeout_dict["watchdog"] = self.device_meta_dict_runtime.get("watchdog")
            timeout_dict["msgwait"] = 2 * timeout_dict["watchdog"]
            logger.info("Set msgwait-timeout to 2*watchdog-timeout: %s", timeout_dict["msgwait"])
        update_dict = self._set_sbd_opts(restore=True)

        sbd_manager = sbd.SBDManager(
            device_list_to_init=self.device_list_from_config if self.device_list_from_config else None,
            timeout_dict=timeout_dict,
            update_dict=update_dict,
            crashdump_mode="restore"
        )
        sbd_manager.init_and_deploy_sbd()

    def _purge_sbd(self):
        '''
        Purge SBD from cluster by leveraging maintenance mode
        '''
        with utils.leverage_maintenance_mode() as enabled:
            if not utils.able_to_restart_cluster(enabled):
                return False
            sbd.purge_sbd_from_cluster()
            bootstrap.restart_cluster()

    @command.completers(completers.choice(['crashdump']))
    def do_purge(self, context, *args) -> bool:
        '''
        Implement sbd purge command
        '''
        self.service_manager = ServiceManager()
        if not self._service_is_active(constants.SBD_SERVICE):
            return False

        args = _handle_force_option(args)
        purge_crashdump = False
        if args:
            if args[0] == "crashdump":
                if not self._is_crashdump_configured():
                    logger.error("SBD crashdump is not configured")
                    return False
                purge_crashdump = True
            else:
                logger.error("Invalid argument: %s", ' '.join(args))
                logger.info("Usage: crm sbd purge [crashdump] [-F|--force]")
                return False

        msg = "purging SBD crashdump" if purge_crashdump else "purging SBD"
        utils.check_all_nodes_reachable(msg)
        if purge_crashdump:
            self._load_attributes()
            self._purge_crashdump()
        else:
            self._purge_sbd()

        return True

    def _print_sbd_type(self):
        if not self.service_manager.service_is_active(constants.SBD_SERVICE):
            return
        print("# Type of SBD:")
        if self.device_list_from_config:
            print("Disk-based SBD configured")
        else:
            print("Diskless SBD configured")
        print()

    def _print_sbd_status(self):
        padding = 2
        status_len = 8
        max_node_len = max(len(node) for node in self.cluster_nodes) + padding

        print(f"# Status of {constants.SBD_SERVICE}:")
        print(f"{'Node':<{max_node_len}}|{'Active':<{status_len}}|{'Enabled':<{status_len}}|Since")
        for node in self.cluster_nodes:
            is_active = self.service_manager.service_is_active(constants.SBD_SERVICE, node)
            is_active_str = "YES" if is_active else "NO"
            is_enabled = self.service_manager.service_is_enabled(constants.SBD_SERVICE, node)
            is_enabled_str = "YES" if is_enabled else "NO"
            systemd_property = "ActiveEnterTimestamp" if is_active else "ActiveExitTimestamp"
            since_str_prefix = "active since" if is_active else "disactive since"
            systemctl_show_cmd = f"systemctl show {constants.SBD_SERVICE} --property={systemd_property} --value"
            since = self.cluster_shell.get_stdout_or_raise_error(systemctl_show_cmd, node) or "N/A"
            print(f"{node:<{max_node_len}}|{is_active_str:<{status_len}}|{is_enabled_str:<{status_len}}|{since_str_prefix}: {since}")
        print()

    def _print_watchdog_info(self):
        padding = 2
        max_node_len = max(len(node) for node in self.cluster_nodes) + padding
        device_list, driver_list, kernel_timeout_list = [], [], []

        for node in self.cluster_nodes:
            out = self.cluster_shell.get_stdout_or_raise_error(watchdog.Watchdog.QUERY_CMD, node)
            watchdog_info = watchdog.Watchdog.get_watchdog_info(out, sbd_only=True)
            if watchdog_info:
                device = next(iter(watchdog_info))
                driver = watchdog_info[device]
                kernel_timeout = self.cluster_shell.get_stdout_or_raise_error("cat /proc/sys/kernel/watchdog_thresh", node)
            else:
                device, driver, kernel_timeout = "N/A", "N/A", "N/A"
            device_list.append(device)
            driver_list.append(driver)
            kernel_timeout_list.append(kernel_timeout)

        print("# Watchdog info:")
        max_dev_len = max(len(dev) for dev in device_list+["Device"]) + padding
        max_driver_len = max(len(driver) for driver in driver_list+["Driver"]) + padding
        print(f"{'Node':<{max_node_len}}|{'Device':<{max_dev_len}}|{'Driver':<{max_driver_len}}|Kernel Timeout")
        for i, node in enumerate(self.cluster_nodes):
            print(f"{node:<{max_node_len}}|{device_list[i]:<{max_dev_len}}|{driver_list[i]:<{max_driver_len}}|{kernel_timeout_list[i]}")
        print()

    def _print_sbd_agent_status(self):
        for node in self.cluster_nodes:
            crm_mon_xml_parser = xmlutil.CrmMonXMLParser(node)
            if crm_mon_xml_parser.is_resource_configured(sbd.SBDManager.SBD_RA):
                print("# Status of fence_sbd:")
                sbd_id_list = crm_mon_xml_parser.get_resource_id_list_via_type(sbd.SBDManager.SBD_RA)
                for sbd_id in sbd_id_list:
                    rc, output = self.cluster_shell.get_rc_output_without_input(node, f"crm resource status {sbd_id}")
                    if output:
                        print(output)
                return

    def _print_sbd_cgroup_status(self):
        scripts_in_shell = '''#!/bin/bash
cgroup_procs_file="/sys/fs/cgroup/system.slice/sbd.service/cgroup.procs"
if [ ! -f "$cgroup_procs_file" ]; then
    exit
fi
pids=$(cat "$cgroup_procs_file")
for pid in $pids; do
    cmdline_file="/proc/$pid/cmdline"
    if [ -f "$cmdline_file" ]; then
        cmdline=$(tr '\0' ' ' < "$cmdline_file")
        if [[ "$cmdline" == *"slot:"* ]]; then
            echo "├─$pid \"$cmdline\""
        fi
    fi
done
        '''
        for node in self.cluster_nodes:
            out = self.cluster_shell.get_stdout_or_raise_error(scripts_in_shell, node)
            if out:
                print(f"# Status of the sbd disk watcher process on {node}:")
                print(out + "\n")

    def do_status(self, context) -> bool:
        '''
        Implement sbd status command
        '''
        self._load_attributes()
        self._print_sbd_type()
        self._print_sbd_status()
        self._print_sbd_cgroup_status()
        self._print_watchdog_info()
        self._print_sbd_agent_status()
        return SBD.check_sbd_health()
