import os
import re
import typing
import shutil
import time
import shlex
import logging
from enum import Enum, IntEnum, auto
from . import utils, sh, storage_utils
from . import bootstrap
from . import log
from . import constants
from . import corosync
from . import options
from . import xmlutil
from . import watchdog
from . import cibquery
from . import qdevice
from .service_manager import ServiceManager
from .sh import ShellUtils

logger = logging.getLogger(__name__)
logger_utils = log.LoggerUtils(logger)


class SBDUtils:
    """
    Consolidate sbd related utility methods
    """
    @staticmethod
    def get_sbd_device_metadata_raw(dev, remote=None) -> str:
        """
        Get raw metadata info from sbd device header
        Raise ValueError if the command fails or the output is empty
        """
        cmd = f"sbd -d {shlex.quote(dev)} dump"
        out = sh.cluster_shell().get_stdout_or_raise_error(cmd, remote)
        if not out: # might not possible, but just in case to avoid further parsing error
            raise ValueError(f"Cannot get metadata from SBD device {dev} on {remote or utils.this_node()}")
        return out

    @staticmethod
    def get_sbd_device_metadata(dev, timeout_only=False, remote=None) -> dict:
        """
        Extract metadata from sbd device header
        """
        sbd_info = {}
        pattern = r"UUID\s+:\s+(\S+)|Timeout\s+\((\w+)\)\s+:\s+(\d+)"
        out = SBDUtils.get_sbd_device_metadata_raw(dev, remote)
        matches = re.findall(pattern, out)
        for uuid, timeout_type, timeout_value in matches:
            if uuid and not timeout_only:
                sbd_info["uuid"] = uuid
            elif timeout_type and timeout_value:
                sbd_info[timeout_type] = int(timeout_value)

        if "msgwait" not in sbd_info:
            raise ValueError(f"Cannot find msgwait timeout in sbd device {dev}")
        if "watchdog" not in sbd_info:
            raise ValueError(f"Cannot find watchdog timeout in sbd device {dev}")

        return sbd_info

    @staticmethod
    def get_device_uuid(dev, node=None) -> str|None:
        """
        Get UUID for specific device and node
        """
        metadata_info = SBDUtils.get_sbd_device_metadata(dev, remote=node)
        return metadata_info.get("uuid")

    @staticmethod
    def compare_device_uuid(dev, node_list):
        """
        Compare local sbd device UUID with other node's sbd device UUID
        """
        if not node_list:
            return
        local_uuid = SBDUtils.get_device_uuid(dev)
        if not local_uuid:
            raise ValueError(f"Cannot get sbd device UUID for {dev} on {utils.this_node()}")
        for node in node_list:
            if node == utils.this_node():
                continue
            remote_uuid = SBDUtils.get_device_uuid(dev, node)
            if not remote_uuid:
                raise ValueError(f"Cannot get sbd device UUID for {dev} on {node}")
            if local_uuid != remote_uuid:
                raise ValueError(f"Device {dev} doesn't have the same UUID with {node}")

    @staticmethod
    def verify_sbd_device(dev_list, node_list=None, compare_uuid=False):
        if len(dev_list) > SBDManager.SBD_DEVICE_MAX:
            raise ValueError(f"Maximum number of SBD device is {SBDManager.SBD_DEVICE_MAX}")

        for dev in dev_list:
            failed_nodes = storage_utils.get_non_block_device_nodes(dev, node_list)
            if failed_nodes:
                raise ValueError(f"{dev} is not a block device on {', '.join(failed_nodes)}")

            storage_utils.MultipathInspector.check_device_under_multipath(dev)

            if compare_uuid:
                SBDUtils.compare_device_uuid(dev, node_list)

        storage_utils.detect_duplicate_device_path(dev_list)

    @staticmethod
    def get_sbd_value_from_config(key):
        """
        Get value from /etc/sysconfig/sbd
        """
        return utils.parse_sysconfig(SBDManager.SYSCONFIG_SBD).get(key)

    @staticmethod
    def get_sbd_opts_int_value(option: str) -> typing.Optional[int]:
        """
        Get the integer value of an option, like "-t 5", from SBD_OPTS in /etc/sysconfig/sbd
        Return None if SBD_OPTS is not set or doesn't contain the option
        """
        sbd_opts = SBDUtils.get_sbd_value_from_config("SBD_OPTS")
        if not sbd_opts:
            return None
        opts_list = shlex.split(sbd_opts)
        for index, opt in enumerate(opts_list):
            if opt == option:
                if index + 1 >= len(opts_list):
                    raise ValueError(f"Cannot get the value of {option} in SBD_OPTS")
                return int(opts_list[index + 1])
        return None

    @staticmethod
    def get_sbd_opts_list() -> list[str]:
        """
        Get SBD_OPTS in /etc/sysconfig/sbd as a list
        """
        sbd_opts = SBDUtils.get_sbd_value_from_config("SBD_OPTS")
        if not sbd_opts:
            return []
        try:
            return shlex.split(sbd_opts)
        except ValueError:
            return sbd_opts.split()

    @staticmethod
    def is_sbd_pacemaker_enabled() -> bool:
        """
        Check if SBD_PACEMAKER is enabled, which is the default

        -P in SBD_OPTS enables it and -PP disables it, they override the value of SBD_PACEMAKER
        """
        opts_list = SBDUtils.get_sbd_opts_list()
        if "-PP" in opts_list:
            return False
        if "-P" in opts_list:
            return True
        value = SBDUtils.get_sbd_value_from_config("SBD_PACEMAKER")
        return not value or value in ("yes", "true")

    @staticmethod
    def get_crashdump_watchdog_timeout() -> typing.Optional[int]:
        return SBDUtils.get_sbd_opts_int_value("-C")

    @staticmethod
    def get_sbd_device_from_config():
        """
        Get sbd device list from config
        """
        res = SBDUtils.get_sbd_value_from_config("SBD_DEVICE")
        return res.split(';') if res else []

    @staticmethod
    def is_using_diskless_sbd():
        """
        Check if using diskless SBD
        """
        if not ServiceManager().service_is_active(constants.SBD_SERVICE):
            return False
        return not bool(SBDUtils.get_sbd_device_from_config())

    @staticmethod
    def is_using_disk_based_sbd():
        """
        Check if using disk-based SBD
        """
        if not ServiceManager().service_is_active(constants.SBD_SERVICE):
            return False
        return bool(SBDUtils.get_sbd_device_from_config())

    @staticmethod
    def has_sbd_device_already_initialized(dev) -> bool:
        """
        Check if sbd device already initialized
        """
        cmd = "sbd -d {} dump".format(shlex.quote(dev))
        rc, _, _ = ShellUtils().get_stdout_stderr(cmd)
        return rc == 0

    @staticmethod
    def no_overwrite_device_check(dev) -> bool:
        """
        Check if device already initialized and ask if need to overwrite
        """
        initialized = SBDUtils.has_sbd_device_already_initialized(dev)
        return initialized and \
                not bootstrap.confirm(f"{dev} has already been initialized by SBD - overwrite?")

    @staticmethod
    def check_devices_metadata_consistent(dev_list, quiet=False) -> bool:
        """
        Check if all devices have the same metadata
        """
        consistent = True
        if len(dev_list) < 2:
            return consistent
        first_dev_metadata = SBDUtils.get_sbd_device_metadata(dev_list[0], timeout_only=True)
        for dev in dev_list[1:]:
            this_dev_metadata = SBDUtils.get_sbd_device_metadata(dev, timeout_only=True)
            if this_dev_metadata != first_dev_metadata:
                if not quiet:
                    logger.error("Device %s doesn't have the same metadata as %s", dev, dev_list[0])
                consistent = False
        return consistent

    @staticmethod
    def handle_input_sbd_devices(dev_list, dev_list_from_config=None):
        """
        Given a list of devices, split them into two lists:
        - overwrite_list: devices that need to be overwritten
        - no_overwrite_list: devices that don't need to be overwritten

        Raise TerminateSubCommand if the metadata of no_overwrite_list is not consistent
        """
        no_overwrite_list = dev_list_from_config or []
        overwrite_list = []

        for dev in dev_list:
            if SBDUtils.no_overwrite_device_check(dev):
                no_overwrite_list.append(dev)
            else:
                overwrite_list.append(dev)

        if no_overwrite_list and not SBDUtils.check_devices_metadata_consistent(no_overwrite_list):
            raise utils.TerminateSubCommand

        return overwrite_list, no_overwrite_list

    @staticmethod
    def diskbased_sbd_configured() -> bool:
        return bool(SBDUtils.get_sbd_device_from_config())

    @staticmethod
    def diskless_sbd_configured() -> bool:
        value = utils.get_property("fencing-watchdog-timeout")
        return value and utils.crm_msec(value) > 0

    @staticmethod
    def get_fence_sbd_parameters() -> list[dict]:
        configure_show_output = sh.cluster_shell().get_stdout_or_raise_error("crm configure show xml")
        configure_show_in_xml = xmlutil.text2elem(configure_show_output)
        ra_inst = cibquery.ResourceAgent("stonith", "", "fence_sbd")
        res_id_list = cibquery.get_primitives_with_ra(configure_show_in_xml, ra_inst)

        parameter_list = []
        for res in res_id_list:
            parameter_list.append({
                "resource_id": res,
                "crashdump": cibquery.get_parameter_value(configure_show_in_xml, res, "crashdump"),
                "pcmk_delay_max": cibquery.get_parameter_value(configure_show_in_xml, res, "pcmk_delay_max"),
            })
        return parameter_list


class SBDTimeout(object):
    """
    Consolidate sbd related timeout methods and constants
    """
    SBD_WATCHDOG_TIMEOUT_DEFAULT = 5
    SBD_WATCHDOG_TIMEOUT_DEFAULT_S390 = 15
    SBD_WATCHDOG_TIMEOUT_DEFAULT_WITH_QDEVICE = 35
    SBD_SERVANT_RESTART_INTERVAL_DEFAULT = 5
    QDEVICE_SYNC_TIMEOUT_MARGIN = 5
    SHOW_SBD_START_TIMEOUT_CMD = "systemctl daemon-reload; systemctl show -p TimeoutStartUSec sbd.service --value"
    SHOW_DEFAULT_START_TIMEOUT_CMD = "systemctl show -p DefaultTimeoutStartUSec --value"

    def __init__(
            self,
            diskless_sbd: bool,
            quiet: bool,
            context: typing.Optional[bootstrap.GlobalVariables] = None,
            sbd_devices: typing.Optional[typing.List[str]] = None,
    ):
        """
        Init function
        """
        self.context = context
        self.disk_based = not diskless_sbd
        self.sbd_devices = sbd_devices or []
        self.sbd_msgwait = None
        self.fencing_timeout = None
        self.sbd_watchdog_timeout = self.SBD_WATCHDOG_TIMEOUT_DEFAULT
        self.fencing_watchdog_timeout = None
        self.two_node_without_qdevice = False
        self.crashdump_watchdog_timeout = None
        self.sbd_msgwait_expected = None
        self.sbd_watchdog_timeout_expected = None
        self.quiet = quiet
        if self.context:
            self.quiet = self.context.args.quiet
        self.logger = log.QuietLoggerAdapter(logger, quiet=lambda: self.quiet)
        if self.context:
            self._initialize_timeout_from_bootstrap()

    def _initialize_timeout_from_bootstrap(self):
        self._set_sbd_watchdog_timeout()
        if not self.disk_based:
            self._adjust_sbd_watchdog_timeout_with_diskless_and_qdevice()
        else:
            self._adjust_sbd_watchdog_timeout_with_disk_backstore()
            self._adjust_sbd_watchdog_timeout_with_disk_based_and_qdevice()
            self._set_sbd_msgwait()

    def _set_sbd_watchdog_timeout(self):
        """
        Set sbd_watchdog_timeout from profiles.yml if exists
        Then adjust it if in s390 environment
        """
        if "sbd.watchdog_timeout" in self.context.profiles_dict:
            self.sbd_watchdog_timeout = int(self.context.profiles_dict["sbd.watchdog_timeout"])
            logger_utils.log_formula(
                "SBD watchdog timeout", "sbd.watchdog_timeout from profiles.yml", self.sbd_watchdog_timeout
            )
        if self.context.is_s390 and self.sbd_watchdog_timeout < self.SBD_WATCHDOG_TIMEOUT_DEFAULT_S390:
            self.logger.warning(
                "sbd watchdog_timeout is set to %d for s390, it was %d",
                self.SBD_WATCHDOG_TIMEOUT_DEFAULT_S390, self.sbd_watchdog_timeout
            )
            logger_utils.log_formula(
                "SBD watchdog timeout", "max(watchdog_timeout, s390 default)", self.SBD_WATCHDOG_TIMEOUT_DEFAULT_S390,
                watchdog_timeout=self.sbd_watchdog_timeout, s390_default=self.SBD_WATCHDOG_TIMEOUT_DEFAULT_S390
            )
            self.sbd_watchdog_timeout = self.SBD_WATCHDOG_TIMEOUT_DEFAULT_S390

    def _adjust_sbd_watchdog_timeout_with_disk_backstore(self):
        """
        When using disk-based SBD, the watchdog timeout must also cover the
        disk backstore (multipath or SCSI) timeout. When multipath and SCSI
        devices are mixed, multipath takes priority.
        """
        if not self.sbd_devices:
            return
        watchdog_from_disk = self.get_sbd_watchdog_timeout_from_disk(
            storage_utils.pick_backstore_device(self.sbd_devices)
        )
        if watchdog_from_disk is None:
            return
        if self.sbd_watchdog_timeout < watchdog_from_disk:
            self.logger.warning(
                "SBD watchdog_timeout is set to %d to cover the disk backstore (multipath/SCSI) timeout, it was %d",
                watchdog_from_disk, self.sbd_watchdog_timeout
            )
            logger_utils.log_formula(
                "SBD watchdog timeout", "max(watchdog_timeout, disk backstore timeout)", watchdog_from_disk,
                watchdog_timeout=self.sbd_watchdog_timeout, backstore_timeout=watchdog_from_disk
            )
            self.sbd_watchdog_timeout = watchdog_from_disk

    def _adjust_sbd_watchdog_timeout_with_disk_based_and_qdevice(self):
        """
        When using disk-based SBD with QDevice, the watchdog timeout must also
        cover the QDevice sync timeout
        """
        watchdog_with_qdevice = self.get_sbd_watchdog_timeout_with_qdevice()
        # add sbd and qdevice together from beginning
        if watchdog_with_qdevice is None and self.context.qdevice_inst:
            watchdog_with_qdevice = self.SBD_WATCHDOG_TIMEOUT_DEFAULT_WITH_QDEVICE
        if watchdog_with_qdevice is not None and self.sbd_watchdog_timeout < watchdog_with_qdevice:
            self.logger.warning(
                "SBD watchdog_timeout is set to %d to cover the qdevice sync timeout, it was %d",
                watchdog_with_qdevice, self.sbd_watchdog_timeout
            )
            logger_utils.log_formula(
                "SBD watchdog timeout", "max(watchdog_timeout, qdevice sync timeout + margin)", watchdog_with_qdevice,
                watchdog_timeout=self.sbd_watchdog_timeout, qdevice_value=watchdog_with_qdevice
            )
            self.sbd_watchdog_timeout = watchdog_with_qdevice

    def _set_sbd_msgwait(self):
        """
        Set sbd msgwait from profiles.yml if exists
        Default is 2 * sbd_watchdog_timeout
        """
        sbd_msgwait_default = 2 * self.sbd_watchdog_timeout
        sbd_msgwait = sbd_msgwait_default
        if "sbd.msgwait" in self.context.profiles_dict:
            sbd_msgwait = int(self.context.profiles_dict["sbd.msgwait"])
            if sbd_msgwait < sbd_msgwait_default:
                self.logger.warning(
                    "sbd msgwait is set to %d, it was %d",
                    sbd_msgwait_default, sbd_msgwait
                )
                sbd_msgwait = sbd_msgwait_default
        logger_utils.log_formula(
            "SBD msgwait", "max(sbd.msgwait from profiles.yml, 2*watchdog_timeout)", sbd_msgwait,
            watchdog_timeout=self.sbd_watchdog_timeout, profile_msgwait=self.context.profiles_dict.get("sbd.msgwait")
        )
        self.sbd_msgwait = sbd_msgwait

    def _adjust_sbd_watchdog_timeout_with_diskless_and_qdevice(self):
        """
        When using diskless SBD with Qdevice, adjust value of sbd_watchdog_timeout
        """
        # add sbd after qdevice started
        if corosync.is_qdevice_configured() and ServiceManager().service_is_active("corosync-qdevice.service"):
            qdevice_sync_timeout = qdevice.QDevice.get_qdevice_sync_timeout()
            if self.sbd_watchdog_timeout <= qdevice_sync_timeout:
                watchdog_timeout_with_qdevice = qdevice_sync_timeout + self.QDEVICE_SYNC_TIMEOUT_MARGIN
                self.logger.warning(
                    "SBD_WATCHDOG_TIMEOUT should not less than %d for qdevice, it was %d",
                    watchdog_timeout_with_qdevice, self.sbd_watchdog_timeout
                )
                logger_utils.log_formula(
                    "SBD_WATCHDOG_TIMEOUT", "qdevice sync timeout + margin", watchdog_timeout_with_qdevice,
                    watchdog_timeout=self.sbd_watchdog_timeout, qdevice_sync_timeout=qdevice_sync_timeout,
                    margin=self.QDEVICE_SYNC_TIMEOUT_MARGIN
                )
                self.sbd_watchdog_timeout = watchdog_timeout_with_qdevice
        # add sbd and qdevice together from beginning
        elif self.context.qdevice_inst:
            if self.sbd_watchdog_timeout < self.SBD_WATCHDOG_TIMEOUT_DEFAULT_WITH_QDEVICE:
                self.logger.warning(
                    "SBD_WATCHDOG_TIMEOUT should not less than %d for qdevice, it was %d",
                    self.SBD_WATCHDOG_TIMEOUT_DEFAULT_WITH_QDEVICE, self.sbd_watchdog_timeout
                )
                logger_utils.log_formula(
                    "SBD_WATCHDOG_TIMEOUT", "max(watchdog_timeout, default with qdevice)",
                    self.SBD_WATCHDOG_TIMEOUT_DEFAULT_WITH_QDEVICE, watchdog_timeout=self.sbd_watchdog_timeout
                )
                self.sbd_watchdog_timeout = self.SBD_WATCHDOG_TIMEOUT_DEFAULT_WITH_QDEVICE

    @staticmethod
    def get_sbd_watchdog_timeout() -> int:
        """
        Get SBD_WATCHDOG_TIMEOUT from /etc/sysconfig/sbd
        """
        res = SBDUtils.get_sbd_value_from_config("SBD_WATCHDOG_TIMEOUT")
        if not res:
            raise ValueError("Cannot get the value of SBD_WATCHDOG_TIMEOUT")
        return int(res)

    @staticmethod
    def get_sbd_servant_restart_interval() -> int:
        """
        Get sbd servant restart interval from SBD_OPTS -t option.
        """
        value = SBDUtils.get_sbd_opts_int_value("-t")
        return SBDTimeout.SBD_SERVANT_RESTART_INTERVAL_DEFAULT if value is None else value

    @staticmethod
    def get_sbd_watchdog_timeout_from_disk(dev) -> int|None:
        """
        Get the watchdog timeout required by the SBD disk backstore.

        multipath: 1.2 * (max_polling_interval + checker_timeout + servant_restart_interval)
        SCSI:      1.2 * (scsi_timeout + servant_restart_interval)

        Returns None when SBD_PACEMAKER is enabled, since sbd doesn't self-fence on
        temporary storage loss then, or when the device is neither multipath nor SCSI.
        """
        if SBDUtils.is_sbd_pacemaker_enabled():
            return None
        servant_restart_interval = SBDTimeout.get_sbd_servant_restart_interval()
        if storage_utils.is_multipath_device(dev):
            timeout = (storage_utils.get_multipath_max_polling_interval(dev) or 0) \
                + storage_utils.get_multipath_checker_timeout(dev)
        elif storage_utils.is_scsi_device(dev):
            timeout = storage_utils.get_scsi_timeout(dev)
        else:
            return None
        return max(1, int(1.2 * (timeout + servant_restart_interval)))

    @staticmethod
    def get_sbd_watchdog_timeout_with_qdevice() -> int|None:
        """
        Get the watchdog timeout required by QDevice: qdevice_sync_timeout + 5

        Returns None when QDevice is not configured or not running yet
        """
        if not corosync.is_qdevice_configured() or not ServiceManager().service_is_active("corosync-qdevice.service"):
            return None
        return qdevice.QDevice.get_qdevice_sync_timeout() + SBDTimeout.QDEVICE_SYNC_TIMEOUT_MARGIN

    @staticmethod
    def get_fencing_watchdog_timeout_expected(
            crashdump_watchdog_timeout: int|None = None,
            sbd_watchdog_timeout: int|None = None
        ):
        cwt = crashdump_watchdog_timeout or SBDUtils.get_crashdump_watchdog_timeout()
        swt = sbd_watchdog_timeout or SBDTimeout.get_sbd_watchdog_timeout()
        value = max(swt+cwt, 2*swt) if cwt else 2 * swt
        logger_utils.log_formula(
            "fencing-watchdog-timeout", "max(SBD_WATCHDOG_TIMEOUT + crashdump_watchdog_timeout, 2*SBD_WATCHDOG_TIMEOUT)",
            value, SBD_WATCHDOG_TIMEOUT=swt, crashdump_watchdog_timeout=cwt
        )
        return value

    def _load_configurations_from_runtime(self):
        """
        Load necessary configurations for both disk-based/disk-less sbd
        """
        self.two_node_without_qdevice = utils.is_2node_cluster_without_qdevice()
        self.crashdump_watchdog_timeout = SBDUtils.get_crashdump_watchdog_timeout()
        dev_list = SBDUtils.get_sbd_device_from_config()
        self.sbd_devices = dev_list
        if dev_list:  # disk-based
            self.disk_based = True
            first_dev = dev_list[0]
            device_metadata = SBDUtils.get_sbd_device_metadata(first_dev)
            self.sbd_msgwait = device_metadata.get("msgwait")
            self.sbd_watchdog_timeout = device_metadata.get("watchdog")
            self.pcmk_delay_max = utils.get_pcmk_delay_max(self.two_node_without_qdevice)
            self.fence_sbd_parameters = SBDUtils.get_fence_sbd_parameters()
        else:  # disk-less
            self.disk_based = False
            self.sbd_watchdog_timeout = SBDTimeout.get_sbd_watchdog_timeout()
            self.fencing_watchdog_timeout = SBDTimeout.get_fencing_watchdog_timeout_expected()
        self.sbd_delay_start_value_expected = self.get_sbd_delay_start_expected() if utils.detect_virt() else "no"
        self.sbd_delay_start_value_from_config = SBDUtils.get_sbd_value_from_config("SBD_DELAY_START")
        if not self.sbd_delay_start_value_from_config:
            logger.error("No SBD_DELAY_START entry found in %s", SBDManager.SYSCONFIG_SBD)
            raise utils.TerminateSubCommand
        self.sbd_systemd_start_timeout_expected = self.get_sbd_systemd_start_timeout_expected()

        logger.debug("Inspect SBDTimeout: %s", vars(self))

    @classmethod
    def get_sbd_metadata_expected(cls, sbd_devices: list[str]|None = None) -> tuple[int, int]:
        """
        Get the expected sbd watchdog timeout and msgwait for disk-based sbd
        Make sure the expected msgwait >= 2 * expected watchdog timeout
        sbd_devices overrides the configured devices, e.g. when devices are about to be added
        """
        instance = cls(False, True, None)
        instance._load_configurations_from_runtime()
        if sbd_devices:
            instance.sbd_devices = sbd_devices
        expected_watchdog_timeout = max(SBDTimeout.get_sbd_watchdog_timeout_expected(), instance.sbd_watchdog_timeout)
        if instance.sbd_devices:
            watchdog_from_disk = SBDTimeout.get_sbd_watchdog_timeout_from_disk(
                storage_utils.pick_backstore_device(instance.sbd_devices)
            )
            if watchdog_from_disk is not None:
                expected_watchdog_timeout = max(expected_watchdog_timeout, watchdog_from_disk)
        if instance.crashdump_watchdog_timeout:
            msgwait_from_formula = 2 * expected_watchdog_timeout + instance.crashdump_watchdog_timeout
        else:
            msgwait_from_formula = 2 * expected_watchdog_timeout
        expected_msgwait = max(msgwait_from_formula, instance.sbd_msgwait)
        logger_utils.log_formula(
            "SBD metadata", "watchdog=max(expected, disk backstore); msgwait=max(2*watchdog [+ crashdump], current msgwait)",
            f"watchdog={expected_watchdog_timeout}, msgwait={expected_msgwait}",
            crashdump_watchdog_timeout=instance.crashdump_watchdog_timeout, current_msgwait=instance.sbd_msgwait
        )

        return expected_watchdog_timeout, expected_msgwait

    @classmethod
    def get_sbd_watchdog_timeout_expected(cls, diskless: bool = False) -> int:
        """
        Get the expected:
        - watchdog timeout for disk-based sbd
        - SBD_WATCHDOG_TIMEOUT for disk-less sbd

        The value might be from profiles.yml, or the default values
        """
        args = bootstrap.Arguments()
        args.diskless_sbd = diskless
        args.quiet = True
        context = bootstrap.GlobalVariables(args)
        context.load_profiles()
        return cls(diskless, True, context).sbd_watchdog_timeout

    def get_fencing_timeout_expected(self) -> int:
        """
        Get fencing-timeout value for sbd cases, formulas are:

        value_from_sbd = 1.2 * msgwait # for disk-based sbd
        value_from_sbd = 1.2 * max (fencing_watchdog_timeout, 2*SBD_WATCHDOG_TIMEOUT) # for disk-less sbd

        fencing_timeout = max(value_from_sbd, constants.FENCING_TIMEOUT_DEFAULT) + token + consensus
        """
        if self.disk_based:
            value_from_sbd = int(1.2*self.sbd_msgwait)
            formula = "max(1.2*msgwait, default) + token + consensus"
            inputs = {"msgwait": self.sbd_msgwait}
        else:
            value_from_sbd = int(1.2*max(self.fencing_watchdog_timeout, 2*self.sbd_watchdog_timeout))
            formula = "max(1.2*max(fencing_watchdog_timeout, 2*SBD_WATCHDOG_TIMEOUT), default) + token + consensus"
            inputs = {
                "fencing_watchdog_timeout": self.fencing_watchdog_timeout,
                "SBD_WATCHDOG_TIMEOUT": self.sbd_watchdog_timeout,
            }

        token_and_consensus = corosync.token_and_consensus_timeout()
        value = max(value_from_sbd, constants.FENCING_TIMEOUT_DEFAULT) + token_and_consensus
        logger_utils.log_formula(
            "fencing-timeout", formula, value,
            **inputs, default=constants.FENCING_TIMEOUT_DEFAULT, token_and_consensus=token_and_consensus
        )
        logger.debug("Result of SBDTimeout.get_fencing_timeout_expected %d", value)
        return value

    @classmethod
    def get_fencing_timeout(cls) -> int:
        cls_inst = cls(False, True, None)
        cls_inst._load_configurations_from_runtime()
        return cls_inst.get_fencing_timeout_expected()

    def get_sbd_delay_start_expected(self) -> int:
        """
        Get the value for SBD_DELAY_START, formulas are:

        SBD_DELAY_START = (token + consensus + pcmk_delay_max + msgwait)  # for disk-based sbd
        SBD_DELAY_START = (token + consensus + 2*SBD_WATCHDOG_TIMEOUT) # for disk-less sbd
        """
        token_and_consensus_timeout = corosync.token_and_consensus_timeout()
        if self.disk_based:
            value = token_and_consensus_timeout + self.pcmk_delay_max + self.sbd_msgwait
            logger_utils.log_formula(
                "SBD_DELAY_START", "token + consensus + pcmk_delay_max + msgwait", value,
                token_and_consensus=token_and_consensus_timeout, pcmk_delay_max=self.pcmk_delay_max,
                msgwait=self.sbd_msgwait
            )
        else:
            value = token_and_consensus_timeout + 2*self.sbd_watchdog_timeout
            logger_utils.log_formula(
                "SBD_DELAY_START", "token + consensus + 2*SBD_WATCHDOG_TIMEOUT", value,
                token_and_consensus=token_and_consensus_timeout, SBD_WATCHDOG_TIMEOUT=self.sbd_watchdog_timeout
            )
        return value

    def get_sbd_systemd_start_timeout_expected(self) -> int:
        default_value = SBDTimeout.get_default_systemd_start_timeout()
        if self.sbd_delay_start_value_from_config.isdigit():
            calculated_value = int(1.2*int(self.sbd_delay_start_value_from_config))
            value = max(calculated_value, default_value)
            logger_utils.log_formula(
                "sbd.service TimeoutStartSec", "max(1.2*SBD_DELAY_START, systemd default)", value,
                SBD_DELAY_START=self.sbd_delay_start_value_from_config, systemd_default=default_value
            )
            return value
        else:
            return default_value

    @staticmethod
    def is_sbd_delay_start() -> bool:
        """
        Check if SBD_DELAY_START is not no or not set
        """
        res = SBDUtils.get_sbd_value_from_config("SBD_DELAY_START")
        return res and res != "no"

    @staticmethod
    def get_sbd_systemd_start_timeout(host=None) -> int:
        out = sh.cluster_shell().get_stdout_or_raise_error(SBDTimeout.SHOW_SBD_START_TIMEOUT_CMD, host)
        return utils.get_systemd_timeout_start_in_sec(out)

    @staticmethod
    def get_default_systemd_start_timeout() -> int:
        out = sh.cluster_shell().get_stdout_or_raise_error(SBDTimeout.SHOW_DEFAULT_START_TIMEOUT_CMD)
        return utils.get_systemd_timeout_start_in_sec(out)

    @staticmethod
    def is_fencing_watchdog_timeout_valid(name: str, value: int) -> bool:
        """
        Check if the fencing-watchdog-timeout or stonith-watchdog-timeout value is valid
        """
        if not ServiceManager().service_is_active(constants.SBD_SERVICE):
            if value == 0:
                return True
            logger.error("%s shouldn't be configured when sbd.service is not active", name)
            return False
        if SBDUtils.is_using_disk_based_sbd():
            if value == 0:
                return True
            logger.error("%s shouldn't be configured when disk-based SBD is used", name)
            return False

        expected_fencing_watchdog_timeout = 2 * SBDTimeout.get_sbd_watchdog_timeout()
        if value < 0:
            logger.warning(
                "It's recommended to set %s to a positive value (at least 2*SBD_WATCHDOG_TIMEOUT: %d)",
                name, expected_fencing_watchdog_timeout
            )
            return True
        elif value < expected_fencing_watchdog_timeout:
            logger.error(
                "It's required to set %s to at least 2*SBD_WATCHDOG_TIMEOUT: %d",
                name, expected_fencing_watchdog_timeout
            )
            return False
        return True

    @staticmethod
    def get_timeout_minimum_value(timeout_type: str, diskless: bool = False) -> int:
        match timeout_type:
            case "allocate":
                return 2
            case "loop":
                return 1
            case "crashdump-watchdog":
                return 1
            case "watchdog":
                return SBDTimeout.get_sbd_watchdog_timeout_expected(diskless=diskless)
            case "msgwait":
                return 2 * SBDTimeout.get_sbd_watchdog_timeout_expected()
            case _:
                raise ValueError(f"Unknown timeout type: {timeout_type}")


class FixFailure(ValueError):
    pass


class FixAborted(ValueError):
    pass


def _run_sbd_side_effect_command(cmd: str) -> None:
    """Run a command for side effects and let its output reach the terminal."""
    result = sh.cluster_shell().subprocess_run_without_input(None, None, cmd)
    if result.returncode != 0:
        utils.fatal(f'Command "{cmd}" failed with exit status {result.returncode}')


class CheckResult(Enum):
    SUCCESS = 0
    WARNING = 1
    ERROR = 2
    SKIPPED = 3
    __str__ = lambda self: self.name


class SBDCheckItem(IntEnum):
    SBD_SYNC_RESOURCE_STARTUP = 0
    SBD_DISK_METADATA = auto()
    SBD_DEVICE_METADATA_CONSISTENCY = auto()
    SBD_MULTIPATH_CONFIG = auto()
    SBD_WATCHDOG_TIMEOUT = auto()
    FENCE_SBD_AGENT = auto()
    FENCE_SBD_AGENT_PARAMETERS = auto()
    SBD_DELAY_START = auto()
    SBD_PACEMAKER = auto()
    SBD_SYSTEMD_START_TIMEOUT = auto()
    FENCING_WATCHDOG_TIMEOUT_PROPERTY = auto()
    FENCING_TIMEOUT_PROPERTY = auto()
    STONITH_ENABLED_PROPERTY = auto()
    UNSET_SBD_DELAY_START_IN_DROPIN = auto()
    ENABLE_SBD_SERVICE = auto()
    DEPRECATED_PROPERTY = auto()


class IssueIndexFilter(logging.Filter):
    """
    Prepend a running index to the error messages, and to the warning messages
    when index_warnings is set, so that the summary can tell which issues are
    fixable by --fix and which are not
    """
    def __init__(self):
        super().__init__()
        self.index_warnings = False
        # (index, "error" or "warning") of each indexed message
        self.issues: list[tuple[int, str]] = []

    def filter(self, record):
        if record.levelno == logging.ERROR or (record.levelno == logging.WARNING and self.index_warnings):
            index = len(self.issues) + 1
            self.issues.append((index, record.levelname.lower()))
            record.msg = f"[{index}] {record.msg}"
        return True


class SBDConfigChecker:

    def __init__(self, quiet=False, fix=False):
        self.quiet = quiet
        self.fix = fix
        # set by check_and_fix when a failed check has a fix method
        self.has_fixable_issue = False
        # (index, "error" or "warning") of the issues, which can or cannot be fixed by --fix
        self.fixable_issues: list[tuple[int, str]] = []
        self.manual_issues: list[tuple[int, str]] = []
        self._issue_index_filter = IssueIndexFilter()
        self.peer_node_list = []
        self.service_disabled_node_list = []
        self.sbd_timeout = SBDTimeout(
            diskless_sbd=False, # this will be overwritten by _load_configurations_from_runtime
            quiet=quiet,
        )

    @staticmethod
    def _return_helper(check_res_list: list[CheckResult]) -> CheckResult:
        if all(res == CheckResult.SUCCESS for res in check_res_list):
            return CheckResult.SUCCESS
        elif any(res == CheckResult.ERROR for res in check_res_list):
            return CheckResult.ERROR
        else:
            return CheckResult.WARNING

    @staticmethod
    def log_and_return(
            check_res: CheckResult,
            fix_flag: bool = False,
            fixable: bool = True,
            fixable_issues: list[tuple[int, str]]|None = None,
            manual_issues: list[tuple[int, str]]|None = None,
    ) -> bool:
        if check_res == CheckResult.SKIPPED:
            return True
        if check_res == CheckResult.SUCCESS:
            logger.info('SBD: Check SBD-related configurations: OK.')
            return True
        cmd = "crm cluster health sbd --fix"
        issue_type = "error" if check_res == CheckResult.ERROR else "warning"
        if not fix_flag and fixable:
            if fixable_issues:
                logger.info(f'Fixable by "{cmd}": {SBDConfigChecker._format_issue_indexes(fixable_issues)}')
            else:
                logger.info(f'Please run "{cmd}" to fix the above {issue_type} on the running cluster')
        if manual_issues:
            logger.info(f'Must be fixed manually: {SBDConfigChecker._format_issue_indexes(manual_issues)}')
        if check_res == CheckResult.ERROR:
            logger.error("SBD: Check SBD-related configurations: FAIL.")
            return False
        elif check_res == CheckResult.WARNING:
            logger.info('SBD: Check SBD-related configurations: OK.')
            return True

    @staticmethod
    def _format_issue_indexes(issues: list[tuple[int, str]]) -> str:
        """
        [(1, "warning"), (2, "error"), (3, "error")] -> "WARNING [1], ERROR [2], [3]"
        """
        parts = []
        last_kind = None
        for index, kind in issues:
            parts.append(f"[{index}]" if kind == last_kind else f"{kind.upper()} [{index}]")
            last_kind = kind
        return ", ".join(parts)

    def _check_and_fix_items(self) -> list[tuple]:
        return  [
            # issue name, check method, fix method, SSH required, prerequisites checks
            # SBD_SYNC_RESOURCE_STARTUP goes first: it has to be fixed before any fix restarts sbd
            (
                "SBD_SYNC_RESOURCE_STARTUP",
                self._check_sbd_sync_resource_startup,
                self._fix_sbd_sync_resource_startup,
                False,
                []
            ),

            (
                "SBD disk metadata",
                self._check_sbd_disk_metadata,
                self._fix_sbd_disk_metadata,
                True,
                []
            ),

            (
                "SBD devices metadata consistency",
                self._check_sbd_device_metadata_consistency,
                self._fix_sbd_device_metadata_consistency,
                True,
                [SBDCheckItem.SBD_DISK_METADATA]
            ),

            (
                "multipath configuration",
                self._check_multipath_config,
                None,
                False,
                []
            ),

            (
                "SBD_WATCHDOG_TIMEOUT",
                self._check_sbd_watchdog_timeout,
                self._fix_sbd_watchdog_timeout,
                True,
                []
            ),

            (
                "fence_sbd agent",
                self._check_fence_sbd,
                self._fix_fence_sbd,
                False,
                []
            ),

            (
                "fence_sbd agent parameters",
                self._check_fence_sbd_parameters,
                self._fix_fence_sbd_parameters,
                False,
                [SBDCheckItem.FENCE_SBD_AGENT]
            ),

            (
                "SBD_DELAY_START",
                self._check_sbd_delay_start,
                self._fix_sbd_delay_start,
                True,
                [
                    SBDCheckItem.SBD_DISK_METADATA,
                    SBDCheckItem.SBD_WATCHDOG_TIMEOUT,
                    SBDCheckItem.FENCE_SBD_AGENT_PARAMETERS
                ]
            ),

            (
                "SBD_PACEMAKER",
                self._check_sbd_pacemaker_in_sysconfig,
                None,
                False,
                []
            ),

            (
                "systemd start timeout for sbd.service",
                self._check_sbd_systemd_start_timeout,
                self._fix_sbd_systemd_start_timeout,
                True,
                [SBDCheckItem.SBD_DELAY_START]
            ),

            (
                f"{self.current_watchdog_timeout_term} property",
                self._check_fencing_watchdog_timeout,
                self._fix_fencing_watchdog_timeout,
                False,
                [SBDCheckItem.SBD_WATCHDOG_TIMEOUT]
            ),

            (
                f"{self.current_timeout_term} property",
                self._check_fencing_timeout,
                self._fix_fencing_timeout,
                False,
                [
                    SBDCheckItem.SBD_DISK_METADATA,
                    SBDCheckItem.SBD_WATCHDOG_TIMEOUT
                ]
            ),

            (
                f"{self.current_enabled_term} property",
                self._check_fencing_enabled,
                self._fix_fencing_enabled,
                False,
                []
            ),

            (
                "unset SBD_DELAY_START in drop-in file",
                self._check_sbd_delay_start_unset_dropin,
                self._fix_sbd_delay_start_unset_dropin,
                True,
                []
            ),

            (
                "sbd.service should be enabled",
                self._check_sbd_service_is_enabled,
                self._fix_sbd_service_is_enabled,
                True,
                []
            ),

            (
                "deprecated property",
                self._check_deprecated_property,
                self._fix_deprecated_property,
                False,
                []
            )
        ]


    def _get_current_terms(self):
        self.current_watchdog_timeout_term = utils.DeprecatedTermTranslator.get_working_term("fencing-watchdog-timeout")
        self.current_timeout_term = utils.DeprecatedTermTranslator.get_working_term("fencing-timeout")
        self.current_enabled_term = utils.DeprecatedTermTranslator.get_working_term("fencing-enabled")

    def check_and_fix(self) -> CheckResult:
        service_manager = ServiceManager()
        if (
            not service_manager.service_is_active(constants.SBD_SERVICE)
            and not SBDUtils.diskbased_sbd_configured()
            and not SBDUtils.diskless_sbd_configured()
        ):
            logger.warning("Neither disk-based nor diskless SBD is configured, skip checking and fixing SBD timeout issues")
            return CheckResult.SKIPPED

        if self.fix:
            for service in (constants.SBD_SERVICE, constants.PCMK_SERVICE):
                if not service_manager.service_is_active(service):
                    raise FixAborted(f"{service} is not active, skip fixing SBD-related configuration issues")

        all_nodes_reachable = True
        self.peer_node_list = utils.list_cluster_nodes_except_me()
        error_msg = ""
        try:
            utils.check_all_nodes_reachable("check and fix SBD timeout configurations")
        except (utils.DeadNodeError, utils.UnreachableNodeError) as e:
            self.peer_node_list = e.summary.reachable_nodes
            all_nodes_reachable = False
            error_msg = str(e)

        if not self._check_config_consistency(error_msg):
            raise FixAborted("All other checks aborted due to inconsistent configurations")

        dev_list = SBDUtils.get_sbd_device_from_config()
        if dev_list:
            try:
                nodes_to_check = [utils.this_node()] + (self.peer_node_list or [])
                SBDUtils.verify_sbd_device(dev_list, nodes_to_check, compare_uuid=True)
            except ValueError as e:
                raise FixAborted(f"SBD device verification failed: {e}")

        self.sbd_timeout._load_configurations_from_runtime()
        self._get_current_terms()

        check_and_fix_items = self._check_and_fix_items()
        check_res_list = [CheckResult.SUCCESS for _ in range(len(check_and_fix_items))]
        for index, (name, check_method, fix_method, ssh_required, prereq_checks) in enumerate(check_and_fix_items):
            if prereq_checks and any(check_res_list[p.value] != CheckResult.SUCCESS for p in prereq_checks):
                check_res_list[index] = CheckResult.ERROR
                continue
            # Issues of an item without a fix method can never be resolved by
            # --fix, so always show them to tell the user what to fix manually
            quiet = self.sbd_timeout.quiet
            if not fix_method:
                self.sbd_timeout.quiet = False
            issue_count = len(self._issue_index_filter.issues)
            self._issue_index_filter.index_warnings = fix_method is not None
            logger.addFilter(self._issue_index_filter)
            try:
                check_res = check_method()
            finally:
                logger.removeFilter(self._issue_index_filter)
                self.sbd_timeout.quiet = quiet
            logger.debug("SBD Checking: %s, result: %s", name, check_res)
            check_res_list[index] = check_res
            if check_res == CheckResult.SUCCESS:
                continue
            issues = self._issue_index_filter.issues[issue_count:]
            if fix_method:
                self.has_fixable_issue = True
                self.fixable_issues.extend(issues)
            else:
                self.manual_issues.extend(issues)
            if ssh_required and not all_nodes_reachable:
                raise FixAborted(f"Cannot fix {name} issue: {error_msg}")
            elif self.fix and fix_method:
                fix_method()
                self.sbd_timeout._load_configurations_from_runtime()
                check_res = check_method()
                logger.debug("SBD Re-Checking after fixing: %s, result: %s", name, check_res)
                if check_res == CheckResult.SUCCESS:
                    check_res_list[index] = check_res
                else:
                    raise FixFailure(f"Failed to fix {name} issue")

        watchdog.Watchdog.warn_if_using_softdog()
        SBDManager.warn_diskless_sbd()

        return SBDConfigChecker._return_helper(check_res_list)

    def _check_config_consistency(self, error_msg: str = "") -> bool:
        consistent = True

        if not self.peer_node_list:
            if error_msg:
                logger.warning("Skipping configuration consistency check: %s", error_msg)
            return consistent

        # ignore comments and blank lines
        ignore_pattern = "^#\\|^[[:space:]]*$"
        me = utils.this_node()
        for target_file in (corosync.conf(), SBDManager.SYSCONFIG_SBD):
            diff_output = utils.remote_diff_this(
                target_file,
                self.peer_node_list,
                me,
                ignore_pattern=ignore_pattern,
                quiet=True
            )
            if diff_output:
                logger.error("%s is not consistent across cluster nodes", target_file)
                print(diff_output)
                consistent = False

        if not consistent and error_msg:
            logger.warning(error_msg)
        return consistent

    def _check_sbd_device_metadata_consistency(self) -> CheckResult:
        configured_devices = SBDUtils.get_sbd_device_from_config()
        if not SBDUtils.check_devices_metadata_consistent(configured_devices, self.quiet):
            return CheckResult.ERROR
        return CheckResult.SUCCESS

    def _fix_sbd_device_metadata_consistency(self) -> None:
        first_dev = SBDUtils.get_sbd_device_from_config()[0]
        logger.info("Syncing sbd metadata from %s to other devices", first_dev)
        self._fix_sbd_disk_metadata()

    def _check_multipath_config(self) -> CheckResult:
        """
        Check that the multipath configuration of each configured SBD device
        follows the SBD suggestions.

        There is no fix method: multipath configuration is scattered across
        files and sections, so the user must update multipath.conf and run
        multipathd reconfigure manually.
        """
        dev_list = SBDUtils.get_sbd_device_from_config()
        if not dev_list:
            return CheckResult.SUCCESS
        check_result = CheckResult.SUCCESS
        for dev in dev_list:
            config = storage_utils.get_multipath_config(dev)
            if config is None:
                continue
            if self._check_multipath_config_for_device(dev, config) == CheckResult.ERROR:
                check_result = CheckResult.ERROR
        if check_result == CheckResult.ERROR:
            self.sbd_timeout.logger.info("Please update multipath.conf and run \"multipathd reconfigure\" manually")
        return check_result

    def _check_multipath_config_for_device(self, dev, config) -> CheckResult:
        check_result = CheckResult.SUCCESS
        requirements = (
            ("no_path_retry", ("fail", "0"), "\"fail\" or 0"),
            ("path_grouping_policy", ("failover",), "\"failover\""),
            ("path_checker", ("directio",), "\"directio\""),
            ("detect_checker", ("no",), "\"no\""),
        )
        for key, allowed, required in requirements:
            value = config.get(key)
            if value is not None and value not in allowed:
                self.sbd_timeout.logger.error(
                    "It's required that %s is set to %s for SBD device %s, now is \"%s\"",
                    key, required, dev, value)
                check_result = CheckResult.ERROR

        checker_timeout = config.get("checker_timeout")
        if checker_timeout is not None and storage_utils.is_scsi_device(dev):
            scsi_timeout = storage_utils.get_scsi_timeout(dev)
            if checker_timeout < scsi_timeout:
                self.sbd_timeout.logger.error(
                    "It's required that checker_timeout is not smaller than SCSI timeout(%d) for SBD device %s, now is %d",
                    scsi_timeout, dev, checker_timeout)
                check_result = CheckResult.ERROR

        return check_result

    def _check_sbd_disk_metadata(self) -> CheckResult:
        """
        For disk-based SBD, check if the sbd msgwait and watchdog timeout are below expected values
        """
        if self.sbd_timeout.disk_based:
            self.sbd_watchdog_timeout_expected, self.sbd_msgwait_expected = SBDTimeout.get_sbd_metadata_expected()
            if self.sbd_timeout.sbd_watchdog_timeout < self.sbd_watchdog_timeout_expected:
                self.sbd_timeout.logger.error(
                    "It's required that SBD watchdog timeout(now %d) >= %d",
                    self.sbd_timeout.sbd_watchdog_timeout, self.sbd_watchdog_timeout_expected
                )
                return CheckResult.ERROR
            if self.sbd_timeout.sbd_msgwait < self.sbd_msgwait_expected:
                self.sbd_timeout.logger.error(
                    "It's required that SBD msgwait(now %d) >= %d",
                    self.sbd_timeout.sbd_msgwait, self.sbd_msgwait_expected
                )
                return CheckResult.ERROR
        return CheckResult.SUCCESS

    def _fix_sbd_disk_metadata(self) -> None:
        if self.sbd_msgwait_expected is None or self.sbd_watchdog_timeout_expected is None:
            self.sbd_watchdog_timeout_expected, self.sbd_msgwait_expected = SBDTimeout.get_sbd_metadata_expected()
        logger.info("Adjusting sbd msgwait to %d, watchdog timeout to %d", self.sbd_msgwait_expected, self.sbd_watchdog_timeout_expected)
        force_flag = "-F " if options.force else ""
        cmd = f"crm {force_flag}sbd configure msgwait-timeout={self.sbd_msgwait_expected} watchdog-timeout={self.sbd_watchdog_timeout_expected}"
        _run_sbd_side_effect_command(cmd)

    def _check_sbd_watchdog_timeout(self) -> CheckResult:
        """
        For diskless SBD, check if SBD_WATCHDOG_TIMEOUT is below expected value
        """
        if not self.sbd_timeout.disk_based:
            self.sbd_watchdog_timeout_expected = SBDTimeout.get_sbd_watchdog_timeout_expected(diskless=True)
            if self.sbd_timeout.sbd_watchdog_timeout < self.sbd_watchdog_timeout_expected:
                self.sbd_timeout.logger.error(
                    "It's required that SBD_WATCHDOG_TIMEOUT(now %d) >= %d",
                    self.sbd_timeout.sbd_watchdog_timeout, self.sbd_watchdog_timeout_expected
                )
                return CheckResult.ERROR
        return CheckResult.SUCCESS

    def _fix_sbd_watchdog_timeout(self):
        SBDManager.update_sbd_configuration({"SBD_WATCHDOG_TIMEOUT": str(self.sbd_watchdog_timeout_expected)})

    def _check_sbd_delay_start(self) -> CheckResult:
        expected_value = str(self.sbd_timeout.sbd_delay_start_value_expected)
        config_value = self.sbd_timeout.sbd_delay_start_value_from_config
        if config_value == expected_value:
            return CheckResult.SUCCESS
        elif config_value.isdigit() and expected_value.isdigit():
            if int(config_value) < int(expected_value):
                self.sbd_timeout.logger.error(
                    "It's required that SBD_DELAY_START is set to %s, now is %s",
                    expected_value, config_value
                )
                return CheckResult.ERROR
            else:
                self.sbd_timeout.logger.warning(
                    "It's recommended that SBD_DELAY_START is set to %s, now is %s",
                    expected_value, config_value
                )
                return CheckResult.WARNING
        else:
            self.sbd_timeout.logger.error(
                "It's required that SBD_DELAY_START is set to %s, now is %s",
                expected_value, config_value
            )
            return CheckResult.ERROR

    def _fix_sbd_delay_start(self):
        advised_value = str(self.sbd_timeout.sbd_delay_start_value_expected)
        SBDManager.update_sbd_configuration({"SBD_DELAY_START": advised_value})

    def _check_sbd_pacemaker_in_sysconfig(self) -> CheckResult:
        common_warning_msg = "It's highly recommended to enable SBD_PACEMAKER to prevent unexpected self-fencing during temporary storage loss"

        # -P in SBD_OPTS is to enable SBD_PACEMAKER, -PP is to disable it
        # option in SBD_OPTS will override the value in SBD_PACEMAKER
        opts_list = SBDUtils.get_sbd_opts_list()
        if "-PP" in opts_list:
            self.sbd_timeout.logger.warning(common_warning_msg)
            self.sbd_timeout.logger.warning(
                "In %s, SBD_OPTS contains -PP, which disables SBD_PACEMAKER, please use -P to enable it",
                SBDManager.SYSCONFIG_SBD
            )
            return CheckResult.WARNING
        elif "-P" in opts_list:
            return CheckResult.SUCCESS

        value = SBDUtils.get_sbd_value_from_config("SBD_PACEMAKER")
        if not value or value in ("yes", "true"):
            return CheckResult.SUCCESS

        self.sbd_timeout.logger.warning(common_warning_msg)
        self.sbd_timeout.logger.warning(
            "In %s, SBD_PACEMAKER is set to %s, please set it to yes or true",
            SBDManager.SYSCONFIG_SBD, value
        )
        return CheckResult.WARNING

    def _check_sbd_sync_resource_startup(self) -> CheckResult:
        """
        SBD_SYNC_RESOURCE_STARTUP, which is enabled by default, should follow SBD_PACEMAKER:
        - sbd refuses to start when SBD_PACEMAKER is disabled while it is enabled
        - sbd suggests to enable it when SBD_PACEMAKER is enabled
        """
        value = SBDUtils.get_sbd_value_from_config("SBD_SYNC_RESOURCE_STARTUP")
        sync_enabled = not value or not utils.is_boolean_false(value)
        if SBDUtils.is_sbd_pacemaker_enabled():
            if sync_enabled:
                return CheckResult.SUCCESS
            self.sbd_timeout.logger.warning(
                "It's recommended that SBD_SYNC_RESOURCE_STARTUP is set to yes in %s when SBD_PACEMAKER is enabled, now is %s",
                SBDManager.SYSCONFIG_SBD, value
            )
            return CheckResult.WARNING
        if not sync_enabled:
            return CheckResult.SUCCESS
        self.sbd_timeout.logger.error(
            "It's required that SBD_SYNC_RESOURCE_STARTUP is set to no in %s when SBD_PACEMAKER is disabled, "
            "now is %s, otherwise sbd.service fails to start",
            SBDManager.SYSCONFIG_SBD, value or "not set"
        )
        return CheckResult.ERROR

    def _fix_sbd_sync_resource_startup(self):
        value = "yes" if SBDUtils.is_sbd_pacemaker_enabled() else "no"
        logger.info("Setting SBD_SYNC_RESOURCE_STARTUP in %s to %s", SBDManager.SYSCONFIG_SBD, value)
        SBDManager.update_sbd_configuration({"SBD_SYNC_RESOURCE_STARTUP": value})

    def _check_sbd_systemd_start_timeout(self) -> CheckResult:
        expected_start_timeout = self.sbd_timeout.sbd_systemd_start_timeout_expected
        check_res_list = []
        for node in [utils.this_node()] + self.peer_node_list:
            actual_start_timeout = SBDTimeout.get_sbd_systemd_start_timeout(node)
            if actual_start_timeout == expected_start_timeout:
                check_res_list.append(CheckResult.SUCCESS)
            elif actual_start_timeout < expected_start_timeout:
                self.sbd_timeout.logger.error(
                    "It's required that systemd start timeout for sbd.service is set to %ds, now is %ds on node %s",
                    expected_start_timeout, actual_start_timeout, node
                )
                check_res_list.append(CheckResult.ERROR)
            else:
                self.sbd_timeout.logger.warning(
                    "It's recommended that systemd start timeout for sbd.service is set to %ds, now is %ds on node %s",
                    expected_start_timeout, actual_start_timeout, node
                )
                check_res_list.append(CheckResult.WARNING)

        return SBDConfigChecker._return_helper(check_res_list)

    def _fix_sbd_systemd_start_timeout(self):
        logger.info("Adjusting systemd start timeout for sbd.service to %ds", self.sbd_timeout.sbd_systemd_start_timeout_expected)
        utils.mkdirp(SBDManager.SBD_SYSTEMD_DELAY_START_DIR)
        sbd_delay_start_file = os.path.join(SBDManager.SBD_SYSTEMD_DELAY_START_DIR, "sbd_delay_start.conf")
        utils.str2file(f"[Service]\nTimeoutStartSec={self.sbd_timeout.sbd_systemd_start_timeout_expected}", sbd_delay_start_file)
        bootstrap.sync_path(SBDManager.SBD_SYSTEMD_DELAY_START_DIR)
        utils.cluster_run_cmd("systemctl daemon-reload")

    def _check_fencing_watchdog_timeout(self) -> CheckResult:
        current_term = self.current_watchdog_timeout_term
        value = utils.get_property(current_term)
        if value and int(value) == -1:
            self.sbd_timeout.logger.warning(
                "It's recommended that %s is set to %d, now is -1",
                current_term, self.sbd_timeout.fencing_watchdog_timeout
            )
            return CheckResult.WARNING
        value = int(utils.crm_msec(value)/1000)
        if self.sbd_timeout.disk_based:
            if value > 0:
                self.sbd_timeout.logger.warning(
                    "It's recommended that %s is not set when using disk-based SBD",
                    current_term
                )
                return CheckResult.WARNING
        else:
            if value == 0:
                self.sbd_timeout.logger.error(
                    "It's required that %s is set to %d, now is not set",
                    current_term, self.sbd_timeout.fencing_watchdog_timeout
                )
                return CheckResult.ERROR
            if value < self.sbd_timeout.fencing_watchdog_timeout:
                self.sbd_timeout.logger.error(
                    "It's required that %s is set to %d, now is %d",
                    current_term, self.sbd_timeout.fencing_watchdog_timeout, value
                )
                return CheckResult.ERROR
            elif value > self.sbd_timeout.fencing_watchdog_timeout:
                self.sbd_timeout.logger.warning(
                    "It's recommended that %s is set to %d, now is %d",
                    current_term, self.sbd_timeout.fencing_watchdog_timeout, value
                )
                return CheckResult.WARNING
        return CheckResult.SUCCESS

    def _fix_fencing_watchdog_timeout(self):
        current_term = self.current_watchdog_timeout_term
        if self.sbd_timeout.disk_based:
            logger.info("Removing %s property", current_term)
            utils.delete_property(current_term)
        else:
            logger.info(
                "Adjusting %s to %d",
                current_term, self.sbd_timeout.fencing_watchdog_timeout
            )
            utils.set_property(current_term, self.sbd_timeout.fencing_watchdog_timeout)

    def _check_fencing_timeout(self) -> CheckResult:
        expected_value = self.sbd_timeout.get_fencing_timeout_expected()
        current_term = self.current_timeout_term
        value = utils.get_property(current_term)
        # will get default value from pacemaker metadata if not set
        value = int(utils.crm_msec(value)/1000)
        if value < expected_value:
            self.sbd_timeout.logger.error(
                "It's required that %s is set to %d, now is %d",
                current_term, expected_value, value
            )
            return CheckResult.ERROR
        elif value > expected_value:
            self.sbd_timeout.logger.warning(
                "It's recommended that %s is set to %d, now is %d",
                current_term, expected_value, value
            )
            return CheckResult.WARNING
        return CheckResult.SUCCESS

    def _fix_fencing_timeout(self):
        expected_value = self.sbd_timeout.get_fencing_timeout_expected()
        current_term = self.current_timeout_term
        logger.info("Adjusting %s to %d", current_term, expected_value)
        utils.set_property(current_term, expected_value)

    def _check_fencing_enabled(self) -> CheckResult:
        current_term = self.current_enabled_term
        value = utils.get_property(current_term, get_default=False)
        if value == "false": # have to check if the value is explicitly set to false
            self.sbd_timeout.logger.error(
                "It's required that %s is set to true, now is false",
                current_term
            )
            return CheckResult.ERROR
        return CheckResult.SUCCESS

    def _fix_fencing_enabled(self):
        current_term = self.current_enabled_term
        logger.info("Setting %s to true", current_term)
        utils.set_property(current_term, "true")

    def _check_sbd_delay_start_unset_dropin(self) -> CheckResult:
        if not SBDTimeout.is_sbd_delay_start():
            return CheckResult.SUCCESS

        shell = sh.cluster_shell()
        check_res_list = []
        for node in [utils.this_node()] + self.peer_node_list:
            cmd = f"test -f {SBDManager.SBD_SYSTEMD_DELAY_START_DISABLE_FILE}"
            rc, _ = shell.get_rc_and_error(node, None, cmd)
            if rc == 0:
                check_res_list.append(CheckResult.SUCCESS)
            else:
                self.sbd_timeout.logger.warning(
                    "Runtime drop-in file %s to unset SBD_DELAY_START is missing on node %s",
                    SBDManager.SBD_SYSTEMD_DELAY_START_DISABLE_FILE, node
                )
                check_res_list.append(CheckResult.WARNING)

        return SBDConfigChecker._return_helper(check_res_list)

    def _fix_sbd_delay_start_unset_dropin(self):
        logger.info("Createing runtime drop-in file %s to unset SBD_DELAY_START",
                    SBDManager.SBD_SYSTEMD_DELAY_START_DISABLE_FILE)
        SBDManager.unset_sbd_delay_start()

    def _check_sbd_service_is_enabled(self) -> CheckResult:
        service_manager = ServiceManager()
        check_res_list = []
        for node in [utils.this_node()] + self.peer_node_list:
            if service_manager.service_is_enabled(constants.SBD_SERVICE, node):
                check_res_list.append(CheckResult.SUCCESS)
            else:
                self.sbd_timeout.logger.error(
                    "%s is not enabled on node %s",
                    constants.SBD_SERVICE, node
                )
                self.service_disabled_node_list.append(node)
                check_res_list.append(CheckResult.ERROR)
        return SBDConfigChecker._return_helper(check_res_list)

    def _fix_sbd_service_is_enabled(self):
        service_manager = ServiceManager()
        for node in self.service_disabled_node_list:
            logger.info("Enabling %s on node %s", constants.SBD_SERVICE, node)
            service_manager.enable_service(constants.SBD_SERVICE, node)

    def _check_fence_sbd(self) -> CheckResult:
        if not self.sbd_timeout.disk_based:
            return CheckResult.SUCCESS

        xml_inst = xmlutil.CrmMonXMLParser()
        if xml_inst.not_connected():
            cib = xmlutil.text2elem(sh.cluster_shell().get_stdout_or_raise_error("crm configure show xml"))
            ra = cibquery.ResourceAgent("stonith", "", "fence_sbd")
            configured = cibquery.get_primitives_with_ra(cib, ra)
            if configured:
                return CheckResult.SUCCESS
            else:
                self.sbd_timeout.logger.error(
                    "Fence agent %s is not configured",
                    SBDManager.SBD_RA
                )
                return CheckResult.ERROR
        if not xml_inst.is_resource_configured(SBDManager.SBD_RA):
            self.sbd_timeout.logger.error(
                "Fence agent %s is not configured",
                SBDManager.SBD_RA
            )
            return CheckResult.ERROR
        elif not xml_inst.is_resource_started(SBDManager.SBD_RA) and not utils.is_cluster_in_maintenance_mode():
            self.sbd_timeout.logger.error(
                "Fence agent %s is not started",
                SBDManager.SBD_RA
            )
            return CheckResult.ERROR

        return CheckResult.SUCCESS

    def _fix_fence_sbd(self):
        xml_inst = xmlutil.CrmMonXMLParser()
        if not xml_inst.is_resource_configured(SBDManager.SBD_RA):
            logger.info("Configuring fence agent %s", SBDManager.SBD_RA)
            cmd = f"crm configure primitive {SBDManager.SBD_RA_ID} {SBDManager.SBD_RA}"
            _run_sbd_side_effect_command(cmd)
            if self.sbd_timeout.two_node_without_qdevice:
                cmd = f"crm resource param {SBDManager.SBD_RA_ID} set pcmk_delay_max {constants.PCMK_DELAY_MAX}s"
                _run_sbd_side_effect_command(cmd)
        elif not xml_inst.is_resource_started(SBDManager.SBD_RA):
            res_id_list = xml_inst.get_resource_id_list_via_type(SBDManager.SBD_RA)
            for res_id in res_id_list:
                logger.info("Starting fence agent %s", res_id)
                cmd = f"crm resource start {res_id}"
                _run_sbd_side_effect_command(cmd)
        time.sleep(2)

    @staticmethod
    def get_sbd_related_deprecated_properties() -> list[str]:
        return [
            p
            for p in utils.get_all_configured_deprecated_properties()
            if p.startswith("fence-") or p.startswith("stonith-") or p in [
                "concurrent-fencing",
            ]
        ]

    def _check_deprecated_property(self) -> CheckResult:
        check_res_list = []
        for prop in SBDConfigChecker.get_sbd_related_deprecated_properties():
            translator_inst = utils.DeprecatedTermTranslator(prop, quiet=self.quiet)
            check_res = CheckResult.SUCCESS if translator_inst.check() else CheckResult.WARNING
            check_res_list.append(check_res)
        return SBDConfigChecker._return_helper(check_res_list)

    def _fix_deprecated_property(self):
        for prop in SBDConfigChecker.get_sbd_related_deprecated_properties():
            translator_inst = utils.DeprecatedTermTranslator(prop, quiet=self.quiet)
            translator_inst.fix()

    def _check_fence_sbd_parameters(self) -> CheckResult:
        if not self.sbd_timeout.disk_based:
            return CheckResult.SUCCESS
        if not self.sbd_timeout.fence_sbd_parameters:
            self.sbd_timeout.logger.error(
                "Fence agent %s is not configured",
                SBDManager.SBD_RA
            )
            return CheckResult.ERROR

        result_list = []
        for fence_sbd_param in self.sbd_timeout.fence_sbd_parameters:
            res_id, crashdump, pcmk_delay_max = fence_sbd_param.values()
            if utils.is_boolean_false(crashdump) and self.sbd_timeout.crashdump_watchdog_timeout:
                self.sbd_timeout.logger.error(
                    "It's required that crashdump parameter is set to '1' in resource %s when sbd crashdump is configured, now is not set",
                    res_id
                )
                result_list.append(CheckResult.ERROR)
            elif utils.is_boolean_true(crashdump) and not self.sbd_timeout.crashdump_watchdog_timeout:
                self.sbd_timeout.logger.warning(
                    "It's recommended that crashdump parameter should not be set in resource %s when sbd crashdump is not configured",
                    res_id
                )
                result_list.append(CheckResult.WARNING)

            if self.sbd_timeout.two_node_without_qdevice and not pcmk_delay_max:
                self.sbd_timeout.logger.error(
                    "It's required that pcmk_delay_max parameter is set to %ds in resource %s for 2-node cluster without qdevice, now is not set",
                    constants.PCMK_DELAY_MAX, res_id
                )
                result_list.append(CheckResult.ERROR)
            elif pcmk_delay_max and not self.sbd_timeout.two_node_without_qdevice:
                self.sbd_timeout.logger.warning(
                    "It's recommended that pcmk_delay_max parameter should not be set in resource %s for clusters other than 2-node cluster without qdevice",
                    res_id
                )
                result_list.append(CheckResult.WARNING)

        return SBDConfigChecker._return_helper(result_list)

    def _fix_fence_sbd_parameters(self):
        for fence_sbd_param in self.sbd_timeout.fence_sbd_parameters:
            cmd_for_crashdump, cmd_for_pcmk_delay_max = None, None
            res_id, crashdump, pcmk_delay_max = fence_sbd_param.values()

            if utils.is_boolean_false(crashdump) and self.sbd_timeout.crashdump_watchdog_timeout:
                logger.info("Setting crashdump parameter to '1' in resource %s", res_id)
                cmd_for_crashdump = f"crm resource param {res_id} set crashdump 1"
            elif utils.is_boolean_true(crashdump) and not self.sbd_timeout.crashdump_watchdog_timeout:
                logger.info("Removing crashdump parameter in resource %s", res_id)
                cmd_for_crashdump = f"crm resource param {res_id} delete crashdump"
            if cmd_for_crashdump:
                _run_sbd_side_effect_command(cmd_for_crashdump)

            if self.sbd_timeout.two_node_without_qdevice and not pcmk_delay_max:
                logger.info("Setting pcmk_delay_max parameter to %ds in resource %s", constants.PCMK_DELAY_MAX, res_id)
                cmd_for_pcmk_delay_max = f"crm resource param {res_id} set pcmk_delay_max {constants.PCMK_DELAY_MAX}s"
            elif pcmk_delay_max and not self.sbd_timeout.two_node_without_qdevice:
                logger.info("Removing pcmk_delay_max parameter in resource %s", res_id)
                cmd_for_pcmk_delay_max = f"crm resource param {res_id} delete pcmk_delay_max"
            if cmd_for_pcmk_delay_max:
                _run_sbd_side_effect_command(cmd_for_pcmk_delay_max)


class SBDManager:
    SYSCONFIG_SBD = "/etc/sysconfig/sbd"
    SYSCONFIG_SBD_TEMPLATE = "/usr/share/fillup-templates/sysconfig.sbd"
    SBD_SYSTEMD_DELAY_START_DIR = "/etc/systemd/system/sbd.service.d"
    SBD_SYSTEMD_DELAY_START_DISABLE_DIR = "/run/systemd/system/sbd.service.d"
    SBD_SYSTEMD_DELAY_START_DISABLE_FILE = f"{SBD_SYSTEMD_DELAY_START_DISABLE_DIR}/sbd_delay_start_disabled.conf"
    SBD_STATUS_DESCRIPTION = '''Configure SBD:
  If you have shared storage, for example a SAN or iSCSI target,
  you can use it avoid split-brain scenarios by configuring SBD.
  This requires a 1 MB partition, accessible to all nodes in the
  cluster.  The device path must be persistent and consistent
  across all nodes in the cluster, so /dev/disk/by-id/* devices
  are a good choice.  Note that all data on the partition you
  specify here will be destroyed.
'''
    NO_SBD_WARNING = "Not configuring SBD - fence will be disabled."
    DISKLESS_SBD_MIN_EXPECTED_VOTE = 3
    DISKLESS_SBD_WARNING = "Diskless SBD requires cluster with three or more nodes. If you want to use diskless SBD for 2-node cluster, should be combined with QDevice."
    SBD_NOT_INSTALLED_MSG = "Package sbd is not installed"
    FENCE_SBD_NOT_INSTALLED_MSG = "Package fence-agents-sbd is not installed"
    SBD_RA = "stonith:fence_sbd"
    SBD_RA_ID = "fencing-sbd"
    SBD_DEVICE_MAX = 3
    SBD_CRASHDUMP_ACTION = "flush,crashdump"

    class NotConfigSBD(Exception):
        pass

    def __init__(
        self,
        device_list_to_init: typing.List[str] | None = None,
        timeout_dict: typing.Dict[str, int] | None = None,
        update_dict: typing.Dict[str, str] | None = None,
        diskless_sbd: bool = False,
        bootstrap_context: typing.Optional[bootstrap.GlobalVariables] = None,
        crashdump_mode: str | None = None
    ):
        """
        Init function which can be called from crm sbd subcommand or bootstrap
        """
        self.device_list_to_init = device_list_to_init or []
        self.timeout_dict = timeout_dict or {}
        self.update_dict = update_dict or {}
        self.diskless_sbd = diskless_sbd
        self.cluster_is_running = ServiceManager().service_is_active(constants.PCMK_SERVICE)
        self.bootstrap_context = bootstrap_context
        self.overwrite_sysconfig = False
        self.crashdump_mode = crashdump_mode

        # From bootstrap init or join process, override the values
        if self.bootstrap_context:
            self.overwrite_sysconfig = self.bootstrap_context.args.type == "init"
            self.diskless_sbd = self.bootstrap_context.args.diskless_sbd
            self.cluster_is_running = self.bootstrap_context.cluster_is_running

    def _load_attributes_from_bootstrap(self):
        if not self.bootstrap_context or not self.overwrite_sysconfig:
            return
        if not self.timeout_dict:
            timeout_inst = SBDTimeout(self.diskless_sbd, False, self.bootstrap_context, sbd_devices=self.device_list_to_init)
            self.timeout_dict["watchdog"] = timeout_inst.sbd_watchdog_timeout
            if self.diskless_sbd:
                self.update_dict["SBD_WATCHDOG_TIMEOUT"] = str(timeout_inst.sbd_watchdog_timeout)
            else:
                self.timeout_dict["msgwait"] = timeout_inst.sbd_msgwait
        node_list = None if self.cluster_is_running else [utils.this_node()]
        self.update_dict["SBD_WATCHDOG_DEV"] = watchdog.Watchdog.get_watchdog_device(
            self.bootstrap_context.args.watchdog, node_list=node_list)

    @staticmethod
    def convert_timeout_dict_to_opt_str(timeout_dict: typing.Dict[str, int]) -> str:
        timeout_option_map = {
            "watchdog": "-1",
            "allocate": "-2",
            "loop": "-3",
            "msgwait": "-4"
        }
        return ' '.join([f"{timeout_option_map[k]} {v}" for k, v in timeout_dict.items()
                         if k in timeout_option_map])

    def update_configuration(self) -> None:
        """
        Update and sync sbd configuration
        """
        if not self.update_dict:
            return
        if self.overwrite_sysconfig:
            utils.copy_local_file(self.SYSCONFIG_SBD_TEMPLATE, self.SYSCONFIG_SBD)

        for key, value in self.update_dict.items():
            if value:
                logger.info("Update %s in %s: %s", key, self.SYSCONFIG_SBD, value)
            else:
                logger.info("Set %s in %s to empty", key, self.SYSCONFIG_SBD)
        utils.sysconfig_set(self.SYSCONFIG_SBD, **self.update_dict)
        if self.cluster_is_running:
            bootstrap.sync_path(self.SYSCONFIG_SBD)

    @classmethod
    def update_sbd_configuration(cls, update_dict: typing.Dict[str, str]) -> None:
        inst = cls(update_dict=update_dict)
        inst.update_configuration()

    def initialize_sbd(self):
        if self.diskless_sbd:
            logger.info("Configuring diskless SBD")
            return
        elif self.device_list_to_init:
            logger.info("Configuring disk-based SBD")
        else:
            return

        opt_str = SBDManager.convert_timeout_dict_to_opt_str(self.timeout_dict)
        shell = sh.cluster_shell()
        for dev in self.device_list_to_init:
            logger.info("Initializing SBD device %s", dev)
            cmd = f"sbd {opt_str} -d {shlex.quote(dev)} create"
            logger.debug("Running command: %s", cmd)
            shell.get_stdout_or_raise_error(cmd)

        if self.cluster_is_running:
            nodes = utils.list_cluster_nodes_except_me()
            if nodes:
                for dev in self.device_list_to_init:
                    SBDUtils.compare_device_uuid(dev, nodes)

    def enable_sbd_service(self):
        if self.cluster_is_running:
            cluster_nodes = utils.list_cluster_nodes()
        else:
            cluster_nodes = [utils.this_node()]
        service_manager = ServiceManager()

        for node in cluster_nodes:
            if not service_manager.service_is_enabled(constants.SBD_SERVICE, node):
                logger.info("Enable %s on node %s", constants.SBD_SERVICE, node)
                service_manager.enable_service(constants.SBD_SERVICE, node)

    @staticmethod
    def warn_diskless_sbd():
        """
        Give warning when configuring diskless sbd
        """
        if SBDUtils.is_using_diskless_sbd():
            vote_dict = utils.get_quorum_votes_dict()
            expected_vote = int(vote_dict.get('Expected', 0))
            if expected_vote < SBDManager.DISKLESS_SBD_MIN_EXPECTED_VOTE:
                logger.warning('%s', SBDManager.DISKLESS_SBD_WARNING)

    def _warn_and_raise_no_sbd(self):
        logger.warning('%s', self.NO_SBD_WARNING)
        raise self.NotConfigSBD

    def _wants_to_overwrite(self, configured_devices):
        wants_to_overwrite_msg = f"SBD_DEVICE in {self.SYSCONFIG_SBD} is already configured to use '{';'.join(configured_devices)}' - overwrite?"
        if not bootstrap.confirm(wants_to_overwrite_msg):
            SBDUtils.verify_sbd_device(configured_devices)
            if not SBDUtils.check_devices_metadata_consistent(configured_devices):
                raise utils.TerminateSubCommand
            self.overwrite_sysconfig = False
            return False
        return True

    def _prompt_for_sbd_device(self) -> list[str]:
        """
        Prompt for sbd device and verify
        """
        dev_list = []
        dev_looks_sane = False
        while not dev_looks_sane:
            dev = bootstrap.prompt_for_string('Path to storage device (e.g. /dev/disk/by-id/...), or "none" for diskless sbd, use ";" as separator for multi path', r'none|\/.*')
            if dev == "none":
                self.diskless_sbd = True
                return []

            dev_list = utils.re_split_string("[; ]", dev)
            try:
                SBDUtils.verify_sbd_device(dev_list)
            except ValueError as e:
                logger.error('%s', e)
                continue
            for dev in dev_list:
                if SBDUtils.has_sbd_device_already_initialized(dev):
                    dev_looks_sane = True
                    continue
                else:
                    logger.warning("All data on %s will be destroyed", dev)
                    if bootstrap.confirm('Are you sure you wish to use this device?'):
                        dev_looks_sane = True
                    else:
                        dev_looks_sane = False
                        break
        return dev_list

    def get_sbd_device_interactive(self) -> list[str]:
        """
        Get sbd device on interactive mode
        """
        if self.bootstrap_context.args.yes_to_all:
            self._warn_and_raise_no_sbd()
        logger.info(self.SBD_STATUS_DESCRIPTION)
        if not bootstrap.confirm("Do you wish to use SBD?"):
            self._warn_and_raise_no_sbd()
        if not utils.package_is_installed("sbd"):
            utils.fatal(self.SBD_NOT_INSTALLED_MSG)

        configured_devices = SBDUtils.get_sbd_device_from_config()
        # return empty list if already configured and user doesn't want to overwrite
        if configured_devices and not self._wants_to_overwrite(configured_devices):
            return_devices = []
        else:
            return_devices = self._prompt_for_sbd_device()

        if not self.diskless_sbd and not utils.package_is_installed("fence-agents-sbd"):
            utils.fatal(self.FENCE_SBD_NOT_INSTALLED_MSG)

        return return_devices

    def get_sbd_device_from_bootstrap(self):
        """
        Handle sbd device input from 'crm cluster init' with -s or -S option
        -s is for disk-based sbd
        -S is for diskless sbd
        """
        # if specified sbd device with -s option
        device_list = self.bootstrap_context.args.sbd_devices
        # else if not use -S option, get sbd device interactively
        if not device_list and not self.diskless_sbd:
            device_list = self.get_sbd_device_interactive()
        if not device_list:
            return

        # get two lists of devices, one for overwrite, one for no overwrite with consistent metadata
        overwrite_list, no_overwrite_list = SBDUtils.handle_input_sbd_devices(device_list)
        self.device_list_to_init = overwrite_list
        # if no_overwrite_list is not empty, get timeout metadata from the first device
        if no_overwrite_list:
            self.timeout_dict = SBDUtils.get_sbd_device_metadata(no_overwrite_list[0], timeout_only=True)
        self.update_dict["SBD_DEVICE"] = ';'.join(device_list)

    def init_and_deploy_sbd(self, restart_first=False):
        """
        The process of deploying sbd includes:
        1. Initialize sbd device
        2. Write config file /etc/sysconfig/sbd
        3. Enable sbd.service
        4. Restart cluster service if possible
        5. Configure fencing-sbd resource and related properties
        """
        if self.bootstrap_context:
            try:
                self.get_sbd_device_from_bootstrap()
            except self.NotConfigSBD:
                ServiceManager().disable_service(constants.SBD_SERVICE)
                return
            self._load_attributes_from_bootstrap()

        with utils.leverage_maintenance_mode() as enabled:
            if not utils.able_to_restart_cluster(enabled):
                return

            self.initialize_sbd()
            self.set_crashdump_action()
            self.update_configuration()
            self.enable_sbd_service()

            if self.cluster_is_running:

                # If diskless SBD is being added and sbd.service is not running, like running:
                #     crm cluster init sbd -S -y
                # the cluster must be restarted first to activate sbd.service on all nodes.
                # Only then should additional properties be configured,
                # because the fencing-watchdog-timeout property requires sbd.service to be active.
                restart_cluster_first = restart_first or \
                        not self.diskless_sbd or \
                        not ServiceManager().service_is_active(constants.SBD_SERVICE)
                if restart_cluster_first:
                    bootstrap.restart_cluster()

                bootstrap.adjust_properties()

                # In other cases, it is better to restart the cluster
                # after modifying SBD-related configurations.
                # This helps prevent unexpected issues, such as nodes being fenced
                # due to large SBD_WATCHDOG_TIMEOUT values combined with smaller timeouts.
                if not restart_cluster_first:
                    bootstrap.restart_cluster()

    def join_sbd(self, peer_host):
        """
        Function join_sbd running on join process only
        On joining process, check whether peer node has enabled sbd.service
        If so, check prerequisites of SBD and verify sbd device on join node
        """
        service_manager = ServiceManager()
        if not os.path.exists(self.SYSCONFIG_SBD) or not service_manager.service_is_enabled(constants.SBD_SERVICE, peer_host):
            service_manager.disable_service(constants.SBD_SERVICE)
            return

        if not utils.package_is_installed("sbd"):
            utils.fatal(self.SBD_NOT_INSTALLED_MSG)
        dev_list = SBDUtils.get_sbd_device_from_config()
        if dev_list and not utils.package_is_installed("fence-agents-sbd"):
            utils.fatal(self.FENCE_SBD_NOT_INSTALLED_MSG)

        self._watchdog_inst = watchdog.Watchdog()
        self._watchdog_inst.join_watchdog()

        if dev_list:
            SBDUtils.verify_sbd_device(dev_list, [utils.this_node(), peer_host], compare_uuid=True)

        logger.info("Got {}SBD configuration".format("" if dev_list else "diskless "))
        self.enable_sbd_service()

    @staticmethod
    def unset_sbd_delay_start(node_list: list[str] | None = None):
        if ServiceManager().service_is_enabled(constants.SBD_SERVICE) and SBDTimeout.is_sbd_delay_start():
            cmd = f"mkdir -p {SBDManager.SBD_SYSTEMD_DELAY_START_DISABLE_DIR} && " \
                  f"echo -e '[Service]\\nUnsetEnvironment=SBD_DELAY_START' > {SBDManager.SBD_SYSTEMD_DELAY_START_DISABLE_FILE} && " \
                  "systemctl daemon-reload"
            utils.cluster_run_cmd(cmd, node_list)

    def set_crashdump_action(self):
        """
        Set crashdump timeout action in /etc/sysconfig/sbd
        """
        if not self.crashdump_mode or self.crashdump_mode not in ("set", "restore"):
            return

        comment_action_line = f"sed -i '/^SBD_TIMEOUT_ACTION/s/^/#__sbd_crashdump_backup__ /' {self.SYSCONFIG_SBD}"
        add_action_line = f"sed -i '/^#__sbd_crashdump_backup__/a SBD_TIMEOUT_ACTION={self.SBD_CRASHDUMP_ACTION}' {self.SYSCONFIG_SBD}"
        comment_out_action_line = f"sed -i 's/^#__sbd_crashdump_backup__ SBD_TIMEOUT_ACTION/SBD_TIMEOUT_ACTION/' {self.SYSCONFIG_SBD}"
        delete_action_line = f"sed -i '/^SBD_TIMEOUT_ACTION/d' {self.SYSCONFIG_SBD}"

        sbd_timeout_action_configured = SBDUtils.get_sbd_value_from_config("SBD_TIMEOUT_ACTION")
        shell = sh.cluster_shell()

        if self.crashdump_mode == "set":
            if not sbd_timeout_action_configured:
                logger.info("Set SBD_TIMEOUT_ACTION in %s: %s", self.SYSCONFIG_SBD, self.SBD_CRASHDUMP_ACTION)
                self.update_dict["SBD_TIMEOUT_ACTION"] = self.SBD_CRASHDUMP_ACTION
            elif sbd_timeout_action_configured != self.SBD_CRASHDUMP_ACTION:
                logger.info("Update SBD_TIMEOUT_ACTION in %s: %s", self.SYSCONFIG_SBD, self.SBD_CRASHDUMP_ACTION)
                shell.get_stdout_or_raise_error(f"{comment_action_line} && {add_action_line}")

        elif self.crashdump_mode == "restore":
            if sbd_timeout_action_configured and sbd_timeout_action_configured == self.SBD_CRASHDUMP_ACTION:
                logger.info("Restore SBD_TIMEOUT_ACTION in %s", self.SYSCONFIG_SBD)
                shell.get_stdout_or_raise_error(f"{delete_action_line} && {comment_out_action_line}")


def cleanup_existing_sbd_resource():
    if xmlutil.CrmMonXMLParser().is_resource_configured(SBDManager.SBD_RA):
        sbd_id_list = xmlutil.CrmMonXMLParser().get_resource_id_list_via_type(SBDManager.SBD_RA)
        if xmlutil.CrmMonXMLParser().is_resource_started(SBDManager.SBD_RA):
            for sbd_id in sbd_id_list:
                logger.info("Stop sbd resource '%s'(%s)", sbd_id, SBDManager.SBD_RA)
                utils.ext_cmd("crm resource stop {}".format(sbd_id))
        logger.info("Remove sbd resource '%s'", ';' .join(sbd_id_list))
        utils.ext_cmd("crm configure delete {}".format(' '.join(sbd_id_list)))


def cleanup_sbd_configurations(remote=None):
    shell = sh.cluster_shell()
    sysconfig_sbd_bak = f"{SBDManager.SYSCONFIG_SBD}.bak"
    logger.info("Rename %s to %s on node %s",
                SBDManager.SYSCONFIG_SBD, sysconfig_sbd_bak, remote or utils.this_node())
    cmd = f"test -f {SBDManager.SYSCONFIG_SBD} && mv {SBDManager.SYSCONFIG_SBD} {sysconfig_sbd_bak} || exit 0"
    shell.get_stdout_or_raise_error(cmd, host=remote)

    for _dir in [SBDManager.SBD_SYSTEMD_DELAY_START_DIR, SBDManager.SBD_SYSTEMD_DELAY_START_DISABLE_DIR]:
        cmd = f"test -d {_dir} && rm -rf {_dir} && systemctl daemon-reload || exit 0"
        shell.get_stdout_or_raise_error(cmd, host=remote)


def purge_sbd_from_cluster():
    """
    Purge SBD from cluster, the process includes:
    - stop and remove sbd agent
    - disable sbd.service
    - move /etc/sysconfig/sbd to /etc/sysconfig/sbd.bak
    - adjust cluster attributes
    - adjust related timeout values
    """
    cleanup_existing_sbd_resource()

    cluster_nodes = utils.list_cluster_nodes()
    service_manager = ServiceManager()
    for node in cluster_nodes:
        if service_manager.service_is_enabled(constants.SBD_SERVICE, node):
            logger.info("Disable %s on node %s", constants.SBD_SERVICE, node)
            service_manager.disable_service(constants.SBD_SERVICE, node)
        cleanup_sbd_configurations(node)

    out = sh.cluster_shell().get_stdout_or_raise_error("stonith_admin -L")
    res = re.search("([0-9]+) fence device[s]* found", out)
    # after disable sbd.service, check if sbd is the last fence device
    if res and int(res.group(1)) <= 1:
        utils.cleanup_fencing_related_properties()
