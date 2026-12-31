import logging
import os
import re
import shlex
import typing
from collections import defaultdict
from dataclasses import dataclass
from functools import cache
from pathlib import Path

from . import constants, sh, xmlutil, utils


logger = logging.getLogger(__name__)


def get_non_block_device_nodes(dev, node_list=None) -> list[str]:
    """
    Return a list of nodes where the device is not a block device or does not exist
    """
    shell = sh.cluster_shell()
    cluster_nodes = node_list or [utils.this_node()]
    failed_nodes = []
    for node in cluster_nodes:
        rc, _, _ = shell.get_rc_stdout_stderr_without_input(
            node,
            f"test -b {shlex.quote(dev)}"
        )
        if rc != 0:
            failed_nodes.append(node)
    return failed_nodes


def detect_duplicate_device_path(device_list: typing.List[str]):
    """
    Resolve device path and check if there are duplicated device path
    """
    path_dict = defaultdict(list)
    for dev in device_list:
        resolved_path = Path(dev).resolve()
        path_dict[resolved_path].append(dev)
    for path, dev_list in path_dict.items():
        if len(dev_list) > 1:
            raise ValueError(f"Duplicated device path detected: {','.join(dev_list)}. They are all pointing to {path}")


def has_disk_mounted(dev):
    """
    Check if device already mounted
    """
    out = sh.cluster_shell().get_stdout_or_raise_error("mount")
    return re.search("\n{} on ".format(dev), out) is not None


def has_mount_point_used(directory):
    """
    Check if mount directory already mounted
    """
    out = sh.cluster_shell().get_stdout_or_raise_error("mount")
    return re.search(" on {}".format(directory), out) is not None


def get_all_vg_name():
    """
    Get all available VGs
    """
    out = sh.cluster_shell().get_stdout_or_raise_error("vgdisplay")
    return re.findall(r"VG Name\s+(.*)", out)


def get_pe_number(vg_id):
    """
    Get pe number
    """
    output = sh.cluster_shell().get_stdout_or_raise_error("vgdisplay {}".format(shlex.quote(vg_id)))
    res = re.search(r"Total PE\s+(\d+)", output)
    if not res:
        raise ValueError("Cannot find PE on VG({})".format(vg_id))
    return int(res.group(1))


def has_dev_partitioned(dev, peer=None):
    """
    Check if device has partitions
    """
    return len(get_dev_info(dev, "NAME", peer=peer).splitlines()) > 1


def get_dev_uuid(dev, peer=None):
    """
    Get UUID of device on local or peer node
    """
    out = get_dev_info(dev, "UUID", peer=peer).splitlines()
    return out[0] if out else get_dev_uuid_by_blkid(dev, peer)


def get_dev_uuid_by_blkid(dev, peer=None):
    """
    Get UUID of device using blkid
    """
    out = sh.cluster_shell().get_stdout_or_raise_error("blkid {}".format(shlex.quote(dev)), peer)
    res = re.search("UUID=\"(.*?)\"", out)
    return res.group(1) if res else None


def get_dev_fs_type(dev, peer=None):
    """
    Get filesystem type of device
    """
    return get_dev_info(dev, "FSTYPE", peer=peer)


def get_dev_info(dev, *_type, peer=None):
    """
    Get device info using lsblk
    """
    cmd = "lsblk -fno {} {}".format(','.join(_type), shlex.quote(dev))
    return sh.cluster_shell().get_stdout_or_raise_error(cmd, peer)


def is_dev_used_for_lvm(dev, peer=None):
    """
    Check if device is LV
    """
    return "lvm" in get_dev_info(dev, "TYPE", peer=peer)


def is_dev_a_plain_raw_disk_or_partition(dev, peer=None):
    """
    Check if device is a raw disk or partition
    """
    out = get_dev_info(dev, "TYPE", peer=peer)
    return re.search("(disk|part)", out) is not None


def compare_uuid_with_peer_dev(dev_list, peer):
    """
    Check if device UUID is the same with peer's device
    """
    for dev in dev_list:
        local_uuid = get_dev_uuid(dev)
        if not local_uuid:
            raise ValueError("Cannot find UUID for {} on local".format(dev))
        peer_uuid = get_dev_uuid(dev, peer)
        if not peer_uuid:
            raise ValueError("Cannot find UUID for {} on {}".format(dev, peer))
        if local_uuid != peer_uuid:
            raise ValueError("UUID of {} not same with peer {}".format(dev, peer))


def get_dlm_option_dict(peer=None):
    """
    Get dlm config option dictionary
    """
    out = sh.cluster_shell().get_stdout_or_raise_error("dlm_tool dump_config", peer)
    return dict(re.findall(r"(\w+)=(\w+)", out))


def set_dlm_option(peer=None, **kargs):
    """
    Set dlm option
    """
    shell = sh.cluster_shell()
    dlm_option_dict = get_dlm_option_dict(peer=peer)
    for option, value in kargs.items():
        if option not in dlm_option_dict:
            raise ValueError(f'"{option}" is not dlm config option')
        if dlm_option_dict[option] != value:
            shell.get_stdout_or_raise_error(f'dlm_tool set_config "{option}={value}"', peer)


def is_dlm_running(peer=None, on_node=None):
    """
    Check if dlm ra controld is running
    """
    return xmlutil.CrmMonXMLParser(peer).is_resource_started(constants.DLM_CONTROLD_RA, node=on_node)


def is_dlm_configured(peer=None):
    """
    Check if dlm configured
    """
    return xmlutil.CrmMonXMLParser(peer).is_resource_configured(constants.DLM_CONTROLD_RA)


def check_no_quorum_policy_with_dlm():
    """
    Give warning when no-quorum-policy not freeze while configured DLM
    """
    if not is_dlm_configured():
        return
    from . import utils
    res = utils.get_property("no-quorum-policy")
    if not res or res != "freeze":
        logger.warning("The DLM cluster best practice suggests to set the cluster property \"no-quorum-policy=freeze\"")


@dataclass(frozen=True)
class DeviceInfo:
    device: str
    root_backing_device: str
    under_multipath: bool


class MultipathInspector:
    SYSFS_BLOCK = Path("/sys/class/block")

    def __init__(self, dev):
        self._shell = sh.cluster_shell()
        self._multipath_mapping = None
        self._device_info = self._inspect(dev)

    @classmethod
    def _get_root_backing_device(cls, dev) -> str:
        """
        Walk down the block device stack (partition, dm, multipath map)
        to the bottom-level device, e.g. sdX.
        For a multipath map, the first path is used.
        """
        name = Path(dev).resolve().name
        while True:
            sysfs = cls.SYSFS_BLOCK / name
            if (sysfs / "partition").exists():
                name = sysfs.resolve().parent.name
                continue
            slaves = sorted(p.name for p in (sysfs / "slaves").glob("*"))
            if not slaves:
                return name
            name = slaves[0]

    def _get_multipath_mapping(self) -> dict[str, str]:
        if self._multipath_mapping is not None:
            return self._multipath_mapping
        cmd = "multipathd show paths format \"%d %m\""
        rc, out, _ = self._shell.get_rc_stdout_stderr_without_input(None, cmd)
        mapping = dict()
        if rc != 0:
            self._multipath_mapping = mapping
            return mapping
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            dev_name, map_name = parts[0], parts[1]
            if (dev_name, map_name) == ("dev", "multipath"):
                continue
            # Paths not belonging to any multipath map are reported as [orphan]
            if map_name.startswith("["):
                continue
            mapping[dev_name] = map_name
        self._multipath_mapping = mapping
        return mapping

    @classmethod
    def _get_multipath_name(cls, dev: str) -> str:
        """
        Get the multipath map name of dev, which might be any path to it,
        e.g. a /dev/disk/by-id/ symlink or /dev/dm-N.
        """
        name = Path(dev).resolve().name
        dm_name = cls.SYSFS_BLOCK / name / "dm" / "name"
        if dm_name.exists():
            name = dm_name.read_text().strip()
        return re.sub(r"-part\d+$", "", name)

    def _is_multipath_device(self, dev: str) -> bool:
        return self._get_multipath_name(dev) in self._get_multipath_mapping().values()

    def _inspect(self, dev: str) -> DeviceInfo:
        root = self._get_root_backing_device(dev)
        mapping = self._get_multipath_mapping()
        return DeviceInfo(
            device=dev,
            root_backing_device=root,
            under_multipath=root in mapping
        )

    def _is_under_multipath(self) -> bool:
        return self._device_info.under_multipath

    def _get_multipath_config_value(self, key: str) -> int|None:
        rc, out, _ = self._shell.get_rc_stdout_stderr_without_input(None, "multipath -T")
        if rc != 0:
            return None
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            if parts[0] == key:
                return int(parts[1])
        return None

    def _run_multipath_cmd(self, cmd: str) -> str|None:
        rc, out, _ = self._shell.get_rc_stdout_stderr_without_input(None, cmd)
        return out if rc == 0 else None

    def _get_no_path_retry(self, map_name: str) -> str|None:
        out = self._run_multipath_cmd(f'multipathd show map {shlex.quote(map_name)} format "%Q"')
        lines = out.strip().splitlines() if out else []
        if not lines:
            return None
        value = lines[-1].strip()
        # The queueing mode is "off" when no_path_retry is fail or 0
        return "fail" if value == "off" else value

    def _get_path_grouping_policy(self, map_name: str) -> str|None:
        """
        Infer the policy from the map layout instead of the configuration:
        one path per path group means failover.
        """
        quoted = shlex.quote(map_name)
        deps = self._run_multipath_cmd(f"dmsetup deps {quoted}")
        topology = self._run_multipath_cmd(f"multipath -ll {quoted}")
        if not deps or topology is None:
            return None
        num_paths = int(deps.split()[0])
        num_pg = len(re.findall(r"-\+- policy=", topology))
        return "failover" if num_paths == num_pg else "other"

    def _get_path_checker(self, map_name: str) -> str|None:
        out = self._run_multipath_cmd('multipathd show paths raw format "%m %c"')
        for line in (out or "").splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0] == map_name:
                return parts[1]
        return None

    def _get_detect_checker(self) -> str|None:
        out = self._run_multipath_cmd("multipath -d -v3 2>&1")
        root = re.escape(self._device_info.root_backing_device)
        m = re.search(rf"\b{root}: detect_checker = (\S+)", out or "")
        return m.group(1) if m else None

    def get_multipath_config_values(self) -> dict[str, str|int|None]:
        """
        Get the multipath settings in effect for this multipath device from
        the multipath runtime state. Returns attribute -> value (None when unknown).
        """
        if not self._is_multipath_device(self._device_info.device):
            return {}
        map_name = self._get_multipath_name(self._device_info.device)
        return {
            "no_path_retry": self._get_no_path_retry(map_name),
            "path_grouping_policy": self._get_path_grouping_policy(map_name),
            "path_checker": self._get_path_checker(map_name),
            "detect_checker": self._get_detect_checker(),
            "checker_timeout": self._get_multipath_config_value("checker_timeout"),
        }

    def _get_scsi_device_name(self) -> str|None:
        return self._device_info.root_backing_device

    def get_scsi_timeout(self) -> int:
        """
        Get SCSI timeout from /sys/block/<sdX>/device/timeout.
        """
        device = self._get_scsi_device_name()
        if not device:
            raise ValueError(f"Cannot find backing device for {self._device_info.device}")
        timeout_path = f"/sys/block/{device}/device/timeout"
        out = self._shell.get_stdout_or_raise_error(f"cat {shlex.quote(timeout_path)}")
        return int(out.strip())

    def is_scsi_device(self) -> bool:
        """
        Check if the backing device exposes a SCSI device timeout.
        """
        device = self._get_scsi_device_name()
        if not device:
            return False
        timeout_path = f"/sys/block/{device}/device/timeout"
        rc, _, _ = self._shell.get_rc_stdout_stderr_without_input(None, f"test -f {shlex.quote(timeout_path)}")
        return rc == 0

    def get_max_polling_interval(self) -> int|None:
        """
        Get max_polling_interval from multipath effective config.
        """
        return self._get_multipath_config_value("max_polling_interval")

    def get_checker_timeout(self) -> int:
        """
        Get checker_timeout from multipath effective config, defaulting to SCSI timeout.
        """
        value = self._get_multipath_config_value("checker_timeout")
        return value if value is not None else self.get_scsi_timeout()

    @classmethod
    def get_device_scsi_timeout(cls, dev) -> int:
        return cls(dev).get_scsi_timeout()

    @classmethod
    def check_device_under_multipath(cls, dev):
        inspector = cls(dev)
        if inspector._is_under_multipath() and not inspector._is_multipath_device(dev):
            error_msg = f"Device {dev} is under multipath, please provide the multipath device instead"
            raise ValueError(error_msg)


def is_scsi_device(dev) -> bool:
    return MultipathInspector(dev).is_scsi_device()


def is_multipath_device(dev) -> bool:
    return MultipathInspector(dev)._is_multipath_device(dev)


def pick_backstore_device(devs: list[str]) -> str|None:
    """
    Pick the device whose timeouts should drive the configuration:
    the first multipath device if any, otherwise the first device.
    """
    for dev in devs:
        if is_multipath_device(dev):
            return dev
    return devs[0] if devs else None


def get_multipath_config(dev) -> dict[str, str|None]|None:
    """
    Return the effective multipath configuration values for the given device,
    or None when the device is not a multipath device.
    """
    inspector = MultipathInspector(dev)
    if not inspector._is_multipath_device(dev):
        return None
    return inspector.get_multipath_config_values()


def get_multipath_max_polling_interval(dev) -> int|None:
    return MultipathInspector(dev).get_max_polling_interval()


def get_multipath_checker_timeout(dev) -> int:
    return MultipathInspector(dev).get_checker_timeout()


def get_scsi_timeout(dev) -> int:
    return MultipathInspector.get_device_scsi_timeout(dev)
