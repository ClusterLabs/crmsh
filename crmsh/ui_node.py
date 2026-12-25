# Copyright (C) 2008-2011 Dejan Muhamedagic <dmuhamedagic@suse.de>
# Copyright (C) 2013 Kristoffer Gronlund <kgronlund@suse.com>
# See COPYING for license information.
import logging
import os
import copy
import shlex
import subprocess
from html import escape as html_escape
from lxml import etree

from . import config
from . import command
from . import completers as compl
from . import constants
from . import ui_utils
from . import utils
from . import xmlutil
from . import idmgmt
from .cliformat import cli_nvpairs, nvpairs2list
from . import term
from . import cibconfig
from . import options
from .sh import ShellUtils
from . import log


logger = logging.getLogger(__name__)
logger_utils = log.LoggerUtils(logger)


def remove_redundant_attrs(objs, attributes_tag, attr, conflicting_attr = None):
    """
    Remove attr from all resources_tags in the cib.xml
    """
    field2show = "id" # if attributes_tag == "meta_attributes"
    # By default the id of the object should be shown
    # The id of nodes is simply an integer number => show its uname field
    if "instance_attributes" == attributes_tag:
        field2show = "uname"
    # Override the resources on the node
    for r in objs:
        for meta_set in xmlutil.get_set_nodes(r, attributes_tag, create=False):
            a = xmlutil.get_attr_in_set(meta_set, attr)
            if a is not None and \
                (config.core.manage_children == "always" or \
                (config.core.manage_children == "ask" and
                utils.ask("'%s' attribute already exists in %s. Remove it?" %
                        (attr, r.get(field2show)), default=False))):
                logger.debug("force remove meta attr %s from %s", attr, r.get(field2show))
                xmlutil.rmnode(a)
                xmlutil.xml_processnodes(r, xmlutil.is_emptynvpairs, xmlutil.rmnodes)
            if conflicting_attr is not None:
                a = xmlutil.get_attr_in_set(meta_set, conflicting_attr)
                if a is not None and \
                    (config.core.manage_children == "always" or \
                    (config.core.manage_children == "ask" and
                    utils.ask("'%s' conflicts with '%s' in %s. Remove it?" %
                            (conflicting_attr, attr, r.get(field2show)), default=False))):
                    logger.debug("force remove meta attr %s from %s", conflicting_attr, r.get(field2show))
                    xmlutil.rmnode(a)
                    xmlutil.xml_processnodes(r, xmlutil.is_emptynvpairs, xmlutil.rmnodes)

def get_resources_on_nodes(nodes, resources_tags):
    prefix = "cli-prefer-"
    cib_factory = cibconfig.cib_factory_instance()
    exclude = [str(x.node.get("id")).replace(prefix,"") for x in cib_factory.cib_objects
        if x.obj_type  == "location" and x.node.get("node") not in nodes]

    resources = [x.node for x in cib_factory.cib_objects
        if x.obj_type in resources_tags and x.obj_id not in exclude]
    return resources

def update_xml_node(cluster_node_name, attr, value):
    '''
    xml_node.attr := value

    Besides, it asks the user if he wants to
    1) remove both the attr and conflicting_attr
    in primitives, groups and clones
    2) remove the conflicting attribute in the node itself
    '''

    cib_factory = cibconfig.cib_factory_instance()
    node_obj = cib_factory.find_node(cluster_node_name)
    if node_obj is None:
        # Append node section for remote node
        if xmlutil.CrmMonXMLParser().is_node_remote(cluster_node_name):
            xml_item = etree.Element("node", id=cluster_node_name, uname=cluster_node_name, type="remote")
            cib_factory.create_from_node(xml_item)
            node_obj = cib_factory.find_node(cluster_node_name)
            if node_obj is None:
                logger.error("Failed to create remote node '%s'", cluster_node_name)
                return False
        else:
            logger.error("Node '%s' not found in CIB", cluster_node_name)
            return False

    logger.debug("update_xml_node: %s", node_obj.obj_id)

    xml_node = node_obj.node
    node_obj.set_updated()

    conflicting_attr = ''
    if 'maintenance' == attr:
        conflicting_attr = 'is-managed'
    if 'is-managed' == attr:
        conflicting_attr = 'maintenance'

    # Get all primitive, group and clone resources currently running on the cluster_node_name
    objs = get_resources_on_nodes([cluster_node_name], [ "primitive", "group", "clone"])

    # Ask the user to remove the 'attr' attributes on those primitives, groups and clones
    remove_redundant_attrs(objs, "meta_attributes", attr, conflicting_attr)

    # Remove the node conflicting attribute
    nvpairs = xml_node.xpath("./instance_attributes/nvpair[@name='%s']" % (conflicting_attr))
    if len(nvpairs) > 0 and \
        utils.ask("'%s' conflicts with '%s' in %s. Remove it?" %
                        (conflicting_attr, attr, xml_node.get("uname")), default=False):
        for nvpair in nvpairs:
            xmlutil.rmnode(nvpair)
            xmlutil.xml_processnodes(xml_node, xmlutil.is_emptynvpairs, xmlutil.rmnodes)

    # Set the node attribute
    nvpairs = xml_node.xpath("./instance_attributes/nvpair[@name='%s']" % (attr))
    if len(nvpairs) > 0:
        for nvpair in nvpairs:
            nvpair.set("value", value)
    else:
        for n in xmlutil.get_set_instace_attributes(xml_node, create=True):
            xmlutil.set_attr(n, attr, value)
    return True

def set_node_attr(cluster_node_name, attr_name, value, commit=True):
    """
    Set an attribute for a node
    """
    if not update_xml_node(cluster_node_name, attr_name, value):
        logger.error("Failed to update node attributes for %s", cluster_node_name)
        return False

    if not commit:
        return True

    if not cibconfig.cib_factory_instance().commit():
        logger.error("Failed to commit updates to %s", cluster_node_name)
        return False
    return True


def unpack_node_xmldata(node, is_offline):
    """
    takes an XML element defining a node, and
    returns the data to pass to print_node
    is_offline: true|false
    """
    typ = uname = ident = ""
    inst_attr = []
    other = {}
    for attr in list(node.keys()):
        v = node.get(attr)
        if attr == "type":
            typ = v
        elif attr == "uname":
            uname = v
        elif attr == "id":
            ident = v
        else:
            other[attr] = v
    inst_attr = [cli_nvpairs(nvpairs2list(elem))
                 for elem in node.xpath('./instance_attributes')]
    return uname, ident, typ, other, inst_attr, is_offline


def _find_attr(args):
    """
    complete utilization/attribute/status-attr attrs
    """
    if not len(args) >= 2:
        return []
    cib = xmlutil.cibdump2elem()
    if cib is None:
        return []

    res = []
    if args[0] == "utilization":
        xpath = "//nodes/node[@uname='%s']/utilization/nvpair" % args[1]
    if args[0] == "attribute":
        xpath = "//nodes/node[@uname='%s']/instance_attributes/nvpair" % args[1]
    if args[0] == "status-attr":
        xpath = "//status/node_state[@uname='%s']/\
        transient_attributes/instance_attributes/nvpair" % args[1]
    node_attr = cib.xpath(xpath)
    for item in node_attr:
        res.append(item.get("name"))
    return res


def print_node(uname, ident, node_type, other, inst_attr, offline):
    """
    Try to pretty print a node from the cib. Sth like:
    uname(id): node_type
        attr1=v1
        attr2=v2
    """
    s_offline = offline and "(offline)" or ""
    if not node_type:
        node_type = "member"
    if uname == ident:
        print(term.render("%s: %s%s" % (uname, node_type, s_offline)))
    else:
        print(term.render("%s(%s): %s%s" % (uname, ident, node_type, s_offline)))
    for a in other:
        print(term.render("\t%s: %s" % (a, other[a])))
    for s in inst_attr:
        print(term.render("\t%s" % (s)))


class NodeMgmt(command.UI):
    '''
    Nodes management class
    '''
    name = "node"

    node_delete = """cibadmin -D -o nodes -X '<node uname="%s"/>'"""
    node_delete_status = """cibadmin -D -o status -X '<node_state uname="%s"/>'"""
    node_cleanup_resources = "crm_resource --cleanup --node %s"
    node_clear_state = "stonith_admin --confirm %s"
    crm_node = "crm_node"
    node_fence = "crm_attribute -t status -N '%s' -n terminate -v true"
    dc = "crmadmin -D"
    node_attr = {
        'set': "crm_attribute -t nodes -N '%s' -n '%s' -v '%s'",
        'delete': "crm_attribute -D -t nodes -N '%s' -n '%s'",
        'show': "crm_attribute -G -t nodes -N '%s' -n '%s'",
    }
    node_status = {
        'set': "crm_attribute -t status -N '%s' -n '%s' -v '%s'",
        'delete': "crm_attribute -D -t status -N '%s' -n '%s'",
        'show': "crm_attribute -G -t status -N '%s' -n '%s'",
    }
    node_utilization = {
        'set': "crm_attribute -z -t nodes -N '%s' -n '%s' -v '%s'",
        'delete': "crm_attribute -z -D -t nodes -N '%s' -n '%s'",
        'show': "crm_attribute -z -G -t nodes -N '%s' -n '%s'",
    }

    def requires(self):
        for p in ('cibadmin', 'crm_attribute'):
            if not utils.is_program(p):
                logger_utils.no_prog_err(p)
                return False
        return True

    @command.alias('list')
    @command.completers(compl.nodes)
    def do_show(self, context, node=None):
        'usage: show [<node>]'
        utils.load_cib_file_env()
        cib = xmlutil.cibdump2elem()
        if cib is None:
            return False

        cfg_nodes = cib.xpath('/cib/configuration/nodes/node')

        def find(it, lst):
            for n in lst:
                if n.get("uname") == it:
                    return n
            return None

        def do_print(uname):
            xml = find(uname, cfg_nodes)
            if xml is not None:
                is_offline = not xmlutil.CrmMonXMLParser().is_node_online(uname)
                print_node(*unpack_node_xmldata(xml, is_offline))

        if node is not None:
            do_print(node)
        else:
            for uname in [n.get("uname") for n in cfg_nodes]:
                do_print(uname)
        return True

    @staticmethod
    def _known_node_names():
        """
        Node names known to the cluster (members and remote/guest nodes),
        used to disambiguate names colliding with standby's reserved words.
        """
        known = set()
        try:
            known.update(utils.list_cluster_nodes() or [])
        except Exception:
            pass
        try:
            known.update(xmlutil.CrmMonXMLParser().get_node_list(node_type="remote") or [])
        except Exception:
            pass
        return known

    @command.wait
    @command.completers_repeating(
        compl.exclude_completed(compl.join(compl.nodes, compl.choice(['on', 'off'])))
    )
    def do_standby(self, context, *args):
        """
        usage: standby [<node>...] [on|off] [<lifetime>]
               standby --all [on|off] [<lifetime>]
        "--all" may appear anywhere. "<lifetime>", if given, must be the
        last argument, i.e. right after the node(s), "on|off" or "--all".
        "on"/"off"/"reboot"/"forever" node names are used as such only
        when unambiguous (e.g. the sole argument).
        To avoid race condition for --all option, melt all standby values into one cib replace session
        """
        args = list(args)
        known_nodes = self._known_node_names()

        # "--all" is a flag and may appear anywhere among the args; pull it
        # out first so it doesn't interfere with parsing "on|off" and
        # "<lifetime>" below. It's added back before node/--all validation.
        has_all = "--all" in args
        if has_all:
            args = [a for a in args if a != "--all"]

        # "<lifetime>", if given, must be the trailing argument (i.e. it
        # comes right after "standby"/the node name(s)/"on|off"/"--all").
        # A trailing token that matches a real node name is only left
        # alone (i.e. kept as a node reference) when it's the *sole*
        # remaining argument; otherwise there's at least one other token
        # available to identify the node, so the trailing word is parsed
        # as the lifetime as usual.
        lifetime_opt = "forever"
        if args and args[-1] in ("reboot", "forever") and (len(args) > 1 or args[-1] not in known_nodes):
            lifetime_opt = args.pop()

        # Parse on|off option. Prefer the right-most (trailing-most)
        # matching token, mirroring the usual "<node> [on|off]" ordering.
        # As with "<lifetime>" above, a token that also matches a real
        # node name is only kept as a node reference when it's the sole
        # remaining argument.
        on_off = "on"
        on_off_idx = None
        for i in range(len(args) - 1, -1, -1):
            tok = args[i]
            if tok in ("on", "off") and (len(args) > 1 or tok not in known_nodes):
                on_off_idx = i
                break
        if on_off_idx is not None:
            on_off = args.pop(on_off_idx)

        # Anything left over must be node names; reject a misplaced
        # "<lifetime>" (e.g. one that precedes a node name or "on|off"),
        # unless it's actually a real node name.
        misplaced = [a for a in args if a in ("reboot", "forever") and a not in known_nodes]
        if misplaced:
            raise ValueError(
                "'%s' is not accepted here; <lifetime> must be the last argument" % " ".join(misplaced))

        if has_all:
            args.append("--all")

        # Parse node option
        node_args, all_nodes, _ = ui_utils.parse_node_args("standby", *args)
        node_list = self._resolve_target_nodes(node_args, all_nodes)
        if not node_list:
            return

        if on_off == "off":
            return self._standby_off(node_list)
        return self._standby_on(node_list, lifetime_opt)

    def _standby_on(self, node_list, lifetime_opt):
        # For default "forever" lifetime, under "nodes" section
        xml_path = constants.XML_NODE_PATH
        xml_query_path = constants.XML_NODE_QUERY_STANDBY_PATH
        xml_query_path_oppsite = constants.XML_STATUS_QUERY_STANDBY_PATH
        # For "reboot" lifetime, under "status" section
        if lifetime_opt == "reboot":
            xml_path = constants.XML_STATUS_PATH
            xml_query_path = constants.XML_STATUS_QUERY_STANDBY_PATH
            xml_query_path_oppsite = constants.XML_NODE_QUERY_STANDBY_PATH

        cib = xmlutil.cibdump2elem()
        if cib is None:
            return False
        # IMPORTANT:
        # Do NOT call cibdump2elem twice, or you risk a race where the
        # resulting diff will contain more changes than the values for
        # "standby", potentially rolling back the effect of other operations.
        # Really use the same xml as "original" and basis for the changes.
        # Thus the "deepcopy" here.
        #
        # Possible optimization: instead of deepcopy here and xml_tostring
        # below and str2tmp in diff_and_patch you probably want to change
        # diff_and_patch to accept a file (as well), then
        # from . import tmpfiles
        # orig_cib_tmpfile = xmlutil.cibdump2tmp()
        # tmpfiles.add(orig_cib_tmpfile)
        # cib = xmlutil.file2cib_elem(orig_cib_tmpfile)
        # ...
        # diff_and_patch(orig_file=orig_cib_tmpfile, new_str=xmlutil.xml_tostring(cib))
        orig_cib = copy.deepcopy(cib)

        xml_item_list = cib.xpath(xml_path)
        uname_list_in_xml = [xml_item.get("uname") for xml_item in xml_item_list]
        crm_mon_parser_inst = xmlutil.CrmMonXMLParser()
        create_remote_node = False
        for node in node_list:
            if node not in uname_list_in_xml:
                # Append node section for remote node
                if crm_mon_parser_inst.is_node_remote(node) and lifetime_opt == "forever":
                    xml_item = etree.Element("node", id=node, uname=node, type="remote")
                    cib.find("configuration/nodes").append(xml_item)
                    create_remote_node = True
                else:
                    logger.error("Node '%s' not found in CIB", node)
                    return False
        if create_remote_node:
            # Store exsisting objects' id to avoid duplicate id generation
            idmgmt.store_xml(cib, False)
            xml_item_list = cib.xpath(xml_path)

        for xml_item in xml_item_list:
            if xml_item.get("uname") in node_list:
                node_id = xml_item.get('id')
                # Remove possible oppsite lifetime standby nvpair
                item_to_del = cib.xpath(xml_query_path_oppsite.format(node_id=node_id))
                if item_to_del:
                    xmlutil.rmnodes(item_to_del)
                # If the standby nvpair already exists, set and continue
                item = cib.xpath(xml_query_path.format(node_id=node_id))
                if item and item[0].get("value") not in ("true", "on"):
                    item[0].set("value", "true")
                    continue
                # Create standby nvpair
                interface_item = xml_item
                if lifetime_opt == "reboot":
                    res_item = xmlutil.get_set_nodes(xml_item, "transient_attributes", create=True)
                    interface_item = res_item[0]
                res_item = xmlutil.get_set_nodes(interface_item, "instance_attributes", create=True)
                xmlutil.set_attr(res_item[0], "standby", "true")

        rc = utils.diff_and_patch(xmlutil.xml_tostring(orig_cib), xmlutil.xml_tostring(cib))
        if not rc:
            return False
        for node in node_list:
            logger.info("Setting standby=true on node %s", node)

    @staticmethod
    def _resolve_target_nodes(node_args, all_nodes: bool) -> list[str]:
        """
        Resolve target nodes for CIB-based node commands (standby/online).

        Discovers cluster members from CIB and online Pacemaker remote nodes,
        validates requested names or expands --all / defaults to local node,
        and filters cluster members by SSH reachability and mutual membership
        while keeping selected remote nodes.
        """
        cluster_members = utils.list_cluster_nodes()
        if not cluster_members:
            utils.fatal("Cannot get the member list of the cluster")
        remote_nodes = xmlutil.CrmMonXMLParser().get_node_list(online=True, node_type="remote")
        selected = utils.select_target_nodes(node_args, all_nodes, cluster_members + remote_nodes)
        if not node_args and not all_nodes:
            return selected
        remote_set = set(remote_nodes)
        members_selected = [n for n in selected if n not in remote_set]
        remotes_selected = [n for n in selected if n in remote_set]
        reachable_members = utils.filter_reachable_cluster_nodes(members_selected, verify_peer_membership=True) if members_selected else []
        return reachable_members + remotes_selected

    @command.wait
    @command.completers_repeating(compl.exclude_completed(compl.standby_nodes))
    def do_online(self, context, *args):
        """
        usage: online [<node>]
        To avoid race condition for --all option, melt all online values into one cib replace session
        """
        # Parse node option
        node_args, all_nodes, _ = ui_utils.parse_node_args("online", *args)
        node_list = self._resolve_target_nodes(node_args, all_nodes)
        if not node_list:
            return

        rc = self._standby_off(node_list)
        logger.warning("The 'online' command is deprecated and will be removed in a future release. Use 'crm node standby [<node>] off' instead.")
        return rc

    def _standby_off(self, node_list):
        cib = xmlutil.cibdump2elem()
        if cib is None:
            return False
        # IMPORTANT: Do NOT call cibdump2elem twice, or you risk a race.
        # Really use the same xml as "original" and basis for the changes.
        # Thus the "deepcopy" here; see also _standby_on().
        orig_cib = copy.deepcopy(cib)
        for node in node_list:
            node_id = utils.get_nodeid_from_name(node)
            for query_path in [constants.XML_NODE_QUERY_STANDBY_PATH, constants.XML_STATUS_QUERY_STANDBY_PATH]:
                item = cib.xpath(query_path.format(node_id=node_id))
                if item and item[0].get("value") not in ("false", "off"):
                    item[0].set("value", "false")

        rc = utils.diff_and_patch(xmlutil.xml_tostring(orig_cib), xmlutil.xml_tostring(cib))
        if not rc:
            return False
        for node in node_list:
            logger.info("Setting standby=false on node %s", node)

    @command.wait
    @command.completers(compl.nodes, compl.choice(['on', 'off']))
    def do_maintenance(self, context, *args):
        """
        usage: maintenance [<node>...] [on|off]

        "on|off", if given, must be the last argument.
        If no nodes are given, the local node is used.
        """
        args = list(args)
        on_off = "on"
        if args and args[-1] in ("on", "off"):
            on_off = args.pop()

        node_list = args if args else [utils.this_node()]
        for node in node_list:
            if not utils.is_name_sane(node):
                return False

        _value = "true" if on_off == 'on' else "false"
        rc = True
        for node in node_list:
            node_rc = self._commit_node_attr(context, node, "maintenance", _value)
            if node_rc:
                logger.info("Setting maintenance=%s on node %s", _value, node)
            rc = rc and node_rc
        return rc


    @command.wait
    @command.completers(compl.nodes)
    def do_ready(self, context, node=None):
        'usage: ready [<node>]'
        if not node:
            node = utils.this_node()
        if not utils.is_name_sane(node):
            return False
        rc = self._commit_node_attr(context, node, "maintenance", "false")
        if rc:
            logger.info("Setting maintenance=false on node %s", node)
        suggestion = f"crm node maintenance {node} off"
        logger.warning("The 'ready' command is deprecated and will be removed in a future release. Use '%s' instead.", suggestion)
        return rc

    @command.wait
    @command.completers(compl.nodes)
    def do_fence(self, context, node):
        'usage: fence <node>'
        if not utils.is_name_sane(node):
            return False
        if not utils.has_fence_device_registered():
            logger.error("fence command requires fence device configured and running")
            return False
        if not options.force and \
                not utils.ask("Fencing %s will shut down the node and migrate any resources that are running on it! Do you want to fence %s?" % (node, node), default=False):
            return False
        if xmlutil.is_remote_node(node):
            return utils.ext_cmd("stonith_admin -F '%s'" % (node)) == 0
        else:
            return utils.ext_cmd(self.node_fence % (node)) == 0

    @command.wait
    @command.completers(compl.nodes)
    def do_clearstate(self, context, node=None):
        'usage: clearstate <node>'
        if not node:
            node = utils.this_node()
        if not utils.is_name_sane(node):
            return False
        if not options.force and \
                not utils.ask("Do you really want to drop state for node %s?" % node, default=False):
            return False

        cib_elem = xmlutil.cibdump2elem()
        if cib_elem is None:
            return False
        crmd = cib_elem.xpath("//node_state[@uname=\"%s\"]/@crmd" % node)
        if not crmd:
            logger.error("Node '%s' not found in CIB", node)
            return False
        if crmd == ["online"] or (crmd[0].isdigit() and int(crmd[0]) != 0):
            return utils.ext_cmd(self.node_cleanup_resources % shlex.quote(node)) == 0
        in_ccm = cib_elem.xpath("//node_state[@uname=\"%s\"]/@in_ccm" % node)
        if in_ccm == ["true"] or (in_ccm[0].isdigit() and int(in_ccm[0]) != 0):
            logger.warning("Node is offline according to Pacemaker, but online according to corosync. First shut down node '%s'", node)
            return False
        return utils.ext_cmd(self.node_clear_state % shlex.quote(node)) == 0

    @classmethod
    def call_delnode(cls, node):
        "Remove node (how depends on cluster stack)"
        if not utils.is_name_sane(node):
            return False
        rc = True
        ec, s = ShellUtils().get_stdout("%s -p" % cls.crm_node)
        if not s:
            logger.error('%s -p could not list any nodes (rc=%d)', cls.crm_node, ec)
            rc = False
        else:
            partition_l = s.split()
            if node in partition_l:
                logger.error("according to %s, node %s is still active", cls.crm_node, node)
                rc = False
        cmd = "%s --force -R %s" % (cls.crm_node, shlex.quote(node))
        if not rc:
            if options.force:
                logger.info('proceeding with node %s removal', node)
            else:
                return False
        ec = utils.ext_cmd(cmd)
        if ec != 0:
            node_xpath = "//nodes/node[@uname='{}']".format(node)
            cmd = 'cibadmin --delete-all --force --xpath {}'.format(shlex.quote(node_xpath))
            rc, _, err = ShellUtils().get_stdout_stderr(cmd)
            if rc != 0:
                logger.error('"%s" failed, rc=%d, %s', cmd, rc, err)
                return False
        node_xml = html_escape(node, quote=True)
        if utils.ext_cmd(cls.node_delete % node_xml) != 0 or \
                utils.ext_cmd(cls.node_delete_status % node_xml) != 0:
            logger.error("%s removed from membership, but not from CIB!", node)
            return False
        return True

    @command.completers(compl.nodes)
    def do_delete(self, context, node):
        'usage: delete <node>'
        logger.warning('`crm node delete` is deprecated and will very likely be dropped in the near future. It is auto-replaced as `crm cluster remove -c {}`.'.format(node))
        if options.force:
            args = ['crm', 'cluster', 'remove', '-F', '-c', node]
        else:
            args = ['crm', 'cluster', 'remove', '-c', node]
        return 0 == subprocess.call(
            args,
            env=os.environ,  # bsc#1205925
        )

    @command.wait
    @command.completers(compl.nodes, compl.choice(['set', 'delete', 'show']), _find_attr)
    def do_attribute(self, context, node, cmd, attr, value=None):
        """usage:
        attribute <node> set <attr> <value>
        attribute <node> delete <attr>
        attribute <node> show <attr>"""
        return ui_utils.manage_attr(context.get_command_name(), self.node_attr,
                                    node, cmd, attr, value)

    @command.wait
    @command.completers(compl.nodes, compl.choice(['set', 'delete', 'show']), _find_attr)
    def do_utilization(self, context, node, cmd, attr, value=None):
        """usage:
        utilization <node> set <attr> <value>
        utilization <node> delete <attr>
        utilization <node> show <attr>"""
        return ui_utils.manage_attr(context.get_command_name(), self.node_utilization,
                                    node, cmd, attr, value)

    @command.wait
    @command.name('status-attr')
    @command.completers(compl.nodes, compl.choice(['set', 'delete', 'show']), _find_attr)
    def do_status_attr(self, context, node, cmd, attr, value=None):
        """usage:
        status-attr <node> set <attr> <value>
        status-attr <node> delete <attr>
        status-attr <node> show <attr>"""
        return ui_utils.manage_attr(context.get_command_name(), self.node_status,
                                    node, cmd, attr, value)

    def _commit_node_attr(self, context, node_name, attr_name, value):
        """
        Perform change to resource
        """
        if not utils.is_name_sane(node_name):
            return False
        commit = not cibconfig.cib_factory_instance().has_cib_changed()
        if not commit:
            context.info("Currently editing the CIB, changes will not be committed")
        return set_node_attr(node_name, attr_name, value, commit=commit)

    def do_server(self, context, *nodes):
        """
        usage:
        server -- print server hostname / address for each node
        server <node> ... -- print server hostname / address for node
        """
        utils.load_cib_file_env()
        cib = xmlutil.cibdump2elem()
        if cib is None:
            return False
        for node in cib.xpath('/cib/configuration/nodes/node'):
            if nodes and node not in nodes:
                continue
            name = node.get('uname') or node.get('id')
            if node.get('type') == 'remote':
                srv = cib.xpath("//primitive[@id='%s']/instance_attributes/nvpair[@name='server']" % (name))
                if srv:
                    print(srv[0].get('value'))
                    continue
            print(name)

# vim:ts=4:sw=4:et:
