"""The panel's API for the nodes: reading links, adding, ordering, editing and deleting nodes, the
selected exit, the latency test, and subscriptions.

Each function serves one endpoint of webui.ROUTES. It takes the request handler and answers
through its helpers (json, error, body, store, locked), and reads its input through api_input. A
node that is added or edited passes nodecheck first.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from . import api_input, api_state, apply, controller, deploy, nodecheck, notify, parser, proxies, subscription


def _checked(nodes: list, existing: list) -> tuple:
    """(the nodes read from links that pass nodecheck, an error for each one that does not)."""
    passed, errors = [], []
    for node in nodes:
        try:
            nodecheck.check(parser.normalize_node(node), existing)
        except ValueError as e:
            errors.append(f"Skipped {node.get('name') or node.get('server')}: {e}")
            continue
        passed.append(node)
    return passed, errors


def post_parse(req):
    """POST /api/parse: the nodes in pasted links, as a preview; nothing is saved. A node that
    adding would refuse is listed among the errors, with the reason."""
    nodes, errs = parser.parse_many(api_input.text(req.body(), "text", required=True))
    nodes, refused = _checked(nodes, req.store().data["nodes"])
    return req.json({"ok": True, "nodes": nodes, "errors": errs + refused})


def post_nodes(req):
    """POST /api/nodes: add nodes from links (`text`), or one node from the form (`node`)."""
    body = req.body()
    text = api_input.text(body, "text")
    node = api_input.mapping(body, "node")
    if not text and node is None:
        return req.error("The request has neither text nor node")
    nodes, errs = parser.parse_many(text) if text else ([], [])
    with req.locked():
        store = req.store()
        if text:                         # several nodes, from links
            nodes, refused = _checked(nodes, store.data["nodes"])
            added = store.add_nodes(nodes)
            store.save()
            return req.json({"ok": True, "added": added, "errors": errs + refused})
        try:                             # one node, from the form
            node = nodecheck.new_node(node, store.data["nodes"])
        except ValueError as e:
            return req.error(str(e))
        added = store.add_node(node)
        store.save()
        return req.json({"ok": True, "added": [added]})


def post_nodes_order(req):
    """POST /api/nodes/order: put the nodes in the order of the ids given."""
    order = api_input.sequence(req.body(), "order", required=True)
    if not all(isinstance(node_id, str) for node_id in order):
        return req.error("order must be a list of node ids")
    with req.locked():
        store = req.store()
        store.reorder_nodes(order)
        store.save()
        return req.json({"ok": True})


def put_node(req, nid):
    """PUT /api/nodes/<id>: change the fields of a node; the node they make must pass nodecheck."""
    fields = req.body()
    with req.locked():
        store = req.store()
        node = store.get_node(nid)
        if not node:
            return req.error("The node does not exist", 404)
        try:
            patch = nodecheck.edit(node, fields, store.data["nodes"])
        except ValueError as e:
            return req.error(str(e))
        node = store.update_node(nid, patch)
        store.save()
        return req.json({"ok": True, "node": node})


def post_node_revert(req, nid):
    """POST /api/nodes/revert/<id>: drop the local edits of a subscription's node, which takes
    the subscription's values again."""
    with req.locked():
        store = req.store()
        node = store.drop_local_edits(nid)
        if not node:
            return req.error("The node does not exist", 404)
        store.save()
        return req.json({"ok": True, "node": node})


def delete_node(req, nid):
    """DELETE /api/nodes/<id>."""
    with req.locked():
        store = req.store()
        ok = store.delete_node(nid)
        store.save()
        return req.json({"ok": ok})


def post_active(req):
    """POST /api/active: the selected exit, a node or AUTO, switched in the running mihomo too."""
    api_state.forget_exit_ip()
    nid = api_input.text(req.body(), "id", required=True)
    with req.locked():
        store = req.store()
        if nid == "AUTO":
            # The AUTO group exists only with two or more nodes in the rendered config.
            if len(proxies.display_names(store.data["nodes"])) < 2:
                return req.error("Automatic selection needs at least two nodes")
            store.set_auto_select(True)
            disp = "AUTO"
        else:
            node = store.get_node(nid)
            if not node:
                return req.error("The node does not exist")
            store.set_active(nid)
            # The controller uses the node's name in the config, which is made unique and
            # kept clear of reserved words there and can differ from the name in the state.
            disp = proxies.display_names(store.nodes_active_first()).get(nid, node["name"])
        store.save()
        settings = dict(store.data["settings"])
    ok, info = controller.select("PROXY", disp, settings)   # network I/O, unlocked
    return req.json({"ok": True, "live": ok, "info": info})


def get_delays(req):
    """GET /api/delays: the latency of every node, measured by mihomo."""
    store = req.store()
    s = store.data["settings"]
    # The controller knows the nodes by their names in the config, where duplicates are
    # numbered. They are probed in parallel: dozens of nodes one after another take long.
    names = proxies.display_names(store.nodes_active_first())
    nodes = list(store.data["nodes"])
    out = {}
    if nodes:
        def _probe(n):
            return n["id"], controller.delay(names.get(n["id"], n["name"]), s)
        with ThreadPoolExecutor(max_workers=min(8, len(nodes))) as ex:
            for nid, d in ex.map(_probe, nodes):
                out[nid] = d
    return req.json({"ok": True, "delays": out})


def post_subs(req):
    """POST /api/subs: add a subscription, fetch it at once, apply."""
    body = req.body()
    url = api_input.text(body, "url", required=True).strip()
    name = api_input.text(body, "name")
    if not url.lower().startswith(("http://", "https://")):
        return req.error("The subscription URL must start with http:// or https://")
    with req.locked():                   # 1) locked: record the subscription and save
        store = req.store()
        if any((s.get("url") or "").strip() == url        # one subscription per URL
               for s in store.data.get("subscriptions", [])):
            return req.error("A subscription with this URL already exists")
        sub = store.add_subscription(name, url)
        sid = sub["id"]
        interval = store.data.get("sub_interval_hours", 12)
        store.save()
    # The update timer is installed here as well (repeatable), so that subscriptions are
    # refreshed on a deployment that was not set up by the wizard.
    deploy.install_sub_timer(interval)
    usage = {}
    nodes, errs = subscription.fetch_nodes(url, usage)  # 2) unlocked: fetch, which can be slow
    cnt = 0
    with req.locked():                   # 3) locked: store its nodes, or why there are none
        store = req.store()
        if store.get_subscription(sid):
            if nodes:
                cnt = store.set_subscription_nodes(sid, nodes, usage)
            else:
                store.mark_subscription_error(sid, "; ".join(errs[:2]) or "No nodes found", usage)
            store.save()
    if not nodes:   # reported in the log and, when a webhook is set, to the webhook
        notify.notify(req.store().data["settings"], "Subscription update failed",
                      f"{sub.get('name', '')}: {'; '.join(errs[:2]) or 'No nodes found'}",
                      event="subscription")
    if cnt:
        apply.apply_config(req.store())   # 4) unlocked: apply
    return req.json({"ok": True, "sub": sub, "count": cnt, "errors": errs})


def post_subs_update(req):
    """POST /api/subs/update: update one subscription or all of them, then apply."""
    sid = api_input.text(req.body(), "id", default="all")
    subs = req.store().data.get("subscriptions", [])
    targets = subs if sid == "all" else [s for s in subs if s["id"] == sid]
    total = 0
    for s in targets:
        usage = {}
        nodes, errs = subscription.fetch_nodes(s["url"], usage)  # fetched one by one, unlocked
        if not nodes:
            with req.locked():           # a failure is stored with its reason
                store = req.store()
                if store.get_subscription(s["id"]):
                    store.mark_subscription_error(
                        s["id"], "; ".join(errs[:2]) or "No nodes found", usage)
                    store.save()
            notify.notify(req.store().data["settings"], "Subscription update failed",
                          f"{s.get('name', '')}: {'; '.join(errs[:2]) or 'No nodes found'}",
                          event="subscription")
            continue
        with req.locked():               # locked for the write-back only, not for the fetch
            store = req.store()
            if store.get_subscription(s["id"]):
                total += store.set_subscription_nodes(s["id"], nodes, usage)
                store.save()
    applied = ""
    if total:
        applied = apply.apply_config(req.store())[1]   # applied unlocked
    return req.json({"ok": True, "count": total, "applied": applied})


def delete_sub(req, sid):
    """DELETE /api/subs/<id>: a subscription and its nodes."""
    with req.locked():
        store = req.store()
        ok = store.delete_subscription(sid, remove_nodes=True)
        store.save()
        return req.json({"ok": ok})
