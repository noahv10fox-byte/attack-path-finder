from attack_path_finder.analysis import analyze
from attack_path_finder.convert import from_bloodhound
from attack_path_finder.feed import Feed, validate_feed
from attack_path_finder.graph import EDGE_ACL_CONTROL, MobilityGraph
from attack_path_finder.simulate import simulate


def test_acl_control_edge_is_built():
    feed = Feed.from_dict(
        {
            "accounts": [
                {"id": "u-attacker", "name": "attacker", "mfa": True},
                {
                    "id": "u-victim",
                    "name": "victim",
                    "is_admin": True,
                    "controlled_by": ["u-attacker"],
                },
            ],
            "hosts": [],
            "groups": [],
            "shares": [],
        }
    )
    graph = MobilityGraph(feed)
    acl = [e for e in graph.edges if e.type == EDGE_ACL_CONTROL]
    assert len(acl) == 1
    assert acl[0].src == "u-attacker"
    assert acl[0].dst == "u-victim"
    assert acl[0].privileged is True


def test_acl_control_permission_object():
    feed = Feed.from_dict(
        {
            "accounts": [{"id": "u1"}, {"id": "u2"}],
            "hosts": [],
            "groups": [],
            "shares": [
                {
                    "id": "s1",
                    "path": "s1",
                    "sensitive": True,
                    "controlled_by": [{"principal": "u1", "permission": "GenericAll"}],
                }
            ],
        }
    )
    graph = MobilityGraph(feed)
    acl = [e for e in graph.edges if e.type == EDGE_ACL_CONTROL]
    assert len(acl) == 1
    assert acl[0].via == "GENERICALL"
    assert acl[0].detail["permission"] == "GenericAll"


def test_acl_edge_participates_in_paths():
    feed = Feed.from_dict(
        {
            "accounts": [
                {"id": "u-low", "name": "low", "mfa": False},
                {
                    "id": "u-admin",
                    "name": "admin",
                    "is_admin": True,
                    "mfa": False,
                    "controlled_by": ["u-low"],
                },
            ],
            "hosts": [],
            "groups": [
                {
                    "id": "g-da",
                    "name": "Domain Admins",
                    "is_high_privilege": True,
                    "members": ["u-admin"],
                }
            ],
            "shares": [],
        }
    )
    result = analyze(feed)
    paths = [p for pr in result.path_results.values() for p in pr.paths]
    assert any(
        any(e.type == EDGE_ACL_CONTROL for e in p.edges) and p.target == "g-da" for p in paths
    )


def test_bloodhound_converter_emits_acl_control():
    payload = {
        "nodes": [
            {"ObjectIdentifier": "U1", "Kinds": ["User"], "Properties": {"name": "U1"}},
            {"ObjectIdentifier": "U2", "Kinds": ["User"], "Properties": {"name": "U2"}},
        ],
        "edges": [
            {
                "StartNode": {"ObjectIdentifier": "U1"},
                "EndNode": {"ObjectIdentifier": "U2"},
                "Kind": "GenericAll",
            },
            {
                "StartNode": {"ObjectIdentifier": "U1"},
                "EndNode": {"ObjectIdentifier": "U2"},
                "Kind": "WriteDacl",
            },
        ],
    }
    feed, report = from_bloodhound(payload)
    graph = MobilityGraph(feed)
    acl = [e for e in graph.edges if e.type == EDGE_ACL_CONTROL]
    assert len(acl) == 2
    assert not report.dropped
    assert any("acl_control" in n.lower() or "modelled" in n.lower() for n in report.notes)


def test_acl_edge_can_be_simulated_away():
    feed = Feed.from_dict(
        {
            "accounts": [{"id": "u1"}, {"id": "u2", "controlled_by": ["u1"]}],
            "hosts": [],
            "groups": [],
            "shares": [],
        }
    )
    result = simulate(feed, remove_edges=["acl_control:u1->u2"])
    assert result.changes[0].applied
    assert result.changes[0].detail == "ACL control removed"
    removed = [(e["type"], e["src"], e["dst"]) for e in result.diff.edges["removed"]]
    assert ("acl_control", "u1", "u2") in removed


def test_feed_validation_warns_on_unknown_acl_principal():
    feed = Feed.from_dict(
        {
            "accounts": [{"id": "u1", "controlled_by": ["ghost"]}],
            "hosts": [],
            "groups": [],
            "shares": [],
        }
    )
    result = validate_feed(feed)
    assert any("controlled_by" in i.message and "ghost" in i.message for i in result.warnings)
