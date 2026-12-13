import json

from attack_path_finder.cli import main


def test_convert_bloodhound(tmp_path):
    bh = {
        "nodes": [
            {
                "ObjectIdentifier": "u-admin",
                "Kinds": ["User"],
                "Properties": {"name": "admin_desa"},
            },
            {
                "ObjectIdentifier": "h-file01",
                "Kinds": ["Computer"],
                "Properties": {"name": "FILE01"},
            },
            {
                "ObjectIdentifier": "g-domain-admins",
                "Kinds": ["Group"],
                "Properties": {"name": "DOMAIN ADMINS"},
            },
        ],
        "edges": [
            {
                "StartNode": {"ObjectIdentifier": "u-admin"},
                "EndNode": {"ObjectIdentifier": "g-domain-admins"},
                "Kind": "MemberOf",
            },
            {
                "StartNode": {"ObjectIdentifier": "u-admin"},
                "EndNode": {"ObjectIdentifier": "h-file01"},
                "Kind": "AdminTo",
            },
        ],
    }
    inp = tmp_path / "bh.json"
    inp.write_text(json.dumps(bh), encoding="utf-8")
    out = tmp_path / "feed.json"
    rep = tmp_path / "report.json"
    code = main(["convert", "bloodhound", str(inp), "-o", str(out), "--report", str(rep)])
    assert code == 0
    feed = json.loads(out.read_text(encoding="utf-8"))
    assert len(feed["accounts"]) == 1
    assert len(feed["hosts"]) == 1
    assert len(feed["groups"]) == 1
    assert feed["groups"][0]["members"] == ["u-admin"]
    assert feed["hosts"][0]["local_admin_accounts"] == ["u-admin"]
    report = json.loads(rep.read_text(encoding="utf-8"))
    assert report["counts"]["accounts"] == 1


def test_convert_rejects_unknown_shape(tmp_path):
    inp = tmp_path / "bad.json"
    inp.write_text(json.dumps({"foo": "bar"}), encoding="utf-8")
    out = tmp_path / "feed.json"
    code = main(["convert", "bloodhound", str(inp), "-o", str(out)])
    assert code == 2


def test_convert_models_acl_edges(tmp_path):
    bh = {
        "nodes": [
            {"ObjectIdentifier": "u1", "Kinds": ["User"], "Properties": {"name": "u1"}},
            {"ObjectIdentifier": "u2", "Kinds": ["User"], "Properties": {"name": "u2"}},
        ],
        "edges": [
            {
                "StartNode": {"ObjectIdentifier": "u1"},
                "EndNode": {"ObjectIdentifier": "u2"},
                "Kind": "GenericAll",
            },
        ],
    }
    inp = tmp_path / "bh.json"
    inp.write_text(json.dumps(bh), encoding="utf-8")
    out = tmp_path / "feed.json"
    rep = tmp_path / "report.json"
    code = main(["convert", "bloodhound", str(inp), "-o", str(out), "--report", str(rep)])
    assert code == 0
    feed = json.loads(out.read_text(encoding="utf-8"))
    assert feed["accounts"][1].get("controlled_by") == [
        {"principal": "u1", "permission": "genericall"}
    ]
    report = json.loads(rep.read_text(encoding="utf-8"))
    assert not any("genericall" in str(d).lower() for d in report["dropped"])


def test_convert_csv(tmp_path):
    csv_text = (
        "kind,id,name,tier,mfa,is_admin\n"
        "account,u-admin,Admin,0,false,true\n"
        "host,h-dc01,DC01,0,false,false\n"
    )
    inp = tmp_path / "inv.csv"
    inp.write_text(csv_text, encoding="utf-8")
    out = tmp_path / "feed.json"
    code = main(["convert", "csv", str(inp), "-o", str(out)])
    assert code == 0
    feed = json.loads(out.read_text(encoding="utf-8"))
    assert len(feed["accounts"]) == 1
    assert len(feed["hosts"]) == 1
