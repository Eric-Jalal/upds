from upds.conditions import evaluate


AFTER = {
    "bucket": "b",
    "tags": {"env": "demo"},
    "force_destroy": True,
    "versioning": [{"enabled": True}],
    "server_side_encryption_configuration": [],
    "policy": None,
}
UNKNOWN = {"arn": True, "kms_key_id": True, "logging": [{"target_bucket": True}]}
BEFORE = {"bucket": "b", "tags": {"env": "old"}, "force_destroy": True, "versioning": [], "policy": None}


def test_exists_absent():
    assert evaluate({"attr": "tags", "op": "exists"}, AFTER) is True
    assert evaluate({"attr": "policy", "op": "exists"}, AFTER) is False
    assert evaluate({"attr": "server_side_encryption_configuration", "op": "exists"}, AFTER) is False
    assert evaluate({"attr": "policy", "op": "absent"}, AFTER) is True


def test_nested_block_path():
    assert evaluate({"attr": "versioning.enabled", "op": "truthy"}, AFTER) is True


def test_unknown_until_apply():
    assert evaluate({"attr": "kms_key_id", "op": "exists"}, AFTER, UNKNOWN) is None
    assert evaluate({"attr": "logging.target_bucket", "op": "exists"}, AFTER, UNKNOWN) is None
    assert evaluate({"attr": "missing", "op": "exists"}, AFTER, UNKNOWN) is False


def test_combinators():
    c = {"all": [{"attr": "force_destroy", "op": "truthy"}, {"attr": "policy", "op": "absent"}]}
    assert evaluate(c, AFTER) is True
    c = {"any": [{"attr": "policy", "op": "exists"}, {"attr": "kms_key_id", "op": "exists"}]}
    assert evaluate(c, AFTER, UNKNOWN) is None
    assert evaluate({"not": {"attr": "tags", "op": "exists"}}, AFTER) is False


def test_changed():
    assert evaluate({"attr": "tags", "op": "changed"}, AFTER, None, BEFORE) is True
    assert evaluate({"attr": "bucket", "op": "changed"}, AFTER, None, BEFORE) is False
    assert evaluate({"attr": "versioning", "op": "changed"}, AFTER, None, BEFORE) is True
