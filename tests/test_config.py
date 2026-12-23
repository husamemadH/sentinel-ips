from pathlib import Path

import pytest

from sentinel.config import ConfigError, Profile, config_for, load_config, read


def test_strict_yaml(tmp_path):
    text = Path("config/example.yaml").read_text()
    for bad in ["\nlive: {}\n", "\nother: true\n", "\nfoo: &x [*x]\n"]:
        path = tmp_path / "invalid.yaml"
        path.write_text(text + bad)
        with pytest.raises(ValueError):
            load_config(path)
    for new in ["true", ".nan", '"75"', "74"]:
        with pytest.raises(ValueError):
            read(text.replace("block_at: 75", "block_at: " + new))


def test_live_scope_and_consent():
    default = load_config()
    with pytest.raises(ConfigError):
        config_for(Profile.OBSERVE, default)
    with pytest.raises(ConfigError):
        config_for(Profile.ENFORCE, default)
    assert config_for(Profile.DEMO, default).policy.inspect_payload
    assert not config_for(Profile.REPLAY, default).policy.inspect_payload
    assert not default.policy.inspect_payload
    lab = config_for(Profile.ENFORCE, load_config(Path("config/lab.yaml")))
    assert lab.live.in_scope("10.77.0.2")
    for ip in ("10.77.0.0", "10.77.0.1", "10.77.0.254", "10.77.0.255", "127.0.0.1"):
        assert lab.live.protected(ip)
    assert not lab.live.in_scope("192.168.40.4")


def test_settings_patch():
    c = load_config()
    d = c.tune({"rules": {"scan": {"count": 7}}, "policy": {"block_at": 80}})
    assert d.rules.scan.count == 7 and c.rules.scan.count == 15
    assert c.digest != d.digest
    for patch in [
        {"policy": {"inspect_payload": True}},
        {"live": {}},
        {"rules": {"bad": {}}},
        {"rules": {"syn": {"count": False}}},
    ]:
        with pytest.raises(ValueError):
            c.tune(patch)
