import yaml
from conftest import ROOT


def test_every_mount_gets_an_selinux_label():
    """Compose drops the label from the long form with "create_host_path: false"."""
    services = yaml.safe_load((ROOT / "compose.yaml").read_text())["services"]
    mounts = [
        volume
        for service in services.values()
        for volume in service.get("volumes", [])
        if not str(volume).startswith("db:")
    ]
    assert len(mounts) == 9
    for mount in mounts:
        assert isinstance(mount, str) and mount.endswith((":ro,z", ":ro,Z")), mount


def test_nginx_does_not_open_its_log_streams_as_files():
    """SELinux reports a denial when it does."""
    proxy = yaml.safe_load((ROOT / "compose.yaml").read_text())["services"]["proxy"]
    assert proxy["entrypoint"][:3] == ["nginx", "-e", "stderr"]
    config = (ROOT / "deploy/nginx.conf").read_text()
    assert "error_log stderr" in config and "access_log off" in config
