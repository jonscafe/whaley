"""Subnets are handed out before their Docker network exists, so concurrent
spawns must not be given the same one."""
import ipaddress
from unittest.mock import MagicMock

import pytest

from app.config import settings
from app.docker_client import DockerClient, DockerError


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(settings, "NETWORK_SUBNET_BASE", "10.240.0.0/26")  # 4 x /28
    monkeypatch.setattr(settings, "NETWORK_SUBNET_PREFIX", 28)
    client = DockerClient()
    client._client = MagicMock()
    client._client.networks.list.return_value = []
    return client


def network(subnet):
    return MagicMock(attrs={"IPAM": {"Config": [{"Subnet": subnet}]}})


def test_pending_subnet_is_not_handed_out_again(client):
    first = client.choose_available_subnets(2)
    second = client.choose_available_subnets(1)
    assert not set(first) & set(second)


def test_wraps_around_and_skips_used(client):
    client.choose_available_subnets(3)
    client._client.networks.list.return_value = [network("10.240.0.0/28")]
    assert client.choose_available_subnets(2) == [
        ipaddress.ip_network("10.240.0.48/28"),
        ipaddress.ip_network("10.240.0.16/28"),
    ]


def test_full_pool_is_reported(client):
    client._client.networks.list.return_value = [network("10.240.0.0/26")]
    with pytest.raises(DockerError, match="No free Docker network subnets"):
        client.choose_available_subnets(1)
