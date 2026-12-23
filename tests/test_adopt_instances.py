"""Instances that outlive a Whaley restart must be tracked again on startup."""
from datetime import timedelta
from unittest.mock import AsyncMock

from app.docker_manager import DockerManager
from app.models import utcnow

RUNNING = "web-451-aaaaaaaa"
DEAD = "web-452-bbbbbbbb"


def container(project, status, **extra_labels):
    labels = {
        "whaley.managed": "true",
        "whaley.challenge_id": "web",
        "whaley.owner_id": project.split("-")[1],
        **extra_labels,
    }
    return {
        "id": f"{project}-{len(extra_labels)}",
        "name": project,
        "status": status,
        "labels": labels,
        "ports": {"22/tcp": [{"HostIp": "0.0.0.0", "HostPort": "40003"}], "7547/tcp": None},
        "created": "2026-12-23T02:56:11.123456789Z",
    }


async def startup(port_manager, containers):
    await port_manager.save_user_ports("451", "web", {22: 40003}, username="alvin")
    manager = DockerManager(port_manager)
    manager._docker = docker = AsyncMock()
    docker.list_whaley_networks.return_value = [{"name": f"whaley-{RUNNING}"}]
    docker.list_compose_projects.return_value = [
        {"project_name": name, "labels": [c["labels"] for c in items]}
        for name, items in containers.items()
    ]
    docker.list_containers_by_project.side_effect = lambda name: containers[name]
    docker.remove_compose_project.return_value = {}
    docker.cleanup_whaley_resources.return_value = {}
    manager.firewall = AsyncMock()
    manager.firewall.cleanup_stale_rules.return_value = {"stale_instances": 0}
    await manager.cleanup_stale_instances_on_startup()
    return manager, docker


async def test_running_instance_is_adopted_and_dead_one_removed(port_manager, initialized_db):
    manager, docker = await startup(port_manager, {
        RUNNING: [
            container(RUNNING, "running", **{"whaley.pcap_sidecar": "true"}),
            container(RUNNING, "running"),
        ],
        DEAD: [container(DEAD, "exited")],
    })

    assert list(manager.instances) == [RUNNING]
    instance = manager.get_user_instances("451")[0]
    assert instance.ports == {22: 40003}
    assert instance.public_url.endswith(":40003")
    assert instance.username == "alvin"
    assert instance.network_name == f"whaley-{RUNNING}"
    assert instance.container_ids == [f"{RUNNING}-0"]
    assert instance.expires_at > utcnow() + timedelta(minutes=1)
    # The bug: this port looked free, so the owner's next spawn always failed.
    assert not port_manager.allocate_specific_port("web-451-cccccccc", 40003)

    docker.remove_compose_project.assert_awaited_once()
    assert docker.remove_compose_project.await_args.kwargs["project_name"] == DEAD
    assert docker.cleanup_whaley_resources.await_args.kwargs["active_project_names"] == {RUNNING}


async def test_team_instance_belongs_to_team(port_manager, initialized_db):
    manager, _ = await startup(port_manager, {
        RUNNING: [container(RUNNING, "running", **{"whaley.user_id": "7", "whaley.team_id": "451"})],
    })
    assert [i.user_id for i in manager.get_owner_instances("451", team_mode=True)] == ["7"]


async def test_unlabelled_running_project_is_left_alone(port_manager, initialized_db):
    item = container(RUNNING, "running")
    item["labels"] = {"whaley.managed": "true"}
    manager, docker = await startup(port_manager, {RUNNING: [item]})
    assert manager.instances == {}
    docker.remove_compose_project.assert_not_awaited()
