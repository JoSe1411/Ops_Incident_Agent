"""Unit tests for error message normalisation and signature hashing (§10.1, G3, R3, R5)."""

from __future__ import annotations

import pytest

from ops_agent.signatures import build_signature, compute_signature_hash, normalise_message

TEST_HOSTS = (
    "controller-01",
    "controller-02",
    "compute-01",
    "compute-04",
    "prod-db01",
    "prod-db02",
    "mq-node-2",
    "web-edge-04",
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (
            "Disk free limit alarm set on /var/lib/rabbitmq/mnesia (free: 35MB < limit: 50MB); publishers blocked",
            "Disk free limit alarm set on /var/<PATH> (free: <N>MB < limit: <N>MB); publishers blocked",
        ),
        (
            "disk resource limit alarm set on node rabbit@controller-02. Publishers will be blocked until this alarm clears",
            "disk resource limit alarm set on node rabbit@<HOST>. Publishers will be blocked until this alarm clears",
        ),
        (
            "systemd-resolved[410]: SERVFAIL / could not resolve internal.registry.corp via DNS server 10.10.0.2:53",
            "systemd-resolved[<N>]: SERVFAIL / could not resolve <HOST> via DNS server <IP>:<N>",
        ),
        (
            "2026-12-01T10:02:13.456Z ERROR req-0123456789abcdef uuid=123e4567-e89b-12d3-a456-426614174000 ipv6=2001:db8::1 failed on /var/log/controller-01/nova.log",
            "<TS> ERROR <REQ> uuid=<UUID> ipv6=<IP> failed on /var/<PATH>",
        ),
        (
            "Offending ED25519 key in /home/ansible/.ssh/known_hosts:14; keystoneauth1 HTTP/1.1 401 on /v2.1/servers",
            "Offending ED25519 key in /home/<PATH>:<N>; keystoneauth1 HTTP/<N> <N> on /v2.1/<PATH>",
        ),
        (
            "   extra   spaces\tand\nnewlines   at 14.2ms   ",
            "extra spaces and newlines at <N>ms",
        ),
        # G3: inventory hosts outside synthetic generator style + general FQDNs
        (
            "Connection refused to prod-db01 port 3306",
            "Connection refused to <HOST> port <N>",
        ),
        (
            "AMQP server on mq-node-2 is unreachable",
            "AMQP server on <HOST> is unreachable",
        ),
        (
            "Timeout calling api.eu-west-1.acme.io from web-edge-04",
            "Timeout calling <HOST> from <HOST>",
        ),
        # G3: near-misses that must NOT become <HOST>
        (
            "Missing config in nova.conf with version v2.1.0 in keystoneauth1",
            "Missing config in nova.conf with version v2.1.0 in keystoneauth1",
        ),
        (
            "Error in pymysql.err.OperationalError while reading app.prod.yml",
            "Error in pymysql.err.OperationalError while reading app.prod.yml",
        ),
    ],
)
def test_normalise_message_hand_written_expected_and_idempotent(raw: str, expected: str) -> None:
    norm = normalise_message(raw, known_hosts=TEST_HOSTS)
    assert norm == expected
    # R5: f(f(x)) == f(x)
    assert normalise_message(norm, known_hosts=TEST_HOSTS) == norm


def test_normalise_matches_variant_0_and_1_to_identical_signature() -> None:
    msg0 = "Filter RamFilter returned 0 hosts; compute-01 has 1024 MB free < 16384 MB required"
    msg1 = "Filter RamFilter returned 0 hosts; compute-04 has 4096 MB free < 16384 MB required"
    t0, h0 = build_signature("nova-scheduler", msg0, known_hosts=TEST_HOSTS)
    t1, h1 = build_signature("nova-scheduler", msg1, known_hosts=TEST_HOSTS)
    assert t0 == "Filter RamFilter returned <N> hosts; <HOST> has <N> MB free < <N> MB required"
    assert t0 == t1
    assert h0 == h1
    assert h0 == compute_signature_hash("nova-scheduler", t0)


def test_same_message_on_different_non_synthetic_hosts_gives_same_hash() -> None:
    _, h1 = build_signature(
        "mysql", "Connection refused to prod-db01 port 3306", known_hosts=TEST_HOSTS
    )
    _, h2 = build_signature(
        "mysql", "Connection refused to prod-db02 port 3306", known_hosts=TEST_HOSTS
    )
    assert h1 == h2


def test_unlisted_non_fqdn_host_is_not_guessed_by_prefix() -> None:
    # Without compute-99 in known_hosts, no hard-coded prefix rule should replace it.
    norm = normalise_message("Failed on compute-99 port 22", known_hosts=("controller-01",))
    assert norm == "Failed on compute-<N> port <N>"


def test_different_sources_produce_different_signature_hashes() -> None:
    _, h_nova = build_signature(
        "nova-compute", "Connection refused to controller-01:5672", known_hosts=TEST_HOSTS
    )
    _, h_rabbit = build_signature(
        "rabbitmq", "Connection refused to controller-02:5672", known_hosts=TEST_HOSTS
    )
    assert h_nova != h_rabbit
