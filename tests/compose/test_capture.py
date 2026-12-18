"""Phase 3, step 3: the packet capture of the whole run (sniffer stopped first).

The sniffer started before cert-auth, so the capture holds every TCP session
on the compose bridge: enrollment, service-to-service calls, revocation, the
tester's web sessions and its deliberate plaintext / TLS 1.2 probes.
"""

import os

import pytest

from . import capture

PCAP = "/capture/stack.pcap"
SERVICE_PORTS = {7000: "cert-auth enroll", 7001: "cert-auth", 7100: "attr-auth", 7200: "cloud",
                 7400: "log-node", 5000: "data-owner web", 5001: "data-user web"}
# Secrets that must never cross the wire in a readable form.
SECRET_VARS = ["CANARY", "DATA_OWNER_PASSWORD", "DATA_USER_PASSWORD_ADMIN", "DATA_USER_PASSWORD_MANAGER",
               "DATA_USER_PASSWORD_USER", "DATA_OWNER_SECRET_KEY", "DATA_USER_SECRET_KEY",
               "ENROLL_TOKEN_ATTR_AUTH", "ENROLL_TOKEN_CLOUD", "ENROLL_TOKEN_LOG_NODE",
               "ENROLL_TOKEN_DATA_OWNER", "ENROLL_TOKEN_DATA_USER", "ENROLL_TOKEN_TESTER"]


@pytest.fixture(scope="module")
def report():
    return capture.analyze(PCAP, server_ports=SERVICE_PORTS)


def test_capture_is_complete_ip(report):
    assert report.capture.linktype == capture.LINKTYPE_ETHERNET
    assert report.capture.fragments == 0
    assert len(report.capture.packets) > 1000


def test_every_session_with_data_is_tls13(report):
    violations = [str(s) for s in report.by_verdict("violation")]
    assert violations == []
    for s in report.sessions:
        assert s.verdict in ("tls1.3", "refused", "empty")
        assert s.server_port in SERVICE_PORTS, f"unexpected listener: {s}"


@pytest.mark.parametrize("port", SERVICE_PORTS)
def test_tls13_sessions_seen_on_every_port(report, port):
    assert [s for s in report.by_verdict("tls1.3") if s.server_port == port and s.app_records > 0]


@pytest.mark.parametrize("port", [7000, 7001, 7100, 7200, 7400])
def test_service_to_service_traffic_was_captured(report, port):
    """Not only the tester's own connections: the services' calls to each other."""
    tester = os.environ["TESTER_IP"]
    assert [s for s in report.by_verdict("tls1.3") if s.server_port == port and s.client_ip != tester]


@pytest.mark.parametrize("port", SERVICE_PORTS)
def test_plaintext_probe_is_visible_and_was_refused(report, port):
    """Positive control: plaintext sent on purpose shows up, so a leak would too."""
    marker = os.environ["PROBE_MARKER"].encode()
    flows = [f for f in capture.streams_containing(report.flows, marker) if f.server[1] == port]
    assert len(flows) == 2                            # framed JSON + HTTP probe
    verdicts = {s.verdict for s in report.sessions if any(s.flow is f for f in flows)}
    assert verdicts <= {"refused"}


def test_no_secret_on_the_wire(report):
    secrets = {name: os.environ[name] for name in SECRET_VARS}
    assert capture.find_secrets(report.capture, report.flows, secrets) == []
