-- Fixed taxonomy seed (§10.4)

INSERT INTO agent.taxonomy (list_name, value, description, active) VALUES
    ('component', 'ansible-config', 'Ansible playbooks, inventories, variables, or templating', TRUE),
    ('component', 'ssh', 'SSH daemon, keys, host verification, or transport', TRUE),
    ('component', 'nova-api', 'OpenStack Nova API service', TRUE),
    ('component', 'nova-scheduler', 'OpenStack Nova scheduler service and placement filters', TRUE),
    ('component', 'nova-compute', 'OpenStack Nova compute service on compute hosts', TRUE),
    ('component', 'libvirt', 'Libvirt virtualization daemon and hypervisor socket', TRUE),
    ('component', 'rabbitmq', 'RabbitMQ message broker', TRUE),
    ('component', 'mysql', 'MySQL/MariaDB database server', TRUE),
    ('component', 'keystone', 'OpenStack Keystone identity/authentication service', TRUE),
    ('component', 'neutron', 'OpenStack Neutron networking services and agents', TRUE),
    ('component', 'glance', 'OpenStack Glance image service', TRUE),
    ('component', 'host-os', 'Operating system, filesystem, systemd, or kernel on host', TRUE),
    ('component', 'network', 'Host or data-center L2/L3 network connectivity', TRUE),
    ('component', 'dns', 'DNS resolution and resolver configuration', TRUE),
    ('component', 'package-repo', 'APT/YUM package repositories and mirrors', TRUE),
    ('component', 'other', 'Component not covered by existing list (requires description)', TRUE),

    ('failure_type', 'disk_full', 'Filesystem or partition ran out of disk space or hit disk alarm', TRUE),
    ('failure_type', 'service_down', 'Required daemon or service is stopped, crashed, or unresponsive', TRUE),
    ('failure_type', 'resource_exhausted', 'CPU, RAM, connection pool, or file descriptor capacity exhausted', TRUE),
    ('failure_type', 'auth_failure', 'Invalid credentials, expired token, or host/key verification failure', TRUE),
    ('failure_type', 'permission_denied', 'Filesystem, sudo, or RBAC authorization denied', TRUE),
    ('failure_type', 'network_unreachable', 'Target host, port, or mirror unreachable over the network', TRUE),
    ('failure_type', 'dns_failure', 'Hostname resolution failed or timed out', TRUE),
    ('failure_type', 'config_error', 'Missing, undefined, or malformed configuration or template variable', TRUE),
    ('failure_type', 'timeout', 'Operation exceeded its time limit waiting for a peer or task', TRUE),
    ('failure_type', 'dependency_unavailable', 'Upstream dependency failed or returned unavailable', TRUE),
    ('failure_type', 'package_install_failed', 'OS or Python package installation failed', TRUE),
    ('failure_type', 'other', 'Failure type not covered by existing list (requires description)', TRUE)
ON CONFLICT (list_name, value) DO NOTHING;
