import ipaddress


def is_public_ip(ip):
    try:
        address = ipaddress.ip_address(ip)

        return not (
            address.is_private
            or address.is_loopback
            or address.is_reserved
            or address.is_link_local
        )

    except ValueError:
        return False


def get_public_ips(connections):
    public_ips = set()

    for connection in connections:
        remote_ip = connection.get("remote_ip")

        if remote_ip and is_public_ip(remote_ip):
            public_ips.add(remote_ip)

    return list(public_ips)


def get_state_counts(connections):
    """
    Count active connections for each public external IP.
    """

    location_counts = {}

    for connection in connections:

        remote_ip = connection.get("remote_ip")

        if not remote_ip:
            continue

        if not is_public_ip(remote_ip):
            continue

        location_name = f"External IP: {remote_ip}"

        if location_name not in location_counts:
            location_counts[location_name] = 0

        location_counts[location_name] += 1

    return location_counts