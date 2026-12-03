from collections import Counter


LOCAL_TRAFFIC_TYPES = {
    "LOCAL",
    "NETWATCH_INTERNAL"
}


def is_baseline_candidate(connection):
    """
    Only external connections are useful for
    behavioral baseline analysis.
    """

    return connection.get(
        "traffic_type"
    ) not in LOCAL_TRAFFIC_TYPES


def count_destinations(history):

    destinations = []

    for connection in history:

        if not is_baseline_candidate(
            connection
        ):
            continue

        remote_ip = connection.get(
            "remote_ip"
        )

        if remote_ip:
            destinations.append(
                remote_ip
            )

    return Counter(destinations)


def count_process_destinations(history):

    process_destinations = Counter()

    for connection in history:

        if not is_baseline_candidate(
            connection
        ):
            continue

        process = connection.get(
            "process_name"
        )

        remote_ip = connection.get(
            "remote_ip"
        )

        if not process or not remote_ip:
            continue

        key = (
            process,
            remote_ip
        )

        process_destinations[key] += 1

    return process_destinations


def get_destination_frequency(
    process_name,
    remote_ip,
    history
):

    count = 0

    for connection in history:

        if not is_baseline_candidate(
            connection
        ):
            continue

        if (
            connection.get(
                "process_name"
            ) == process_name
            and
            connection.get(
                "remote_ip"
            ) == remote_ip
        ):
            count += 1

    return count


def analyze_connection(
    connection,
    history
):

    # Local traffic does not need
    # behavioral baseline analysis.

    if not is_baseline_candidate(
        connection
    ):

        return {
            "destination_frequency": 0,
            "process_destination_frequency": 0
        }

    process_name = connection.get(
        "process_name"
    )

    remote_ip = connection.get(
        "remote_ip"
    )

    destination_counts = count_destinations(
        history
    )

    process_destination_counts = (
        count_process_destinations(
            history
        )
    )

    destination_frequency = (
        destination_counts.get(
            remote_ip,
            0
        )
    )

    process_destination_frequency = (
        process_destination_counts.get(
            (
                process_name,
                remote_ip
            ),
            0
        )
    )

    return {
        "destination_frequency":
            destination_frequency,

        "process_destination_frequency":
            process_destination_frequency
    }


def classify_familiarity(
    connection,
    history
):

    if not is_baseline_candidate(
        connection
    ):

        return "NOT_APPLICABLE"

    analysis = analyze_connection(
        connection,
        history
    )

    destination_frequency = (
        analysis[
            "destination_frequency"
        ]
    )

    process_destination_frequency = (
        analysis[
            "process_destination_frequency"
        ]
    )

    if process_destination_frequency == 0:

        return "NEW_PROCESS_DESTINATION"

    if destination_frequency <= 1:

        return "RARE_DESTINATION"

    return "FAMILIAR"