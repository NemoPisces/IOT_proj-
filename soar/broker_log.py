"""Read-only correlation of a Wazuh broker event with the raw Mosquitto log.

The Wazuh event carries `broker_file_id` and `broker_offset`: the exact position of the source
line. We read the window around it and resolve the client session by client id and log order,
never by timestamp proximity."""
from collector.brokerlog import parse_lines, session_report


def session_for(backend, file_id, offset):
    try:
        name, start, data = backend.read_log_window(file_id, offset)
    except LookupError as exc:
        return {'available': False, 'reason': str(exc)}
    except (ValueError, RuntimeError, OSError) as exc:
        return {'available': False, 'reason': str(exc) if str(exc).replace('_', '').isalnum() else 'broker_log_unreadable'}
    lines = data.splitlines(keepends=True)
    base = start
    if start > 0 and lines:  # the slice may begin mid-line
        base += len(lines[0]); lines = lines[1:]
    if lines and not lines[-1].endswith(b'\n'):
        lines = lines[:-1]
    report = session_report(parse_lines(lines, base), offset)
    report.update(source_file=name, window={'from_byte': base, 'bytes': sum(len(x) for x in lines)})
    return report
