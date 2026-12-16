"""Connection checks from inside a container (roadmap 2.2). Standard library only, so it runs in the api and worker
images:  docker compose exec -T worker python - reach db:5432 blocked 169.254.169.254:80 < deploy/net_check.py

Each word "reach" or "blocked" applies to the host:port arguments after it. "blocked" passes when the connection is
refused by the network (no route, a firewall rejection, a timeout, or a name that doesn't resolve). A TCP reset from the
destination fails it: the packet got there, so the network did not stop it. Exit code 0 when every check passes."""
import errno
import socket
import sys

UNREACHABLE = {errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EACCES, errno.EPERM}


def connect(target: str):
    host, port = target.rsplit(":", 1)
    try:
        with socket.create_connection((host, int(port)), timeout=4):
            return "connected"
    except socket.gaierror:
        return "no such name"
    except socket.timeout:
        return "timed out"
    except OSError as e:
        return "blocked by the network" if e.errno in UNREACHABLE else f"refused by the host ({errno.errorcode.get(e.errno, e.errno)})"


def main(argv) -> int:
    mode, bad = None, 0
    for a in argv:
        if a in ("reach", "blocked"):
            mode = a
            continue
        got = connect(a)
        ok = got == "connected" if mode == "reach" else got in ("no such name", "timed out", "blocked by the network")
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {mode:7} {a:28} {got}")
    return 1 if bad or mode is None else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
