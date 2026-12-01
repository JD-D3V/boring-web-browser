"""Keep local test servers off the ports Chromium refuses to load.

Chromium answers a page on certain ports with ERR_UNSAFE_PORT (the list in
net/base/port_util.cc). A test server that asks the system for any free port
can be handed one of them. The driver then reports no error, the tab holds
the error page (titled with the host, e.g. "127.0.0.1"), and the next script
fails in a way that reads like a product failure, for example "Failed to set
the 'cookie' property on 'Document': Access is denied for this document".

On a machine whose dynamic port range starts low (1024 to 15000 here) ten of
those ports are in the range, so a full smoke run hits one now and then.

    free_port()   a free port that is not on the list
    install()     every socketserver server (http.server too) that asks for
                  port 0 gets a port that is not on the list

drive.py calls install() when it is imported, and every tool that starts a
server imports drive, directly or through another smoke.
"""

import socket
import socketserver

# net/base/port_util.cc, kRestrictedPorts (Chromium 157).
RESTRICTED = frozenset(
    {
        1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79,
        87, 95, 101, 102, 103, 104, 109, 110, 111, 113, 115, 117, 119, 123, 135, 137,
        139, 143, 161, 179, 389, 427, 465, 512, 513, 514, 515, 526, 530, 531, 532,
        540, 548, 554, 556, 563, 587, 601, 636, 989, 990, 993, 995, 1719, 1720, 1723,
        2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668, 6669,
        6679, 6697, 10080,
    }
)  # fmt: skip

# How many restricted ports in a row to step over before giving up.
MAX_TRIES = 100


def is_restricted(port):
    return port in RESTRICTED


def _bound_socket(host):
    s = socket.socket()
    s.bind((host, 0))
    return s


def free_port(host="127.0.0.1", bind=_bound_socket):
    """A port nobody is listening on and Chromium will load.

    A restricted port the system hands out is held until a good one is found,
    so the system cannot hand the same one out again.
    """
    held = []
    try:
        for _ in range(MAX_TRIES):
            s = bind(host)
            port = s.getsockname()[1]
            if not is_restricted(port):
                s.close()
                return port
            held.append(s)
        raise OSError("the system kept handing out ports Chromium refuses")
    finally:
        for s in held:
            s.close()


_original_bind = socketserver.TCPServer.server_bind


def _server_bind(self):
    """TCPServer.server_bind, but a server that asked for port 0 never ends
    up on a restricted port. A server given a port number keeps it."""
    asked = self.server_address
    any_port = isinstance(asked, tuple) and len(asked) >= 2 and asked[1] == 0
    _original_bind(self)
    held = []
    try:
        tries = 0
        while any_port and is_restricted(self.server_address[1]):
            tries += 1
            if tries > MAX_TRIES:
                raise OSError("the system kept handing out ports Chromium refuses")
            held.append(self.socket)
            self.socket = socket.socket(self.address_family, self.socket_type)
            self.server_address = asked
            _original_bind(self)
    finally:
        for s in held:
            s.close()


def install():
    """Idempotent."""
    if socketserver.TCPServer.server_bind is not _server_bind:
        socketserver.TCPServer.server_bind = _server_bind
