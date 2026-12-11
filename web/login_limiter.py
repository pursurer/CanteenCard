"""Count the login tries (no limit on guesses was a flaw).

Two counters, both sliding windows kept in memory:

* per account  - ACCOUNT_MAX tries for one username, then wait;
* per address  - ADDRESS_MAX tries from one address (any usernames), then wait.

Every try is counted BEFORE the password is checked, in the same locked step
as the limit check, so a hundred requests sent at the same moment cannot all
get past the check. A right password gives its try back. A request that is
over a limit is refused before the password is checked, so a correct guess
during the wait gives the attacker nothing.

The price: someone who knows a username can keep that account waiting by
sending ACCOUNT_MAX wrong passwords in every window. Behind Docker, every
local client has the same address, so the address limit counts all of them
together.
"""

import threading
import time
from collections import deque

ACCOUNT_MAX = 5
ADDRESS_MAX = 20
WINDOW_SECONDS = 300
MAX_KEYS = 10000  # memory bound: a flood of random usernames cannot grow the table forever


class LoginLimiter:
    def __init__(self, account_max=ACCOUNT_MAX, address_max=ADDRESS_MAX,
                 window=WINDOW_SECONDS, clock=time.monotonic):
        self.account_max = account_max
        self.address_max = address_max
        self.window = window
        self.clock = clock
        self._lock = threading.Lock()
        self._accounts = {}
        self._addresses = {}

    @staticmethod
    def _account_key(username):
        return username.strip().lower()

    def _recent(self, table, key, now):
        """Tries of `key` still inside the window (oldest first)."""
        tries = table.get(key)
        if tries is None:
            return None
        while tries and tries[0] <= now - self.window:
            tries.popleft()
        if not tries:
            del table[key]
            return None
        return tries

    def _wait(self, table, key, limit, now):
        tries = self._recent(table, key, now)
        if tries is not None and len(tries) >= limit:
            return max(1, int(tries[0] + self.window - now) + 1)
        return 0

    def _add(self, table, key, now):
        if self._recent(table, key, now) is None:
            if len(table) >= MAX_KEYS:
                table.pop(next(iter(table)))  # oldest-created key goes first
            table[key] = deque()
        table[key].append(now)

    def start(self, username, address):
        """Call this before the password is checked.

        Returns (seconds_to_wait, stamp). If seconds_to_wait is 0, the try is
        already counted; pass the stamp to succeeded() if the password is right."""
        now = self.clock()
        account = self._account_key(username)
        with self._lock:
            wait = max(self._wait(self._accounts, account, self.account_max, now),
                       self._wait(self._addresses, address, self.address_max, now))
            if wait:
                return wait, None
            self._add(self._accounts, account, now)
            self._add(self._addresses, address, now)
            return 0, now

    def succeeded(self, username, address, stamp):
        """The password was right: clear the account's count and give back this try."""
        with self._lock:
            self._accounts.pop(self._account_key(username), None)
            tries = self._addresses.get(address)
            if tries is not None:
                try:
                    tries.remove(stamp)
                except ValueError:
                    pass
                if not tries:
                    del self._addresses[address]
