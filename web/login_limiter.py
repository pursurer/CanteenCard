"""Count the login tries (no limit on guesses was a flaw).

Two counters, both sliding windows kept in memory:

* per account  - ACCOUNT_MAX wrong passwords for one username, then wait;
* per address  - ADDRESS_MAX wrong passwords from one address (any usernames), then wait.

A request that is over a limit is refused BEFORE the password is checked, so a
correct guess during the wait gives the attacker nothing. The wait is temporary:
the oldest counted failure ages out of the window and the door opens again, so
an attacker cannot lock a student out for good, only for the length of one window.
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
        """Failures of `key` still inside the window (oldest first)."""
        failures = table.get(key)
        if failures is None:
            return None
        while failures and failures[0] <= now - self.window:
            failures.popleft()
        if not failures:
            del table[key]
            return None
        return failures

    def _wait(self, table, key, limit, now):
        failures = self._recent(table, key, now)
        if failures is not None and len(failures) >= limit:
            return max(1, int(failures[0] + self.window - now) + 1)
        return 0

    def seconds_to_wait(self, username, address):
        """0 if the attempt may go on, else seconds until the longer of the two waits ends."""
        now = self.clock()
        with self._lock:
            return max(
                self._wait(self._accounts, self._account_key(username), self.account_max, now),
                self._wait(self._addresses, address, self.address_max, now),
            )

    def record_failure(self, username, address):
        now = self.clock()
        with self._lock:
            for table, key in ((self._accounts, self._account_key(username)),
                               (self._addresses, address)):
                if self._recent(table, key, now) is None:
                    if len(table) >= MAX_KEYS:
                        table.pop(next(iter(table)))  # oldest-created key goes first
                    table[key] = deque()
                table[key].append(now)

    def record_success(self, username):
        """A correct login clears that account's count. The address count stays."""
        with self._lock:
            self._accounts.pop(self._account_key(username), None)
