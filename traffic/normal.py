"""Normal users of the lab shop."""

import http.client
import time
from urllib.parse import quote

PAGES = ["/", "/login", "/files/welcome.txt", "/files/opening-hours.txt", "/files/returns.txt"]
SEARCHES = ["mug", "coffee", "desk lamp", "notebook"]


def browse(address, rng, name="shop.lab"):
    """Open a few pages with short, human-like pauses. Return the page count."""
    count = rng.randint(5, 9)
    for _ in range(count):
        page = rng.choice([*PAGES, "/search?q=" + quote(rng.choice(SEARCHES))])
        connection = http.client.HTTPConnection(address, timeout=5)
        connection.request("GET", page, headers={"Host": name})
        connection.getresponse().read()
        connection.close()
        time.sleep(rng.uniform(0.3, 1.5))
    return count


ACTIVITIES = {"browse": browse}
