"""Normal users of the lab. Some of them look suspicious on purpose.

If normal traffic were obviously different from the attacks, the false alarm
count would mean nothing. Each activity below resembles one of the attacks, so
a detector has to tell behaviour apart, not just spot the unusual.

Activities use the same traffic/wire.py actions as the attacks, so the packets
look the same whoever sends them. Each returns a dict of extra facts for the
record.
"""

import string
from urllib.parse import quote_plus

from traffic import wire

PAGES = ["/", "/login", "/files/welcome.txt", "/files/opening-hours.txt", "/files/returns.txt"]
PRODUCT_SEARCHES = ["mug", "coffee", "desk lamp", "notebook", "roast"]
# Real product names contain these words, so an honest search can look like an attack.
# Real searches also contain quotes, symbols and long phrases.
LOOKALIKE_SEARCHES = [
    "union jack mug",
    "select roast",
    "union",
    "select coffee",
    "men's mug",
    "50% off (today only!)",
    'desk lamp 12" - black/white',
    "children's select storybooks & union jack bunting, 2nd edition",
]
# Services an administrator might check. None of them runs in the lab.
ADMIN_PORTS = [21, 443, 3306, 5432, 8080]


def browse(targets, rng):
    """An ordinary visitor: a few pages, short pauses."""
    count = rng.randint(6, 12)
    for _ in range(count):
        if rng.random() < 0.4:
            path = "/search?q=" + rng.choice(PRODUCT_SEARCHES).replace(" ", "+")
        else:
            path = rng.choice(PAGES)
        wire.http_request(targets.web_ip, targets.web_name, path)
        wire.sleep(rng.uniform(0.5, 3.0))
    return {"requests": count}


def health_check(targets, rng):
    """A monitor that hits /health on a fixed interval, exactly like a beacon."""
    beats = rng.randint(8, 12)
    interval = rng.choice([15.0, 20.0, 30.0])
    for _ in range(beats):
        wire.http_request(targets.web_ip, targets.web_name, "/health")
        wire.sleep(interval)
    return {"beats": beats, "interval_seconds": interval}


def mistyped_login(targets, rng):
    """A real user who gets their password wrong a few times, then right."""
    tries = rng.randint(3, 6)
    for _ in range(tries):
        wire.http_request(
            targets.web_ip, targets.web_name, "/login", "POST", "username=alice&password=wrong"
        )
        wire.sleep(rng.uniform(2.0, 6.0))
    wire.http_request(
        targets.web_ip, targets.web_name, "/login", "POST", "username=alice&password=lab-alice-pass"
    )
    return {"wrong_attempts": tries}


def odd_search(targets, rng):
    """Searches that contain the words 'union' and 'select', but are honest."""
    count = rng.randint(3, 6)
    for _ in range(count):
        text = quote_plus(rng.choice(LOOKALIKE_SEARCHES))
        wire.http_request(targets.web_ip, targets.web_name, f"/search?q={text}")
        wire.sleep(rng.uniform(1.0, 4.0))
    return {"searches": count}


def cdn_names(targets, rng):
    """Random-looking DNS names, like those a content network uses.

    Some networks use long names and some use short ones, at any pace.
    """
    count = rng.randint(5, 10)
    shortest, longest = rng.choice([(4, 12), (20, 32), (20, 32)])
    slowest = rng.choice([5.0, 25.0])
    alphabet = string.ascii_lowercase + string.digits
    for _ in range(count):
        label = "".join(rng.choice(alphabet) for _ in range(rng.randint(shortest, longest)))
        wire.dns_query(targets.dns_ip, f"{label}.cdn.shop.lab")
        wire.sleep(rng.uniform(1.0, slowest))
    return {"queries": count}


def polite_crawler(targets, rng):
    """A well-behaved crawler that follows links and hits a few missing pages."""
    paths = ["/", "/search?q=mug", "/files/welcome.txt", "/files/sitemap.xml", "/favicon.ico"]
    rng.shuffle(paths)
    missing = 0
    for path in paths:
        status, _ = wire.http_request(targets.web_ip, targets.web_name, path)
        missing += status == 404
        wire.sleep(rng.uniform(3.0, 8.0))
    return {"paths": len(paths), "missing": missing}


def admin_sweep(targets, rng):
    """An administrator who opens a few services in a row, like a tiny scan.

    Some of the services are not running, so some connections are refused.
    """
    ports = [22, 80, *rng.sample(ADMIN_PORTS, rng.randint(2, 4))]
    rng.shuffle(ports)
    for port in ports:
        wire.port_is_open(targets.web_ip, port)
        wire.sleep(rng.uniform(1.0, 4.0))
    wire.http_request(targets.web_ip, targets.web_name, "/")
    return {"ports_checked": len(ports)}


def ssh_login(targets, rng):
    """A real SSH user who sometimes mistypes the password before getting in."""
    mistakes = rng.randint(0, 4)
    for number in range(mistakes):
        wire.ssh_login_fails(targets.web_ip, "student", f"sunshin{number}")
        wire.sleep(rng.uniform(2.0, 8.0))
    wire.ssh_login_fails(targets.web_ip, "student", "sunshine1")
    return {"mistakes": mistakes}


def app_telemetry(targets, rng):
    """A program that reports to its maker's server while someone uses it.

    It posts to the same server as the beacons, but at irregular times.
    """
    count = rng.randint(5, 8)
    for number in range(count):
        # The size varies, so a fixed size does not mark out normal programs.
        body = f"event={number}&page=" + "x" * rng.randint(0, 40)
        wire.http_request(targets.collector_ip, targets.collector_name, "/usage", "POST", body)
        wire.sleep(rng.uniform(3.0, 45.0))
    return {"reports": count}


def ssh_job(targets, rng):
    """A scheduled job that logs in over SSH again and again, with the right password.

    From outside it looks like slow password guessing.
    """
    runs = rng.randint(5, 6)
    gap = rng.uniform(25.0, 55.0)
    for _ in range(runs):
        wire.ssh_login_fails(targets.web_ip, "student", "sunshine1")
        wire.sleep(gap)
    return {"runs": runs}


def feed_reader(targets, rng):
    """A news reader that keeps asking for a page that has moved.

    It gets "not found" at a slow pace, like slow hidden page discovery.
    """
    checks = rng.randint(6, 9)
    for _ in range(checks):
        path = rng.choice(["/files/news.xml", "/files/news.xml", "/files/offers.xml", "/"])
        wire.http_request(targets.web_ip, targets.web_name, path)
        wire.sleep(rng.uniform(15.0, 40.0))
    return {"checks": checks}


def database_retry(targets, rng):
    """A program that keeps trying to reach databases that are switched off.

    Its connections are refused at a slow pace, like a slow port scan.
    """
    ports = rng.sample([3306, 5432, 6379, 27017], rng.randint(1, 3))
    tries = rng.randint(6, 9)
    gap = rng.uniform(15.0, 40.0)
    for number in range(tries):
        wire.port_is_open(targets.web_ip, ports[number % len(ports)])
        wire.sleep(gap)
    return {"tries": tries, "ports": len(ports)}


ACTIVITIES = {
    "browse": browse,
    "health-check": health_check,
    "mistyped-login": mistyped_login,
    "odd-search": odd_search,
    "cdn-names": cdn_names,
    "polite-crawler": polite_crawler,
    "admin-sweep": admin_sweep,
    "ssh-login": ssh_login,
    "app-telemetry": app_telemetry,
    "ssh-job": ssh_job,
    "feed-reader": feed_reader,
    "database-retry": database_retry,
}
