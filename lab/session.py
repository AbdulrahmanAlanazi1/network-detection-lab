"""Runs one session plan into a pcap with a matching answer key.

The runner starts a private copy of the lab, launches each episode from its
assigned address at its scheduled time, records when each really ran, then
saves the pcap, the labels and a manifest. Episodes overlap, so normal traffic
and attacks share the wire, exactly as they would on a real network.

The answer key (labels.jsonl) is written here, in the session folder, which no
detector container ever mounts.
"""

import hashlib
import json
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from lab.stack import ROOT, Stack

DATA = ROOT / "data"
GRACE = 25  # seconds to let a late episode finish after the session clock ends

# Which server each activity talks to: .10 web/ssh, .20 collector, .53 dns.
LAST_OCTET = {"web-beacon": 20, "dns-exfil": 53, "cdn-names": 53}


def destination_ip(name, net):
    return f"{net}.{LAST_OCTET.get(name, 10)}"


@dataclass
class EpisodeRun:
    episode: object
    start: float = 0.0
    end: float = 0.0
    exit_code: int | None = None
    output: str = ""


@dataclass
class Session:
    plan: object
    output_dir: Path
    runs: list = field(default_factory=list)

    def is_done(self):
        return (self.output_dir / "manifest.json").exists()


def _run_episode(stack, run, session_start, started_at):
    """Wait for the episode's turn, run it, and record the real times."""
    due = session_start + run.episode.start_offset
    time.sleep(max(0, due - time.time()))
    run.start = time.time()
    process = stack.start_client(run.episode.source_host, *run.episode.command())
    run.output = process.communicate()[0]
    run.end = time.time()
    run.exit_code = process.returncode
    started_at["clock"] = started_at.get("clock") or run.start


def run_session(plan, output_dir, git_commit="unknown"):
    """Run the whole plan and write the pcap, labels and manifest. Return the Session."""
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "plan.json").write_text(json.dumps(plan.as_dict(), indent=2))

    stack = Stack(project=f"session-{plan.session_id}", net=plan.net)
    session = Session(plan, output_dir, [EpisodeRun(e) for e in plan.episodes])
    try:
        stack.build()
        stack.start()
        session_start = time.time()
        shared = {}
        threads = [
            threading.Thread(target=_run_episode, args=(stack, run, session_start, shared))
            for run in session.runs
        ]
        for thread in threads:
            thread.start()
        deadline = session_start + plan.duration
        for thread in threads:
            thread.join(timeout=max(0, deadline - time.time()) + GRACE)
        stack.stop()
        stack.copy("capture", "/session.pcap", output_dir)
    finally:
        stack.remove()

    _write_outputs(session, session_start, git_commit)
    return session


def _write_outputs(session, session_start, git_commit):
    """Write labels.jsonl and manifest.json from what really ran."""
    output_dir = session.output_dir
    pcap = output_dir / "session.pcap"
    with (output_dir / "labels.jsonl").open("w") as handle:
        for run in session.runs:
            episode = run.episode
            handle.write(
                json.dumps(
                    {
                        "episode_id": episode.id,
                        "kind": episode.kind,
                        "attack_type": episode.name,
                        "technique": episode.technique,
                        "version": episode.version,
                        "source": f"{session.plan.net}.{episode.source_host}",
                        "destination": destination_ip(episode.name, session.plan.net),
                        "dest_ports": _dest_ports(run.output),
                        "start": round(run.start - session_start, 2),
                        "end": round(run.end - session_start, 2),
                        "start_epoch": round(run.start, 3),
                        "end_epoch": round(run.end, 3),
                        "exit_code": run.exit_code,
                    }
                )
                + "\n"
            )
    manifest = {
        "session_id": session.plan.session_id,
        "seed": session.plan.seed,
        "kind": session.plan.kind,
        "duration": session.plan.duration,
        "net": session.plan.net,
        "git_commit": git_commit,
        "image_digests": _image_digests(),
        "pcap_sha256": _sha256(pcap) if pcap.exists() else None,
        "pcap_bytes": pcap.stat().st_size if pcap.exists() else 0,
        "episode_count": len(session.runs),
        "attack_count": sum(r.episode.kind == "attack" for r in session.runs),
    }
    (output_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))


def _dest_ports(output):
    """Pull the destination ports an episode reported, if any."""
    try:
        start = output.index("{")
        return json.loads(output[start:].replace("'", '"')).get("dest_ports", [])
    except (ValueError, json.JSONDecodeError):
        return []


def _sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 16), b""):
            digest.update(block)
    return digest.hexdigest()


def _image_digests():
    from lab.stack import SENSORS, Stack

    config = Stack().compose("config", "--format", "json")
    services = json.loads(config)["services"]
    return {name: services[name]["image"] for name in SENSORS if name in services}
