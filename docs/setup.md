# Set up the lab on Linux

These steps were run on 29 December 2026 in a new Ubuntu 24.04 container with
nothing installed. From the clone to the end of the first demo took 44 seconds
there, on a fast connection.

## What you need

- Ubuntu 24.04. Other systems should work with Docker 29, Compose, Git,
  `make` and Python 3.12 or newer, but only Ubuntu was tested.
- About 5 GB of free disk space.
- 4 processor cores and 8 GB of memory if you want to record sessions.
  `make demo` needs much less.

## 1. Install the tools

```
sudo apt update
sudo apt install -y git make python3-venv docker.io docker-compose-v2
sudo usermod -aG docker $USER
```

The last line lets you use Docker without `sudo`. Log out and in again so that
it takes effect. Note that anyone in the `docker` group can control the whole
computer.

Check that this shows a Client and a Server part:

```
docker version
```

## 2. Get the project

```
git clone https://github.com/AbdulrahmanAlanazi1/network-detection-lab.git
cd network-detection-lab
```

## 3. Run it

| Command | What it does | Time |
|---|---|---|
| `make demo` | One short session with a port scan, watched live | under a minute, plus downloads |
| `make test` | Every test, including the safety refusals | about 2 minutes |
| `make evaluate` | Rebuilds every result table and chart from saved data | a few seconds |
| `make reproduce` | Records everything again in a copy and repeats the whole experiment | about 3 hours |
| `make clean` | Removes everything the lab created | a few seconds |

**`make clean` also deletes recorded sessions** in `data/dev` and `data/test`.
Copy them first if you want to keep them.

## On Windows

Use Ubuntu inside Windows (WSL) with Docker Desktop:

1. In PowerShell as administrator, run `wsl --install -d Ubuntu-24.04`.
2. Install and start [Docker Desktop](https://docs.docker.com/desktop/setup/install/windows-install/).
3. In its settings, open **Resources**, then **WSL integration**, and turn on
   Ubuntu-24.04.
4. In Ubuntu, run `sudo apt update && sudo apt install -y git make python3-venv`.
   Do not install Docker there, because Docker Desktop provides it.
5. Continue with step 2 above.

`make demo` and `make test` have been run this way. The long recordings have
not.

## If something goes wrong

- **"permission denied" for the Docker socket:** log out and in again after
  step 1.
- **"docker could not be found in this WSL 2 distro":** the WSL integration is
  off. Turn it on, and restart Docker Desktop.
- **A sensor sees no web traffic in a capture:** see "If a sensor seems blind"
  in the [README](../README.md).
