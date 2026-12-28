# All lab images start from the same pinned Ubuntu, so they are quick to build.
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS base
RUN apt-get update -qq \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
        dnsmasq-base iproute2 openssh-client openssh-server python3 tcpdump \
    && rm -rf /var/lib/apt/lists/*
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

FROM base AS target
COPY lab/target/app.py /app.py

FROM base AS ssh
COPY lab/ssh/sshd_config /etc/ssh/sshd_config
# The password is fake and deliberately weak.
RUN useradd --create-home --shell /bin/sh student \
    && echo 'student:sunshine1' | chpasswd \
    && mkdir -p /run/sshd

FROM base AS dns
COPY lab/dns/dnsmasq.conf /etc/dnsmasq.conf

FROM base AS collector
COPY lab/collector/collector.py /collector.py

# Normal users and attackers share this one image. If they had different images,
# a model could learn "which machine" instead of "which behaviour".
FROM base AS client
COPY traffic /lab/traffic
WORKDIR /lab
ENTRYPOINT ["python3", "-m", "traffic.client"]
