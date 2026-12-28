# Slow port scan

| | |
|---|---|
| Script | Zeek `LabScan::Slow_Scan`, in `rules/zeek/slow-scan.zeek` |
| Technique | T1046 Network Service Discovery (ATT&CK v20.2) |

## What it looks for

Connections from one computer fail on 10 different ports of another computer
within 10 minutes. A connection fails when it is refused or gets no answer.

It counts failures because a scanner does not know which ports are open, so
most of its attempts fail. It counts different ports because a program that
keeps retrying one broken service is not scanning.

## Why this threshold

An administrator may check a few services and find some of them stopped. Ten
different stopped services on one server is unusual. A 10-minute memory catches
a scanner that waits up to about a minute between ports.

A lower threshold would need fewer ports, but would start to flag
administrators.

## Known false alarms

- Monitoring software that checks a long list of services on every server
- A server that has just been shut down, while its users keep trying it
- A company's own vulnerability scanner

## How an attacker could avoid it

- Wait longer than about a minute between ports
- Try fewer than ten closed ports
- Scan from several computers
- Try one port on many servers, because each pair is counted alone
