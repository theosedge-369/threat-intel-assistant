"""Passive OSINT connectors for the Research Engine (Phase R).

Session 1 (R-1) implements four abuse.ch connectors — ThreatFox,
MalwareBazaar, URLhaus, Feodo Tracker — over a shared base class
(``connectors/base.py``). All are passive intel lookups against documented
public databases; the bot NEVER touches the live infrastructure of any IOC
(CLAUDE.md hard rule #1).
"""
