"""Vantage - internal / Active Directory quick-wins triage.

Ingests the output of tools a pentester already runs (BloodHound CE,
Certipy, NetExec, and a domain password policy dump), normalises it to one
schema, and ranks the fastest paths to impact into a single report.

Standard library only. No network calls. Read-only: it parses files you
already collected and never touches a live target.
"""
__version__ = "1.0.0"
