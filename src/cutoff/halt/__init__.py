"""Halt adapters. Importing this package registers every built-in halter."""

from cutoff.halt import docker, http, opencode, process  # noqa: F401
