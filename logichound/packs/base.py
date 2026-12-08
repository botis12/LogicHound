"""Modular detection-pack interface for LogicHound.

Every pack sends only benign, non-destructive probes and returns findings for a
human to verify. Packs NEVER exploit, exfiltrate, or weaponize payloads.

Every outbound request MUST go through PackContext.request (or the shared
HttpClient), which routes the URL through logichound.guard.check_url first.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Sequence

from ..config import Config, UserSession
from ..discover import Endpoint
from ..http_client import HttpClient, Response


@dataclass
class PackFinding:
    """A detection signal produced by a pack (not a confirmed exploit)."""

    pack: str
    type: str
    url: str
    severity: str = "medium"
    title: str = ""
    summary: str = ""
    evidence: str = ""
    param: str = ""
    identity: str = ""
    method: str = "GET"
    request_excerpt: str = ""
    response_excerpt: str = ""
    note: str = ""
    source: str = "logic"
    confidence: float = 1.0          # 0.0-1.0; set/adjusted by the FP-filter layer
    confidence_label: str = ""       # human label, e.g. "high (clear signal)"

    def to_dict(self) -> Dict[str, Any]:
        """Ecosystem / report_draft compatible finding dict."""
        d: Dict[str, Any] = {
            "source": self.source,
            "type": self.type,
            "severity": self.severity,
            "url": self.url,
            "param": self.param,
            "identity": self.identity,
            "user_identity": self.identity,
            "note": self.note or self.summary or self.evidence,
            "evidence": self.evidence or self.note or self.summary,
            "template": f"logic:{self.pack or self.type}",
            "name": self.title or self.type,
            "method": self.method,
        }
        if self.request_excerpt:
            d["request_excerpt"] = self.request_excerpt
        if self.response_excerpt:
            d["response_excerpt"] = self.response_excerpt
        if self.summary:
            d["summary"] = self.summary
        d["confidence"] = round(float(self.confidence), 3)
        if self.confidence_label:
            d["confidence_label"] = self.confidence_label
        return d


@dataclass
class PackContext:
    """Shared run context: config, endpoints, sessions, guard-checked client."""

    config: Config
    endpoints: Sequence[Endpoint]
    client: HttpClient
    sessions: List[UserSession] = field(default_factory=list)

    def request(self, method: str, url: str, user: UserSession) -> Response:
        """Send one request. Always scope-guarded via HttpClient."""
        return self.client.request(method, url, user)

    @property
    def baseline(self) -> UserSession:
        if self.sessions:
            return self.sessions[0]
        if self.config.users:
            return self.config.users[0]
        return UserSession(name="unauth")

    @property
    def others(self) -> List[UserSession]:
        if len(self.sessions) > 1:
            return list(self.sessions[1:])
        if len(self.config.users) > 1:
            return list(self.config.users[1:])
        return []


class Pack(ABC):
    """Base class for a detection pack."""

    name: str = "pack"
    description: str = ""
    default_severity: str = "medium"

    @abstractmethod
    def run(self, context: PackContext) -> List[PackFinding]:
        """Run benign probes; return findings for human review."""


def findings_to_dicts(findings: Sequence[PackFinding]) -> List[Dict[str, Any]]:
    return [f.to_dict() for f in findings]
