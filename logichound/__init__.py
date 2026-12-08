"""logichound - a thin orchestrator for IDOR / Broken-Access-Control hunting.

This is NOT a scanner written from scratch. It replays a set of already-captured,
authorized requests as different user sessions (and unauthenticated) and diffs the
responses to surface likely IDOR / broken-access-control findings for human review.

Use ONLY against targets you are explicitly authorized to test.
"""

__version__ = "1.0.0"
