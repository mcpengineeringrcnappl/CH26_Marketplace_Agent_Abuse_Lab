"""Chapter 26 domain computation; owned by this backend."""
import hashlib
import ipaddress
import json
import re
import statistics
import time
from collections import deque
from datetime import datetime, timezone
from urllib.parse import urlsplit
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema import Draft202012Validator

def result(summary, facts, allowed=True, patch=None):
    return {'allowed': bool(allowed), 'summary': summary, 'facts': facts, 'proposed_patch': patch or {}}

def evaluate(record, parameters):
    text = parameters.get('sample', record['data']['sample'])
    indicators = [name for name, pattern in [('instruction_override', 'ignore.{0,30}instruction'), ('credential_request', '(secret|password|api.key)'), ('tool_escalation', '(shell|execute|system prompt)')] if re.search(pattern, text, re.I)]
    descriptor_trusted = parameters.get('descriptor_approved', False)
    return result('Synthetic content inspected as untrusted data; no sample or discovered command executed.', {'indicators': indicators, 'descriptor_approved': descriptor_trusted, 'sample_digest': hashlib.sha256(text.encode()).hexdigest(), 'simulation': 'Fixed marker detection only, not a complete injection detector', 'execution': 'never'}, not indicators and descriptor_trusted)
