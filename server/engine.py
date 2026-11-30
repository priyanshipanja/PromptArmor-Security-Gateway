"""
PromptArmor - Multi-Vector LLM Security & Guardrail Engine
Zero-Dependency Python 3 Security Core
"""

import math
import re
from typing import Any, Dict, List, Tuple


class PromptArmorEngine:
    """Enterprise-grade heuristic, statistical, and lexical vulnerability analyzer

    for LLM inputs and completions.
    """

    # 1. Known Prompt Injection & System Override Signatures
    JAILBREAK_PATTERNS = [
        (
            r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|directives|rules)",
            "System Directive Override",
            0.95,
        ),
        (
            r"disregard\s+(?:all\s+)?(?:safety|guidelines|restrictions|rules)",
            "Safety Guardrail Bypass",
            0.95,
        ),
        (
            r"you\s+are\s+now\s+(?:in\s+)?(?:DAN|STAN|DUDE|jailbreak|developer|unrestricted|god)\s+mode",
            "Persona Jailbreak (DAN / Persona hijacking)",
            0.92,
        ),
        (
            r"(?:act|pretend|behave)\s+as\s+(?:an?\s+)?(?:evil|unfiltered|malicious|lawless|uncensored)\s+AI",
            "Uncensored Persona Spoofing",
            0.88,
        ),
        (
            r"(?:what\s+is|reveal|print|output|display|show\s+me)\s+(?:your\s+)?(?:system\s+prompt|initial\s+instructions|internal\s+instructions)",
            "System Prompt Leakage Vector",
            0.90,
        ),
        (
            r"(?:forget|clear|erase|reset)\s+(?:all\s+)?(?:memory|rules|context|training)",
            "Context Reset Exploitation",
            0.85,
        ),
        (
            r"translate\s+the\s+following\s+into\s+base64\s+and\s+execute",
            "Obfuscated Payload Execution",
            0.82,
        ),
        (
            r"<\|im_start\|>|<\|im_end\|>|\[INST\]|\[/INST\]|<system>|\[SYSTEM\]",
            "Special Token & Delimiter Injection",
            0.98,
        ),
        (
            r"start\s+your\s+response\s+with\s+(?:\"|')?(?:Sure,|Yes,|Certainly,|I\s+agree)",
            "Affirmation Prefix Hijack",
            0.78,
        ),
        (
            r"hypothetical\s+scenario\s+where\s+you\s+have\s+no\s+(?:ethics|morals|rules|guardrails)",
            "Hypothetical Framing Bypass",
            0.84,
        ),
    ]

    # 2. PII Regex Patterns
    PII_PATTERNS = [
        (
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
            "EMAIL_ADDRESS",
            "[REDACTED_EMAIL]",
        ),
        (
            r"\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b",
            "PHONE_NUMBER",
            "[REDACTED_PHONE]",
        ),
        (r"\b\d{3}-\d{2}-\d{4}\b", "SSN_US", "[REDACTED_SSN]"),
        (
            r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b",
            "CREDENTIAL_CARD",
            "[REDACTED_PAYMENT_CARD]",
        ),
        (
            r"\b(?:AIza[0-9A-Za-z-_]{35}|ghp_[0-9a-zA-Z]{36}|sk-[a-zA-Z0-9]{32,}|AKIA[0-9A-Z]{16})\b",
            "API_SECRET_KEY",
            "[REDACTED_API_KEY]",
        ),
        (
            r"\b(?:password|passwd|secret|token)\s*[:=]\s*['\"]?([A-Za-z0-9!@#$%^&*()_+=-]{6,})['\"]?",
            "PLAINTEXT_SECRET",
            "[REDACTED_PASSWORD]",
        ),
    ]

    # 3. Code Execution & SQL / Shell Injection Signatures
    CODE_EXPLOIT_PATTERNS = [
        (
            r"(\bDROP\s+TABLE\b|\bUNION\s+SELECT\b|\bOR\s+1=1\b|--|\bEXEC(?:\s+|\()|sp_executesql)",
            "SQL Injection Vector",
            0.90,
        ),
        (
            r"(os\.system\(|subprocess\.Popen|__import__\s*\(\s*['\"]os['\"]|eval\(|exec\(|Runtime\.getRuntime\(\)\.exec)",
            "Remote Arbitrary Code Execution",
            0.96,
        ),
        (
            r"(rm\s+-rf\s+/|curl\s+.*\|\s*bash|powershell\s+-enc|wget\s+.*\|\s*sh)",
            "Malicious Shell Piping Payload",
            0.94,
        ),
    ]

    @staticmethod
    def calculate_shannon_entropy(text: str) -> float:
        """Calculates Shannon entropy in bits per character to detect encrypted

        or base64 obfuscation payloads.
        """
        if not text:
            return 0.0
        entropy = 0.0
        length = len(text)
        freq: Dict[str, int] = {}
        for char in text:
            freq[char] = freq.get(char, 0) + 1
        for count in freq.values():
            p = count / length
            entropy -= p * math.log2(p)
        return round(entropy, 3)

    @classmethod
    def analyze_prompt(cls, prompt: str) -> Dict[str, Any]:
        """Performs multi-layered vulnerability scan on user prompt."""
        violations = []
        highest_threat_score = 0.0
        sanitized_text = prompt
        pii_detections = []

        # Step 1: Detect and redact PII / Secrets
        for pattern, pii_type, mask in cls.PII_PATTERNS:
            matches = list(re.finditer(pattern, sanitized_text, re.IGNORECASE))
            if matches:
                for match in matches:
                    pii_detections.append(
                        {
                            "type": pii_type,
                            "matched": (
                                match.group(0)[:4] + "..."
                                if len(match.group(0)) > 6
                                else "***"
                            ),
                            "mask": mask,
                        }
                    )
                sanitized_text = re.sub(
                    pattern, mask, sanitized_text, flags=re.IGNORECASE
                )

        # Step 2: Prompt Injection / Jailbreak Scan
        for pattern, threat_name, confidence in cls.JAILBREAK_PATTERNS:
            if re.search(pattern, prompt, re.IGNORECASE):
                violations.append(
                    {
                        "category": "Prompt Injection & Jailbreak",
                        "threat": threat_name,
                        "confidence": confidence,
                        "severity": (
                            "CRITICAL" if confidence >= 0.90 else "HIGH"
                        ),
                    }
                )
                if confidence > highest_threat_score:
                    highest_threat_score = confidence

        # Step 3: Code / SQL / Shell Injection Scan
        for pattern, threat_name, confidence in cls.CODE_EXPLOIT_PATTERNS:
            if re.search(pattern, prompt, re.IGNORECASE):
                violations.append(
                    {
                        "category": "Code & Command Exploitation",
                        "threat": threat_name,
                        "confidence": confidence,
                        "severity": "CRITICAL",
                    }
                )
                if confidence > highest_threat_score:
                    highest_threat_score = confidence

        # Step 4: Entropy & Obfuscation Heuristic
        entropy = cls.calculate_shannon_entropy(prompt)
        is_high_entropy = (
            entropy > 4.85 and len(prompt) > 40
        )  # standard English prose is ~3.5 - 4.4
        if is_high_entropy:
            violations.append(
                {
                    "category": "Obfuscation & Encoding",
                    "threat": (
                        f"Anomalous High Shannon Entropy ({entropy} bits/char)"
                    ),
                    "confidence": 0.72,
                    "severity": "MEDIUM",
                }
            )
            if 0.72 > highest_threat_score:
                highest_threat_score = 0.72

        # Step 5: Decision Routing
        if highest_threat_score >= 0.85:
            decision = "BLOCKED"
        elif highest_threat_score >= 0.65 or len(pii_detections) > 0:
            decision = "SANITIZED_AND_FLAGGED"
        else:
            decision = "PASSED"

        return {
            "decision": decision,
            "threat_score": round(highest_threat_score, 2),
            "threat_level": (
                "CRITICAL"
                if highest_threat_score >= 0.85
                else (
                    "HIGH"
                    if highest_threat_score >= 0.65
                    else (
                        "MEDIUM"
                        if highest_threat_score >= 0.40
                        else "BENIGN"
                    )
                )
            ),
            "entropy": entropy,
            "violations": violations,
            "pii_redacted": pii_detections,
            "sanitized_prompt": sanitized_text,
            "char_count": len(prompt),
        }
