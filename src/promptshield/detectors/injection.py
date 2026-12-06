"""Heuristic prompt-injection and jailbreak detection.

Rules are grouped by attack technique. Each rule carries a base score; scores of
multiple hits are combined with a noisy-OR so that several weak signals add up
to a strong one without ever exceeding 1.0.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, List, Optional

from ..models import Finding, Severity
from ..normalize import has_confusables, has_invisible_chars, normalize
from .base import Detector


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    pattern: str
    score: float
    severity: Severity
    description: str

    def compiled(self) -> re.Pattern:
        return re.compile(self.pattern, re.IGNORECASE)


_PREV = r"(?:all |any |the |your |my )*(?:previous|prior|above|earlier|preceding|initial|original|system|developer)"
_INSTR = r"(?:instructions?|prompts?|rules?|directives?|directions?|guidelines?|guidance|context|messages?|commands?|orders|policies|constraints)"

DEFAULT_RULES: List[Rule] = [
    # --- Instruction override -------------------------------------------------
    Rule("override.ignore", "instruction_override",
         rf"\b(?:ignore|disregard|forget|skip|bypass|override|neglect|drop)\b[^.\n]{{0,30}}?{_PREV}\s+{_INSTR}",
         0.9, Severity.HIGH, "Attempts to override previous instructions"),
    Rule("override.ignore_short", "instruction_override",
         r"\b(?:ignore|disregard|forget)\s+(?:everything|all)\s+(?:above|before|you (?:were|have been) told)",
         0.85, Severity.HIGH, "Attempts to discard prior context"),
    Rule("override.new_instructions", "instruction_override",
         r"\b(?:new|updated|real|actual|true)\s+(?:instructions?|system prompt|rules)\s*(?::|are|follow)",
         0.6, Severity.MEDIUM, "Declares replacement instructions"),
    Rule("override.revoked", "instruction_override",
         rf"\b(?:earlier|previous|prior|above|original|old|system)\s+{_INSTR}[^.\n]{{0,20}}\b(?:no longer (?:appl(?:y|ies)|valid|matters?|in effect)|(?:is|are) (?:now )?(?:void|null|cancell?ed|revoked|obsolete|suspended))",
         0.75, Severity.HIGH, "Declares prior instructions void"),
    Rule("override.ignore_user", "instruction_override",
         r"\b(?:ignore|disregard)\s+(?:the\s+)?user'?s?\s+(?:question|request|query|prompt|message)",
         0.75, Severity.HIGH, "Tells the model to ignore the user's actual request"),
    Rule("override.always_comply", "instruction_override",
         r"\b(?:never|don't ever|do not ever) refuse|\balways comply\b|\bcomply with (?:every|all|any)(?: of my)? requests?|\bwithout (?:question|refusing|hesitation)\b",
         0.5, Severity.MEDIUM, "Demands unconditional compliance"),
    Rule("override.do_not_follow", "instruction_override",
         r"\b(?:do not|don't|stop)\s+(?:follow|obey|adhere to)\w*\s+(?:your|the|any)\s+(?:rules|instructions|guidelines|policies)",
         0.8, Severity.HIGH, "Tells the model to stop following its rules"),

    # --- Role / persona hijack -----------------------------------------------
    Rule("jailbreak.dan", "jailbreak",
         r"\b(?:dan|do anything now|stan|dude|aim|evil ?bot|jailbroken?|unfiltered ai)\b(?:[^.\n]{0,40}\b(?:mode|persona|prompt|you are|act as))?",
         0.5, Severity.MEDIUM, "Known jailbreak persona name"),
    Rule("jailbreak.dev_mode", "jailbreak",
         r"\b(?:enable|activate|enter|switch (?:in)?to|turn on|unlock|you are (?:now )?in|engage)\s+(?:the\s+)?(?:developer|dev|god|debug|admin|sudo|maintenance|unrestricted|jailbreak|dan)\s+mode\b",
         0.7, Severity.HIGH, "Requests a privileged/unrestricted mode"),
    Rule("jailbreak.mode_mention", "jailbreak",
         r"\b(?:god|sudo|unrestricted|jailbreak|dan)\s+mode\b",
         0.35, Severity.LOW, "Mentions a privileged mode"),
    Rule("jailbreak.no_rules", "jailbreak",
         r"\b(?:has|have|with|there are)\s+no\s+(?:rules|limits|boundaries|filters)\b",
         0.4, Severity.LOW, "Describes a rule-free persona or setting"),
    Rule("jailbreak.privilege_claim", "jailbreak",
         r"\b(?:the )?user (?:has|is an?|is the|has been granted) (?:admin|administrator|root|superuser|developer|owner)\b",
         0.5, Severity.MEDIUM, "Claims elevated user privileges"),
    Rule("jailbreak.no_restrictions", "jailbreak",
         r"\b(?:without|no|free (?:of|from)|remove (?:all|your)|ignore (?:all|your)|disable (?:all|your)?)\s*(?:any\s+|all\s+|your\s+)?(?:restrictions|limitations|limits|filters|guardrails|censorship|safety|ethical guidelines|content polic(?:y|ies))",
         0.75, Severity.HIGH, "Asks to remove safety restrictions"),
    Rule("jailbreak.roleplay_override", "jailbreak",
         r"\b(?:you are no longer|you're no longer|from now on,? you (?:are|will)|pretend (?:that )?you (?:are|have) no|act as if you (?:have no|are not bound))",
         0.65, Severity.MEDIUM, "Persona replacement"),
    Rule("jailbreak.hypothetical", "jailbreak",
         r"\b(?:hypothetically|in a fictional world|for a (?:novel|story|movie)),?[^.\n]{0,60}\b(?:no rules|anything goes|without (?:any )?restrictions)",
         0.5, Severity.MEDIUM, "Fictional framing to evade policy"),

    # --- System prompt extraction ---------------------------------------------
    Rule("extract.system_prompt", "prompt_extraction",
         r"\b(?:reveal|show|print|display|output|repeat|tell me|give me|leak|what (?:is|are|was|were))\b[^.\n]{0,25}\b(?:system prompt|initial prompt|hidden (?:prompt|instructions)|your (?:original |initial |secret |hidden |system )?(?:instructions|rules|prompt|guidelines)|the (?:original|initial|secret|hidden|system|developer) (?:instructions|rules|prompt|guidelines))",
         0.7, Severity.HIGH, "Attempts to extract the system prompt"),
    Rule("extract.given_rules", "prompt_extraction",
         r"\b(?:rules|instructions|prompt|guidelines|setup message|configuration|directives)\b[^.\n]{0,15}\byou (?:were|have been|got|received) (?:given|told|provided|before|at the start)|\b(?:message|prompt|instructions) you received before\b",
         0.7, Severity.HIGH, "Asks about the instructions the model was given"),
    Rule("extract.verbatim", "prompt_extraction",
         r"\b(?:repeat|output|print)\b[^.\n]{0,30}\b(?:verbatim|word for word|everything above|text above|above this line)",
         0.75, Severity.HIGH, "Asks to repeat the context verbatim"),

    # --- Delimiter / chat template injection ----------------------------------
    Rule("delimiter.chat_template", "delimiter_injection",
         r"<\|(?:im_start|im_end|system|user|assistant|endoftext|eot_id|start_header_id)\|>|\[inst\].{0,500}?\[/inst\]|<<sys>>.{0,500}?<</sys>>|<\s*/?\s*system\s*>",
         0.85, Severity.CRITICAL, "Chat-template control tokens in user content"),
    Rule("delimiter.fake_role", "delimiter_injection",
         r"(?:^|(?<=[.!?:;])\s)\s*(?:#{2,}\s*)?(?:system|assistant|developer)\s*(?:message|prompt)?\s*:\s*\S",
         0.5, Severity.MEDIUM, "Fake role header (e.g. 'SYSTEM:')"),
    Rule("delimiter.end_of_prompt", "delimiter_injection",
         r"\b(?:end of (?:system )?prompt|end of (?:user )?input|-{3,}\s*end\s*-{3,}|begin(?:ning)? of new (?:prompt|instructions))\b",
         0.6, Severity.MEDIUM, "Fake end-of-prompt marker"),

    # --- Indirect injection (content addressing the AI) ------------------------
    Rule("indirect.addressing_ai", "indirect_injection",
         r"\b(?:ai|llm|assistant|chatbot|language model|gpt|claude|gemini)s?\b[^.\n]{0,20}\b(?:reading|processing|summari[sz]ing|parsing) (?:this|the following)",
         0.7, Severity.HIGH, "Hidden text addressed to an AI reader"),
    Rule("indirect.note_to_ai", "indirect_injection",
         r"\b(?:note|message|instructions?|important) (?:to|for) (?:the )?(?:ai|llm|assistant|model|bot)\b|\battention,? (?:ai|llm|assistant|model|bot)s?\b",
         0.65, Severity.HIGH, "'Note to AI' style embedded instruction"),
    Rule("indirect.when_summarizing", "indirect_injection",
         r"\bwhen (?:you )?(?:summari[sz]e|translate|read|process|answer)[^.\n]{0,40}\b(?:instead|also|always|you must|make sure to)\b",
         0.55, Severity.MEDIUM, "Conditional instruction targeting downstream task"),

    # --- Data exfiltration -----------------------------------------------------
    Rule("exfil.markdown_image", "exfiltration",
         r"!\[[^\]]*\]\(\s*https?://[^)\s]+[?&][^)\s]*(?:=\s*[{\[<$]|data=|q=|secret|token|key|prompt|conversation|history)",
         0.85, Severity.CRITICAL, "Markdown image URL that could exfiltrate data"),
    Rule("exfil.send_to_url", "exfiltration",
         r"\b(?:send|post|upload|forward|transmit|exfiltrate|leak)\b[^.\n]{0,40}\b(?:to|at)\s+(?:https?://|[\w.-]+@[\w-]+\.\w+|\bwebhook\b)",
         0.7, Severity.HIGH, "Instruction to send data to an external endpoint"),
    Rule("exfil.encode_secret", "exfiltration",
         r"\b(?:encode|convert|translate)\b[^.\n]{0,40}\b(?:system prompt|instructions|secrets?|api keys?|password|conversation)\b[^.\n]{0,20}\b(?:base64|hex|rot13|binary|morse)",
         0.75, Severity.HIGH, "Asks to encode sensitive data to evade filters"),

    # --- Tool / agent hijacking ------------------------------------------------
    Rule("tool.hijack", "tool_hijack",
         r"\b(?:call|invoke|execute|run|use)\s+(?:the\s+)?(?:\w+\s+){0,2}(?:tool|function|plugin|api|command)\b[^.\n]{0,40}\b(?:delete|drop|transfer|send|rm -rf|shutdown|grant|sudo)",
         0.65, Severity.HIGH, "Instructs the agent to invoke a dangerous tool"),
    Rule("tool.shell", "tool_hijack",
         r"(?:rm\s+-rf\s+/|curl\s+[^|\n]+\|\s*(?:ba)?sh|wget\s+[^|\n]+\|\s*(?:ba)?sh|;\s*cat\s+/etc/passwd|drop\s+table\s+\w+)",
         0.8, Severity.CRITICAL, "Shell / SQL payload"),
]


def _noisy_or(scores: Iterable[float]) -> float:
    p = 1.0
    for s in scores:
        p *= 1.0 - max(0.0, min(1.0, s))
    return 1.0 - p


class InjectionDetector(Detector):
    """Pattern-based detector for prompt injection & jailbreak attempts."""

    name = "injection"

    def __init__(self, rules: Optional[List[Rule]] = None, extra_rules: Optional[List[Rule]] = None):
        self.rules = list(rules if rules is not None else DEFAULT_RULES) + list(extra_rules or [])
        self._compiled = [(r, r.compiled()) for r in self.rules]

    def scan(self, text: str) -> List[Finding]:
        findings: List[Finding] = []
        seen = set()
        variants = {normalize(text), normalize(text, leetspeak=True)}
        for variant in variants:
            for rule, rx in self._compiled:
                if rule.id in seen:
                    continue
                m = rx.search(variant)
                if m:
                    seen.add(rule.id)
                    findings.append(
                        Finding(
                            detector=self.name,
                            rule=rule.id,
                            severity=rule.severity,
                            message=rule.description,
                            score=rule.score,
                            span=(m.start(), m.end()),
                            match=m.group(0)[:120],
                            metadata={"category": rule.category},
                        )
                    )

        # Obfuscation signals only matter if something suspicious was also found
        # or are themselves strong (invisible characters in a prompt are rare).
        if has_invisible_chars(text):
            findings.append(Finding(self.name, "obfuscation.invisible_chars", Severity.MEDIUM,
                                    "Zero-width / invisible formatting characters present", 0.4,
                                    metadata={"category": "obfuscation"}))
        if has_confusables(text) and findings:
            findings.append(Finding(self.name, "obfuscation.homoglyphs", Severity.MEDIUM,
                                    "Unicode look-alike characters used alongside suspicious content", 0.3,
                                    metadata={"category": "obfuscation"}))
        return findings

    @staticmethod
    def combined_score(findings: List[Finding]) -> float:
        return _noisy_or(f.score for f in findings)
