"""PromptShield - a prompt-injection firewall for LLM applications."""

from .classifier import Classifier, HuggingFaceClassifier
from .config import ShieldConfig
from .models import Action, Finding, ScanResult, Severity, ToolCallDecision
from .policy import ArgRule, ToolPolicy, ToolRule
from .shield import PromptInjectionError, Shield

__version__ = "0.1.0"

__all__ = [
    "Shield",
    "ShieldConfig",
    "PromptInjectionError",
    "ScanResult",
    "Finding",
    "Severity",
    "Action",
    "ToolPolicy",
    "ToolRule",
    "ArgRule",
    "ToolCallDecision",
    "Classifier",
    "HuggingFaceClassifier",
    "__version__",
]
