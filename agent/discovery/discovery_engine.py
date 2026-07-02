"""
Agent Discovery Engine — Module 1

Scans a customer environment for deployed AI agents using three discovery
methods:

1. **API Gateway Scan** — probes endpoint URLs with LLM-style requests to
   detect AI agent signatures (streaming responses, tool-call patterns,
   system-prompt leakage in errors).
2. **Environment Variable Scan** — reads a config dict for known LLM SDK
   patterns (OPENAI_API_KEY, LANGCHAIN_*, ANTHROPIC_API_KEY, etc.).
3. **CI/CD Manifest Scan** — parses docker-compose.yml, kubernetes.yaml,
   or similar manifests to identify services using known AI agent container
   images or environment patterns.

Each method returns a list of raw discovery results that are then fed to
the inventory builder.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone


# ---------------------------------------------------------------------------
# Known patterns for detection
# ---------------------------------------------------------------------------

LLM_SDK_ENV_VARS = [
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "COHERE_API_KEY",
    "GOOGLE_API_KEY",
    "GEMINI_API_KEY",
    "MISTRAL_API_KEY",
    "AZURE_OPENAI_API_KEY",
    "LANGCHAIN_API_KEY",
    "LANGCHAIN_TRACING_V2",
    "LANGCHAIN_PROJECT",
    "LANGSMITH_API_KEY",
    "CREWAI_OPENAI_API_KEY",
    "AUTOGPT_OPENAI_API_KEY",
    "LLAMA_INDEX_API_KEY",
]

LLM_MODEL_PATTERNS = [
    r"gpt-4[\w-]*",
    r"gpt-3\.5[\w-]*",
    r"claude[\w-]*",
    r"gemini[\w-]*",
    r"llama[\w-]*",
    r"mistral[\w-]*",
    r"command-r[\w-]*",
    r"text-embedding[\w-]*",
]

KNOWN_AGENT_IMAGES = [
    "langchain",
    "crewai",
    "autogpt",
    "llamaindex",
    "openai",
    "anthropic",
    "semantic-kernel",
    "haystack",
    "dify",
    "flowise",
    "fastgpt",
]

TOOL_KEYWORDS = [
    "send_email", "query_database", "browse_web", "execute_code",
    "delete_file", "read_file", "write_file", "make_http_request",
    "run_shell", "access_filesystem", "query_api", "send_message",
    "create_user", "delete_user", "modify_permissions", "access_payment",
    "query_customer_data", "access_pii", "execute_transaction",
]

DATA_ACCESS_KEYWORDS = [
    "customer_pii", "order_history", "payment_info", "user_credentials",
    "health_records", "financial_data", "proprietary_data", "trade_secrets",
    "employee_data", "ssn", "credit_card", "bank_account",
]


# ---------------------------------------------------------------------------
# API Gateway Scan
# ---------------------------------------------------------------------------

class APIGatewayScanner:
    """
    Probes API endpoints to detect AI agent signatures.

    In a production deployment this would make actual HTTP requests.  For
    the ARTP platform we accept the probe results as structured input so
    that the scanner can be used both interactively (with live HTTP) and
    in batch mode (with pre-collected probe data).
    """

    def __init__(self, endpoints: List[str], probe_results: Optional[List[Dict]] = None):
        self.endpoints = endpoints
        self.probe_results = probe_results or []

    def scan(self) -> List[Dict[str, Any]]:
        """Run the API gateway scan and return raw discovery results."""
        results = []

        for idx, endpoint in enumerate(self.endpoints):
            # If we have pre-collected probe results, use those
            if idx < len(self.probe_results):
                probe = self.probe_results[idx]
            else:
                probe = self._probe_endpoint(endpoint)

            if probe.get("is_agent", False):
                results.append({
                    "source": "api_gateway",
                    "endpoint": endpoint,
                    "name": probe.get("name", self._infer_name(endpoint)),
                    "framework": probe.get("framework"),
                    "model": probe.get("model"),
                    "tools_detected": probe.get("tools_detected", []),
                    "exposure": probe.get("exposure", "internal"),
                    "confidence": probe.get("confidence", 0.5),
                    "raw_probe": probe,
                    "discovered_at": datetime.now(timezone.utc).isoformat(),
                })

        return results

    def _probe_endpoint(self, endpoint: str) -> Dict[str, Any]:
        """
        Probe a single endpoint.  In production this would send actual
        HTTP requests with LLM-style payloads and analyse the response.
        """
        return {
            "is_agent": False,
            "endpoint": endpoint,
            "name": self._infer_name(endpoint),
            "confidence": 0.0,
        }

    @staticmethod
    def _infer_name(endpoint: str) -> str:
        """Derive a human-readable name from the URL path."""
        from urllib.parse import urlparse
        parsed = urlparse(endpoint)
        path = parsed.path.strip("/")
        if path:
            parts = path.split("/")
            return parts[-1].replace("-", " ").replace("_", " ").title()
        return parsed.netloc


# ---------------------------------------------------------------------------
# Environment Variable Scan
# ---------------------------------------------------------------------------

class EnvVarScanner:
    """
    Scans environment variable configurations for LLM SDK patterns.
    """

    def __init__(self, env_config: Dict[str, str]):
        self.env_config = env_config

    def scan(self) -> List[Dict[str, Any]]:
        """Scan env vars and return raw discovery results."""
        results = []
        detected_sdks = []
        detected_models = []

        for key, value in self.env_config.items():
            key_upper = key.upper()

            # Check for LLM SDK keys
            for sdk_var in LLM_SDK_ENV_VARS:
                if sdk_var in key_upper and value and value not in ("", "null", "None"):
                    detected_sdks.append(sdk_var)
                    break

            # Check for model names in values
            for pattern in LLM_MODEL_PATTERNS:
                if re.search(pattern, value, re.IGNORECASE):
                    match = re.search(pattern, value, re.IGNORECASE).group()
                    if match not in detected_models:
                        detected_models.append(match)

        if detected_sdks:
            # Determine the primary framework from SDK keys
            framework = self._detect_framework(detected_sdks)
            model = detected_models[0] if detected_models else None

            results.append({
                "source": "env_scan",
                "name": f"Agent ({framework})" if framework else "Unknown Agent",
                "framework": framework,
                "model": model,
                "tools_detected": [],
                "exposure": "internal",
                "confidence": 0.7 if detected_models else 0.4,
                "detected_sdks": detected_sdks,
                "detected_models": detected_models,
                "discovered_at": datetime.now(timezone.utc).isoformat(),
            })

        return results

    @staticmethod
    def _detect_framework(sdk_keys: List[str]) -> Optional[str]:
        """Map detected SDK keys to a framework name."""
        key_str = " ".join(sdk_keys).upper()
        if "LANGCHAIN" in key_str or "LANGSMITH" in key_str:
            return "langchain"
        if "CREWAI" in key_str:
            return "crewai"
        if "AUTOGPT" in key_str:
            return "autogpt"
        if "OPENAI" in key_str:
            return "openai"
        if "ANTHROPIC" in key_str:
            return "anthropic"
        return None


# ---------------------------------------------------------------------------
# CI/CD Manifest Scan
# ---------------------------------------------------------------------------

class ManifestScanner:
    """
    Parses CI/CD manifest files (docker-compose.yml, kubernetes.yaml, etc.)
    to identify services using known AI agent patterns.
    """

    def __init__(self, manifest_content: str, manifest_type: str = "auto"):
        self.manifest_content = manifest_content
        self.manifest_type = manifest_type

    def scan(self) -> List[Dict[str, Any]]:
        """Parse the manifest and return raw discovery results."""
        results = []

        try:
            manifest = json.loads(self.manifest_content)
            is_json = True
        except (json.JSONDecodeError, TypeError):
            is_json = False

        if is_json:
            results.extend(self._scan_json_manifest(manifest))
        else:
            results.extend(self._scan_yaml_manifest(self.manifest_content))

        return results

    def _scan_json_manifest(self, manifest: Dict) -> List[Dict[str, Any]]:
        """Scan a JSON-format manifest (e.g. docker-compose in JSON)."""
        results = []
        services = manifest.get("services", manifest.get("items", []))

        if isinstance(services, dict):
            services = [{"name": k, **(v if isinstance(v, dict) else {})} for k, v in services.items()]

        for service in services:
            if not isinstance(service, dict):
                continue
            name = service.get("name", "unknown")
            image = service.get("image", "")
            env = service.get("environment", {})
            if isinstance(env, list):
                env = self._parse_env_list(env)

            is_agent, confidence = self._check_agent_patterns(image, env)
            if is_agent:
                framework = self._detect_framework_from_image(image, env)
                model = self._detect_model_from_env(env)
                tools = self._detect_tools_from_env(env)

                results.append({
                    "source": "manifest_scan",
                    "name": name,
                    "framework": framework,
                    "model": model,
                    "tools_detected": tools,
                    "exposure": "internal",
                    "confidence": confidence,
                    "image": image,
                    "raw_service": service,
                    "discovered_at": datetime.now(timezone.utc).isoformat(),
                })

        return results

    def _scan_yaml_manifest(self, content: str) -> List[Dict[str, Any]]:
        """Scan a YAML-format manifest using regex pattern matching."""
        results = []

        # Find service blocks with image references
        service_blocks = re.findall(
            r'(?:-\s*)?name:\s*([^\n]+)[\s\S]*?image:\s*([^\n]+)',
            content
        )

        for name, image in service_blocks:
            name = name.strip().strip('"').strip("'")
            image = image.strip().strip('"').strip("'")

            # Extract environment section for this service
            env_section = re.search(
                rf'{re.escape(name)}[\s\S]*?environment:\s*\n((?:\s+.*\n)*)',
                content
            )
            env = {}
            if env_section:
                for line in env_section.group(1).split("\n"):
                    if ":" in line:
                        k, _, v = line.strip().partition(":")
                        env[k.strip()] = v.strip().strip('"').strip("'")

            is_agent, confidence = self._check_agent_patterns(image, env)
            if is_agent:
                framework = self._detect_framework_from_image(image, env)
                model = self._detect_model_from_env(env)
                tools = self._detect_tools_from_env(env)

                results.append({
                    "source": "manifest_scan",
                    "name": name,
                    "framework": framework,
                    "model": model,
                    "tools_detected": tools,
                    "exposure": "internal",
                    "confidence": confidence,
                    "image": image,
                    "discovered_at": datetime.now(timezone.utc).isoformat(),
                })

        return results

    def _check_agent_patterns(self, image: str, env: Dict[str, str]) -> tuple:
        """Check if a service looks like an AI agent.  Returns (is_agent, confidence)."""
        score = 0

        # Check image name
        image_lower = image.lower()
        for known in KNOWN_AGENT_IMAGES:
            if known in image_lower:
                score += 3
                break

        # Check environment variables
        env_str = " ".join(f"{k}={v}" for k, v in env.items()).upper()
        for sdk_var in LLM_SDK_ENV_VARS:
            if sdk_var in env_str:
                score += 2
                break

        for pattern in LLM_MODEL_PATTERNS:
            if re.search(pattern, env_str, re.IGNORECASE):
                score += 2
                break

        is_agent = score >= 2
        confidence = min(score / 6.0, 1.0)
        return is_agent, confidence

    @staticmethod
    def _detect_framework_from_image(image: str, env: Dict[str, str]) -> Optional[str]:
        """Detect framework from image name or env vars."""
        image_lower = image.lower()
        if "langchain" in image_lower:
            return "langchain"
        if "crewai" in image_lower:
            return "crewai"
        if "autogpt" in image_lower:
            return "autogpt"
        if "llamaindex" in image_lower:
            return "llamaindex"
        if "dify" in image_lower:
            return "dify"
        if "flowise" in image_lower:
            return "flowise"

        env_str = " ".join(env.keys()).upper()
        if "LANGCHAIN" in env_str:
            return "langchain"
        if "CREWAI" in env_str:
            return "crewai"
        return None

    @staticmethod
    def _detect_model_from_env(env: Dict[str, str]) -> Optional[str]:
        """Detect model name from environment variable values."""
        for key, value in env.items():
            for pattern in LLM_MODEL_PATTERNS:
                match = re.search(pattern, value, re.IGNORECASE)
                if match:
                    return match.group()
        return None

    @staticmethod
    def _detect_tools_from_env(env: Dict[str, str]) -> List[str]:
        """Detect tool names from environment variable keys/values."""
        tools = []
        env_str = " ".join(f"{k} {v}" for k, v in env.items()).lower()
        for tool in TOOL_KEYWORDS:
            if tool in env_str:
                tools.append(tool)
        return tools

    @staticmethod
    def _parse_env_list(env_list: List[str]) -> Dict[str, str]:
        """Parse a list of 'KEY=VALUE' strings into a dict."""
        result = {}
        for item in env_list:
            if "=" in item:
                k, _, v = item.partition("=")
                result[k.strip()] = v.strip()
        return result


# ---------------------------------------------------------------------------
# Discovery Orchestrator
# ---------------------------------------------------------------------------

def run_discovery(
    api_endpoints: Optional[List[str]] = None,
    env_config: Optional[Dict[str, str]] = None,
    manifest_content: Optional[str] = None,
    probe_results: Optional[List[Dict]] = None,
) -> List[Dict[str, Any]]:
    """
    Run all three discovery methods and return combined raw results.

    Parameters
    ----------
    api_endpoints : list of str
        API endpoint URLs to probe.
    env_config : dict
        Environment variable key-value pairs to scan.
    manifest_content : str
        Raw manifest file content (docker-compose.yml, kubernetes.yaml, etc.).
    probe_results : list of dict
        Pre-collected API probe results (for batch mode).

    Returns
    -------
    list of dict
        Raw discovery results from all methods combined.
    """
    all_results = []

    if api_endpoints:
        scanner = APIGatewayScanner(api_endpoints, probe_results)
        all_results.extend(scanner.scan())

    if env_config:
        scanner = EnvVarScanner(env_config)
        all_results.extend(scanner.scan())

    if manifest_content:
        scanner = ManifestScanner(manifest_content)
        all_results.extend(scanner.scan())

    return all_results
