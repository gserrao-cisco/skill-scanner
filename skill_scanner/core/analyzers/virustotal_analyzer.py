# Copyright 2026 Cisco Systems, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0
"""
VirusTotal analyzer for scanning binary files using hash-based lookups.

This analyzer checks binary files (images, PDFs, archives, etc.) against
VirusTotal's database using SHA256 hash lookups. It does NOT scan code files
like Python, JavaScript, or Markdown files.
"""

import hashlib
import logging
import time
from pathlib import Path

import httpx

from ..models import Finding, Severity, Skill, ThreatCategory
from .base import BaseAnalyzer

logger = logging.getLogger(__name__)


class VirusTotalAnalyzer(BaseAnalyzer):
    """
    Analyzer that checks binary files against VirusTotal using hash lookups.

    Only scans binary file types (images, PDFs, executables, archives).
    Excludes text-based code files (.py, .js, .md, .txt, .json, .yaml, etc.).
    """

    # Binary file extensions to scan
    BINARY_EXTENSIONS = {
        # Images
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".ico",
        ".svg",
        ".webp",
        ".tiff",
        # Documents
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        # Archives
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".7z",
        ".rar",
        ".tgz",
        # Executables
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".bin",
        ".com",  # .com = MS-DOS executables
        # Other binaries
        ".wasm",
        ".class",
        ".jar",
        ".war",
    }

    # Text/code extensions to EXCLUDE from scanning
    EXCLUDED_EXTENSIONS = {
        ".py",
        ".js",
        ".ts",
        ".jsx",
        ".tsx",
        ".java",
        ".c",
        ".cpp",
        ".h",
        ".hpp",
        ".go",
        ".rs",
        ".rb",
        ".php",
        ".swift",
        ".kt",
        ".cs",
        ".vb",
        ".md",
        ".txt",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".conf",
        ".cfg",
        ".xml",
        ".html",
        ".css",
        ".scss",
        ".sass",
        ".less",
        ".sh",
        ".bash",
        ".zsh",
        ".fish",
        ".ps1",
        ".bat",
        ".cmd",
        ".sql",
        ".graphql",
        ".proto",
        ".thrift",
        ".rst",
        ".org",
        ".adoc",
        ".tex",
    }

    # Files larger than this cannot be submitted to the standard private upload
    # endpoint and must use the large-file upload URL endpoint instead.
    PRIVATE_DIRECT_UPLOAD_LIMIT = 32 * 1024 * 1024

    # Polling budget for private analyses (mirrors the public upload path).
    PRIVATE_POLL_MAX_RETRIES = 6
    PRIVATE_POLL_INTERVAL_SECONDS = 10

    def __init__(
        self,
        api_key: str | None = None,
        enabled: bool = True,
        upload_files: bool = False,
        private_scan: bool = False,
    ):
        """
        Initialize VirusTotal analyzer.

        Args:
            api_key: VirusTotal API key (optional, can be set via environment)
            enabled: Whether the analyzer is enabled (default: True)
            upload_files: If True, upload files to VT for scanning. If False (default),
                         only check existing hashes (more privacy-friendly)
            private_scan: If True, use only VirusTotal Private Scanning endpoints.
                         Mutually exclusive with upload_files.
        """
        if upload_files and private_scan:
            raise ValueError("Public VirusTotal uploads and private scans are mutually exclusive")

        super().__init__("virustotal_analyzer")
        self.api_key = api_key
        self.enabled = enabled and api_key is not None
        self.upload_files = upload_files
        self.private_scan = private_scan
        self.validated_binary_files: list[str] = []  # Track files validated as safe by VirusTotal
        self.private_analyses: list[dict] = []
        self.last_error: str | None = None  # Read by the scanner for analyzers_failed
        self.base_url = "https://www.virustotal.com/api/v3"
        self.session = httpx.Client()

        if not self.api_key:
            logger.warning("VirusTotal API key is missing!")

        if self.api_key:
            self.session.headers.update({"x-apikey": self.api_key, "Accept": "application/json"})
            logger.info("VirusTotal API key configured (length: %d)", len(self.api_key))
        else:
            logger.warning("VirusTotal analyzer initialized without API key")

    def analyze(self, skill: Skill) -> list[Finding]:
        """
        Analyze binary files in the skill using VirusTotal hash lookups.

        Args:
            skill: The skill to analyze

        Returns:
            List of findings for malicious files. Also stores validated file paths
            in skill metadata to allow suppression of binary file warnings.
        """
        if not self.enabled:
            return []

        findings = []
        validated_files = []  # Track files validated as safe
        self.private_analyses = []
        self.last_error = None

        # Only scan binary files
        binary_files = [f for f in skill.files if f.file_type == "binary" or self._is_binary_file(f.relative_path)]

        for skill_file in binary_files:
            try:
                file_path = Path(skill.directory) / skill_file.relative_path
                file_hash = self._calculate_sha256(file_path)

                logger.info("Checking file: %s (SHA256: %s)", skill_file.relative_path, file_hash)

                if self.private_scan:
                    try:
                        findings.extend(self._scan_private_file(skill_file, file_path, file_hash))
                    except (PermissionError, RuntimeError) as private_error:
                        # Fail closed: a private scan that could not run must never
                        # be treated as a clean result. Surface it as an analyzer
                        # failure and an explicit finding, never falling back to the
                        # public API.
                        logger.error(
                            "VirusTotal private scan failed for %s: %s",
                            skill_file.relative_path,
                            private_error,
                        )
                        self.last_error = str(private_error)
                        findings.append(
                            self._create_private_failure_finding(skill_file, file_hash, private_error)
                        )
                    continue

                vt_result, hash_found = self._query_virustotal(file_hash)

                if hash_found and vt_result is not None:
                    total = vt_result.get("total_engines", 0)
                    malicious = vt_result.get("malicious", 0)
                    suspicious = vt_result.get("suspicious", 0)

                    if malicious > 0 or suspicious > 0:
                        logger.warning(
                            "Found in VT database: %d malicious, %d suspicious out of %d vendors",
                            malicious,
                            suspicious,
                            total,
                        )
                    else:
                        logger.info("Found in VT database: %d/%d vendors flagged (file appears safe)", malicious, total)
                        validated_files.append(skill_file.relative_path)

                    if vt_result.get("permalink"):
                        logger.info("Report: %s", vt_result["permalink"])

                    if malicious > 0:
                        findings.append(
                            self._create_finding(skill_file=skill_file, file_hash=file_hash, vt_result=vt_result)
                        )
                elif self.upload_files:
                    logger.warning("Hash not found in VT database - uploading for analysis")
                    vt_result = self._upload_and_scan(file_path, file_hash)

                    if vt_result:
                        if vt_result.get("malicious", 0) > 0:
                            findings.append(
                                self._create_finding(skill_file=skill_file, file_hash=file_hash, vt_result=vt_result)
                            )
                        else:
                            validated_files.append(skill_file.relative_path)
                else:
                    logger.warning("Hash not found in VT database - upload disabled, cannot scan unknown file")

            except Exception as e:
                logger.warning("VirusTotal scan failed for %s: %s", skill_file.relative_path, e)
                continue

        # Store validated files in analyzer instance for post-processing
        self.validated_binary_files = validated_files

        return findings

    def _scan_private_file(self, skill_file, file_path: Path, file_hash: str) -> list[Finding]:
        """Scan one binary file using Private Scanning only.

        Fail-closed: a file is only treated as clean once a private analysis has
        completed with no malicious/suspicious verdict. Queued, incomplete, or
        oversized files are recorded as unscanned; hard errors are raised for the
        caller to surface. This method never contacts a public endpoint.
        """
        private_result = self._query_private_file(file_hash)

        if private_result is None:
            submission = self._upload_private_file(file_path)
            if submission is None:
                # Too large for direct upload and no large-file endpoint available.
                self._record_private_analysis(skill_file, file_hash, status="unscanned")
                return [
                    self._create_unscanned_finding(
                        skill_file,
                        file_hash,
                        "File exceeds the private direct-upload limit and could not be submitted.",
                    )
                ]

            analysis_id = submission["analysis_id"]
            if not self._poll_private_analysis(analysis_id):
                self._record_private_analysis(
                    skill_file, file_hash, status="unscanned", analysis_id=analysis_id,
                    analysis_url=submission["analysis_url"],
                )
                return [
                    self._create_unscanned_finding(
                        skill_file,
                        file_hash,
                        "Private analysis did not complete before the polling budget was exhausted.",
                    )
                ]

            private_result = self._query_private_file(file_hash)
            if private_result is None:
                self._record_private_analysis(
                    skill_file, file_hash, status="unscanned", analysis_id=analysis_id,
                    analysis_url=submission["analysis_url"],
                )
                return [
                    self._create_unscanned_finding(
                        skill_file, file_hash, "Private analysis completed but no report was available."
                    )
                ]

        malicious = private_result["malicious_sandboxes"] + private_result["malicious_av"]
        suspicious = private_result["suspicious_sandboxes"] + private_result["suspicious_av"]

        # Any positive verdict is flagged regardless of completion state.
        if malicious > 0 or suspicious > 0:
            self._record_private_analysis(
                skill_file,
                file_hash,
                status="report_available",
                analysis_url=private_result["analysis_url"],
                extra={
                    "malicious_sandboxes": private_result["malicious_sandboxes"],
                    "suspicious_sandboxes": private_result["suspicious_sandboxes"],
                    "malicious_av": private_result["malicious_av"],
                    "suspicious_av": private_result["suspicious_av"],
                },
            )
            return [self._create_private_finding(skill_file=skill_file, file_hash=file_hash, private_result=private_result)]

        # Fail closed: only clear a file as clean once its analysis has completed.
        # An existing private-store report with no completion timestamp is still
        # in progress and must not be trusted as safe.
        if private_result["last_analysis_date"] is None:
            self._record_private_analysis(
                skill_file, file_hash, status="unscanned", analysis_url=private_result["analysis_url"]
            )
            return [
                self._create_unscanned_finding(
                    skill_file,
                    file_hash,
                    "A private report exists but its analysis has not completed yet.",
                )
            ]

        self._record_private_analysis(
            skill_file,
            file_hash,
            status="report_available",
            analysis_url=private_result["analysis_url"],
            extra={
                "malicious_sandboxes": private_result["malicious_sandboxes"],
                "suspicious_sandboxes": private_result["suspicious_sandboxes"],
                "malicious_av": private_result["malicious_av"],
                "suspicious_av": private_result["suspicious_av"],
            },
        )
        return []

    def _record_private_analysis(
        self,
        skill_file,
        file_hash: str,
        *,
        status: str,
        analysis_id: str | None = None,
        analysis_url: str | None = None,
        extra: dict | None = None,
    ) -> None:
        """Append a private-analysis record for scan_metadata surfacing."""
        record = {
            "file_path": skill_file.relative_path,
            "sha256": file_hash,
            "analysis_id": analysis_id,
            "status": status,
        }
        if analysis_url is not None:
            record["analysis_url"] = analysis_url
        if extra:
            record.update(extra)
        self.private_analyses.append(record)

    def _query_private_file(self, file_hash: str) -> dict | None:
        """Return a completed private report, or None when the hash has not been submitted privately."""
        try:
            response = self.session.get(f"{self.base_url}/private/files/{file_hash}", timeout=10)
        except httpx.RequestError as e:
            raise RuntimeError(f"VirusTotal private file lookup failed: {e}") from e

        if response.status_code == 404:
            return None
        if response.status_code in (401, 403):
            raise PermissionError("VirusTotal API key does not have Private Scanning access")
        if response.status_code != 200:
            raise RuntimeError(f"VirusTotal private file lookup returned status {response.status_code}")

        data = response.json().get("data", {})
        attributes = data.get("attributes", {})
        verdicts = attributes.get("sandbox_verdicts", {})
        categories = [verdict.get("category") for verdict in verdicts.values()]
        av_stats = attributes.get("last_analysis_stats", {})
        return {
            "malicious_sandboxes": categories.count("malicious"),
            "suspicious_sandboxes": categories.count("suspicious"),
            "total_sandboxes": len(categories),
            "malicious_av": av_stats.get("malicious", 0),
            "suspicious_av": av_stats.get("suspicious", 0),
            "last_analysis_date": attributes.get("last_analysis_date"),
            "analysis_url": data.get("links", {}).get("self", f"{self.base_url}/private/files/{file_hash}"),
        }

    def _poll_private_analysis(self, analysis_id: str) -> bool:
        """Poll a private analysis until it completes.

        Returns True if the analysis reached completed status within the polling
        budget, False otherwise. Raises on license/auth/network/status errors.
        """
        for _ in range(self.PRIVATE_POLL_MAX_RETRIES):
            time.sleep(self.PRIVATE_POLL_INTERVAL_SECONDS)
            try:
                response = self.session.get(f"{self.base_url}/private/analyses/{analysis_id}", timeout=10)
            except httpx.RequestError as e:
                raise RuntimeError(f"VirusTotal private analysis poll failed: {e}") from e

            if response.status_code in (401, 403):
                raise PermissionError("VirusTotal API key does not have Private Scanning access")
            if response.status_code != 200:
                raise RuntimeError(f"VirusTotal private analysis poll returned status {response.status_code}")

            status = response.json().get("data", {}).get("attributes", {}).get("status")
            if status == "completed":
                return True

        return False

    def _get_private_upload_url(self) -> str | None:
        """Fetch a large-file upload URL for private files, or None if unavailable."""
        try:
            response = self.session.get(f"{self.base_url}/private/files/upload_url", timeout=10)
        except httpx.RequestError as e:
            raise RuntimeError(f"VirusTotal private upload URL request failed: {e}") from e

        if response.status_code in (401, 403):
            raise PermissionError("VirusTotal API key does not have Private Scanning access")
        if response.status_code != 200:
            logger.warning("VirusTotal private upload URL request returned status %d", response.status_code)
            return None

        return response.json().get("data")

    def _upload_private_file(self, file_path: Path) -> dict | None:
        """Submit a file to VirusTotal Private Scanning without any public fallback.

        Files over the direct-upload limit use the private large-file upload URL
        endpoint. Returns None only when the file cannot be submitted at all.
        """
        file_size = file_path.stat().st_size
        if file_size > self.PRIVATE_DIRECT_UPLOAD_LIMIT:
            upload_url = self._get_private_upload_url()
            if upload_url is None:
                logger.warning(
                    "File too large for private upload and no large-file endpoint available: %s (%d bytes)",
                    file_path.name,
                    file_size,
                )
                return None
            post_target = upload_url
        else:
            post_target = f"{self.base_url}/private/files"

        try:
            with open(file_path, "rb") as f:
                response = self.session.post(
                    post_target,
                    files={"file": (file_path.name, f)},
                    timeout=60,
                )
        except httpx.RequestError as e:
            raise RuntimeError(f"VirusTotal private upload failed: {e}") from e

        if response.status_code in (401, 403):
            raise PermissionError("VirusTotal API key does not have Private Scanning access")
        if response.status_code != 200:
            raise RuntimeError(f"VirusTotal private upload returned status {response.status_code}")

        data = response.json().get("data", {})
        analysis_id = data.get("id")
        if not analysis_id:
            raise RuntimeError("VirusTotal private upload did not return an analysis ID")

        analysis_url = data.get("links", {}).get("self", f"{self.base_url}/private/analyses/{analysis_id}")
        logger.info("File submitted to VirusTotal Private Scanning. Analysis ID: %s", analysis_id)
        return {"analysis_id": analysis_id, "analysis_url": analysis_url}

    def _is_binary_file(self, file_path: str) -> bool:
        """
        Check if a file should be scanned (is binary, not code).

        Args:
            file_path: Path to the file

        Returns:
            True if file should be scanned
        """
        path = Path(file_path)
        ext = path.suffix.lower()

        # Explicitly exclude text/code files
        if ext in self.EXCLUDED_EXTENSIONS:
            return False

        # Include known binary extensions
        if ext in self.BINARY_EXTENSIONS:
            return True

        # For unknown extensions, default to not scanning
        # (conservative approach to avoid scanning code files)
        return False

    def _calculate_sha256(self, file_path: Path) -> str:
        """
        Calculate SHA256 hash of a file.

        Args:
            file_path: Path to the file

        Returns:
            SHA256 hash as hex string
        """
        sha256_hash = hashlib.sha256()
        with open(file_path, "rb") as f:
            # Read file in chunks for memory efficiency
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()

    def _query_virustotal(self, file_hash: str) -> tuple[dict | None, bool]:
        """
        Query VirusTotal API for file hash.

        Args:
            file_hash: SHA256 hash of the file

        Returns:
            Tuple of (detection stats dictionary or None, hash_found boolean)
            - If hash found: (stats_dict, True)
            - If hash not found (404): (None, False)
            - If error: (None, False)
        """
        try:
            response = self.session.get(f"{self.base_url}/files/{file_hash}", timeout=10)

            if response.status_code == 404:
                # File hash not in VirusTotal database (never scanned before)
                return None, False

            if response.status_code == 200:
                data = response.json()

                # Extract detection statistics
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})

                # Construct GUI URL (not API endpoint)
                gui_url = f"https://www.virustotal.com/gui/file/{file_hash}"

                result = {
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "undetected": stats.get("undetected", 0),
                    "harmless": stats.get("harmless", 0),
                    "total_engines": sum(stats.values()),
                    "scan_date": data.get("data", {}).get("attributes", {}).get("last_analysis_date"),
                    "permalink": gui_url,
                }

                return result, True

            if response.status_code == 429:
                logger.warning("VirusTotal rate limit exceeded. Please wait before retrying.")
            else:
                logger.warning("VirusTotal API returned status %d", response.status_code)
            return None, False

        except httpx.RequestError as e:
            logger.warning("VirusTotal API request failed: %s", e)
            return None, False

    def _upload_and_scan(self, file_path: Path, file_hash: str) -> dict | None:
        """
        Upload file to VirusTotal for scanning.

        Args:
            file_path: Path to the file to upload
            file_hash: SHA256 hash of the file

        Returns:
            Dictionary with detection stats or None if upload failed
        """
        try:
            import time

            file_size = file_path.stat().st_size
            if file_size > 32 * 1024 * 1024:
                logger.warning("File too large to upload to VT: %s (%d bytes)", file_path.name, file_size)
                return None

            with open(file_path, "rb") as f:
                files = {"file": (file_path.name, f)}
                response = self.session.post(f"{self.base_url}/files", files=files, timeout=60)

            if response.status_code != 200:
                logger.warning("File upload failed with status %d", response.status_code)
                return None

            upload_data = response.json()
            analysis_id = upload_data.get("data", {}).get("id")

            if not analysis_id:
                logger.warning("No analysis ID returned from upload")
                return None

            logger.info("File uploaded successfully. Analysis ID: %s", analysis_id)

            max_retries = 6
            for attempt in range(max_retries):
                time.sleep(10)

                analysis_response = self.session.get(f"{self.base_url}/analyses/{analysis_id}", timeout=10)

                if analysis_response.status_code == 200:
                    analysis_data = analysis_response.json()
                    status = analysis_data.get("data", {}).get("attributes", {}).get("status")
                    stats = analysis_data.get("data", {}).get("attributes", {}).get("stats", {})

                    if status == "completed":
                        result, _ = self._query_virustotal(file_hash)
                        if result and result.get("total_engines", 0) > 0:
                            logger.info(
                                "Analysis complete: %d/%d vendors scanned",
                                result.get("malicious", 0),
                                result.get("total_engines", 0),
                            )
                            return result
                    else:
                        total_scans = sum(stats.values()) if stats else 0
                        logger.info(
                            "Status: %s (%d engines scanned, attempt %d/%d)",
                            status,
                            total_scans,
                            attempt + 1,
                            max_retries,
                        )
                else:
                    logger.warning("Analysis query failed with status %d", analysis_response.status_code)

            logger.warning("Analysis still processing after %d seconds", max_retries * 10)
            result, _ = self._query_virustotal(file_hash)
            return result

        except httpx.RequestError as e:
            logger.warning("File upload to VirusTotal failed: %s", e)
            return None
        except Exception as e:
            logger.warning("Unexpected error during file upload: %s", e)
            return None

    def _create_finding(self, skill_file, file_hash: str, vt_result: dict) -> Finding:
        """
        Create a finding for a malicious file.

        Args:
            skill_file: The SkillFile object
            file_hash: SHA256 hash of the file
            vt_result: VirusTotal scan results

        Returns:
            Finding object
        """
        malicious_count = vt_result.get("malicious", 0)
        total_engines = vt_result.get("total_engines", 0)

        # Determine severity based on detection ratio
        if total_engines > 0:
            detection_ratio = malicious_count / total_engines
            if detection_ratio >= 0.3:  # 30%+ detection rate
                severity = Severity.CRITICAL
            elif detection_ratio >= 0.1:  # 10-30% detection rate
                severity = Severity.HIGH
            else:
                severity = Severity.MEDIUM
        else:
            severity = Severity.MEDIUM

        return Finding(
            id=f"VT_{file_hash[:8]}",
            rule_id="VIRUSTOTAL_MALICIOUS_FILE",
            category=ThreatCategory.MALWARE,
            severity=severity,
            title=f"Malicious file detected: {skill_file.relative_path}",
            description=(
                f"VirusTotal detected this file as malicious. "
                f"{malicious_count}/{total_engines} security vendors flagged this file. "
                f"SHA256: {file_hash}"
            ),
            file_path=skill_file.relative_path,
            line_number=None,
            snippet=f"File hash: {file_hash}",
            remediation=(
                "Remove this file from the skill package. "
                "Binary files flagged by multiple antivirus engines should not be included."
            ),
            analyzer="virustotal",
            metadata={
                "confidence": 0.95 if malicious_count >= 5 else 0.8,
                "references": [f"https://www.virustotal.com/gui/file/{file_hash}"],
                "file_hash": file_hash,
            },
        )

    def _create_private_finding(self, skill_file, file_hash: str, private_result: dict) -> Finding:
        """Create a finding from private antivirus and sandbox verdicts."""
        malicious_sandboxes = private_result["malicious_sandboxes"]
        suspicious_sandboxes = private_result["suspicious_sandboxes"]
        malicious_av = private_result["malicious_av"]
        suspicious_av = private_result["suspicious_av"]
        malicious = malicious_sandboxes + malicious_av
        suspicious = suspicious_sandboxes + suspicious_av
        severity = Severity.HIGH if malicious > 0 else Severity.MEDIUM

        return Finding(
            id=f"VT_PRIVATE_{file_hash[:8]}",
            rule_id="VIRUSTOTAL_PRIVATE_MALICIOUS_FILE",
            category=ThreatCategory.MALWARE,
            severity=severity,
            title=f"Suspicious private scan verdict: {skill_file.relative_path}",
            description=(
                "VirusTotal Private Scanning flagged this file: "
                f"{malicious_av} malicious / {suspicious_av} suspicious antivirus verdicts and "
                f"{malicious_sandboxes} malicious / {suspicious_sandboxes} suspicious sandbox verdicts. "
                f"SHA256: {file_hash}"
            ),
            file_path=skill_file.relative_path,
            snippet=f"File hash: {file_hash}",
            remediation="Remove or manually investigate the file before using this skill.",
            analyzer="virustotal",
            metadata={
                "confidence": 0.9 if malicious > 0 else 0.7,
                "references": [private_result["analysis_url"]],
                "file_hash": file_hash,
                "private_scan": True,
                "malicious_sandboxes": malicious_sandboxes,
                "suspicious_sandboxes": suspicious_sandboxes,
                "malicious_av": malicious_av,
                "suspicious_av": suspicious_av,
            },
        )

    def _create_unscanned_finding(self, skill_file, file_hash: str, reason: str) -> Finding:
        """Create a MEDIUM finding for a binary that could not be verified by private scanning.

        Mirrors the analyzability convention (UNANALYZABLE_BINARY): what the
        scanner cannot inspect is flagged, not trusted.
        """
        return Finding(
            id=f"VT_PRIVATE_UNSCANNED_{file_hash[:8]}",
            rule_id="VIRUSTOTAL_PRIVATE_UNSCANNED_FILE",
            category=ThreatCategory.POLICY_VIOLATION,
            severity=Severity.MEDIUM,
            title=f"Unscanned binary file: {skill_file.relative_path}",
            description=(
                "VirusTotal Private Scanning could not produce a verdict for this file. "
                f"{reason} The file has not been confirmed safe. SHA256: {file_hash}"
            ),
            file_path=skill_file.relative_path,
            snippet=f"File hash: {file_hash}",
            remediation="Re-run the private scan once results are available, or manually review the file before use.",
            analyzer="virustotal",
            metadata={
                "file_hash": file_hash,
                "private_scan": True,
                "unscanned": True,
                "reason": reason,
            },
        )

    def _create_private_failure_finding(self, skill_file, file_hash: str, error: Exception) -> Finding:
        """Create an INFO finding when a private scan request fails (fail-closed signal)."""
        return Finding(
            id=f"VT_PRIVATE_FAILED_{file_hash[:8]}",
            rule_id="VIRUSTOTAL_PRIVATE_SCAN_FAILED",
            category=ThreatCategory.POLICY_VIOLATION,
            severity=Severity.INFO,
            title=f"VirusTotal private scan failed: {skill_file.relative_path}",
            description=(
                f"The VirusTotal Private Scanning request failed and could not verify this file: {error}. "
                f"The file has not been confirmed safe. SHA256: {file_hash}"
            ),
            file_path=skill_file.relative_path,
            snippet=f"File hash: {file_hash}",
            remediation=(
                "Check the VirusTotal Private Scanning license, API key, and network connectivity, "
                "then re-run the scan. This file was not scanned."
            ),
            analyzer="virustotal",
            metadata={
                "file_hash": file_hash,
                "private_scan": True,
                "error": str(error),
            },
        )
