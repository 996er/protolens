from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
import json
import math
import os
import shlex

from protolens.protocols import normalize_protocol, protocol_profile


@dataclass
class AFLNetConfig:
    """AFLNet 执行参数。

    ``timeout_ms`` 为兼容既有配置保留，实际对应 AFLNet ``-D`` 的服务启动等待时间。
    """

    binary: str = "./afl-fuzz"
    timeout_ms: int = 1000
    duration_seconds: int = 0
    dry_run: bool = True
    cmd: list[str] = field(default_factory=list)
    extra_args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    cwd: str | None = None

    def working_directory(self, source_root: Path) -> Path:
        return Path(self.cwd) if self.cwd is not None else source_root

    def execution_env(self, source_root: Path) -> dict[str, str]:
        env = os.environ.copy()
        env["PWD"] = str(self.working_directory(source_root).resolve())
        env.update(_parse_environment(self.env))
        return env

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None, base_dir: Path | None = None) -> "AFLNetConfig":
        data = data or {}
        binary = str(data.get("binary", "./afl-fuzz"))
        binary_path = Path(binary).expanduser()
        if base_dir is not None and not binary_path.is_absolute() and binary_path.parent != Path("."):
            binary = str((base_dir / binary_path).resolve())
        cmd = _parse_cmd(data.get("cmd", []))
        cwd = data.get("cwd")
        if cwd is not None:
            if not isinstance(cwd, str) or not cwd.strip() or "\x00" in cwd:
                raise ValueError("aflnet.cwd must be a non-empty path string or null")
            cwd = str(_resolve_path(base_dir or Path.cwd(), cwd))
        if cmd and base_dir is not None:
            first = Path(cmd[0]).expanduser()
            if not first.is_absolute() and first.parent != Path("."):
                cmd[0] = str((base_dir / first).resolve())
        return cls(
            binary=binary,
            timeout_ms=int(data.get("timeout_ms", 1000)),
            duration_seconds=int(data.get("duration_seconds", 0)),
            dry_run=bool(data.get("dry_run", True)),
            cmd=cmd,
            extra_args=[str(item) for item in data.get("extra_args", [])],
            env=_parse_environment(data.get("env", {})),
            cwd=cwd,
        )


@dataclass
class AFLNetMonitorConfig:
    """Runtime AFLNet coverage-stagnation monitor controls."""

    enabled: bool = True
    interval_seconds: float = 30.0
    stagnation_seconds: float = 300.0
    min_exec_delta: int = 1000
    max_seed_batch: int = 3
    max_llm_calls_per_stagnation_signature: int = 1
    max_llm_failures_per_stagnation_signature: int = 3
    frontier_failure_threshold: int = 3
    region_failure_threshold: int = 2
    llm_failure_backoff_seconds: float = 120.0
    import_dir: Path | None = None
    llm_model: str | None = None
    llm_retries: int | None = None
    periodic_trigger_seconds: float = 0.0
    signature_cooldown_seconds: float = 0.0
    yield_backoff_factor: float = 2.0
    max_yield_backoff_seconds: float = 3600.0
    skip_when_pending_imports: bool = True
    max_zero_yield_consecutive_rounds: int = 0

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None, base_dir: Path | None = None) -> "AFLNetMonitorConfig":
        data = data or {}
        import_dir_value = data.get("import_dir")
        llm_model_raw = data.get("llm_model")
        llm_model = str(llm_model_raw).strip() if llm_model_raw is not None and str(llm_model_raw).strip() else None
        llm_retries_raw = data.get("llm_retries")
        llm_retries = int(llm_retries_raw) if llm_retries_raw is not None else None
        return cls(
            enabled=bool(data.get("enabled", True)),
            interval_seconds=float(data.get("interval_seconds", 30.0)),
            stagnation_seconds=float(data.get("stagnation_seconds", 300.0)),
            min_exec_delta=int(data.get("min_exec_delta", 1000)),
            max_seed_batch=int(data.get("max_seed_batch", 3)),
            max_llm_calls_per_stagnation_signature=int(
                data.get("max_llm_calls_per_stagnation_signature", 1)
            ),
            max_llm_failures_per_stagnation_signature=int(
                data.get("max_llm_failures_per_stagnation_signature", 3)
            ),
            frontier_failure_threshold=int(data.get("frontier_failure_threshold", 3)),
            region_failure_threshold=int(data.get("region_failure_threshold", 2)),
            llm_failure_backoff_seconds=float(data.get("llm_failure_backoff_seconds", 120.0)),
            import_dir=_resolve_path(base_dir or Path.cwd(), import_dir_value) if import_dir_value else None,
            llm_model=llm_model,
            llm_retries=llm_retries,
            periodic_trigger_seconds=float(data.get("periodic_trigger_seconds", 0.0)),
            signature_cooldown_seconds=float(data.get("signature_cooldown_seconds", 0.0)),
            yield_backoff_factor=float(data.get("yield_backoff_factor", 2.0)),
            max_yield_backoff_seconds=float(data.get("max_yield_backoff_seconds", 3600.0)),
            skip_when_pending_imports=bool(data.get("skip_when_pending_imports", True)),
            max_zero_yield_consecutive_rounds=int(data.get("max_zero_yield_consecutive_rounds", 0)),
        )


@dataclass
class TransportHarnessConfig:
    """Socket-level executor for cross-layer actions that AFLNet seeds cannot encode."""

    enabled: bool = False
    timeout_seconds: float = 3.0
    use_tls: bool = False
    verify_tls: bool = False
    max_actions: int = 20

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "TransportHarnessConfig":
        data = data or {}
        return cls(
            enabled=bool(data.get("enabled", False)),
            timeout_seconds=float(data.get("timeout_seconds", 3.0)),
            use_tls=bool(data.get("use_tls", False)),
            verify_tls=bool(data.get("verify_tls", False)),
            max_actions=int(data.get("max_actions", 20)),
        )


@dataclass
class LLMConfig:
    """OpenAI Chat Completions 及其兼容服务的连接配置。"""

    provider: str = "offline"
    model: str = "rule-based"
    temperature: float = 0.0
    timeout_seconds: int = 60
    base_url: str | None = None
    api_key_env: str = "OPENAI_API_KEY"
    max_tokens: int = 2000
    retries: int = 2
    response_format: str = "auto"
    extra_headers: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "LLMConfig":
        data = data or {}
        headers = data.get("extra_headers", {})
        if not isinstance(headers, dict):
            raise ValueError("llm.extra_headers must be a JSON object")
        return cls(
            provider=str(data.get("provider", "offline")),
            model=str(data.get("model", "rule-based")),
            temperature=float(data.get("temperature", 0.0)),
            timeout_seconds=int(data.get("timeout_seconds", 60)),
            base_url=data.get("base_url"),
            api_key_env=str(data.get("api_key_env", "OPENAI_API_KEY")),
            max_tokens=int(data.get("max_tokens", 2000)),
            retries=int(data.get("retries", 2)),
            response_format=str(data.get("response_format", "auto")),
            extra_headers={str(key): str(value) for key, value in headers.items()},
        )

    def to_json_dict(self) -> dict[str, Any]:
        data = dict(self.__dict__)
        sensitive = {"authorization", "x-api-key", "api-key"}
        data["extra_headers"] = {
            key: "***" if key.lower() in sensitive else value
            for key, value in self.extra_headers.items()
        }
        return data


@dataclass
class FSMBuildConfig:
    """LLM-native FSM construction controls.

    Source files are collected and chunked locally. The LLM judges protocol
    semantics; merge identity, provenance and graph assembly are deterministic.
    """

    rfc_queries: list[str] = field(default_factory=list)
    rfc_analysis_scope: list[str] = field(
        default_factory=lambda: [
            "control connection lifecycle and states",
            "authentication and command sequencing",
            "data connection establishment",
            "TLS and protocol security extensions",
            "optional extensions evidenced as supported by the target implementation",
        ]
    )
    # Empty shared scope inherits the legacy RFC scope for both builders.
    analysis_scope: list[str] = field(default_factory=list)
    compact_fsm: bool = True
    target_supported_extensions_only: bool = True
    allowed_rfc_domains: list[str] = field(
        default_factory=lambda: ["rfc-editor.org", "datatracker.ietf.org", "ietf.org"]
    )
    source_extensions: list[str] = field(
        default_factory=lambda: [
            ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx",
            ".go", ".java", ".js", ".jsx", ".ts", ".tsx", ".py", ".rs",
            ".rb", ".php", ".swift", ".kt", ".kts", ".scala", ".cs",
            ".erl", ".ex", ".exs", ".lua", ".sh", ".proto", ".toml",
            ".yaml", ".yml", ".json", ".xml", ".ini", ".conf", ".cfg",
        ]
    )
    ignore_directories: list[str] = field(
        default_factory=lambda: [
            ".git", ".hg", ".svn", ".idea", ".vscode", "__pycache__",
            "node_modules", "vendor", "dist", "build", "target", "coverage",
        ]
    )
    chunk_chars: int = 80000
    max_file_bytes: int = 2_000_000
    max_web_search_calls: int = 8
    merge_batch_records: int = 4
    merge_candidate_limit: int = 16
    merge_request_bytes: int = 60000

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "FSMBuildConfig":
        data = data or {}
        defaults = cls()
        if not isinstance(data.get("analysis_scope", []), list):
            raise ValueError("fsm_build.analysis_scope must be an array of nonempty strings")
        if any(not isinstance(item, str) or not item.strip() for item in data.get("analysis_scope", [])):
            raise ValueError("fsm_build.analysis_scope must be an array of nonempty strings")
        if not isinstance(data.get("compact_fsm", True), bool):
            raise ValueError("fsm_build.compact_fsm must be a boolean")
        return cls(
            rfc_queries=[str(item).strip() for item in data.get("rfc_queries", []) if str(item).strip()],
            rfc_analysis_scope=[
                str(item).strip()
                for item in data.get("rfc_analysis_scope", defaults.rfc_analysis_scope)
                if str(item).strip()
            ],
            analysis_scope=[item.strip() for item in data.get("analysis_scope", [])],
            compact_fsm=data.get("compact_fsm", defaults.compact_fsm),
            target_supported_extensions_only=bool(
                data.get("target_supported_extensions_only", defaults.target_supported_extensions_only)
            ),
            allowed_rfc_domains=[
                str(item).lower().strip().lstrip(".")
                for item in data.get("allowed_rfc_domains", defaults.allowed_rfc_domains)
                if str(item).strip()
            ],
            source_extensions=[
                _normalize_extension(item)
                for item in data.get("source_extensions", defaults.source_extensions)
                if str(item).strip()
            ],
            ignore_directories=[
                str(item).strip()
                for item in data.get("ignore_directories", defaults.ignore_directories)
                if str(item).strip()
            ],
            chunk_chars=int(data.get("chunk_chars", defaults.chunk_chars)),
            max_file_bytes=int(data.get("max_file_bytes", defaults.max_file_bytes)),
            max_web_search_calls=int(data.get("max_web_search_calls", defaults.max_web_search_calls)),
            merge_batch_records=int(data.get("merge_batch_records", defaults.merge_batch_records)),
            merge_candidate_limit=int(data.get("merge_candidate_limit", defaults.merge_candidate_limit)),
            merge_request_bytes=int(data.get("merge_request_bytes", defaults.merge_request_bytes)),
        )

    @property
    def effective_analysis_scope(self) -> list[str]:
        return list(self.analysis_scope or self.rfc_analysis_scope)


@dataclass
class PathCalibrationConfig:
    enabled: bool = False
    max_candidates: int = 3
    max_depth: int = 16
    max_expansions: int = 2000
    timeout_seconds: float = 2.0
    startup_seconds: float = 3.0
    max_probes: int = 30

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "PathCalibrationConfig":
        data = data or {}
        defaults = cls()
        return cls(
            enabled=bool(data.get("enabled", defaults.enabled)),
            max_candidates=int(data.get("max_candidates", defaults.max_candidates)),
            max_depth=int(data.get("max_depth", defaults.max_depth)),
            max_expansions=int(data.get("max_expansions", defaults.max_expansions)),
            timeout_seconds=float(data.get("timeout_seconds", defaults.timeout_seconds)),
            startup_seconds=float(data.get("startup_seconds", defaults.startup_seconds)),
            max_probes=int(data.get("max_probes", defaults.max_probes)),
        )


@dataclass
class SourceCoverageConfig:
    """Independent gcov target and queue-driven coverage collection."""

    enabled: bool = False
    target_cmd: list[str] = field(default_factory=list)
    source_root: Path | None = None
    build_root: Path | None = None
    cwd: Path | None = None
    env: dict[str, str] = field(default_factory=dict)
    host: str = "127.0.0.1"
    port: int = 8555
    gcov_binary: str = "gcov"
    startup_seconds: float = 0.2
    replay_timeout_seconds: float = 3.0
    shutdown_seconds: float = 3.0
    shutdown_signal: str = "SIGUSR1"
    poll_seconds: float = 1.0
    http_host: str = "127.0.0.1"
    http_port: int = 0
    max_monitor_regions: int = 20
    include_monitor_imports: bool = True
    replay_discarded_monitor_imports: bool = False

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None, base_dir: Path) -> "SourceCoverageConfig":
        data = data or {}
        values = {key: data[key] for key in cls.__dataclass_fields__ if key in data}
        for name in ("source_root", "build_root", "cwd"):
            if values.get(name) is not None:
                values[name] = _resolve_path(base_dir, values[name])
        values["target_cmd"] = _parse_cmd(data.get("target_cmd", []))
        if values["target_cmd"]:
            first = Path(values["target_cmd"][0]).expanduser()
            if not first.is_absolute() and first.parent != Path("."):
                values["target_cmd"][0] = str((base_dir / first).resolve())
        values["env"] = _parse_environment(data.get("env", {}))
        return cls(**values)

    def to_json_dict(self) -> dict[str, Any]:
        return {key: str(value) if isinstance(value, Path) else value
                for key, value in self.__dict__.items()}


@dataclass
class AblationConfig:
    """Controlled ablation switches for isolating ProtoLens components."""

    VALID_AGENTS = ("attacker", "defender", "cross_layer")

    enabled_agents: list[str] = field(default_factory=lambda: ["attacker", "defender", "cross_layer"])
    single_agent_mode: bool = False
    skip_spec_fsm: bool = False
    enable_seed_families: bool = True
    enable_proto_schedule: bool = True

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "AblationConfig":
        data = data or {}
        defaults = cls()
        raw_agents = data.get("enabled_agents", defaults.enabled_agents)
        if not isinstance(raw_agents, list) or any(not isinstance(item, str) for item in raw_agents):
            raise ValueError("ablation.enabled_agents must be a list of agent names")
        enabled_agents = [item.strip().lower() for item in raw_agents]
        for flag_name in ("single_agent_mode", "skip_spec_fsm", "enable_seed_families", "enable_proto_schedule"):
            value = data.get(flag_name, getattr(defaults, flag_name))
            if not isinstance(value, bool):
                raise ValueError(f"ablation.{flag_name} must be a boolean")
        return cls(
            enabled_agents=enabled_agents,
            single_agent_mode=data.get("single_agent_mode", defaults.single_agent_mode),
            skip_spec_fsm=data.get("skip_spec_fsm", defaults.skip_spec_fsm),
            enable_seed_families=data.get("enable_seed_families", defaults.enable_seed_families),
            enable_proto_schedule=data.get("enable_proto_schedule", defaults.enable_proto_schedule),
        )

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "enabled_agents": list(self.enabled_agents),
            "single_agent_mode": self.single_agent_mode,
            "skip_spec_fsm": self.skip_spec_fsm,
            "enable_seed_families": self.enable_seed_families,
            "enable_proto_schedule": self.enable_proto_schedule,
        }


@dataclass
class ProtoLensConfig:
    protocol: str
    target_name: str
    spec_paths: list[Path]
    source_root: Path
    entrypoints: list[str]
    host: str
    port: int
    run_command: str = ""
    build_command: str = ""
    run_dir: Path = Path("runs/default")
    aflnet: AFLNetConfig = field(default_factory=AFLNetConfig)
    monitor_agent: AFLNetMonitorConfig = field(default_factory=AFLNetMonitorConfig)
    transport_harness: TransportHarnessConfig = field(default_factory=TransportHarnessConfig)
    llm: LLMConfig = field(default_factory=LLMConfig)
    fsm_build: FSMBuildConfig = field(default_factory=FSMBuildConfig)
    path_calibration: PathCalibrationConfig = field(default_factory=PathCalibrationConfig)
    source_coverage: SourceCoverageConfig = field(default_factory=SourceCoverageConfig)
    ablation: AblationConfig = field(default_factory=AblationConfig)
    debug: bool = False
    raw: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def load(cls, path: str | Path) -> "ProtoLensConfig":
        config_path = Path(path).expanduser().resolve()
        with config_path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        if not isinstance(data, dict):
            raise ValueError("configuration root must be a JSON object")
        base_dir = config_path.parent
        return cls.from_dict(data, base_dir=base_dir)

    @classmethod
    def from_dict(cls, data: dict[str, Any], base_dir: Path | None = None) -> "ProtoLensConfig":
        base_dir = (base_dir or Path.cwd()).resolve()
        protocol = normalize_protocol(str(data["protocol"]))
        target_name = str(data["target_name"]).strip()
        if not protocol or not target_name:
            raise ValueError("protocol and target_name must be non-empty")

        # spec_paths is retained as an optional query hint for old configurations.
        # FSM construction never parses these files locally.
        spec_paths = [_resolve_path(base_dir, item) for item in data.get("spec_paths", [])]

        run_dir_value = data.get("run_dir", f"runs/{protocol}-{target_name}")
        config = cls(
            protocol=protocol,
            target_name=target_name,
            spec_paths=spec_paths,
            source_root=_resolve_path(base_dir, data.get("source_root", ".")),
            entrypoints=[str(item) for item in data.get("entrypoints", [])],
            build_command=str(data.get("build_command", "")),
            run_command=str(data.get("run_command", "")),
            host=str(data.get("host", "127.0.0.1")),
            port=int(data.get("port", 0)),
            run_dir=_resolve_path(base_dir, run_dir_value),
            aflnet=AFLNetConfig.from_dict(data.get("aflnet"), base_dir=base_dir),
            monitor_agent=AFLNetMonitorConfig.from_dict(data.get("monitor_agent"), base_dir=base_dir),
            transport_harness=TransportHarnessConfig.from_dict(data.get("transport_harness")),
            llm=LLMConfig.from_dict(data.get("llm")),
            fsm_build=FSMBuildConfig.from_dict(data.get("fsm_build")),
            path_calibration=PathCalibrationConfig.from_dict(data.get("path_calibration")),
            source_coverage=SourceCoverageConfig.from_dict(data.get("source_coverage"), base_dir),
            ablation=AblationConfig.from_dict(data.get("ablation")),
            debug=bool(data.get("debug", False)),
            raw=dict(data),
        )
        config.validate()
        return config

    @property
    def network_transport(self) -> str:
        options = self.aflnet.cmd[:self.aflnet.cmd.index("--")] if "--" in self.aflnet.cmd else self.aflnet.cmd
        for index, value in enumerate(options[:-1]):
            if value == "-N":
                scheme = options[index + 1].split("://", 1)[0].lower()
                if scheme in {"tcp", "udp"}:
                    return scheme
        return protocol_profile(self.protocol).transport

    @property
    def client_port(self) -> int:
        options = self.aflnet.cmd[:self.aflnet.cmd.index("--")] if "--" in self.aflnet.cmd else self.aflnet.cmd
        for index, value in enumerate(options[:-1]):
            if value == "-l":
                return int(options[index + 1])
        return 0

    def validate(self) -> None:
        """尽早拒绝会在长流程末端才暴露的无效配置。"""

        coverage = self.source_coverage
        if coverage.enabled:
            import signal
            if not coverage.target_cmd or not coverage.source_root or not coverage.build_root:
                raise ValueError("source_coverage requires target_cmd, source_root and build_root")
            if coverage.host not in {"127.0.0.1", "localhost"}:
                raise ValueError("source_coverage.host must be loopback for the managed target")
            if not 1 <= coverage.port <= 65535 or coverage.port == self.port:
                raise ValueError("source_coverage.port must be valid and different from the AFLNet target port")
            if not 0 <= coverage.http_port <= 65535:
                raise ValueError("source_coverage.http_port must be between 0 and 65535 (0 disables HTTP)")
            if coverage.http_port and coverage.http_port in {self.port, coverage.port}:
                raise ValueError("source_coverage.http_port must differ from both target ports")
            for name in ("startup_seconds", "replay_timeout_seconds", "shutdown_seconds", "poll_seconds"):
                value = getattr(coverage, name)
                if not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
                    raise ValueError(f"source_coverage.{name} must be finite and positive")
            if coverage.max_monitor_regions <= 0:
                raise ValueError("source_coverage.max_monitor_regions must be positive")
            stop_signal = getattr(signal, coverage.shutdown_signal, None)
            if not isinstance(stop_signal, int) or stop_signal in {signal.SIGKILL, signal.SIGSTOP}:
                raise ValueError("source_coverage.shutdown_signal must allow graceful gcov flushing")

        for name in ("max_candidates", "max_depth", "max_expansions", "max_probes", "timeout_seconds", "startup_seconds"):
            value = getattr(self.path_calibration, name)
            if not math.isfinite(value) or value <= 0:
                raise ValueError(f"path_calibration.{name} must be finite and positive")
        if not 0 <= self.port <= 65535:
            raise ValueError("port must be between 0 and 65535")
        if not 0 <= self.client_port <= 65535:
            raise ValueError("AFLNet -l client port must be between 0 and 65535")
        if self.network_transport == "udp" and self.transport_harness.use_tls:
            raise ValueError("transport_harness.use_tls requires TCP; DTLS uses raw UDP records")
        if not self.aflnet.dry_run and self.port == 0:
            raise ValueError("port must be between 1 and 65535 when AFLNet execution is enabled")
        if not self.aflnet.dry_run and not self.aflnet.cmd:
            raise ValueError("aflnet.cmd is required when aflnet.dry_run is false")
        if self.aflnet.timeout_ms < 0:
            raise ValueError("aflnet.timeout_ms must be non-negative")
        if self.aflnet.duration_seconds < 0:
            raise ValueError("aflnet.duration_seconds must be non-negative")
        _parse_environment(self.aflnet.env)
        if self.monitor_agent.interval_seconds <= 0:
            raise ValueError("monitor_agent.interval_seconds must be positive")
        if self.monitor_agent.stagnation_seconds < 0:
            raise ValueError("monitor_agent.stagnation_seconds must be non-negative")
        if self.monitor_agent.min_exec_delta < 0:
            raise ValueError("monitor_agent.min_exec_delta must be non-negative")
        if self.monitor_agent.max_seed_batch <= 0:
            raise ValueError("monitor_agent.max_seed_batch must be positive")
        if self.monitor_agent.max_llm_calls_per_stagnation_signature <= 0:
            raise ValueError("monitor_agent.max_llm_calls_per_stagnation_signature must be positive")
        if self.monitor_agent.frontier_failure_threshold <= 0:
            raise ValueError("monitor_agent.frontier_failure_threshold must be positive")
        if self.monitor_agent.region_failure_threshold <= 0:
            raise ValueError("monitor_agent.region_failure_threshold must be positive")
        if self.monitor_agent.llm_retries is not None and self.monitor_agent.llm_retries < 0:
            raise ValueError("monitor_agent.llm_retries must be non-negative")
        if self.monitor_agent.periodic_trigger_seconds < 0:
            raise ValueError("monitor_agent.periodic_trigger_seconds must be non-negative")
        if self.monitor_agent.signature_cooldown_seconds < 0:
            raise ValueError("monitor_agent.signature_cooldown_seconds must be non-negative")
        if self.monitor_agent.yield_backoff_factor < 1.0:
            raise ValueError("monitor_agent.yield_backoff_factor must be >= 1.0")
        if self.monitor_agent.max_yield_backoff_seconds < 0:
            raise ValueError("monitor_agent.max_yield_backoff_seconds must be non-negative")
        if self.monitor_agent.max_zero_yield_consecutive_rounds < 0:
            raise ValueError("monitor_agent.max_zero_yield_consecutive_rounds must be non-negative")
        if self.transport_harness.timeout_seconds <= 0:
            raise ValueError("transport_harness.timeout_seconds must be positive")
        if self.transport_harness.max_actions < 0:
            raise ValueError("transport_harness.max_actions must be non-negative")
        if self.llm.timeout_seconds <= 0:
            raise ValueError("llm.timeout_seconds must be positive")
        if self.llm.max_tokens <= 0:
            raise ValueError("llm.max_tokens must be positive")
        if self.llm.retries < 0:
            raise ValueError("llm.retries must be non-negative")
        providers = {"offline", "mock", "rule-based", "openai", "openai-compatible"}
        if self.llm.provider.lower().strip() not in providers:
            raise ValueError(f"unsupported llm.provider: {self.llm.provider!r}")
        formats = {"auto", "json_object", "json_schema", "none"}
        if self.llm.response_format.lower().strip() not in formats:
            raise ValueError(f"unsupported llm.response_format: {self.llm.response_format!r}")
        if self.fsm_build.chunk_chars < 8000:
            raise ValueError("fsm_build.chunk_chars must be at least 8000")
        if self.fsm_build.max_file_bytes <= 0:
            raise ValueError("fsm_build.max_file_bytes must be positive")
        if self.fsm_build.max_web_search_calls <= 0:
            raise ValueError("fsm_build.max_web_search_calls must be positive")
        if not 1 <= self.fsm_build.merge_batch_records <= 16:
            raise ValueError("fsm_build.merge_batch_records must be between 1 and 16")
        if not 1 <= self.fsm_build.merge_candidate_limit <= 64:
            raise ValueError("fsm_build.merge_candidate_limit must be between 1 and 64")
        if self.fsm_build.merge_request_bytes < 8000:
            raise ValueError("fsm_build.merge_request_bytes must be at least 8000")
        if not self.fsm_build.allowed_rfc_domains:
            raise ValueError("fsm_build.allowed_rfc_domains must not be empty")
        if not self.fsm_build.effective_analysis_scope:
            raise ValueError("fsm_build.analysis_scope or rfc_analysis_scope must not be empty")
        if any(not isinstance(item, str) or not item.strip() for item in self.fsm_build.effective_analysis_scope):
            raise ValueError("FSM analysis scope entries must be nonempty strings")
        if not isinstance(self.fsm_build.compact_fsm, bool):
            raise ValueError("fsm_build.compact_fsm must be a boolean")
        if not self.fsm_build.source_extensions:
            raise ValueError("fsm_build.source_extensions must not be empty")
        if len(set(self.ablation.enabled_agents)) != len(self.ablation.enabled_agents):
            raise ValueError("ablation.enabled_agents must not contain duplicates")
        invalid_agents = [
            name for name in self.ablation.enabled_agents if name not in AblationConfig.VALID_AGENTS
        ]
        if invalid_agents:
            raise ValueError(
                f"unsupported ablation.enabled_agents: {invalid_agents!r}; "
                f"allowed: {list(AblationConfig.VALID_AGENTS)}"
            )
        if not isinstance(self.source_coverage.include_monitor_imports, bool):
            raise ValueError("source_coverage.include_monitor_imports must be a boolean")
        if not isinstance(self.source_coverage.replay_discarded_monitor_imports, bool):
            raise ValueError("source_coverage.replay_discarded_monitor_imports must be a boolean")

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol,
            "target_name": self.target_name,
            "spec_paths": [str(path) for path in self.spec_paths],
            "source_root": str(self.source_root),
            "entrypoints": self.entrypoints,
            "build_command": self.build_command,
            "run_command": self.run_command,
            "host": self.host,
            "port": self.port,
            "run_dir": str(self.run_dir),
            "aflnet": self.aflnet.__dict__,
            "monitor_agent": {
                **self.monitor_agent.__dict__,
                "import_dir": str(self.monitor_agent.import_dir) if self.monitor_agent.import_dir else None,
            },
            "transport_harness": self.transport_harness.__dict__,
            # 配置快照会进入 run_dir，必须先脱敏自定义认证 Header。
            "llm": self.llm.to_json_dict(),
            "fsm_build": self.fsm_build.__dict__,
            "path_calibration": self.path_calibration.__dict__,
            "source_coverage": self.source_coverage.to_json_dict(),
            "ablation": self.ablation.to_json_dict(),
            "debug": self.debug,
        }


def _resolve_path(base_dir: Path, value: Any) -> Path:
    path = Path(str(value)).expanduser()
    if not path.is_absolute():
        path = base_dir / path
    return path.resolve()


def _parse_environment(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        raise ValueError("aflnet.env must be a JSON object of string names and values")
    for name, content in value.items():
        if not isinstance(name, str) or not name or "=" in name or "\x00" in name:
            raise ValueError("aflnet.env names must be non-empty strings without '=' or NUL")
        if not isinstance(content, str) or "\x00" in content:
            raise ValueError(f"aflnet.env[{name!r}] must be a string without NUL")
    return dict(value)


def _parse_cmd(value: Any) -> list[str]:
    if not value:
        return []
    if isinstance(value, str):
        return shlex.split(value)
    if isinstance(value, list):
        return [str(item) for item in value]
    raise ValueError("aflnet.cmd must be a string or a JSON array")


def _normalize_extension(value: Any) -> str:
    extension = str(value).lower().strip()
    return extension if extension.startswith(".") else f".{extension}"
