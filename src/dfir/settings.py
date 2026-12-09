from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from dfir.eztools.catalog import DEFAULT_ARTIFACT_ENGINE, check_artifact_engine


DEFAULT_TRIAGE_TARGETS = [
    "Windows/System32/config/{SYSTEM,SOFTWARE,SAM,SECURITY,DEFAULT}{,.LOG1,.LOG2}",
    "Windows/AppCompat/Programs/{Amcache.hve,Amcache.hve.LOG1,Amcache.hve.LOG2,RecentFileCache.bcf}",
    "Users/*/{NTUSER.DAT,NTUSER.DAT.LOG1,NTUSER.DAT.LOG2}",
    "Users/*/AppData/Local/Microsoft/Windows/{UsrClass.dat,UsrClass.dat.LOG1,UsrClass.dat.LOG2}",
    "Windows/Prefetch/*.pf",
    "Windows/System32/sru/*",
    "$MFT",
    "Users/*/AppData/Roaming/Microsoft/Windows/Recent/*.lnk",
    "Users/*/AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/*",
    "Users/*/AppData/Roaming/Microsoft/Windows/Recent/CustomDestinations/*",
    "Windows/System32/Tasks/**",
    "Users/*/AppData/Local/Google/Chrome/User Data/*/{History,Cookies,Web Data,Login Data}",
    "Users/*/AppData/Local/Microsoft/Edge/User Data/*/{History,Cookies,Web Data}",
    "Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/*/places.sqlite",
    "Users/*/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
    "Windows/System32/wbem/Repository/*",
    "$LogFile",
    "$Extend/$UsnJrnl:$J",  # a named stream: written sparse to <drive>/$Extend/$J (MFTECmd's input)
    "$Recycle.Bin/*/$I*",
    "Users/*/AppData/Local/ConnectedDevicesPlatform/*/{ActivitiesCache.db,ActivitiesCache.db-wal}",
]

DEFAULT_LINUX_TRIAGE_TARGETS = [
    "var/log/{auth.log,secure,syslog,messages,kern.log,wtmp,btmp,lastlog}*",
    "var/log/audit/audit.log*",
    "var/log/journal/**",
    "etc/{passwd,group,shadow,sudoers,crontab,hosts,hostname,fstab,os-release}",
    "etc/sudoers.d/*",
    "etc/cron.{d,daily,hourly,weekly,monthly}/*",
    "var/spool/cron/**",
    "etc/systemd/system/**",
    "etc/ssh/sshd_config",
    "{root,home/*}/.{bash_history,zsh_history}",
    "{root,home/*}/.ssh/{authorized_keys,known_hosts}",
]

# Dissect record plugins, one pipeline step per group (`dissect_<group>`, all run in parallel).
# A new plugin is just a new entry; a new group is a new step.
DEFAULT_DISSECT_PLUGIN_GROUPS = {
    "evtx": ["evtx"],
    "execution": ["prefetch", "amcache.applications", "amcache.application_files", "shimcache"],
    "persistence": ["services", "runkeys", "tasks"],
    "accounts": ["users"],
    "filesystem": ["lnk"],
    "browser": ["browser.history"],
    "mft": ["mft.records"],
    "usnjrnl": ["usnjrnl"],
    "registry_activity": ["shellbags", "userassist", "bam", "recentfilecache",
                          "mru.opensave", "mru.lastvisited", "mru.recentdocs", "mru.run",
                          "mru.acmru", "mru.mstsc", "mru.networkdrive", "mru.msoffice"],
    # no defender.evtx: the evtx group already parses the Defender Operational log
    "defender": ["defender.quarantine", "defender.exclusions", "defender.mplog", "defender.mpcmdrun"],
    "sru": ["sru.application", "sru.network_data", "sru.network_connectivity"],
}


# Dissect record plugins of Linux/unix images, one `dissect_<group>` step per group (linux_disk playbook).
DEFAULT_LINUX_PLUGIN_GROUPS = {
    "auth": ["authlog"],
    "syslog": ["messages"],
    "journal": ["journal"],
    "audit": ["audit"],
    "logins": ["wtmp", "btmp", "lastlog"],
    "shell_history": ["commandhistory"],
    "accounts": ["users"],
    "persistence": ["cronjobs", "services"],
    "ssh": ["ssh.authorized_keys", "ssh.known_hosts"],
    "packages": ["packagemanager.logs", "dpkg.log", "dpkg.status"],
}


# Volatility 3 plugins, one pipeline step per group (`volatility_<group>`). `handles` is optional and
# heavy: add `handles: [windows.handles.Handles]` in settings.yaml to enable it.
DEFAULT_MEMORY_PLUGIN_GROUPS = {
    "processes": ["windows.pslist.PsList", "windows.pstree.PsTree"],
    "psscan": ["windows.psscan.PsScan"],
    "cmdline": ["windows.cmdline.CmdLine"],
    "network": ["windows.netscan.NetScan"],
    "dlls": ["windows.dlllist.DllList"],
    "malfind": ["windows.malware.malfind.Malfind"],
    "services": ["windows.svcscan.SvcScan"],
    "registry": ["windows.registry.hivelist.HiveList", "windows.registry.userassist.UserAssist"],
}


def check_plugin_groups(groups, name: str = "dissect_plugin_groups") -> dict[str, list[str]]:
    """Validate a group name -> plugin list mapping (order kept); return a copy. Group names
    become step ids, so they must be identifiers; every group needs at least one plugin."""
    if not isinstance(groups, dict):
        raise ValueError(f"settings: {name} must be a mapping of group name to plugin list")
    out: dict[str, list[str]] = {}
    for g, plugins in groups.items():
        if not isinstance(g, str) or not g.isascii() or not g.isidentifier():
            raise ValueError(f"settings: {name} group name {g!r} must be an identifier (letters, digits, _)")
        if (not isinstance(plugins, list) or not plugins
                or not all(isinstance(p, str) and p.strip() for p in plugins)):
            raise ValueError(f"settings: {name} group {g} must be a non-empty list of plugin names")
        out[g] = list(plugins)
    return out


_MEMORY_UNITS = {"b": 1, "k": 10**3, "kb": 10**3, "m": 10**6, "mb": 10**6, "g": 10**9, "gb": 10**9,
                 "t": 10**12, "tb": 10**12, "kib": 2**10, "mib": 2**20, "gib": 2**30, "tib": 2**40}
_MIN_MEMORY = 64 * 10**6


def memory_limit_bytes(value) -> int | None:
    """Bytes of a DuckDB memory limit such as "8GB", "512 MiB" (None for a percentage of RAM).
    Raises ValueError for anything DuckDB would not take as a size."""
    s = str(value).strip().lower() if isinstance(value, str) else ""
    if s.endswith("%"):
        try:
            pct = float(s[:-1])
        except ValueError:
            raise ValueError(f"not a memory size: {value!r}") from None
        if not 0 < pct <= 100:
            raise ValueError(f"not a memory size: {value!r}")
        return None
    num = s.rstrip("abcdefghijklmnopqrstuvwxyz").strip()
    unit = s[len(s.rstrip("abcdefghijklmnopqrstuvwxyz")):]
    try:
        size = int(float(num) * _MEMORY_UNITS[unit])  # inf/nan/huge raise OverflowError/ValueError
    except (ValueError, KeyError, OverflowError):
        raise ValueError(f"not a memory size: {value!r} (expected e.g. 8GB, 512MB, 4GiB)") from None
    return size


def check_memory_limit(value, name: str) -> str:
    """Validate a memory-limit setting (a size of at least 64MB, or a percentage); return it."""
    try:
        size = memory_limit_bytes(value)
    except ValueError as e:
        raise ValueError(f"settings: {name}: {e}") from None
    if size is not None and size < _MIN_MEMORY:
        raise ValueError(f"settings: {name} must be at least 64MB, got {value!r}")
    return str(value)


DEFAULT_ARTIFACT_CATEGORIES = {
    "evtx": "eventlogs", "hayabusa": "eventlogs",
    "prefetch": "execution", "amcache": "execution", "shimcache": "execution", "bam": "execution",
    "services": "persistence", "runkeys": "persistence", "tasks": "persistence",
    "autoruns": "persistence",
    "users": "accounts", "sam": "accounts",
    "mft": "filesystem", "usnjrnl": "filesystem", "lnk": "filesystem", "jumplist": "filesystem",
    "recyclebin": "filesystem",
    "browser": "browser", "registry": "registry",
    "windows_timeline": "execution", "sqlite": "browser", "yara": "edr", "capa": "edr",
    "shellbags": "filesystem", "userassist": "execution", "recentfilecache": "execution",
    "mru": "registry", "defender": "edr", "sru": "execution",
    "sru.network_data": "network", "sru.network_connectivity": "network",
    "authlog": "auth", "messages": "syslog", "journal": "syslog", "audit": "auth",
    "wtmp": "auth", "btmp": "auth", "lastlog": "auth", "commandhistory": "execution",
    "cronjobs": "persistence", "ssh": "persistence", "dpkg": "other", "packagemanager": "other",
    "memory": "memory", "pcap": "network",
}
DEFAULT_CATEGORY_FAMILIES = {
    "eventlogs": "eventlogs",
    "execution": "execution_persistence", "persistence": "execution_persistence",
    "registry": "execution_persistence", "accounts": "execution_persistence",
    "filesystem": "filesystem", "browser": "browser", "edr": "edr", "proxy": "proxy",
    "syslog": "linux_logs", "auth": "linux_logs", "web": "web", "cloud": "cloud",
    "memory": "memory", "network": "network", "other": "other",
}


@dataclass
class Settings:
    workers: int
    tools: dict[str, Path]
    dissect_plugin_groups: dict[str, list[str]] = field(
        default_factory=lambda: {g: list(p) for g, p in DEFAULT_DISSECT_PLUGIN_GROUPS.items()})
    linux_plugin_groups: dict[str, list[str]] = field(
        default_factory=lambda: {g: list(p) for g, p in DEFAULT_LINUX_PLUGIN_GROUPS.items()})
    memory_plugin_groups: dict[str, list[str]] = field(
        default_factory=lambda: {g: list(p) for g, p in DEFAULT_MEMORY_PLUGIN_GROUPS.items()})
    volatility_symbols_dir: Path | None = None  # extra Volatility symbol directory (windows.zip packs)
    volatility_offline: bool = False  # never try to download symbols
    volatility_backend: str = "dfir.parsers.vol_backend:run_plugin"  # "module:function"
    sql_row_cap: int = 200
    tool_output_chars: int = 20000
    agent_max_steps: int = 60
    step_timeout_s: int = 7200
    llm_max_retries: int = 5
    # context editing (clear_tool_uses): clear rarely and in bulk so the prompt cache survives
    llm_context_trigger_tokens: int = 600000
    llm_context_keep_tool_uses: int = 10
    llm_context_clear_at_least_tokens: int = 100000
    agent_db_memory_limit: str = "4GB"
    agent_db_threads: int = 4
    loader_memory_limit: str = "8GB"  # DuckDB memory cap while loading rows (spills to _system/tmp)
    cases_root: Path | None = None
    probe_timeout_s: int = 120
    triage_targets: list[str] = field(default_factory=lambda: list(DEFAULT_TRIAGE_TARGETS))
    linux_triage_targets: list[str] = field(
        default_factory=lambda: list(DEFAULT_LINUX_TRIAGE_TARGETS))
    extract_max_bytes: dict[str, int] = field(
        default_factory=lambda: {"$MFT": 4294967296, "$J": 4294967296, "*": 2147483648})
    log_json_array_max_bytes: int = 268435456
    archive_max_total_bytes: int = 21474836480
    archive_max_files: int = 200000
    archive_max_ratio: int = 200
    artifact_categories: dict[str, str] = field(
        default_factory=lambda: dict(DEFAULT_ARTIFACT_CATEGORIES))
    category_families: dict[str, str] = field(
        default_factory=lambda: dict(DEFAULT_CATEGORY_FAMILIES))
    max_open_questions: int = 10  # open analyst questions shown in full; the rest are rolled up
    log_profiles_dir: Path | None = None  # user log profiles (config/log_profiles); None = built-ins only
    media_hash: str = "auto"  # auto: hash the image content when an acquisition log is attached; off: skip
    reverify_evidence: str = "auto"  # auto: re-hash all evidence at the end of the run; off: skip
    agent_mode: str = "single"  # single: one lead agent; team: debating team of roles (dfir.team)
    team: dict = field(default_factory=dict)  # raw team settings, parsed by dfir.team.config.TeamSettings
    tools_dir: Path | None = None  # registry tool installs; None = tools/ in the dfir checkout
    user_tools_dir: Path | None = None  # user tool entries (config/tools); None = built-ins only
    artifact_engine: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_ARTIFACT_ENGINE))
    ez_recmd_batch: str = "DFIRBatch.reb"  # file name in RECmd's BatchExamples folder
    tool_run_timeout_s: int = 600  # per agent tool_run call
    yara_rule_sets: list[str] = field(default_factory=lambda: ["yara-forge-core"])  # registry rules entries
    yara_max_file_bytes: int = 268435456  # larger files are not YARA-scanned
    # derived by load_settings from the tool registry's `pipeline: true` entries ({slug: [name]}):
    # the playbook's registry_tool step expands into one tool_<slug> step per entry
    registry_pipeline_tools: dict[str, list[str]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.dissect_plugin_groups = check_plugin_groups(self.dissect_plugin_groups)
        self.linux_plugin_groups = check_plugin_groups(self.linux_plugin_groups, "linux_plugin_groups")
        self.memory_plugin_groups = check_plugin_groups(self.memory_plugin_groups, "memory_plugin_groups")
        self.registry_pipeline_tools = check_plugin_groups(self.registry_pipeline_tools,
                                                           "registry_pipeline_tools")
        self.agent_db_memory_limit = check_memory_limit(self.agent_db_memory_limit, "agent_db_memory_limit")
        self.loader_memory_limit = check_memory_limit(self.loader_memory_limit, "loader_memory_limit")
        self.artifact_engine = check_artifact_engine(self.artifact_engine)
        b = self.ez_recmd_batch
        if not isinstance(b, str) or b in ("", ".", "..") or any(c in b for c in "/\\:\0"):
            raise ValueError(f"settings: ez_recmd_batch must be a bare file name (a batch file in RECmd's "
                             f"BatchExamples folder), not {b!r}")
        for fname in ("tool_run_timeout_s", "yara_max_file_bytes"):
            v = getattr(self, fname)
            if isinstance(v, bool) or not isinstance(v, int) or v <= 0:
                raise ValueError(f"settings: {fname} must be a positive integer, not {v!r}")
        if not isinstance(self.yara_rule_sets, list) or not all(
                isinstance(n, str) and n.strip() for n in self.yara_rule_sets):
            raise ValueError("settings: yara_rule_sets must be a list of rule-set names")

    def llm_model_defaults(self) -> dict:
        """Per-model config defaults handed to the model factories (entries in models.yaml win)."""
        return {"context_trigger_tokens": self.llm_context_trigger_tokens,
                "context_keep_tool_uses": self.llm_context_keep_tool_uses,
                "context_clear_at_least_tokens": self.llm_context_clear_at_least_tokens}


def load_settings(path: Path) -> Settings:
    """Load settings; relative tool paths resolve against the repo root (settings file's parent's parent)."""
    path = Path(path)
    root = path.parent.parent
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if "dissect_plugins_fast" in data:
        raise ValueError("settings: dissect_plugins_fast was replaced by dissect_plugin_groups "
                         "(group name -> plugin list; one parallel step per group)")
    tools = {}
    for name, p in (data.pop("tools", None) or {}).items():
        p = Path(p)
        tools[name] = p if p.is_absolute() else root / p
    if data.get("cases_root"):
        data["cases_root"] = Path(str(data["cases_root"])).expanduser()
    if data.get("volatility_symbols_dir"):
        vs = Path(str(data["volatility_symbols_dir"])).expanduser()
        data["volatility_symbols_dir"] = vs if vs.is_absolute() else root / vs
    if not isinstance(data.get("volatility_offline", False), bool):
        raise ValueError(f"settings: volatility_offline must be true or false, not {data['volatility_offline']!r}")
    if data.get("log_profiles_dir"):
        data["log_profiles_dir"] = Path(str(data["log_profiles_dir"])).expanduser()
    else:
        data["log_profiles_dir"] = path.parent / "log_profiles"
    if data.get("tools_dir"):
        p = Path(str(data["tools_dir"])).expanduser()
        data["tools_dir"] = p if p.is_absolute() else root / p
    if data.get("user_tools_dir"):
        p = Path(str(data["user_tools_dir"])).expanduser()
        data["user_tools_dir"] = p if p.is_absolute() else root / p
    else:
        data["user_tools_dir"] = path.parent / "tools"
    mh = data.get("media_hash", "auto")
    mh = {False: "off", True: "auto"}.get(mh, mh)  # YAML reads a bare `off` as false
    if mh not in ("auto", "off"):
        raise ValueError(f"settings: media_hash must be auto or off, not {data['media_hash']!r}")
    data["media_hash"] = mh
    rv = data.get("reverify_evidence", "auto")
    rv = {False: "off", True: "auto"}.get(rv, rv)
    if rv not in ("auto", "off"):
        raise ValueError(f"settings: reverify_evidence must be auto or off, not {data['reverify_evidence']!r}")
    data["reverify_evidence"] = rv
    if data.get("agent_mode", "single") not in ("single", "team"):
        raise ValueError(f"settings: agent_mode must be single or team, not {data['agent_mode']!r}")
    team = data.get("team")
    if team is None:
        data["team"] = team = {}
    if not isinstance(team, dict):
        raise ValueError("settings: team must be a mapping")
    if team.get("research_policy", "A") not in ("A", "B", "C"):
        raise ValueError(f"settings: team.research_policy must be A, B or C, not {team['research_policy']!r}")
    if "registry_pipeline_tools" in data:
        raise ValueError("settings: registry_pipeline_tools is derived from the tool registry (entries with "
                         "pipeline: true); do not set it")
    settings = Settings(tools=tools, **data)
    from dfir.toolreg.registry import load_registry, pipeline_tool_groups  # user entries: user_tools_dir
    registry = load_registry(settings)
    settings.registry_pipeline_tools = check_plugin_groups(pipeline_tool_groups(registry.pipeline_tools()),
                                                           "registry_pipeline_tools")
    # a plugin group whose step id collides with a playbook step is a startup error here, not a
    # "duplicate step id" abort of the pipeline stage mid-run
    from dfir.pipeline.playbooks import check_playbooks
    check_playbooks(settings)
    from dfir.team.config import TeamSettings  # lazy: dfir.team.config imports this module
    TeamSettings.from_settings(settings)  # a typo in the team block fails at load time
    rule_sets = {e.name for e in registry.of_kind("rules")}
    unknown = [n for n in settings.yara_rule_sets if n not in rule_sets]
    if unknown:
        raise ValueError(f"settings: yara_rule_sets names {', '.join(unknown)}: not a rules entry of the "
                         f"tool registry (known: {', '.join(sorted(rule_sets))})")
    return settings
