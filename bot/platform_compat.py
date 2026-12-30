"""Whole-repository trust surface, release provenance, and platform/GPU compatibility audit.

Why a single whole-repository pass:
- `name_scan.scan_repository` already reads every text file of the fetched commit into `RepoFiles`
  (zlib-compressed in memory) via one `git cat-file --batch` stream.
- Running capability, malware, release-provenance, and OS/GPU compatibility detection over that
  complete snapshot eliminates the 8–20 file sampling blind spot at zero extra Git or HTTP cost.

Ownership/threading:
- Pure, stateless functions. Callers may invoke from the asyncio loop or a worker thread; each file
  is decompressed one at a time so peak memory overhead stays bounded to a single source file.
- INVARIANT: repository text is untrusted data. No file is checked out or executed, and all output
  fields are plain strings/booleans/ints that the web dashboard escapes before rendering.
"""

from __future__ import annotations

import re
from typing import Any, Iterator

# Bump whenever `detect_platform_compatibility` output schema or core heuristics change so
# deterministic cache backfills upgrade older cached rows idempotently.
COMPAT_SCHEMA_VERSION = 6

# Paths excluded from runtime capability/malware heuristics so unit-test fixtures, documentation,
# build-only xtask helpers, static websites, and vendored third-party trees do not produce false flags.
_NON_RUNTIME_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|benches|xtask|docs?|docs_public|site|site-tests|examples?|fixtures?|testdata|"
    r"third[_-]?party|vendor|external)(?:/|$)"
    r"|(?:^|/)(?:tests?\.[A-Za-z0-9]+|test_[^/]+|[^/]+_tests?\.[A-Za-z0-9]+|[^/]+\.spec\.[jt]s)$",
    re.IGNORECASE,
)
_DOC_OR_LOCK_EXT_RE = re.compile(
    r"\.(?:md|txt|rst|adoc|svg|png|jpg|jpeg|gif|webp|ico|woff2?|ttf|otf|lock|html|css)$",
    re.IGNORECASE,
)
_CI_WORKFLOW_PATH_RE = re.compile(
    r"^(?:\.(?:github|forgejo|gitea)/workflows/[^/]+\.ya?ml|\.gitlab-ci\.ya?ml)$",
    re.IGNORECASE,
)
_CODE_SCAN_EXT_RE = re.compile(
    r"\.(?:rs|c|cc|cpp|cxx|h|hpp|hh|mm|m|metal|swift|cs|py|ts|js|mjs|cjs|go|zig|ps1|sh|bat|cmd|toml|ya?ml|json|cmake)$"
    r"|(?:^|/)(?:CMakeLists\.txt|Makefile|Dockerfile)$",
    re.IGNORECASE,
)

# --- Whole-Repo Trust & Capability Patterns ---
_CAP_NATIVE_CODE_RE = re.compile(
    r'crate-type\s*=\s*\[[^\]]*"(?:cdylib|dylib)"|\bDllMain\b|#\[(?:unsafe\()?no_mangle(?:\))?\]|\bextern\s+"(?:system|C)"',
    re.IGNORECASE,
)
_CAP_HOOK_MEM_RE = re.compile(
    r"\b(?:MinHook|detour|retour|VirtualProtect|WriteProcessMemory|ReadProcessMemory|"
    r"SetWindowsHookEx[AW]?|GetAsyncKeyState|CreateRemoteThread)\b|ptr::write",
    re.IGNORECASE,
)
_CAP_HOOK_PATH_RE = re.compile(
    r"(?:^|/)[^/]*(?:hooks?|inject(?:or)?)\.(?:rs|c|cc|cpp|h|hpp)$",
    re.IGNORECASE,
)
_CAP_NETWORK_RE = re.compile(
    r"(?:WinHttp|WinInet)"
    r"|\b(?:reqwest|ureq|httpx|aiohttp|urllib|TcpStream|HttpClient)\b"
    r"|requests\.(?:get|post|put)\s*\(|fetch\s*\(|api\.github\.com/repos/",
    re.IGNORECASE,
)
_CAP_SHELL_RE = re.compile(
    r"\b(?:ShellExecute(?:Ex)?[AW]?|CreateProcess[AW]?)\b|Command::new\s*\("
    r"|subprocess\.(?:Popen|run|call|check_output)|os\.system\s*\(",
    re.IGNORECASE,
)
# Windowless/detached workers or OS autostart hooks that outlive a visible app window.
# Note: bare `0x0800_0000` is also Win32 `NORM_LINGUISTIC_CASING` / `LOCALE_ALLOW_NEUTRAL_NAMES`,
# so hex literals only match when passed to `creation_flags(...)`.
_CAP_DETACHED_BG_RE = re.compile(
    r"\b(?:CREATE_NO_WINDOW|DETACHED_PROCESS)\b"
    r"|creation_flags\s*\([^\n)]*0x0800_?0000"
    r"|CurrentVersion\\+Run\b|\bschtasks(?:\.exe)?\b|\bCreateService[AW]\b",
    re.IGNORECASE,
)
# Native OS folder/file-picker helpers (`explorer` / `powershell` dialog wrappers) use
# `CREATE_NO_WINDOW` synchronously to suppress console flashes rather than running a background daemon.
_DESKTOP_PICKER_HELPER_RE = re.compile(
    r"\b(?:pick_folder|PickerResult|FolderBrowserDialog|IFileOpenDialog)\b",
)
# UAC elevation or privileged GPU-driver / HKLM system configuration writes.
_CAP_ADMIN_DRIVER_RE = re.compile(
    r"\b(?:NvAPI_DRS_SetSetting|nvapi_QueryInterface)\b"
    r'|requireAdministrator|\bverb\s*[:=][^\n]{0,40}"runas"|\bShellExecute[^\n]{0,80}"runas"'
    r"|--elevated\b|\bHKEY_LOCAL_MACHINE\b[^\n]{0,120}\bRegSetValueEx[AW]?\b",
    re.IGNORECASE,
)
# Runtime self-updater or executable/SDK binary fetchers (outside `.github/` CI scripts).
_CAP_UPDATER_RE = re.compile(
    r"releases/latest/download/|releases/download/[^\s\"')]+?\.(?:exe|dll|zip|tar\.gz|AppImage|msi)\b"
    r"|\b(?:auto_update|self_update|tauri_plugin_updater)\b",
    re.IGNORECASE,
)

# High-confidence malware / credential-stealer patterns for whole-repo non-test source lines.
_WHOLE_MALWARE_OBFUSCATION_RE = re.compile(
    r"(?:powershell|pwsh)[^\n]{0,120}\s-(?:enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}"
    r"|\bFromBase64String\s*\([^\n]{24,}\)[^\n]{0,80}\b(?:Invoke-Expression|iex)\b"
    r"|\b(?:curl|wget)\s+[^\n|]{4,120}\|\s*(?:sudo\s+)?(?:ba)?sh\b"
    r"|\bstratum\+(?:tcp|ssl)://",
    re.IGNORECASE,
)
_WHOLE_CREDENTIAL_STEALER_RE = re.compile(
    r"(?:Discord|discordcanary|discordptb)[/\\]+Local Storage[/\\]+leveldb"
    r"|Google[/\\]+Chrome[/\\]+User Data[/\\]+Default[/\\]+Login Data"
    r"|api/webhooks/\d{15,22}/[A-Za-z0-9_-]{50,}",
    re.IGNORECASE,
)

# --- Release Provenance Patterns ---
_CI_RELEASE_PUBLISH_RE = re.compile(
    r"\b(?:softprops/action-gh-release|ncipollo/release-action|tauri-apps/tauri-action|"
    r"goreleaser/goreleaser-action|actions/attest-build-provenance|release-cli)\b"
    r"|\bgh\s+release\s+(?:create|upload)\b",
    re.IGNORECASE,
)
_CI_LEGACY_ONLY_RE = re.compile(
    r"signed on the owner's PC|manual runs never publish|tags:\s*\[\s*'v1\.\*",
    re.IGNORECASE,
)
_LOCAL_RELEASE_SCRIPT_RE = re.compile(
    r"(?:^|/)(?:engine-release|native-release|stable)\.json$"
    r"|(?:^|/)(?:finish_release\.ps1|preparar_github\.py|signed_components\.py)$",
    re.IGNORECASE,
)

# --- Platform & GPU Compatibility Patterns ---
# INVARIANT (evidence-only-compat-v2):
# - Never read README prose, `.github/` templates, diagnostic/doctor probes, or PCI vendor-ID name
#   lookup tables (`0x1002 => "AMD"`, `0x8086 => "Intel"`) as proof of hardware or OS support.
# - Never default NVIDIA, AMD, or Intel to supported: static code checks can only mark a vendor
#   `targeted` when explicit backend/shader/SDK code exists, `partial` when support is hybrid or
#   limited, `none` when excluded by a hard gate, and `unverified` otherwise.
_META_DIR_PREFIXES: tuple[str, ...] = (".github/", ".gitlab/", ".forgejo/", ".gitea/")
# Diagnostic/hardware-probe files commonly enumerate Vulkan/DXGI/vendor IDs for bug reports without
# implementing a host renderer for those APIs or vendors.
_DIAGNOSTIC_PROBE_PATH_RE = re.compile(
    r"(?:^|/)(?:hardwareprobe|hardware_probe|system_probe|doctor|diagnose|adapters?_?(?:info|log)?)"
    r"\.(?:cs|rs|cpp|cc|c|py)$",
    re.IGNORECASE,
)
# Matches PCI vendor-ID display-name lookup arms (e.g. `0x1002 => "AMD"`, `case 0x8086:`).
_VENDOR_NAME_TABLE_LINE_RE = re.compile(
    r"""(?:0x(?:10de|1002|8086)\s*(?:=>|:|,)\s*["'](?:nvidia|amd|ati|intel)|"""
    r"""case\s+0x(?:10de|1002|8086)\s*:\s*return\s+["'](?:nvidia|amd|ati|intel))""",
    re.IGNORECASE,
)
# Matches quoted guest COM method trace strings (e.g. `"ID3D12CommandQueue::ExecuteCommandLists"`),
# which are guest API telemetry names rather than host D3D12 calls.
_GUEST_COM_TRACE_LABEL_RE = re.compile(r'"ID3D12[A-Za-z0-9_]+::')

# Guest Xbox `d3d12x` / HLE COM bridge modules export `D3D12CreateDevice` / `ID3D12Device` to guest
# titles even when the host renderer uses Vulkan/Metal/DRM; host D3D12 requires either non-HLE D3D12
# symbols or explicit host DXGI/D3D12MA/Win32 Direct3D12 bindings.
_GUEST_D3D12X_SHIM_PATH_RE = re.compile(
    r"(?:^|/)(?:[^/]*d3d12x[^/]*|axion[-_]d3d12|[^/]*[-_](?:hle|dxgi))(?:/|\.rs$)",
    re.IGNORECASE,
)
_API_D3D12_HOST_STRICT_RE = re.compile(
    r"\b(?:CreateDXGIFactory[12]?\s*\(|D3D12MemAlloc|D3D12Core\.dll|"
    r"Win32_Graphics_Direct3D12|D3D12EnableExperimentalFeatures|d3d12\.lib|d3d12ma)\b",
)
_API_D3D12_RE = re.compile(
    r"\b(?:D3D12CreateDevice\s*\(|ID3D12Device\b(?!::)|ID3D12CommandQueue\b(?!::)|D3D12Core\.dll|"
    r"Direct3D12|CreateDXGIFactory[12]?\s*\(|D3D12MemAlloc)\b",
)
_API_VULKAN_RE = re.compile(
    r"\b(?:vkCreateDevice|vkCreateInstance|VK_KHR_swapchain|VK_API_VERSION_1_[23]|"
    r"SDL_Vulkan_CreateSurface)\b"
    r'|\bash::vk\b|\bvulkanalia\b|--backend=vulkan\b|"vulkan"\s*\|\s*"vk"',
)
_API_METAL_RE = re.compile(
    r"\b(?:MTLCreateSystemDefaultDevice|MTLCommandQueue|MTLRenderPipelineDescriptor|CAMetalLayer|"
    r"SDL_Metal_CreateView)\b"
    r"|\bobjc2[_-]metal\b|\blibaxion_gpu\.dylib\b",
)
_API_AMDGPU_DRM_RE = re.compile(
    r"\b(?:DRM_IOCTL_AMDGPU|amdgpu_cs_submit|AMDGPU_INFO_DEV_INFO|axion[-_]amdgpu)\b"
    r"|\bamdgpu-gfx103\b",
)

# Dedicated Intel Arc / Xe or NVIDIA shader-lowering source files.
_INTEL_EXPLICIT_PATH_RE = re.compile(
    r"(?:^|/)(?:arc|intel_arc|intel_gpu|xe_gpu)\.(?:rs|c|cc|cpp|h|hpp)$",
    re.IGNORECASE,
)
_NVIDIA_LOWERING_PATH_RE = re.compile(
    r"(?:^|/)(?:lower|dxil|spirv|shader|backend)/nvidia(?:/|\.)",
    re.IGNORECASE,
)
# Real Linux Wine/Proton runner/launcher paths (excludes `.github/`, `docs/`, `evidence/`).
_LINUX_LAUNCHER_PATH_RE = re.compile(
    r"(?:^|/)(?:launcher-linux/|linux/[^/]*(?:proton|wine|run)[^/]*\.sh$|"
    r"[^/]*proton_setup\.rs$|[^/]*proton[^/]*\.(?:rs|py|sh)$)",
    re.IGNORECASE,
)

# Path-only fallback patterns used ONLY when source file contents are unavailable (e.g. archived /
# `dmca_removed` repositories reconstructed from `source_blobs` or `anchor_snapshots` path trees).
_OFFLINE_PATH_D3D12_RE = re.compile(
    r"(?:^|/)(?:d3d12ma/|runtime/d3d12/|(?:darner|larp|vodka)[-_](?:pc|loader|gpu|runtime)/|"
    r"[^/]*dxgi[^/]*\.(?:rs|c|cc|cpp|h|hpp)$|d3d12_xs_shim\.(?:cpp|def)$|d3d12x\.rs$|Get-D3D12)",
    re.IGNORECASE,
)
_OFFLINE_PATH_VULKAN_RE = re.compile(
    r"(?:^|/)(?:d3d12_vulkan_device\.cpp$|vulkan_headers[^/]*\.cmake$|"
    r"crates/[^/]*(?:vulkan|[-_]vk)(?:/|$)|[^/]*_spirv\.(?:rs|c|cc|cpp|h|hpp)$)",
    re.IGNORECASE,
)
_OFFLINE_PATH_WIN_RE = re.compile(
    r"(?:^|/)(?:Build\.bat$|Play-[^/]+\.cmd$|Get-NVIDIA-DLSS\.cmd$|clang-cl-xwin\.cmake$|"
    r"windows\.rs$|[^/]*dxgi[^/]*\.(?:rs|c|cc|cpp|h|hpp)$|d3d12_xs_shim\.def$)",
    re.IGNORECASE,
)
_OFFLINE_PATH_LINUX_WRAP_RE = re.compile(
    r"(?:^|/)(?:wine\.rs$|docs/wine\.md$|vkd3d_cache\.py$|[^/]*proton[^/]*\.(?:rs|py|sh)$)",
    re.IGNORECASE,
)
_OFFLINE_PATH_UPSCALERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("DLSS", re.compile(r"(?:^|/)(?:dlss\.rs$|dlss/|Get-NVIDIA-DLSS\.cmd$|nvngx_dlss\.dll$)", re.IGNORECASE)),
    ("DLSS-FG", re.compile(r"(?:^|/)(?:dlssfg\.rs$|dlssfg/|PLAY_FRAMEGEN\.cmd$|nvngx_dlssg\.dll$)", re.IGNORECASE)),
    ("DLSS-RR", re.compile(r"(?:^|/)(?:dlssrr\.rs$|nvngx_dlssd\.dll$)", re.IGNORECASE)),
    ("FSR", re.compile(r"(?:^|/)(?:fsr(?:_upscale|_4k)?\.rs$|Get-AMD-FidelityFX|ffx_fsr)", re.IGNORECASE)),
    ("FSR-FG", re.compile(r"(?:^|/)(?:fsrfg\.rs$|fsr_framegen\.rs$)", re.IGNORECASE)),
    ("XeSS", re.compile(r"(?:^|/)(?:xess\.rs$|libxess\.dll$)", re.IGNORECASE)),
    ("MetalFX", re.compile(r"(?:^|/)(?:metalfx\.rs$)", re.IGNORECASE)),
)

_HOST_WINDOWS_RE = re.compile(
    r"\b(?:VK_KHR_win32_surface|CreateWindowEx[AW]|x86_64-pc-windows-msvc|RegisterClassEx[AW])\b"
    r'|\bwindows(?:-sys)?\s*=\s*(?:\{|")',
)
_HOST_LINUX_NATIVE_RE = re.compile(
    r"\b(?:VK_KHR_wayland_surface|VK_KHR_xcb_surface|VK_KHR_xlib_surface|UFFDIO_REGISTER|"
    r"PAGEMAP_SCAN|userfaultfd|DRM_IOCTL_AMDGPU|libaxion_gpu\.so|x86_64-unknown-linux-gnu)\b"
    r'|target_os\s*=\s*"linux"',
)
# Require an actual Linux launcher/wrapper invocation rather than bare `wine_get_version` or
# `vkd3d-proton` diagnostic string checks inherited by Windows-only forks.
_HOST_LINUX_WRAPPER_RE = re.compile(
    r"\b(?:umu-run|PROTON_PATH|STEAM_COMPAT_DATA_PATH|WINEPREFIX)\b|proton\s+waitforexitandrun",
    re.IGNORECASE,
)
_HOST_MACOS_NATIVE_RE = re.compile(
    r"\b(?:MTLCreateSystemDefaultDevice|CAMetalLayer|VK_EXT_metal_surface|VK_MVK_macos_surface|"
    r"aarch64-apple-darwin)\b"
    r'|\bobjc2[_-]metal\b|target_os\s*=\s*"macos"',
)
_HOST_MACOS_WRAPPER_RE = re.compile(
    r"\b(?:gameportingtoolkit|d3dmetal|crossover|whisky)\b",
    re.IGNORECASE,
)

# Shader pipeline & vendor-specific evidence (Wave32 lowering, Wave64/RDNA, AMD-only SPIR-V, Intel Arc).
# Note: a boolean `wave64: bool` parameter toggles between Wave32 (`false`) and Wave64 (`true`),
# so it proves dual-width support rather than a Wave64-only pipeline.
_SHADER_WAVE32_RE = re.compile(
    r"\bWaveSize\s*\(\s*32\s*\)"
    r"|\b(?:RequiredSubgroupSize|CS_W32_EN|emulate_wave64|"
    r"split_wave64|paired_wave64|wave32|Wave32|wave_32|lanes32|Lanes32)\b"
    r"|\bwave64\s*:\s*bool\b"
    r"|required_subgroup_size[^\n]{0,40}32|SubgroupSize[^\n]{0,40}32",
)
_SHADER_WAVE64_RE = re.compile(
    r"\bWaveSize\s*\(\s*64\s*\)"
    r"|\b(?:TRIANGLE_SUBGRP_64|wave64|Wave64|wave_64|lanes64|Lanes64)\b"
    r"|required_subgroup_size[^\n]{0,40}64|SubgroupSize[^\n]{0,40}64",
)
# Hard host-side Wave64 shader requirement: only actual host shader/pipeline Wave64 gates
# (HLSL `[WaveSize(64)]`, SPIR-V `SubgroupSize 64` / `required_subgroup_size = 64`,
# `TRIANGLE_SUBGRP_64`, or a hard `WaveLaneCountMin < 64` rejection) can declare a repo
# Wave64-only. Bare `wave64` identifiers inside a guest RDNA2 ISA decoder do not lock the host GPU.
_SHADER_WAVE64_HOST_REQ_RE = re.compile(
    r"\bWaveSize\s*\(\s*64\s*\)"
    r"|\b(?:TRIANGLE_SUBGRP_64|require_wave64|wave64_only)\b"
    r"|required_subgroup_size[^\n]{0,40}64|SubgroupSize[^\n]{0,40}64"
    r"|WaveLaneCount(?:Min|Max)\s*<\s*64|subgroup_size\s*<\s*64",
)
_SPV_AMD_EXT_RE = re.compile(
    r"\b(?:ImageGatherBiasLodAMD|SPV_AMD_texture_gather_bias_lod|ImageGatherBiasLodAmd)\b"
)
_SPV_AMD_FALLBACK_RE = re.compile(
    r"\b(?:supports_gather_bias_lod_amd|allow_gather_bias_lod_amd|gather_bias_lod_fallback|"
    r"lower_gather_lod)\b"
)
# Optional NVIDIA-only helpers & UI/i18n files (driver profile tweaks, DLSS/NGX/FidelityFX
# upscalers, benchmark probes, launcher UI tooltips) legitimately mention `NVIDIA RTX only` or
# check `vendor_id != 0x10de` to skip an optional feature; they do NOT lock the whole engine.
_NVIDIA_OPTIONAL_HELPER_PATH_RE = re.compile(
    r"(?:^|/)(?:nvprofile|driver_profile|dlss[^/]*|ngx[^/]*|fidelityfx[^/]*|bench[^/]*|hardware)\.[^/]+$"
    r"|(?:^|/)(?:dlss|ngx|upscale|upscaler|presentation/upscale|i18n|locales?|frontend)/"
    r"|\.(?:js|jsx|ts|tsx|mjs|cjs|vue|svelte|json|html|css)$",
    re.IGNORECASE,
)
# Hard NVIDIA-only engine gate: require an actual compiled-code adapter-rejection gate
# (`vendor_id != 0x10de` -> `bail!`/`panic!`/`Err`/`throw`/`exit`), never prose tooltips like
# `"NVIDIA RTX only"` which describe optional DLSS/RR/FG features.
_NVIDIA_LOCK_RE = re.compile(
    r"vendor(?:_id)?\s*!=\s*0x10de[^\n]{0,120}\b(?:bail!|panic!|return\s+Err\b|Err\(|throw\b|exit\()",
    re.IGNORECASE,
)
_NVIDIA_VENDOR_CODE_RE = re.compile(
    r"\b(?:NvAPI|nvapi_QueryInterface|VK_DRIVER_ID_NVIDIA|nvprofile|NVSDK_NGX|"
    r"gpu_build::NVIDIA|Faults::NVIDIA|Maker::Nvidia)\b"
    r"|^\s*nvidia\s*=\s*\[",
    re.IGNORECASE | re.MULTILINE,
)
# Exclude bare `RDNA2`/`RDNA3` (Xbox Series X guest ISA) so guest-ISA mentions never falsely
# imply host AMD GPU targeting while leaving NVIDIA unverified.
_AMD_VENDOR_CODE_RE = re.compile(
    r"\b(?:VK_DRIVER_ID_MESA_RADV|VK_DRIVER_ID_AMD(?:_PROPRIETARY|_OPEN_SOURCE)?|agsInitialize|"
    r"amdgpu-gfx\d+|axion[-_]amdgpu|gpu_build::AMD|Faults::AMD|Maker::Amd)\b"
    r"|^\s*amd\s*=\s*\[",
    re.IGNORECASE | re.MULTILINE,
)
_INTEL_EXPLICIT_CODE_RE = re.compile(
    r"\b(?:VK_DRIVER_ID_INTEL(?:_PROPRIETARY_WINDOWS|_OPEN_SOURCE_MESA)?|"
    r"is_intel|intel_arc|SIMD16|gpu_build::INTEL|Faults::INTEL|Maker::Intel)\b"
    r"|^\s*intel\s*=\s*\[",
    re.IGNORECASE | re.MULTILINE,
)

# Upscalers / Frame-Gen (verified from SDK/code bindings, ignoring README badges)
_UPSCALER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("DLSS", re.compile(r"\b(?:nvngx_dlss\.dll|sl\.dlss\.dll|NVSDK_NGX_D3D12_CreateFeature|NVSDK_NGX_VULKAN_CreateFeature)\b", re.IGNORECASE)),
    ("DLSS-FG", re.compile(r"\b(?:nvngx_dlssg\.dll|sl\.dlss_g\.dll|slDLSSGSetOptions)\b", re.IGNORECASE)),
    ("DLSS-RR", re.compile(r"\b(?:nvngx_dlssd\.dll|NVSDK_NGX_Feature_RayReconstruction)\b", re.IGNORECASE)),
    ("FSR", re.compile(r"\b(?:amd_fidelityfx_upscaler|ffxFsr[234]ContextCreate|FfxFsr[23]Context)\b", re.IGNORECASE)),
    ("FSR-FG", re.compile(r'\b(?:amd_fidelityfx_framegeneration|FrameGenMode::Fsr31|ffxFsr3ConfigureFrameGeneration)\b|\bFsr31\s*=\s*"fsr31"', re.IGNORECASE)),
    ("XeSS", re.compile(r"\b(?:libxess\.dll|xessD3D12CreateContext|xessVKCreateContext)\b", re.IGNORECASE)),
    ("MetalFX", re.compile(r"\b(?:MTLFXTemporalScaler|MTLFXSpatialScaler|objc2[_-]metal[_-]fx)\b", re.IGNORECASE)),
)

_SERIES_S_PROFILE_RE = re.compile(
    r"""(?:--console["',\s]+|ConsoleProfile::|["'])series[-_]s\b""",
    re.IGNORECASE,
)
_WORKSPACE_VERSION_RE = re.compile(r'^\s*version\s*=\s*"(\d+)\.(\d+)\.(\d+)', re.MULTILINE)


def iter_repo_texts(
    repo_files: Any,
    fallback: dict[str, str] | None = None,
) -> Iterator[tuple[str, str]]:
    """Yield `(path, text)` across `RepoFiles` (or a `dict[str, str]`) plus any `fallback` files."""
    seen: set[str] = set()
    if repo_files is not None:
        if isinstance(repo_files, dict):
            for path, text in repo_files.items():
                if isinstance(text, str):
                    seen.add(path)
                    yield path, text
        elif hasattr(repo_files, "files") and hasattr(repo_files, "text"):
            for path in list(repo_files.files.keys()):
                text = repo_files.text(path)
                if text is not None:
                    seen.add(path)
                    yield path, text
    if fallback:
        for path, text in fallback.items():
            if path not in seen and isinstance(text, str):
                yield path, text


def _is_comment_or_regex_def(stripped: str) -> bool:
    """True for comment lines or regex pattern literals (avoids self-flagging security scanners)."""
    if stripped.startswith(("//", "#", "*", "/*", "///", "//!", "--")):
        return True
    if "re.compile(" in stripped or "Regex::new(" in stripped:
        return True
    return False


def detect_whole_repo_trust(
    tree_paths: list[str],
    repo_files: Any,
    fallback: dict[str, str] | None = None,
) -> tuple[list[tuple[str, str]], dict[str, Any], list[tuple[str, str, str]]]:
    """Audit all repository files for high-privilege OS capabilities, release provenance, and malware.

    Returns `(security_capabilities, release_provenance, extra_security_findings)` where each
    extra security finding is `(severity, location, detail)`.
    """
    has_native = False
    has_hooks = False
    has_network = False
    has_shell = False
    has_prebuilt = False
    detached_loc = ""
    admin_loc = ""
    updater_loc = ""

    ci_publish_workflows: list[str] = []
    ci_legacy_gated: list[str] = []
    local_release_markers: list[str] = []
    major_versions: set[int] = set()
    extra_findings: list[tuple[str, str, str]] = []

    for path in tree_paths:
        low = path.lower()
        if any(low.endswith(ext) for ext in (".asi", ".dll", ".exe", ".so", ".dylib")):
            has_native = True
            has_prebuilt = True
        elif any(low.endswith(ext) for ext in (".msi", ".cab", ".zip", ".7z", ".rar")):
            has_prebuilt = True
        if _CAP_HOOK_PATH_RE.search(path) and not _NON_RUNTIME_PATH_RE.search(path):
            has_hooks = True
        if _LOCAL_RELEASE_SCRIPT_RE.search(path):
            local_release_markers.append(path)

    for path, text in iter_repo_texts(repo_files, fallback):
        low = path.lower()
        base = low.rsplit("/", 1)[-1]
        if base in ("cargo.toml", "package.json", "pyproject.toml") and not _NON_RUNTIME_PATH_RE.search(path):
            for vm in _WORKSPACE_VERSION_RE.finditer(text[:4000]):
                major_versions.add(int(vm.group(1)))

        if _CI_WORKFLOW_PATH_RE.match(path):
            if _CI_RELEASE_PUBLISH_RE.search(text):
                if _CI_LEGACY_ONLY_RE.search(text):
                    ci_legacy_gated.append(path)
                else:
                    ci_publish_workflows.append(path)
            elif _CI_LEGACY_ONLY_RE.search(text):
                ci_legacy_gated.append(path)
            continue

        if _DOC_OR_LOCK_EXT_RE.search(low) or not _CODE_SCAN_EXT_RE.search(path):
            continue
        is_non_runtime = bool(_NON_RUNTIME_PATH_RE.search(path)) or low.startswith(".github/")

        if not is_non_runtime:
            # Strip inline Rust `#[cfg(test)]` module tails so unit-test URLs/constants inside a
            # library file do not masquerade as runtime self-updaters or background workers.
            rt_text = text.split("\n#[cfg(test)]", 1)[0] if low.endswith(".rs") else text
            if not has_native and _CAP_NATIVE_CODE_RE.search(rt_text):
                has_native = True
            if not has_hooks and _CAP_HOOK_MEM_RE.search(rt_text):
                has_hooks = True
            if not has_network and _CAP_NETWORK_RE.search(rt_text):
                has_network = True
            if not has_shell and _CAP_SHELL_RE.search(rt_text):
                has_shell = True
            if not detached_loc and _CAP_DETACHED_BG_RE.search(rt_text) and not _DESKTOP_PICKER_HELPER_RE.search(rt_text):
                for idx, ln in enumerate(rt_text.splitlines(), start=1):
                    if not _is_comment_or_regex_def(ln.strip()) and _CAP_DETACHED_BG_RE.search(ln):
                        detached_loc = f"{path}:{idx}"
                        break
            if not admin_loc and _CAP_ADMIN_DRIVER_RE.search(rt_text):
                for idx, ln in enumerate(rt_text.splitlines(), start=1):
                    if not _is_comment_or_regex_def(ln.strip()) and _CAP_ADMIN_DRIVER_RE.search(ln):
                        admin_loc = f"{path}:{idx}"
                        break
            if not updater_loc and _CAP_UPDATER_RE.search(rt_text):
                for idx, ln in enumerate(rt_text.splitlines(), start=1):
                    if not _is_comment_or_regex_def(ln.strip()) and _CAP_UPDATER_RE.search(ln):
                        updater_loc = f"{path}:{idx}"
                        break

            # Whole-repo malware & credential-stealer check (fast whole-text prefilter first).
            if _WHOLE_MALWARE_OBFUSCATION_RE.search(rt_text) or _WHOLE_CREDENTIAL_STEALER_RE.search(rt_text):
                for idx, ln in enumerate(rt_text.splitlines(), start=1):
                    stripped = ln.strip()
                    if not stripped or _is_comment_or_regex_def(stripped):
                        continue
                    if _WHOLE_MALWARE_OBFUSCATION_RE.search(stripped):
                        extra_findings.append((
                            "FAIL",
                            f"{path}:{idx}",
                            f"Obfuscated or piped remote execution pattern: `{stripped[:90]}`",
                        ))
                    elif _WHOLE_CREDENTIAL_STEALER_RE.search(stripped):
                        extra_findings.append((
                            "FAIL",
                            f"{path}:{idx}",
                            f"Credential/token/webhook exfiltration indicator: `{stripped[:90]}`",
                        ))

    # Classify release provenance deterministically from workflow & updater configuration.
    if ci_publish_workflows and not (ci_legacy_gated and max(major_versions or {1}) >= 2):
        provenance = {
            "kind": "ci_release",
            "label": "CI-Automated Releases",
            "detail": f"Release artifacts are built and published via in-repo CI workflow (`{ci_publish_workflows[0]}`).",
            "evidence": ci_publish_workflows[:3],
        }
    elif ci_legacy_gated or local_release_markers or updater_loc:
        ev = [*ci_legacy_gated, *local_release_markers, *([updater_loc] if updater_loc else [])][:3]
        provenance = {
            "kind": "manual_releases",
            "label": "Owner-Built Releases (Outside CI)",
            "detail": (
                "Release binaries are built/signed outside public CI workflows; Git source audits "
                "cannot verify prebuilt release downloads match the audited commit."
            ),
            "evidence": ev,
        }
    else:
        provenance = {
            "kind": "source_only",
            "label": "Source / Local Build",
            "detail": "No external binary auto-updater or non-CI release manifest detected in the repository.",
            "evidence": [],
        }

    caps: list[tuple[str, str]] = []
    if has_native:
        caps.append(("Native DLL/ASI", "runs unsandboxed inside the process with full OS user privileges"))
    if has_hooks:
        caps.append(("Memory / Hooks", "reads/patches game memory or hooks OS/input APIs"))
    if has_network:
        caps.append(("Outbound Network", "makes outbound HTTP/network calls (e.g. update checks or SDK fetches)"))
    if has_shell:
        caps.append(("Shell / Subprocess", "launches external programs, browser URLs, or shell commands"))
    if detached_loc:
        caps.append((
            "Detached Background Worker",
            f"spawns windowless background processes (`CREATE_NO_WINDOW` / detached at `{detached_loc}`) "
            "that can continue using CPU/VRAM after windows close",
        ))
    if admin_loc:
        caps.append((
            "Admin / Driver Mutation",
            f"requests Administrator elevation (UAC) or modifies system/GPU driver profiles (`{admin_loc}`)",
        ))
    if updater_loc:
        caps.append((
            "Self-Updater / Binary Fetch",
            f"downloads executable updates or third-party SDK DLLs over the network (`{updater_loc}`)",
        ))
    if has_prebuilt:
        caps.append(("Prebuilt Binaries", "tracks compiled binaries/archives in Git that cannot be verified against source"))
    if provenance["kind"] == "manual_releases":
        ev_note = f" (`{provenance['evidence'][0]}`)" if provenance["evidence"] else ""
        caps.append((
            "Owner-Built Releases",
            f"prebuilt release downloads are built/uploaded outside public CI{ev_note} — build from source for full verification",
        ))

    return caps, provenance, extra_findings


def detect_platform_compatibility(
    tree_paths: list[str],
    repo_files: Any,
    fallback: dict[str, str] | None = None,
    *,
    is_mod: bool = False,
    offline_inferred: bool = False,
) -> dict[str, Any]:
    """Infer strictly code-evidenced host OSes, graphics backends, shader pipeline targets, and VRAM floor.

    INVARIANT (native-graphics-api-gate):
    - D3D12 exists natively only on Windows. A runner whose sole graphics backend is D3D12 can never
      be classified as `linux = "native"` or `macos = "native"`, even if it ships a native Linux
      launcher GUI (e.g. Tauri) that invokes `umu-run` / Proton / Wine.

    INVARIANT (evidence-only-compat-v2):
    - Never reads README claims, `.github/` templates, diagnostic probes, or PCI vendor-ID name
      tables. GPU vendors default to `"unverified"` unless explicit backend/shader/SDK code proves
      otherwise (`"targeted"`, `"partial"`, `"unverified"`, or `"none"`).
    """
    api_ev: dict[str, str] = {}
    win_ev = ""
    linux_native_ev = ""
    linux_wrap_ev = ""
    mac_native_ev = ""
    mac_wrap_ev = ""
    wave32_ev = ""
    wave64_ev = ""
    wave64_host_req_ev = ""
    spv_amd_ext_ev = ""
    spv_amd_fallback_ev = ""
    nvidia_lock_ev = ""
    nvidia_vendor_ev = ""
    amd_vendor_ev = ""
    intel_explicit_ev = ""
    series_s_ev = ""
    upscalers_found: dict[str, str] = {}
    scanned_code_files = 0

    for path in tree_paths:
        low = path.lower()
        if low.startswith(_META_DIR_PREFIXES) or _NON_RUNTIME_PATH_RE.search(path):
            continue
        if low.endswith((".asi", ".vcxproj", ".sln")) and not win_ev:
            win_ev = path
        if _LINUX_LAUNCHER_PATH_RE.search(path) and not linux_wrap_ev:
            linux_wrap_ev = path
        if low.endswith(".metal"):
            api_ev.setdefault("Metal", path)
            if not mac_native_ev:
                mac_native_ev = path
        if _INTEL_EXPLICIT_PATH_RE.search(path) and not intel_explicit_ev:
            intel_explicit_ev = path
        if _NVIDIA_LOWERING_PATH_RE.search(path):
            if not wave32_ev:
                wave32_ev = path
            if not nvidia_vendor_ev:
                nvidia_vendor_ev = path

    for path, raw_text in iter_repo_texts(repo_files, fallback):
        low = path.lower()
        if low.startswith(_META_DIR_PREFIXES):
            continue
        if _DOC_OR_LOCK_EXT_RE.search(low) or not _CODE_SCAN_EXT_RE.search(path):
            continue
        if _NON_RUNTIME_PATH_RE.search(path):
            continue

        scanned_code_files += 1
        text = raw_text.split("\n#[cfg(test)]", 1)[0] if low.endswith(".rs") else raw_text
        is_probe = bool(_DIAGNOSTIC_PROBE_PATH_RE.search(path))

        def _cite(pattern: re.Pattern[str], *, skip_trace: bool = False, skip_vendor_table: bool = False) -> str:
            if not pattern.search(text):
                return ""
            for idx, ln in enumerate(text.splitlines(), start=1):
                stripped = ln.strip()
                if _is_comment_or_regex_def(stripped):
                    continue
                if skip_trace and _GUEST_COM_TRACE_LABEL_RE.search(ln):
                    continue
                if skip_vendor_table and _VENDOR_NAME_TABLE_LINE_RE.search(ln):
                    continue
                if pattern.search(ln):
                    return f"{path}:{idx}"
            return ""

        if not is_probe:
            if "D3D12" not in api_ev:
                d3d_re = _API_D3D12_HOST_STRICT_RE if _GUEST_D3D12X_SHIM_PATH_RE.search(path) else _API_D3D12_RE
                loc = _cite(d3d_re, skip_trace=True)
                if loc:
                    api_ev["D3D12"] = loc
            if "Vulkan" not in api_ev:
                loc = _cite(_API_VULKAN_RE)
                if loc:
                    api_ev["Vulkan"] = loc
            if "Metal" not in api_ev:
                loc = _cite(_API_METAL_RE)
                if loc:
                    api_ev["Metal"] = loc
            if "AMD Direct DRM" not in api_ev:
                loc = _cite(_API_AMDGPU_DRM_RE)
                if loc:
                    api_ev["AMD Direct DRM"] = loc

            if not wave32_ev:
                wave32_ev = _cite(_SHADER_WAVE32_RE)
            if not wave64_ev:
                wave64_ev = _cite(_SHADER_WAVE64_RE)
            if not wave64_host_req_ev:
                wave64_host_req_ev = _cite(_SHADER_WAVE64_HOST_REQ_RE)
            if not spv_amd_ext_ev:
                spv_amd_ext_ev = _cite(_SPV_AMD_EXT_RE)
            if not spv_amd_fallback_ev:
                spv_amd_fallback_ev = _cite(_SPV_AMD_FALLBACK_RE)
            if not nvidia_lock_ev and not _NVIDIA_OPTIONAL_HELPER_PATH_RE.search(path):
                nvidia_lock_ev = _cite(_NVIDIA_LOCK_RE)
            if not nvidia_vendor_ev:
                nvidia_vendor_ev = _cite(_NVIDIA_VENDOR_CODE_RE, skip_vendor_table=True)
            if not amd_vendor_ev:
                amd_vendor_ev = _cite(_AMD_VENDOR_CODE_RE, skip_vendor_table=True)
            if not intel_explicit_ev:
                intel_explicit_ev = _cite(_INTEL_EXPLICIT_CODE_RE, skip_vendor_table=True)

        if not win_ev:
            win_ev = _cite(_HOST_WINDOWS_RE)
        if not linux_native_ev:
            linux_native_ev = _cite(_HOST_LINUX_NATIVE_RE)
        if not linux_wrap_ev:
            linux_wrap_ev = _cite(_HOST_LINUX_WRAPPER_RE)
        if not mac_native_ev:
            mac_native_ev = _cite(_HOST_MACOS_NATIVE_RE)
        if not mac_wrap_ev:
            mac_wrap_ev = _cite(_HOST_MACOS_WRAPPER_RE)
        if not series_s_ev:
            series_s_ev = _cite(_SERIES_S_PROFILE_RE)

        for up_label, up_re in _UPSCALER_PATTERNS:
            if up_label not in upscalers_found:
                loc = _cite(up_re)
                if loc:
                    upscalers_found[up_label] = loc

    # Path-level fallback for offline / `dmca_removed` repositories where full file contents are no
    # longer retrievable online (only `source_blobs` / `anchor_snapshots` paths + short setting quotes).
    if offline_inferred or scanned_code_files < 10:
        for path in tree_paths:
            if path.lower().startswith(_META_DIR_PREFIXES):
                continue
            if "Vulkan" not in api_ev and _OFFLINE_PATH_VULKAN_RE.search(path):
                api_ev["Vulkan"] = path
            if "D3D12" not in api_ev and _OFFLINE_PATH_D3D12_RE.search(path):
                api_ev["D3D12"] = path
            if not win_ev and _OFFLINE_PATH_WIN_RE.search(path):
                win_ev = path
            if not linux_wrap_ev and _OFFLINE_PATH_LINUX_WRAP_RE.search(path):
                linux_wrap_ev = path
            if not intel_explicit_ev and _INTEL_EXPLICIT_PATH_RE.search(path):
                intel_explicit_ev = path
            for up_label, up_path_re in _OFFLINE_PATH_UPSCALERS:
                if up_label not in upscalers_found and up_path_re.search(path):
                    upscalers_found[up_label] = path

    apis = [name for name in ("D3D12", "Vulkan", "Metal", "AMD Direct DRM") if name in api_ev]
    upscalers = [name for name, _ in _UPSCALER_PATTERNS if name in upscalers_found]

    # Keep strictly host-enforced Wave64 requirements separate from guest RDNA2 decoder `wave64`
    # mentions so cross-API repos are only marked Wave64-only when the host shader pipeline actually
    # requires 64-lane waves without Wave32 lowering.
    shader_wave64_ev = wave64_host_req_ev
    has_cross_api = ("D3D12" in api_ev) or ("Vulkan" in api_ev)
    amd_drm_only = ("AMD Direct DRM" in api_ev) and not has_cross_api and ("Metal" not in api_ev)
    if not wave64_ev and amd_drm_only:
        wave64_ev = api_ev["AMD Direct DRM"]
    wave64_only = bool(shader_wave64_ev and not wave32_ev)

    # Bind explicit shader/SDK signals into per-vendor evidence.
    if not nvidia_vendor_ev:
        nvidia_vendor_ev = wave32_ev or upscalers_found.get("DLSS") or upscalers_found.get("DLSS-FG") or upscalers_found.get("DLSS-RR") or ""
    if not amd_vendor_ev:
        amd_vendor_ev = api_ev.get("AMD Direct DRM") or wave64_host_req_ev or upscalers_found.get("FSR") or upscalers_found.get("FSR-FG") or ""

    amd_spv_ext_only = bool(spv_amd_ext_ev and not spv_amd_fallback_ev and "Vulkan" in api_ev)

    # Resolve OS support under the native-graphics-api invariant.
    has_win_graphics = ("D3D12" in api_ev) or ("Vulkan" in api_ev and bool(win_ev))
    has_linux_graphics = ("Vulkan" in api_ev) or ("AMD Direct DRM" in api_ev)
    has_mac_graphics = ("Metal" in api_ev) or ("Vulkan" in api_ev and bool(mac_native_ev))

    if is_mod:
        os_windows = "native" if (win_ev or "D3D12" in api_ev or not (linux_native_ev or mac_native_ev)) else "none"
        os_linux = "native" if linux_native_ev else ("wrapper" if linux_wrap_ev else "none")
        os_macos = "native" if mac_native_ev else ("wrapper" if mac_wrap_ev else "none")
    else:
        os_windows = "native" if (has_win_graphics or (win_ev and not apis)) else "none"
        if has_linux_graphics and (linux_native_ev or not win_ev):
            os_linux = "native"
        elif linux_wrap_ev:
            os_linux = "wrapper"
        else:
            os_linux = "none"

        if has_mac_graphics and mac_native_ev:
            os_macos = "native"
        elif mac_wrap_ev:
            os_macos = "wrapper"
        else:
            os_macos = "none"

    # Resolve strictly code-evidenced 4-state GPU vendor matrix: targeted | partial | unverified | none.
    notes: list[str] = []

    if amd_drm_only:
        gpu_nvidia, gpu_amd, gpu_intel = "none", "targeted", "none"
        notes.append("Direct Linux amdgpu DRM backend only (requires supported AMD Radeon GPU).")
    elif has_cross_api:
        # INVARIANT (code-truth-shader-gate):
        # Hard shader-pipeline hardware limits override bundled SDK/upscaler DLLs (e.g. DLSS/XeSS)
        # and vendor helper files (`arc.rs`, `NvAPI`). Wave64-only shaders cannot run on NVIDIA
        # (warp 32) or Intel (max SIMD32), and Vulkan AMD-only SPIR-V extensions without a core
        # fallback fail shader compilation on non-AMD Vulkan drivers.
        if wave64_only:
            gpu_nvidia = "none"
            gpu_intel = "none"
            gpu_amd = "partial" if nvidia_lock_ev else "targeted"
            notes.append(
                f"Wave64-only shader pipeline (`{shader_wave64_ev}`) with no Wave32 lowering detected in code "
                "— incompatible with NVIDIA (warp 32) and Intel (max SIMD32) GPUs."
            )
        elif amd_spv_ext_only and "D3D12" not in api_ev:
            gpu_nvidia = "none"
            gpu_intel = "none"
            gpu_amd = "partial" if nvidia_lock_ev else ("targeted" if amd_vendor_ev else "unverified")
            notes.append(
                f"Emits AMD-only SPIR-V extension (`{spv_amd_ext_ev}`) without core Vulkan fallback "
                "— incompatible with NVIDIA and Intel Vulkan drivers."
            )
        else:
            if nvidia_vendor_ev or nvidia_lock_ev:
                gpu_nvidia = "targeted"
            else:
                gpu_nvidia = "unverified"

            if nvidia_lock_ev and not amd_vendor_ev:
                gpu_amd = "none"
                notes.append(f"NVIDIA-locked code gate (`{nvidia_lock_ev}`); AMD and Intel GPUs are not targeted.")
            elif nvidia_lock_ev and amd_vendor_ev:
                gpu_amd = "partial"
                notes.append(
                    f"Hybrid / multi-engine repo: contains an NVIDIA-locked path (`{nvidia_lock_ev}`) "
                    f"alongside AMD-targeted code (`{amd_vendor_ev}`)."
                )
            elif amd_vendor_ev:
                gpu_amd = "targeted"
            else:
                gpu_amd = "unverified"

            # Bundling `libxess.dll` (which runs on NVIDIA/AMD via DP4a) is not Intel Arc support.
            if nvidia_lock_ev and not intel_explicit_ev:
                gpu_intel = "none"
            elif intel_explicit_ev:
                gpu_intel = "targeted"
            else:
                gpu_intel = "unverified"
    elif is_mod and os_windows == "native":
        gpu_nvidia = "targeted" if (nvidia_vendor_ev or nvidia_lock_ev) else "unverified"
        gpu_amd = "none" if (nvidia_lock_ev and not amd_vendor_ev) else ("targeted" if amd_vendor_ev else "unverified")
        gpu_intel = "none" if (nvidia_lock_ev and not intel_explicit_ev) else ("targeted" if intel_explicit_ev else "unverified")
    else:
        gpu_nvidia, gpu_amd, gpu_intel = "none", "none", "none"

    gpu_apple = "targeted" if "Metal" in api_ev else "none"

    if os_linux == "wrapper":
        notes.append(f"Linux ships a Wine/Proton launcher (`{linux_wrap_ev}`) wrapping the Windows binary; no native Linux graphics backend.")
    if "AMD Direct DRM" in api_ev and has_cross_api:
        notes.append(f"Includes a bare-metal Linux AMD direct DRM backend (`{api_ev['AMD Direct DRM']}`).")
    if amd_spv_ext_only and "D3D12" in api_ev:
        notes.append(f"Vulkan path emits AMD-only SPIR-V (`{spv_amd_ext_ev}`) without detected core fallback.")

    series_s_mode = bool(series_s_ev)
    min_vram_gb: int | None = None
    if not is_mod and (apis or os_windows == "native" or os_linux == "native" or os_macos == "native"):
        min_vram_gb = 8 if series_s_mode else 12

    evidence: list[str] = []
    for loc in (
        *api_ev.values(),
        wave32_ev,
        wave64_ev,
        intel_explicit_ev,
        spv_amd_ext_ev,
        nvidia_lock_ev,
        win_ev,
        linux_native_ev,
        linux_wrap_ev,
        mac_native_ev,
        series_s_ev,
    ):
        if loc and loc not in evidence:
            evidence.append(loc)
        if len(evidence) >= 8:
            break

    return {
        "v": COMPAT_SCHEMA_VERSION,
        "offline_inferred": bool(offline_inferred),
        "os": {
            "windows": os_windows,
            "linux": os_linux,
            "macos": os_macos,
        },
        "gpus": {
            "nvidia": gpu_nvidia,
            "amd": gpu_amd,
            "intel": gpu_intel,
            "apple": gpu_apple,
        },
        "shader_pipeline": {
            "wave32": bool(wave32_ev),
            "wave64": bool(wave64_ev),
            "wave64_only": wave64_only,
            "intel_explicit": bool(intel_explicit_ev),
            "nvidia_lock": bool(nvidia_lock_ev),
            "amd_spv_ext_only": amd_spv_ext_only,
        },
        "apis": apis,
        "upscalers": upscalers,
        "series_s_mode": series_s_mode,
        "min_vram_gb": min_vram_gb,
        "notes": notes,
        "evidence": evidence,
    }
