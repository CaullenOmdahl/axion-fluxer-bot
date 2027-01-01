"""First-party technical knowledge base across the full console-to-PC port pipeline.

Used by `bot/portwatch_answer.py` to ground moderator-invoked technical replies in
accurate graphics, shader-translation, runtime, memory, upscaling, audio, save-file,
and security engineering facts — without bloating every prompt with irrelevant topics.

INVARIANT (clean-technical-grounding): Contains general, first-party engineering facts
about modern console-to-PC runtime/translation pipelines only. Never includes
proprietary title names, private paths, keys, or piracy instructions.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class PipelineTopic:
    """One self-contained technical pipeline topic matched by regex keywords."""

    key: str
    title: str
    pattern: re.Pattern[str]
    summary: str


PIPELINE_TOPICS: tuple[PipelineTopic, ...] = (
    PipelineTopic(
        key="shaders_pso",
        title="Shader Translation & Why Precompiled Shaders Can't Be Shipped",
        pattern=re.compile(
            r"\b(shader|shaders|precompil\w*|pso|psos|pipeline\s*cache|stutter|stuttering|"
            r"dxil|dxbc|spir-?v|msl|fossilize|compil(?:e|ing|ation))\b",
            re.I,
        ),
        summary=(
            "Console builds ship shaders compiled for fixed console GPU hardware (RDNA2 GCN/ISA). "
            "PC ports must translate them at runtime (DXIL/DXBC -> SPIR-V for Vulkan, DXIL for PC D3D12, or MSL for Metal) "
            "and compile hardware/driver-specific Pipeline State Objects (PSOs). Devs cannot ship universal precompiled "
            "shader caches for two reasons: (1) final GPU machine code (ISA) differs across every GPU architecture "
            "(NVIDIA Ampere/Ada/Blackwell, AMD RDNA2/3/4, Intel Arc) and breaks whenever GPU drivers update; "
            "(2) redistributing translated/compiled game shaders derived from copyrighted game assets is a major DMCA risk. "
            "First-run shader compilation stutter is normal while the local disk cache warms up; switching builds or updating drivers invalidates caches."
        ),
    ),
    PipelineTopic(
        key="wave_subgroups",
        title="Wave64 vs Wave32 Subgroup Lowering & GPU Vendor Support",
        pattern=re.compile(
            r"\b(wave32|wave64|subgroup|ballot|rdna\d?|amd[- ]?only|nvidia[- ]?(?:only|lock|crash|broken|bug)|"
            r"water|reflection|artifact|corrupt|intel\s*arc|warp|simd)\b",
            re.I,
        ),
        summary=(
            "Console RDNA2 GPUs natively support 64-lane waves (Wave64) as well as Wave32. "
            "AMD RDNA GPUs can run Wave64 shaders directly (so AMD-only ports like WingVIn avoid Wave64->Wave32 lowering), "
            "whereas NVIDIA GPUs strictly execute 32-lane warps (Wave32) and Intel Arc uses SIMD8/16/32. "
            "Running Wave64 console shaders on NVIDIA/Intel requires the port's shader translator to lower 64-lane "
            "subgroup ops (ballot, shuffle, readlane, active-mask math) into Wave32-safe equivalents — bugs or missing lowering "
            "typically show up as water/reflection corruption, lighting artifacts, GPU hangs, or immediate crashes on NVIDIA."
        ),
    ),
    PipelineTopic(
        key="graphics_backends",
        title="Graphics Backends (Vulkan vs Native D3D12 vs Proton/vkd3d-proton vs Metal)",
        pattern=re.compile(
            r"\b(vulkan|dx12|d3d12|vkd3d|proton|wine|linux|bazzite|cachy|arch|steamos|steam\s*deck|"
            r"radv|mesa|metal|macos|apple\s*silicon|native|wrapper|driver|black\s*screen|device\s*lost|dxgi)\b",
            re.I,
        ),
        summary=(
            "Ports translate console D3D12.X command buffers to host graphics APIs: native Vulkan (SPIR-V), "
            "native Windows D3D12, Linux via native Vulkan or Wine/Proton + vkd3d-proton, or macOS Metal (MSL). "
            "On Linux, AMD GPUs on Mesa/RADV generally have the cleanest Vulkan/Wave64 support and fewest sync/descriptor quirks; "
            "NVIDIA on Linux works on builds with Wave32 lowering, though driver-specific rendering glitches (e.g. water/reflections or sync stalls) "
            "are more common than on AMD RADV. Native Linux builds avoid Wine/Proton overhead compared to Windows wrapper builds. "
            "Device-lost / DXGI hung errors usually stem from GPU driver timeouts (TDR), VRAM exhaustion, or unstable shader/barrier sync."
        ),
    ),
    PipelineTopic(
        key="vram_memory",
        title="Unified Console Memory vs PC VRAM, 8GB Tier & Minimum Specs",
        pattern=re.compile(
            r"\b(vram|8\s*gb|6\s*gb|4\s*gb|10\s*gb|12\s*gb|16\s*gb|series\s*[xs]|oom|out\s*of\s*memory|"
            r"memory\s*leak|pagefile|ram|streaming\s*budget|residency|1650|1050|1060|3050|3060|4060|5060|6400|6600)\b",
            re.I,
        ),
        summary=(
            "Current-gen consoles use unified GDDR6 memory shared between CPU and GPU (Series X ~13.5GB usable; Series S ~8GB usable) "
            "with zero-copy pointers. PCs split system RAM and discrete VRAM across PCIe, plus OS/driver/translation overhead. "
            "That makes 8GB VRAM cards tight on Series X targets (causing PCIe thrashing, texture pop-in, or OOM crashes); "
            "8GB users should target Series S builds/modes, lower resolution/upscaling, and close VRAM-heavy apps. "
            "10GB–12GB+ cards handle most builds comfortably; <=4GB cards (GT 1030, GTX 1650, RX 6400) sit below realistic VRAM floors "
            "even when community workarounds manage to boot."
        ),
    ),
    PipelineTopic(
        key="upscaling_framegen",
        title="Upscalers (DLSS / FSR / XeSS / NIS) & Frame Generation (30-Series vs 40/50-Series)",
        pattern=re.compile(
            r"\b(dlss|dlssg|fsr|fsr\s*[234]|xess|nis|upscal\w*|frame\s*gen\w*|fg|optiscaler|"
            r"nukem9?|lossless\s*scaling|30\s*series|3060|3070|3080|3090|40\s*series|50\s*series|latency|reflex)\b",
            re.I,
        ),
        summary=(
            "DLSS Super Resolution works on RTX 20/30/40/50 GPUs, but native NVIDIA DLSS Frame Generation (DLSS 3/4 FG) "
            "requires RTX 40/50-series hardware — RTX 30-series GPUs cannot enable native DLSS FG. "
            "On RTX 30-series (or AMD/Intel), frame generation requires AMD FSR 3 Frame Gen (built into the port if supported) "
            "or an injector like OptiScaler / dlssg-to-fsr3 (or external Lossless Scaling). "
            "Hook-based injectors only work when a port exposes standard DX12/Vulkan swapchain + motion-vector/DLSS hooks; "
            "closed-source or custom-swapchain builds may ignore hooks or crash on injection."
        ),
    ),
    PipelineTopic(
        key="cpu_runtime_hle",
        title="Runtime Loader, OS/HLE Layer & CPU Bottlenecks",
        pattern=re.compile(
            r"\b(cpu|bottleneck|fps|frame\s*time|frametime|hle|loader|thread|directstorage|nvme|ssd|"
            r"freeze|hang|deadlock|crash|vc\+\+|visual\s*c|redist|dll|missing\s*dll|recompile|recomp)\b",
            re.I,
        ),
        summary=(
            "Console ports load the guest x64 executable and provide a host OS/HLE shim (Win32/GameCore APIs, virtual address "
            "mapping, TLS/SEH/fibers, async I/O / DirectStorage) alongside the GPU command-buffer translator. "
            "Even on fast GPUs, ports are frequently CPU-bound on command-list recording, descriptor updates, fence/label waits, "
            "or main-thread submission stalls — so lowering resolution won't raise FPS if the CPU/translator thread is saturated. "
            "Missing VCRUNTIME140/MSVCP140 DLL errors on Windows require installing the latest x64 Visual C++ Redistributable. "
            "Fast NVMe storage matters for asset streaming and shader cache reads."
        ),
    ),
    PipelineTopic(
        key="audio_media",
        title="Console Audio Decoding (XMA2 / Wwise) & Crackling",
        pattern=re.compile(
            r"\b(audio|sound|xma|xma2|wwise|crackle|crackling|desync|mute|no\s*sound|wasapi|pipewire|pulseaudio)\b",
            re.I,
        ),
        summary=(
            "Console hardware audio formats (such as XMA2) must be decoded in software on PC. "
            "Audio crackling, popping, or desync is usually caused by CPU starvation during heavy shader compilation/streaming "
            "stalls, mismatched host sample rates (stick to 48kHz 16/24-bit), or incomplete audio-decoder/voice-stealing support in a specific port."
        ),
    ),
    PipelineTopic(
        key="saves_config",
        title="Save Files, AppData Paths & Cross-Port Save Compatibility",
        pattern=re.compile(
            r"\b(save|saves|gamesave|savefile|save\s*file|appdata|localappdata|transfer\s*save|import\s*save|progress|profile)\b",
            re.I,
        ),
        summary=(
            "Each port emulates console user-storage containers differently (often under `%LOCALAPPDATA%` or a build-local folder). "
            "Forks sharing the same upstream runtime lineage usually share compatible save layouts, while completely independent "
            "or closed-source runtimes (such as CNF) can use different container metadata/formats under `AppData\\Local` — "
            "so copying raw files across unrelated builds may not work unless the target build provides an in-menu save import option. "
            "Always back up saves before migrating."
        ),
    ),
    PipelineTopic(
        key="input_mods_safety",
        title="Input (KBM / Controller Mods) & Third-Party Mod/Binary Safety",
        pattern=re.compile(
            r"\b(kbm|keyboard|mouse|controller|gamepad|xinput|truekeys|mod|mods|multiplayer|mp\s*mod|"
            r"co-?op|coop|scam|virus|malware|trojan|stealer|safe|suspicious|exe|injector|dm\s*me)\b",
            re.I,
        ),
        summary=(
            "Console titles target XInput/GameInput controllers natively; keyboard & mouse (KBM) requires either built-in port support "
            "or a vetted input mod (e.g. TrueKeys on compatible open ports) — closed-source builds without KBM support cannot easily be patched externally. "
            "For safety: NEVER run unsolicited `.exe`/`.dll` files or 'multiplayer mods' sent via DMs by strangers — fake MP mods and leaked-build "
            "re-uploads are a common malware/infostealer vector. Only use vetted mods listed on PortWatch (`https://portwatch-vi.xyz`) and "
            "source-audited builds on Axion Validator (`https://builds.dumawtf.com`)."
        ),
    ),
)


def select_pipeline_knowledge(
    question_text: str,
    context_lines: list[str] | None = None,
    *,
    max_sections: int = 3,
) -> str:
    """Return compact, relevant technical pipeline sections matching the question and recent context."""
    q = (question_text or "").strip()
    ctx = " ".join(context_lines or [])
    if not q and not ctx:
        return ""

    scored: list[tuple[int, PipelineTopic]] = []
    for topic in PIPELINE_TOPICS:
        q_hits = len(topic.pattern.findall(q))
        ctx_hits = len(topic.pattern.findall(ctx)) if ctx else 0
        score = q_hits * 3 + min(ctx_hits, 2)
        if score > 0:
            scored.append((score, topic))

    if not scored:
        return ""

    scored.sort(key=lambda item: item[0], reverse=True)
    chosen = [t for _, t in scored[: max(1, max_sections)]]
    return "\n".join(f"- **{t.title}:** {t.summary}" for t in chosen)
