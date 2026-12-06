import base64
import ctypes
import hashlib
import json
import locale
import os
import queue
import re
import secrets
import shlex
import shutil
import string
import subprocess
import sys
import threading
import time
import tkinter as tk
from dataclasses import dataclass
from tkinter import filedialog, messagebox, ttk
from typing import Callable, Dict, List, Optional, Tuple


# ==================== 配色与常量定义 ====================
COLORS = {
    "bg_main": "#F1F5F9",        # 窗口主背景
    "bg_card": "#FFFFFF",        # 卡片背景
    "bg_subtle": "#F8FAFC",      # 浅灰输入框/次级区域
    "header_bg": "#0F172A",      # 顶部深色导航栏
    "header_fg": "#F8FAFC",
    "primary": "#2563EB",        # 主色调蓝
    "primary_hover": "#1D4ED8",
    "success": "#10B981",        # 成功绿
    "success_hover": "#059669",
    "warning": "#F59E0B",        # 警告橙
    "warning_hover": "#D97706",
    "danger": "#EF4444",         # 危险红
    "danger_hover": "#DC2626",
    "purple": "#7C3AED",         # 紫色
    "purple_hover": "#6D28D9",
    "teal": "#0D9488",           # 青绿
    "teal_hover": "#0F766E",
    "neutral": "#64748B",        # 中性灰
    "neutral_hover": "#475569",
    "disabled_bg": "#CBD5E1",
    "disabled_fg": "#64748B",
    "term_bg": "#0F172A",        # 终端深色背景
    "term_fg": "#E2E8F0",        # 终端默认文字
    "border": "#CBD5E1",
    "text_primary": "#0F172A",
    "text_secondary": "#475569",
    "text_muted": "#64748B",
}

FONT_FAMILY = "Microsoft YaHei UI" if os.name == "nt" else "TkDefaultFont"
MONO_FAMILY = "Consolas" if os.name == "nt" else "Courier"

# 非对称算法映射表：避免硬编码 split("-") 导致 Ed25519 等报错
ASYMMETRIC_ALGS: Dict[str, Tuple[str, Optional[str], Optional[str]]] = {
    "RSA-2048 (推荐通用)": ("RSA", "2048", None),
    "RSA-3072": ("RSA", "3072", None),
    "RSA-4096 (高强度)": ("RSA", "4096", None),
    "EC-256 (secp256r1 轻量)": ("EC", None, "secp256r1"),
    "EC-384 (secp384r1)": ("EC", None, "secp384r1"),
    "EC-521 (secp521r1)": ("EC", None, "secp521r1"),
    "Ed25519 (现代高速)": ("Ed25519", None, None),
    "Ed448": ("Ed448", None, None),
    "DSA-2048 (传统)": ("DSA", "2048", None),
}

STANDARD_ALGS = [
    "RSA-2048 (推荐通用)",
    "RSA-4096 (高强度)",
    "EC-256 (secp256r1 轻量)",
    "Ed25519 (现代高速)",
]

SYMMETRIC_ALGS: Dict[str, Tuple[str, Optional[str]]] = {
    "AES-256": ("AES", "256"),
    "AES-192": ("AES", "192"),
    "AES-128": ("AES", "128"),
    "DESede-168": ("DESede", "168"),
    "HmacSHA256-256": ("HmacSHA256", "256"),
}

SIGALG_OPTIONS = [
    "自动匹配",
    "SHA256withRSA",
    "SHA384withRSA",
    "SHA512withRSA",
    "SHA256withECDSA",
    "SHA384withECDSA",
    "SHA512withECDSA",
    "Ed25519",
    "Ed448",
    "SHA256withDSA",
]

STORETYPE_OPTIONS = [
    "JDK 默认 (自动)",
    "PKCS12 (现代标准)",
    "JKS (传统格式)",
]

EXT_PRESET_MAP = {
    "CA 根证书 (bc=ca:true)": "bc:critical=ca:true",
    "普通代码签名 (ku=digitalSignature + eku=codeSigning)": "ku:critical=digitalSignature -ext eku=codeSigning",
    "HTTPS 服务器证书 (SAN + serverAuth)": "san=dns:localhost,ip:127.0.0.1 -ext eku=serverAuth -ext ku:critical=digitalSignature,keyEncipherment",
    "仅基本约束非CA (bc=ca:false)": "bc=ca:false",
}

SENSITIVE_FLAGS = {
    "-storepass",
    "-keypass",
    "-new",
    "-srcstorepass",
    "-deststorepass",
    "-srckeypass",
    "-destkeypass",
    "-signerkeypass",
    "--ks-pass",
    "--key-pass",
}


# ==================== 便携目录与打包路径解析 ====================
def is_frozen_app() -> bool:
    """判断当前是否以 PyInstaller / 冻结 EXE 方式运行。"""
    return bool(getattr(sys, "frozen", False))


def get_primary_app_dir() -> str:
    """获取程序主目录：打包为 EXE 时取 exe 所在目录，脚本运行时取 .py 所在目录。"""
    if is_frozen_app():
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def get_search_base_dirs() -> List[str]:
    """返回资源/运行时搜索基准目录（优先外部同级目录，其次打包内部 _MEIPASS，最后工作目录）。"""
    candidates = [
        get_primary_app_dir(),
        getattr(sys, "_MEIPASS", None),
        os.getcwd(),
    ]
    result: List[str] = []
    seen = set()
    for p in candidates:
        if not p:
            continue
        abs_p = os.path.abspath(p)
        norm_p = os.path.normcase(os.path.realpath(abs_p))
        if norm_p not in seen and os.path.isdir(abs_p):
            seen.add(norm_p)
            result.append(abs_p)
    return result


def get_default_desktop_dir() -> str:
    """兼容 Windows 重定向桌面（如 OneDrive/D盘桌面），避免跨电脑保存默认路径报错。"""
    if os.name == "nt":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
            ) as key:
                val, _ = winreg.QueryValueEx(key, "Desktop")
                expanded = os.path.expandvars(val)
                if expanded and os.path.isdir(expanded):
                    return expanded
        except Exception:
            pass
    desktop = os.path.join(os.path.expanduser("~"), "Desktop")
    if os.path.isdir(desktop):
        return desktop
    return get_primary_app_dir()


def find_app_icon() -> Optional[str]:
    """查找同目录或打包资源中的可选程序图标。"""
    for base in get_search_base_dirs():
        for name in ("app.ico", "keytool.ico", "icon.ico"):
            cand = os.path.join(base, name)
            if os.path.isfile(cand):
                return cand
    return None


def read_jre_major_version(jre_root: str) -> Optional[int]:
    """从 JRE 根目录 release 文件快速解析主版本号（零子进程开销）。"""
    rel_file = os.path.join(jre_root, "release")
    if not os.path.isfile(rel_file):
        return None
    try:
        with open(rel_file, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        m = re.search(r'JAVA_VERSION="(\d+)', content)
        if m:
            return int(m.group(1))
    except Exception:
        pass
    return None


def infer_jre_root_from_tool(tool_path: str) -> str:
    """由 .../bin/keytool.exe 推导所属 JRE/JDK 根目录。"""
    if not tool_path:
        return ""
    bin_dir = os.path.dirname(os.path.abspath(tool_path))
    if os.path.basename(bin_dir).lower() == "bin":
        return os.path.dirname(bin_dir)
    return ""


def detect_bundled_jre_root() -> str:
    """优先查找程序同目录或打包内置的 mini-jre（也兼容 jre / jdk 目录名）。"""
    kt_name = "keytool.exe" if os.name == "nt" else "keytool"
    for base in get_search_base_dirs():
        for folder in ("mini-jre", "jre", "jdk"):
            root = os.path.join(base, folder)
            kt_cand = os.path.join(root, "bin", kt_name)
            if os.path.isfile(kt_cand):
                return root
    return ""


# ==================== 核心纯逻辑工具函数 ====================
def enable_dpi_awareness() -> None:
    """在 Windows 下开启高 DPI 感知，避免 Tkinter 界面模糊。"""
    if os.name != "nt":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def decode_process_output(data: bytes) -> str:
    """健壮解码子进程字节流，自动兼容 UTF-8 与系统本地编码（如 GBK）。"""
    if not data:
        return ""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        pass
    preferred = locale.getpreferredencoding(False) or "gbk"
    for enc in (preferred, "gbk", "cp936", "latin-1"):
        try:
            return data.decode(enc, errors="strict" if enc != "latin-1" else "replace")
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def escape_dname_value(val: str) -> str:
    """按 RFC 2253 / Java X500Name 规则转义 DName 字段值中的特殊字符。"""
    out = []
    for ch in val:
        if ch in r'\,+<>#;"=':
            out.append("\\" + ch)
        else:
            out.append(ch)
    escaped = "".join(out)
    if escaped.startswith(" "):
        escaped = "\\" + escaped
    if len(escaped) > 1 and escaped.endswith(" ") and not escaped.endswith("\\ "):
        escaped = escaped[:-1] + "\\ "
    return escaped


def build_dname(
    cn: str = "",
    ou: str = "",
    o: str = "",
    l: str = "",
    st: str = "",
    c: str = "",
    fallback_cn: str = "AndroidDev",
) -> str:
    """组装规范的 X.500 DName 字符串并自动转义特殊字符。"""
    parts = []
    fields = [
        ("CN", cn.strip()),
        ("OU", ou.strip()),
        ("O", o.strip()),
        ("L", l.strip()),
        ("ST", st.strip()),
        ("C", c.strip()),
    ]
    for key, val in fields:
        if val:
            parts.append(f"{key}={escape_dname_value(val)}")
    if not parts:
        parts.append(f"CN={escape_dname_value(fallback_cn or 'AndroidDev')}")
    return ", ".join(parts)


def generate_strong_password(length: int = 16) -> str:
    """生成不含容易混淆/命令行歧义字符的随机强密码。"""
    safe_symbols = "@#%_-+="
    upper = string.ascii_uppercase
    lower = string.ascii_lowercase
    digits = string.digits
    pool = upper + lower + digits + safe_symbols
    chars = [
        secrets.choice(upper),
        secrets.choice(lower),
        secrets.choice(digits),
        secrets.choice(safe_symbols),
    ]
    chars.extend(secrets.choice(pool) for _ in range(max(4, length - 4)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def evaluate_password_strength(pwd: str) -> Tuple[str, str]:
    """评估密码强度，返回 (文案, 颜色)。"""
    if not pwd:
        return ("未填写 (至少 6 位)", COLORS["text_muted"])
    if len(pwd) < 6:
        return (f"过短 ({len(pwd)}/6位，keytool 要求至少 6 位)", COLORS["danger"])
    score = 0
    if len(pwd) >= 10:
        score += 1
    if len(pwd) >= 14:
        score += 1
    if any(c.islower() for c in pwd) and any(c.isupper() for c in pwd):
        score += 1
    if any(c.isdigit() for c in pwd):
        score += 1
    if any(not c.isalnum() for c in pwd):
        score += 1
    if score <= 1:
        return ("弱口令 (建议混合大小写/数字/符号)", COLORS["warning"])
    if score <= 3:
        return ("中等强度", COLORS["primary"])
    return ("高强度口令", COLORS["success"])


def extract_pem_fingerprints(pem_text: str) -> List[Dict[str, str]]:
    """从 RFC/PEM 证书文本中解析所有证书并计算 MD5 / SHA-1 / SHA-256 指纹。"""
    pattern = re.compile(
        r"-----BEGIN CERTIFICATE-----\s*(.*?)\s*-----END CERTIFICATE-----",
        re.DOTALL,
    )
    results = []
    for block in pattern.findall(pem_text or ""):
        b64_clean = re.sub(r"\s+", "", block)
        if not b64_clean:
            continue
        try:
            der = base64.b64decode(b64_clean)
        except Exception:
            continue
        md5_hex = hashlib.md5(der).hexdigest()
        sha1_hex = hashlib.sha1(der).hexdigest()
        sha256_hex = hashlib.sha256(der).hexdigest()

        def fmt_colon(h: str) -> str:
            return ":".join(h[i:i + 2].upper() for i in range(0, len(h), 2))

        results.append({
            "md5_compact": md5_hex.lower(),
            "md5": fmt_colon(md5_hex),
            "sha1": fmt_colon(sha1_hex),
            "sha256": fmt_colon(sha256_hex),
        })
    return results


def parse_list_v_output(output: str) -> Tuple[str, List[Dict[str, str]]]:
    """解析英文输出 (-J-Duser.language=en) 的 keytool -list -v 结果，返回 (库类型, 条目列表)。"""
    store_type = ""
    entries: List[Dict[str, str]] = []
    current: Optional[Dict[str, str]] = None

    for raw_line in (output or "").splitlines():
        line = raw_line.strip()
        if line.startswith("Keystore type:"):
            store_type = line.split(":", 1)[1].strip()
        elif line.startswith("Alias name:"):
            if current:
                entries.append(current)
            current = {
                "alias": line.split(":", 1)[1].strip(),
                "entry_type": "",
                "created": "",
                "owner": "",
                "sha1": "",
                "sha256": "",
            }
        elif current is not None:
            if line.startswith("Entry type:"):
                current["entry_type"] = line.split(":", 1)[1].strip()
            elif line.startswith("Creation date:"):
                current["created"] = line.split(":", 1)[1].strip()
            elif line.startswith("Owner:") and not current["owner"]:
                current["owner"] = line.split(":", 1)[1].strip()
            elif line.startswith("SHA1:") and not current["sha1"]:
                current["sha1"] = line.split(":", 1)[1].strip()
            elif line.startswith("SHA256:") and not current["sha256"]:
                current["sha256"] = line.split(":", 1)[1].strip()

    if current:
        entries.append(current)
    return store_type, entries


def resolve_storetype_flag(choice: str) -> Optional[str]:
    if "PKCS12" in choice:
        return "PKCS12"
    if "JKS" in choice:
        return "JKS"
    return None


def split_cli_args(raw: str) -> List[str]:
    """拆分用户输入的额外 CLI 参数，兼容 Windows 路径反斜杠并去除外层引号。"""
    tokens = shlex.split(raw, posix=(os.name != "nt"))
    if os.name == "nt":
        cleaned = []
        for tok in tokens:
            if len(tok) >= 2 and ((tok[0] == tok[-1] == '"') or (tok[0] == tok[-1] == "'")):
                cleaned.append(tok[1:-1])
            else:
                cleaned.append(tok)
        return cleaned
    return tokens


def build_masked_command_preview(executable: str, args: List[str]) -> str:
    """生成命令行日志预览，自动对敏感密码进行脱敏。"""
    exe_name = os.path.basename(executable) if executable else "keytool"
    display = [exe_name]
    skip_next = False
    for i, token in enumerate(args):
        if skip_next:
            skip_next = False
            continue
        base_flag = token.split(":", 1)[0]
        if base_flag in SENSITIVE_FLAGS and i + 1 < len(args):
            display.append(base_flag)
            display.append("******")
            skip_next = True
        else:
            if " " in token or any(ch in token for ch in ['"', "'", ",", ";"]):
                display.append(f'"{token}"')
            else:
                display.append(token)
    return " ".join(display)


def detect_tool_fast(tool_name: str) -> str:
    """毫秒级检测工具：优先程序同目录 mini-jre/jre，其次系统 PATH 与 JAVA_HOME。"""
    exe_name = f"{tool_name}.exe" if os.name == "nt" else tool_name
    bundled_jre = detect_bundled_jre_root()
    if bundled_jre:
        cand = os.path.join(bundled_jre, "bin", exe_name)
        if os.path.isfile(cand):
            return cand

    found = shutil.which(tool_name)
    if found:
        return found
    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        cand = os.path.join(java_home, "bin", exe_name)
        if os.path.isfile(cand):
            return cand
    return ""


def detect_keytool_with_source() -> Tuple[str, str]:
    """返回 (keytool 路径, 来源标识: 'mini-jre' | 'system' | 'missing')，绝对优先使用同目录 mini-jre。"""
    exe_name = "keytool.exe" if os.name == "nt" else "keytool"
    bundled_jre = detect_bundled_jre_root()
    if bundled_jre:
        kt = os.path.join(bundled_jre, "bin", exe_name)
        if os.path.isfile(kt):
            return kt, "mini-jre"

    # 若未找到同目录 mini-jre，再回退到系统环境
    found = shutil.which("keytool")
    if found:
        return found, "system"

    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        cand = os.path.join(java_home, "bin", exe_name)
        if os.path.isfile(cand):
            return cand, "system"

    candidates_roots = []
    if os.name == "nt":
        prog_files = [
            os.environ.get("ProgramW6432"),
            os.environ.get("ProgramFiles"),
            os.environ.get("ProgramFiles(x86)"),
            os.environ.get("LOCALAPPDATA"),
        ]
        subfolders = [
            "Eclipse Adoptium",
            "Eclipse Foundation",
            "Java",
            "Microsoft",
            "Zulu",
            "Amazon Corretto",
            "BellSoft",
            "JetBrains",
            os.path.join("Android", "Android Studio", "jbr"),
            os.path.join("Android", "Android Studio", "jre"),
        ]
        seen = set()
        for pf in filter(None, prog_files):
            norm_pf = os.path.normcase(os.path.realpath(pf))
            if norm_pf in seen:
                continue
            seen.add(norm_pf)
            for sf in subfolders:
                p = os.path.join(pf, sf)
                if os.path.isdir(p):
                    candidates_roots.append(p)
    else:
        for p in ("/usr/lib/jvm", "/Library/Java/JavaVirtualMachines", "/opt/java"):
            if os.path.isdir(p):
                candidates_roots.append(p)

    for base in candidates_roots:
        direct = os.path.join(base, "bin", exe_name)
        if os.path.isfile(direct):
            return direct, "system"
        base_depth = base.rstrip(os.sep).count(os.sep)
        for root, dirs, files in os.walk(base):
            cur_depth = root.rstrip(os.sep).count(os.sep) - base_depth
            if cur_depth >= 3:
                dirs[:] = []
            for f in files:
                if f.lower() == exe_name.lower():
                    return os.path.join(root, f), "system"
    return "", "missing"


def detect_java_for_keytool(keytool_path: str) -> str:
    """根据当前 keytool 路径或内置 mini-jre 解析对应的 java 可执行文件。"""
    java_name = "java.exe" if os.name == "nt" else "java"
    if keytool_path:
        sibling = os.path.join(os.path.dirname(os.path.abspath(keytool_path)), java_name)
        if os.path.isfile(sibling):
            return sibling
    bundled_jre = detect_bundled_jre_root()
    if bundled_jre:
        cand = os.path.join(bundled_jre, "bin", java_name)
        if os.path.isfile(cand):
            return cand
    return shutil.which("java") or ""


def detect_apksigner_path() -> str:
    """优先查找同目录或打包资源中的 apksigner.jar（可直接用 mini-jre java.exe 运行），其次查找本机 Android SDK。"""
    for base in get_search_base_dirs():
        for rel in (
            "apksigner.jar",
            os.path.join("lib", "apksigner.jar"),
            os.path.join("tools", "apksigner.jar"),
            os.path.join("tools", "lib", "apksigner.jar"),
        ):
            cand = os.path.join(base, rel)
            if os.path.isfile(cand):
                return cand

    which_bat = shutil.which("apksigner")
    if which_bat:
        jar_cand = os.path.join(os.path.dirname(os.path.abspath(which_bat)), "lib", "apksigner.jar")
        if os.path.isfile(jar_cand):
            return jar_cand
        return which_bat

    # 搜索常见 Android SDK build-tools 路径
    sdk_roots = [
        os.environ.get("ANDROID_HOME"),
        os.environ.get("ANDROID_SDK_ROOT"),
        os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk") if os.name == "nt" else None,
    ]
    for sdk in filter(None, sdk_roots):
        bt_dir = os.path.join(sdk, "build-tools")
        if os.path.isdir(bt_dir):
            versions = sorted(os.listdir(bt_dir), reverse=True)
            for ver in versions:
                jar_cand = os.path.join(bt_dir, ver, "lib", "apksigner.jar")
                if os.path.isfile(jar_cand):
                    return jar_cand
    return ""


def build_isolated_env(executable_path: str, extra_secrets: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """构造子进程环境变量：若来自 mini-jre/指定 JDK，则隔离绑定 JAVA_HOME 与 PATH，避免跨电脑受宿主环境干扰。"""
    env = os.environ.copy()
    jre_root = infer_jre_root_from_tool(executable_path)
    if jre_root and os.path.isdir(jre_root):
        bin_dir = os.path.join(jre_root, "bin")
        env["JAVA_HOME"] = jre_root
        env["PATH"] = bin_dir + os.pathsep + env.get("PATH", "")
    if extra_secrets:
        env.update(extra_secrets)
    return env


def make_subprocess_kwargs() -> dict:
    """构造无弹窗子进程参数。"""
    kwargs: dict = {}
    if os.name == "nt":
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0
        kwargs["startupinfo"] = si
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return kwargs


# ==================== 命令构造器（含环境变量安全传密） ====================
@dataclass
class CommandSpec:
    executable: str
    args: List[str]
    env_secrets: Dict[str, str]
    stdin_text: Optional[str] = None
    timeout: int = 45
    title: str = "执行命令"
    on_success: Optional[Callable[["CommandResult"], None]] = None
    post_inspect: Optional[Tuple[str, str, str, Optional[str]]] = None


@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str
    elapsed: float
    cancelled: bool = False
    timed_out: bool = False
    error_message: str = ""
    fingerprints: Optional[List[Dict[str, str]]] = None


class SecretArgBuilder:
    """将密码安全映射到子进程专属环境变量，避免命令行参数明文暴露。"""

    def __init__(self) -> None:
        self._counter = 0
        self.env_secrets: Dict[str, str] = {}
        self.args: List[str] = []

    def add(self, *tokens: str) -> "SecretArgBuilder":
        self.args.extend(tokens)
        return self

    def add_secret(self, flag: str, value: str, prefix: str = "") -> "SecretArgBuilder":
        var_name = f"KT_GUI_SEC_{self._counter}"
        self._counter += 1
        self.env_secrets[var_name] = value
        if prefix:
            # 适配 apksigner 格式: --ks-pass env:KT_GUI_SEC_0
            self.args.extend([flag, f"{prefix}{var_name}"])
        else:
            # 适配 keytool 格式: -storepass:env KT_GUI_SEC_0
            self.args.extend([f"{flag}:env", var_name])
        return self


# ==================== 自定义 UI 组件 ====================
class ColorButton(tk.Button):
    """扁平化彩色按钮：支持悬停高亮及禁用状态外观隔离。"""

    def __init__(
        self,
        master,
        text: str,
        command=None,
        bg_color: str = COLORS["primary"],
        hover_color: str = COLORS["primary_hover"],
        width=None,
        padx: int = 12,
        pady: int = 5,
        font_size: int = 9,
        **kwargs,
    ):
        super().__init__(
            master,
            text=text,
            command=command,
            bg=bg_color,
            fg="#FFFFFF",
            activebackground=hover_color,
            activeforeground="#FFFFFF",
            disabledforeground=COLORS["disabled_fg"],
            relief="flat",
            bd=0,
            cursor="hand2",
            font=(FONT_FAMILY, font_size, "bold"),
            padx=padx,
            pady=pady,
            width=width,
            **kwargs,
        )
        self.default_bg = bg_color
        self.hover_bg = hover_color
        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)

    def _on_enter(self, _event) -> None:
        if str(self["state"]) != "disabled":
            super().config(bg=self.hover_bg)

    def _on_leave(self, _event) -> None:
        if str(self["state"]) != "disabled":
            super().config(bg=self.default_bg)

    def set_enabled(self, enabled: bool) -> None:
        if enabled:
            super().config(state="normal", bg=self.default_bg, cursor="hand2")
        else:
            super().config(state="disabled", bg=COLORS["disabled_bg"], cursor="arrow")


class ScrollableFrame(ttk.Frame):
    """自适应宽度与滚轮的轻量可滚动容器。"""

    def __init__(self, master, bg: str = COLORS["bg_main"], **kwargs):
        super().__init__(master, **kwargs)
        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0, bd=0)
        self.v_scroll = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.inner = ttk.Frame(self.canvas)

        self._window_id = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.canvas.configure(yscrollcommand=self.v_scroll.set)

        self.canvas.pack(side="left", fill="both", expand=True)
        self.v_scroll.pack(side="right", fill="y")

        self.inner.bind("<Configure>", self._on_inner_configure)
        self.canvas.bind("<Configure>", self._on_canvas_configure)
        self.canvas.bind("<Enter>", self._bind_wheel)
        self.canvas.bind("<Leave>", self._unbind_wheel)

    def _on_inner_configure(self, _event) -> None:
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _on_canvas_configure(self, event) -> None:
        self.canvas.itemconfigure(self._window_id, width=event.width)

    def _on_mousewheel(self, event) -> None:
        bbox = self.canvas.bbox("all")
        if not bbox or (bbox[3] - bbox[1]) <= self.canvas.winfo_height():
            return
        if event.delta:
            self.canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")
        elif getattr(event, "num", None) == 4:
            self.canvas.yview_scroll(-3, "units")
        elif getattr(event, "num", None) == 5:
            self.canvas.yview_scroll(3, "units")

    def _bind_wheel(self, _event) -> None:
        self.canvas.bind_all("<MouseWheel>", self._on_mousewheel)
        self.canvas.bind_all("<Button-4>", self._on_mousewheel)
        self.canvas.bind_all("<Button-5>", self._on_mousewheel)

    def _unbind_wheel(self, _event) -> None:
        self.canvas.unbind_all("<MouseWheel>")
        self.canvas.unbind_all("<Button-4>")
        self.canvas.unbind_all("<Button-5>")


# ==================== 主应用程序 ====================
class KeytoolProApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Java Keytool & APK 签名便携工作台 (支持内置 mini-jre 免安装版)")
        self.geometry("1080x820")
        self.minsize(820, 620)
        self.configure(bg=COLORS["bg_main"])

        icon_path = find_app_icon()
        if icon_path:
            try:
                self.iconbitmap(icon_path)
            except Exception:
                pass

        self.result_queue: queue.Queue = queue.Queue()
        self.active_proc: Optional[subprocess.Popen] = None
        self.active_lock = threading.Lock()
        self.cancel_requested = False
        self.is_running = False
        self.task_start_time = 0.0
        self.action_buttons: List[ColorButton] = []
        self.max_log_lines = 4000

        self.current_mode = "standard"  # "standard" | "advanced"
        self.keytool_source = "detecting"

        self._init_shared_vars()
        self._setup_styles()
        self._build_layout()

        # 启动异步工具检测，优先定位同目录 mini-jre
        self._start_async_tool_detection(prefer_bundled=True)
        self.after(50, self._poll_queue)

    def _init_shared_vars(self) -> None:
        default_ks = os.path.join(get_default_desktop_dir(), "release-key.jks")

        # 启动阶段毫秒级先检查同目录 mini-jre
        bundled_jre = detect_bundled_jre_root()
        kt_name = "keytool.exe" if os.name == "nt" else "keytool"
        fast_kt = os.path.join(bundled_jre, "bin", kt_name) if bundled_jre else detect_tool_fast("keytool")
        fast_apksigner = detect_apksigner_path()

        self.var_keytool = tk.StringVar(value=fast_kt)
        self.var_apksigner = tk.StringVar(value=fast_apksigner)
        self.var_kt_version = tk.StringVar(value="正在检测内置 mini-jre 与工具链...")
        self.var_keystore = tk.StringVar(value=default_ks)
        self.var_storetype = tk.StringVar(value=STORETYPE_OPTIONS[0])
        self.var_alias = tk.StringVar(value="androidkey")
        self.var_storepass = tk.StringVar(value="")
        self.var_keypass = tk.StringVar(value="")
        self.var_show_pwd = tk.BooleanVar(value=False)
        self.var_cacerts = tk.BooleanVar(value=False)

        # 生成密钥共用变量
        self.var_alg = tk.StringVar(value=STANDARD_ALGS[0])
        self.var_sigalg = tk.StringVar(value=SIGALG_OPTIONS[0])
        self.var_validity = tk.StringVar(value="10000")
        self.var_startdate = tk.StringVar(value="")
        self.var_signer = tk.StringVar(value="")
        self.var_signer_keypass = tk.StringVar(value="")
        self.var_ext = tk.StringVar(value="")
        self.var_raw_dname = tk.StringVar(value="")
        self.var_extra_args = tk.StringVar(value="")

        # DName 字段
        self.var_cn = tk.StringVar(value="Android Developer")
        self.var_ou = tk.StringVar(value="Mobile App")
        self.var_o = tk.StringVar(value="Personal Studio")
        self.var_l = tk.StringVar(value="")
        self.var_st = tk.StringVar(value="")
        self.var_c = tk.StringVar(value="CN")

        # 日志与交互偏好
        self.var_append_log = tk.BooleanVar(value=False)
        self.var_pwd_strength = tk.StringVar(value="")
        self.var_storepass.trace_add("write", lambda *_: self._refresh_pwd_strength())
        self._refresh_pwd_strength()

        # 指纹提取展示变量
        self.var_fp_md5_compact = tk.StringVar(value="")
        self.var_fp_md5 = tk.StringVar(value="")
        self.var_fp_sha1 = tk.StringVar(value="")
        self.var_fp_sha256 = tk.StringVar(value="")

        # 状态与别名缓存
        self.alias_list: List[str] = []
        self.var_keystore.trace_add("write", lambda *_: self._clear_alias_cache())
        self.status_var = tk.StringVar(value=" ✔ 就绪 - 优先使用同目录 mini-jre，绿色免安装可随身携带")

    def _setup_styles(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")

        default_font = (FONT_FAMILY, 9)
        bold_font = (FONT_FAMILY, 9, "bold")

        style.configure(".", background=COLORS["bg_main"], foreground=COLORS["text_primary"], font=default_font)
        style.configure("TFrame", background=COLORS["bg_main"])
        style.configure("Card.TFrame", background=COLORS["bg_card"])

        style.configure(
            "TLabelframe",
            background=COLORS["bg_card"],
            bordercolor=COLORS["border"],
            relief="solid",
            borderwidth=1,
        )
        style.configure(
            "TLabelframe.Label",
            background=COLORS["bg_card"],
            foreground=COLORS["text_primary"],
            font=bold_font,
        )
        style.configure("TLabel", background=COLORS["bg_card"], foreground="#334155", font=default_font)
        style.configure("Muted.TLabel", background=COLORS["bg_card"], foreground=COLORS["text_muted"], font=(FONT_FAMILY, 8))
        style.configure("Top.TLabel", background=COLORS["bg_card"], foreground=COLORS["text_primary"], font=bold_font)
        style.configure("TCheckbutton", background=COLORS["bg_card"], foreground=COLORS["text_primary"], font=default_font)

        style.configure("TNotebook", background=COLORS["bg_main"], borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            font=bold_font,
            padding=[13, 7],
            background="#E2E8F0",
            foreground="#475569",
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", COLORS["primary"])],
            foreground=[("selected", "#FFFFFF")],
        )

        style.configure("TEntry", fieldbackground=COLORS["bg_subtle"], bordercolor=COLORS["border"], padding=4)
        style.configure("TCombobox", fieldbackground=COLORS["bg_subtle"], bordercolor=COLORS["border"], padding=3)
        style.configure("Horizontal.TProgressbar", troughcolor="#E2E8F0", background=COLORS["primary"])

    # ==================== 界面总布局 ====================
    def _build_layout(self) -> None:
        self._build_header_bar()

        self.paned = ttk.PanedWindow(self, orient="vertical")
        self.paned.pack(fill="both", expand=True, padx=12, pady=(8, 6))

        self.mode_host = ttk.Frame(self.paned)
        self.paned.add(self.mode_host, weight=3)

        self.console_host = ttk.Frame(self.paned)
        self.paned.add(self.console_host, weight=2)

        self._build_standard_view()
        self._build_advanced_view()
        self._build_console_area()
        self._build_status_bar()

        self.switch_mode("standard")

    def _build_header_bar(self) -> None:
        header = tk.Frame(self, bg=COLORS["header_bg"], pady=10, padx=16)
        header.pack(fill="x")

        left = tk.Frame(header, bg=COLORS["header_bg"])
        left.pack(side="left", fill="y")

        tk.Label(
            left,
            text="🔐 Java Keytool & APK 签名便携工作台",
            bg=COLORS["header_bg"],
            fg=COLORS["header_fg"],
            font=(FONT_FAMILY, 12, "bold"),
        ).pack(anchor="w")

        self.lbl_env_badge = tk.Label(
            left,
            textvariable=self.var_kt_version,
            bg=COLORS["header_bg"],
            fg="#94A3B8",
            font=(FONT_FAMILY, 8),
        )
        self.lbl_env_badge.pack(anchor="w", pady=(2, 0))

        right = tk.Frame(header, bg=COLORS["header_bg"])
        right.pack(side="right")

        switch_box = tk.Frame(right, bg="#1E293B", padx=3, pady=3)
        switch_box.pack(side="right")

        self.btn_mode_std = tk.Button(
            switch_box,
            text="⚡ 标准模式 (快速生成)",
            command=lambda: self.switch_mode("standard"),
            relief="flat",
            bd=0,
            padx=12,
            pady=6,
            cursor="hand2",
            font=(FONT_FAMILY, 9, "bold"),
        )
        self.btn_mode_std.pack(side="left", padx=(0, 2))

        self.btn_mode_adv = tk.Button(
            switch_box,
            text="🛠 高级模式 (全功能/自定义)",
            command=lambda: self.switch_mode("advanced"),
            relief="flat",
            bd=0,
            padx=12,
            pady=6,
            cursor="hand2",
            font=(FONT_FAMILY, 9, "bold"),
        )
        self.btn_mode_adv.pack(side="left")

    def switch_mode(self, mode: str) -> None:
        self.current_mode = mode
        if mode == "standard":
            self.adv_frame.pack_forget()
            self.std_scroll.pack(fill="both", expand=True)
            self.btn_mode_std.config(bg=COLORS["success"], fg="#FFFFFF")
            self.btn_mode_adv.config(bg="#1E293B", fg="#CBD5E1")
            if self.var_alg.get() not in STANDARD_ALGS:
                self.var_alg.set(STANDARD_ALGS[0])
            self.status_var.set(" ✔ 标准模式：内置 mini-jre 绿色免安装，一键快速生成密钥与提取指纹")
        else:
            self.std_scroll.pack_forget()
            self.adv_frame.pack(fill="both", expand=True)
            self.btn_mode_adv.config(bg=COLORS["primary"], fg="#FFFFFF")
            self.btn_mode_std.config(bg="#1E293B", fg="#CBD5E1")
            self.status_var.set(" ✔ 高级模式：支持 18 项 keytool 命令、X.509 扩展及 mini-jre 驱动 APK 签名/验签")

    # ==================== 标准模式 (Standard Mode) ====================
    def _build_standard_view(self) -> None:
        self.std_scroll = ScrollableFrame(self.mode_host, bg=COLORS["bg_main"])
        container = self.std_scroll.inner

        # 1. 运行环境（优先显示内置 mini-jre）
        env_card = ttk.LabelFrame(container, text=" ⚙ 运行环境 (优先同目录 mini-jre) ", padding=8)
        env_card.pack(fill="x", pady=(0, 8))

        ttk.Label(env_card, text="keytool:", style="Top.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Entry(env_card, textvariable=self.var_keytool).grid(row=0, column=1, sticky="ew", padx=8)
        ColorButton(
            env_card,
            text="选择路径",
            bg_color=COLORS["neutral"],
            hover_color=COLORS["neutral_hover"],
            command=self.sel_kt,
            pady=3,
        ).grid(row=0, column=2, padx=(0, 4))
        ColorButton(
            env_card,
            text="优先用 mini-jre",
            bg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            command=lambda: self._start_async_tool_detection(prefer_bundled=True),
            pady=3,
        ).grid(row=0, column=3)
        env_card.columnconfigure(1, weight=1)

        # 2. 核心凭据与生成设置
        core_card = ttk.LabelFrame(container, text=" ⚡ 快速配置 APK 签名密钥 (Standard) ", padding=10)
        core_card.pack(fill="x", pady=(0, 8))

        ttk.Label(core_card, text="保存路径:", style="Top.TLabel").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(core_card, textvariable=self.var_keystore).grid(row=0, column=1, columnspan=3, sticky="ew", padx=6, pady=4)
        btn_frm0 = ttk.Frame(core_card, style="Card.TFrame")
        btn_frm0.grid(row=0, column=4, columnspan=2, sticky="ew", pady=4)
        ColorButton(
            btn_frm0, text="浏览...", bg_color=COLORS["primary"], hover_color=COLORS["primary_hover"],
            command=self.sel_ks, pady=3, padx=10
        ).pack(side="left", fill="x", expand=True, padx=(0, 4))
        ColorButton(
            btn_frm0, text="打开目录", bg_color=COLORS["neutral"], hover_color=COLORS["neutral_hover"],
            command=self.open_ks_folder, pady=3, padx=10
        ).pack(side="left", fill="x", expand=True)

        ttk.Label(core_card, text="密钥别名 (Alias):", style="Top.TLabel").grid(row=1, column=0, sticky="w", pady=4)
        alias_box = ttk.Frame(core_card, style="Card.TFrame")
        alias_box.grid(row=1, column=1, sticky="ew", padx=6, pady=4)
        self.cmb_std_alias = ttk.Combobox(alias_box, textvariable=self.var_alias, values=self.alias_list)
        self.cmb_std_alias.pack(side="left", fill="x", expand=True)
        btn_read_std = ColorButton(
            alias_box, text="读取", bg_color=COLORS["teal"], hover_color=COLORS["teal_hover"],
            command=self.cmd_refresh_aliases, pady=2, padx=8
        )
        btn_read_std.pack(side="left", padx=(4, 0))
        self.action_buttons.append(btn_read_std)

        ttk.Label(core_card, text="库格式:", style="Top.TLabel").grid(row=1, column=2, sticky="e", padx=4)
        ttk.Combobox(
            core_card, textvariable=self.var_storetype, values=STORETYPE_OPTIONS, state="readonly", width=18
        ).grid(row=1, column=3, sticky="ew", padx=6, pady=4)

        ttk.Label(core_card, text="加密算法:", style="Top.TLabel").grid(row=1, column=4, sticky="e", padx=4)
        ttk.Combobox(
            core_card, textvariable=self.var_alg, values=STANDARD_ALGS, state="readonly", width=22
        ).grid(row=1, column=5, sticky="ew", padx=(6, 0), pady=4)

        ttk.Label(core_card, text="密钥密码 (>=6位):", style="Top.TLabel").grid(row=2, column=0, sticky="w", pady=4)
        pwd_box = ttk.Frame(core_card, style="Card.TFrame")
        pwd_box.grid(row=2, column=1, columnspan=2, sticky="ew", padx=6, pady=4)
        self.ent_std_pwd = ttk.Entry(pwd_box, textvariable=self.var_storepass, show="*")
        self.ent_std_pwd.pack(side="left", fill="x", expand=True)
        ttk.Checkbutton(
            pwd_box, text="明文", variable=self.var_show_pwd, command=self._sync_pwd_visibility
        ).pack(side="left", padx=4)
        ColorButton(
            pwd_box, text="🎲 随机密码", bg_color=COLORS["purple"], hover_color=COLORS["purple_hover"],
            command=self.fill_random_password, pady=2, padx=8
        ).pack(side="left")

        self.lbl_std_pwd_strength = ttk.Label(core_card, textvariable=self.var_pwd_strength, style="Muted.TLabel")
        self.lbl_std_pwd_strength.grid(row=2, column=3, sticky="w", padx=6)

        ttk.Label(core_card, text="有效期 (天):", style="Top.TLabel").grid(row=2, column=4, sticky="e", padx=4)
        val_box = ttk.Frame(core_card, style="Card.TFrame")
        val_box.grid(row=2, column=5, sticky="ew", padx=(6, 0), pady=4)
        ttk.Entry(val_box, textvariable=self.var_validity, width=8).pack(side="left", fill="x", expand=True)
        for label, days in (("10年", "3650"), ("27年", "10000"), ("50年", "18250")):
            tk.Button(
                val_box,
                text=label,
                command=lambda d=days: self.var_validity.set(d),
                bg="#E2E8F0",
                fg="#334155",
                relief="flat",
                bd=0,
                padx=5,
                pady=2,
                cursor="hand2",
                font=(FONT_FAMILY, 8),
            ).pack(side="left", padx=(3, 0))

        core_card.columnconfigure(1, weight=1)
        core_card.columnconfigure(3, weight=1)
        core_card.columnconfigure(5, weight=1)

        # 3. 开发者/证书所有者信息 (DName)
        dn_card = ttk.LabelFrame(container, text=" 👤 证书所有者信息 (DName - 自动转义逗号等特殊字符) ", padding=10)
        dn_card.pack(fill="x", pady=(0, 8))

        dn_fields = [
            ("姓名/开发者 (CN):", self.var_cn, 0, 0),
            ("组织单位 (OU):", self.var_ou, 0, 2),
            ("公司/组织 (O):", self.var_o, 0, 4),
            ("城市/地区 (L):", self.var_l, 1, 0),
            ("省/州 (ST):", self.var_st, 1, 2),
            ("国家代码 (C):", self.var_c, 1, 4),
        ]
        for label, var, r, c in dn_fields:
            ttk.Label(dn_card, text=label).grid(row=r, column=c, sticky="w", pady=4, padx=(0, 4))
            ttk.Entry(dn_card, textvariable=var).grid(row=r, column=c + 1, sticky="ew", padx=(0, 10), pady=4)
        for col in (1, 3, 5):
            dn_card.columnconfigure(col, weight=1)

        # 4. 标准模式核心操作栏
        act_card = ttk.Frame(container)
        act_card.pack(fill="x", pady=(0, 8))

        btn_std_gen = ColorButton(
            act_card,
            text="⚡ 一键生成 APK 签名密钥 (并自动提取指纹)",
            bg_color=COLORS["success"],
            hover_color=COLORS["success_hover"],
            command=lambda: self.cmd_genkeypair(advanced=False),
            pady=8,
            font_size=10,
        )
        btn_std_gen.pack(fill="x", pady=(0, 6))
        self.action_buttons.append(btn_std_gen)

        sub_acts = ttk.Frame(act_card)
        sub_acts.pack(fill="x")

        b1 = ColorButton(
            sub_acts,
            text="🔍 查看当前密钥库 & 提取指纹",
            bg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            command=self.cmd_quick_inspect_keystore,
        )
        b1.pack(side="left", fill="x", expand=True, padx=(0, 4))
        b2 = ColorButton(
            sub_acts,
            text="📱 解析 APK / 证书文件指纹",
            bg_color=COLORS["purple"],
            hover_color=COLORS["purple_hover"],
            command=self.cmd_quick_inspect_external,
        )
        b2.pack(side="left", fill="x", expand=True, padx=4)
        b3 = ColorButton(
            sub_acts,
            text="📋 复制配置 & Gradle 模板",
            bg_color=COLORS["teal"],
            hover_color=COLORS["teal_hover"],
            command=self.copy_config_summary,
        )
        b3.pack(side="left", fill="x", expand=True, padx=(4, 0))
        self.action_buttons.extend([b1, b2])

        # 5. 自动指纹提取面板
        fp_card = ttk.LabelFrame(container, text=" 🧬 证书指纹速查 (生成/查看后自动填充，可直接一键复制) ", padding=10)
        fp_card.pack(fill="x", pady=(0, 4))
        self._build_fingerprint_grid(fp_card)

    def _build_fingerprint_grid(self, parent) -> None:
        rows = [
            ("MD5 (32位小写 - 微信/支付宝):", self.var_fp_md5_compact),
            ("MD5 (冒号大写):", self.var_fp_md5),
            ("SHA-1 (高德/百度/Google):", self.var_fp_sha1),
            ("SHA-256 (AppLinks/华为):", self.var_fp_sha256),
        ]
        for idx, (label, var) in enumerate(rows):
            ttk.Label(parent, text=label).grid(row=idx, column=0, sticky="w", pady=2)
            ent = ttk.Entry(parent, textvariable=var, state="readonly", font=(MONO_FAMILY, 9))
            ent.grid(row=idx, column=1, sticky="ew", padx=6, pady=2)
            ColorButton(
                parent,
                text="复制",
                bg_color=COLORS["neutral"],
                hover_color=COLORS["neutral_hover"],
                command=lambda v=var, l=label: self._copy_text_var(v, l),
                pady=2,
                padx=8,
            ).grid(row=idx, column=2, pady=2)
        parent.columnconfigure(1, weight=1)

    # ==================== 高级模式 (Advanced Mode) ====================
    def _build_advanced_view(self) -> None:
        self.adv_frame = ttk.Frame(self.mode_host)

        top_frame = ttk.LabelFrame(self.adv_frame, text=" ⚙ 全局密钥库与便携环境配置 ", padding=10)
        top_frame.pack(fill="x", pady=(0, 6))

        ttk.Label(top_frame, text="keytool 路径:", style="Top.TLabel").grid(row=0, column=0, sticky="w", pady=3)
        ttk.Entry(top_frame, textvariable=self.var_keytool).grid(row=0, column=1, columnspan=4, sticky="ew", padx=6, pady=3)
        kt_btns = ttk.Frame(top_frame, style="Card.TFrame")
        kt_btns.grid(row=0, column=5, sticky="ew", pady=3)
        ColorButton(
            kt_btns, text="选择", bg_color=COLORS["neutral"], hover_color=COLORS["neutral_hover"],
            command=self.sel_kt, pady=3, padx=8
        ).pack(side="left", fill="x", expand=True, padx=(0, 3))
        ColorButton(
            kt_btns, text="mini-jre", bg_color=COLORS["primary"], hover_color=COLORS["primary_hover"],
            command=lambda: self._start_async_tool_detection(prefer_bundled=True), pady=3, padx=8
        ).pack(side="left", fill="x", expand=True)

        ttk.Label(top_frame, text="目标 Keystore:", style="Top.TLabel").grid(row=1, column=0, sticky="w", pady=3)
        ttk.Entry(top_frame, textvariable=self.var_keystore).grid(row=1, column=1, columnspan=3, sticky="ew", padx=6, pady=3)

        st_box = ttk.Frame(top_frame, style="Card.TFrame")
        st_box.grid(row=1, column=4, sticky="ew", padx=6, pady=3)
        ttk.Combobox(st_box, textvariable=self.var_storetype, values=STORETYPE_OPTIONS, state="readonly", width=16).pack(
            side="left", fill="x", expand=True
        )
        ttk.Checkbutton(st_box, text="cacerts", variable=self.var_cacerts).pack(side="left", padx=(4, 0))

        ks_btns = ttk.Frame(top_frame, style="Card.TFrame")
        ks_btns.grid(row=1, column=5, sticky="ew", pady=3)
        ColorButton(
            ks_btns, text="浏览", bg_color=COLORS["primary"], hover_color=COLORS["primary_hover"],
            command=self.sel_ks, pady=3, padx=8
        ).pack(side="left", fill="x", expand=True, padx=(0, 3))
        ColorButton(
            ks_btns, text="目录", bg_color=COLORS["neutral"], hover_color=COLORS["neutral_hover"],
            command=self.open_ks_folder, pady=3, padx=8
        ).pack(side="left", fill="x", expand=True)

        ttk.Label(top_frame, text="库密码 (StorePass):", style="Top.TLabel").grid(row=2, column=0, sticky="w", pady=3)
        sp_box = ttk.Frame(top_frame, style="Card.TFrame")
        sp_box.grid(row=2, column=1, sticky="ew", padx=6, pady=3)
        self.ent_adv_storepass = ttk.Entry(sp_box, textvariable=self.var_storepass, show="*")
        self.ent_adv_storepass.pack(side="left", fill="x", expand=True)
        ttk.Checkbutton(sp_box, text="明文", variable=self.var_show_pwd, command=self._sync_pwd_visibility).pack(
            side="left", padx=3
        )
        ColorButton(
            sp_box, text="🎲", bg_color=COLORS["purple"], hover_color=COLORS["purple_hover"],
            command=self.fill_random_password, pady=2, padx=6
        ).pack(side="left")

        ttk.Label(top_frame, text="独立KeyPass(选填):", style="Top.TLabel").grid(row=2, column=2, sticky="e", padx=4)
        self.ent_adv_keypass = ttk.Entry(top_frame, textvariable=self.var_keypass, show="*", width=15)
        self.ent_adv_keypass.grid(row=2, column=3, sticky="ew", padx=6, pady=3)

        al_box = ttk.Frame(top_frame, style="Card.TFrame")
        al_box.grid(row=2, column=4, sticky="ew", padx=6, pady=3)
        ttk.Label(al_box, text="别名:", style="Top.TLabel").pack(side="left", padx=(0, 4))
        self.cmb_adv_alias = ttk.Combobox(al_box, textvariable=self.var_alias, values=self.alias_list)
        self.cmb_adv_alias.pack(side="left", fill="x", expand=True)

        al_btns = ttk.Frame(top_frame, style="Card.TFrame")
        al_btns.grid(row=2, column=5, sticky="ew", pady=3)
        b_ref = ColorButton(
            al_btns, text="读取别名", bg_color=COLORS["teal"], hover_color=COLORS["teal_hover"],
            command=self.cmd_refresh_aliases, pady=3, padx=8
        )
        b_ref.pack(side="left", fill="x", expand=True, padx=(0, 3))
        self.action_buttons.append(b_ref)
        ColorButton(
            al_btns, text="复制配置", bg_color=COLORS["neutral"], hover_color=COLORS["neutral_hover"],
            command=self.copy_config_summary, pady=3, padx=8
        ).pack(side="left", fill="x", expand=True)

        top_frame.columnconfigure(1, weight=2)
        top_frame.columnconfigure(3, weight=1)
        top_frame.columnconfigure(4, weight=2)

        self.notebook = ttk.Notebook(self.adv_frame)
        self.notebook.pack(fill="both", expand=True)

        self._init_tab_generate()
        self._init_tab_inspect()
        self._init_tab_manage()
        self._init_tab_cert_io()
        self._init_tab_apk_tools()

    # ---------- 高级标签页 1：生成密钥 ----------
    def _init_tab_generate(self) -> None:
        scroll = ScrollableFrame(self.notebook, bg=COLORS["bg_main"])
        self.notebook.add(scroll, text=" 🔑 1. 生成密钥 (GenKey) ")
        tab = scroll.inner

        lf1 = ttk.LabelFrame(tab, text=" 生成非对称密钥对 (-genkeypair) [支持自定义算法/签名/扩展/CA签发] ", padding=10)
        lf1.pack(fill="x", pady=(4, 8), padx=4)

        ttk.Label(lf1, text="算法/规格:").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Combobox(lf1, textvariable=self.var_alg, values=list(ASYMMETRIC_ALGS.keys()), state="readonly").grid(
            row=0, column=1, sticky="ew", padx=6, pady=4
        )
        ttk.Label(lf1, text="签名算法 (-sigalg):").grid(row=0, column=2, sticky="e", pady=4)
        ttk.Combobox(lf1, textvariable=self.var_sigalg, values=SIGALG_OPTIONS, state="readonly").grid(
            row=0, column=3, sticky="ew", padx=6, pady=4
        )
        ttk.Label(lf1, text="有效期 (天):").grid(row=0, column=4, sticky="e", pady=4)
        ttk.Entry(lf1, textvariable=self.var_validity, width=12).grid(row=0, column=5, sticky="ew", padx=6, pady=4)

        ttk.Label(lf1, text="起始时间 (-startdate):").grid(row=1, column=0, sticky="w", pady=4)
        ttk.Entry(lf1, textvariable=self.var_startdate).grid(row=1, column=1, sticky="ew", padx=6, pady=4)
        ttk.Label(lf1, text="签发者别名 (-signer):").grid(row=1, column=2, sticky="e", pady=4)
        ttk.Entry(lf1, textvariable=self.var_signer).grid(row=1, column=3, sticky="ew", padx=6, pady=4)
        ttk.Label(lf1, text="Signer密码:").grid(row=1, column=4, sticky="e", pady=4)
        ttk.Entry(lf1, textvariable=self.var_signer_keypass, show="*").grid(row=1, column=5, sticky="ew", padx=6, pady=4)

        ttk.Label(lf1, text="CN (姓名/作者):").grid(row=2, column=0, sticky="w", pady=4)
        ttk.Entry(lf1, textvariable=self.var_cn).grid(row=2, column=1, sticky="ew", padx=6, pady=4)
        ttk.Label(lf1, text="OU (组织单位):").grid(row=2, column=2, sticky="e", pady=4)
        ttk.Entry(lf1, textvariable=self.var_ou).grid(row=2, column=3, sticky="ew", padx=6, pady=4)
        ttk.Label(lf1, text="O (组织名称):").grid(row=2, column=4, sticky="e", pady=4)
        ttk.Entry(lf1, textvariable=self.var_o).grid(row=2, column=5, sticky="ew", padx=6, pady=4)

        ttk.Label(lf1, text="L (城市/地区):").grid(row=3, column=0, sticky="w", pady=4)
        ttk.Entry(lf1, textvariable=self.var_l).grid(row=3, column=1, sticky="ew", padx=6, pady=4)
        ttk.Label(lf1, text="ST (省/州):").grid(row=3, column=2, sticky="e", pady=4)
        ttk.Entry(lf1, textvariable=self.var_st).grid(row=3, column=3, sticky="ew", padx=6, pady=4)
        ttk.Label(lf1, text="C (国家代码):").grid(row=3, column=4, sticky="e", pady=4)
        ttk.Entry(lf1, textvariable=self.var_c).grid(row=3, column=5, sticky="ew", padx=6, pady=4)

        ttk.Label(lf1, text="X.509 扩展 (-ext):").grid(row=4, column=0, sticky="w", pady=4)
        ext_box = ttk.Frame(lf1, style="Card.TFrame")
        ext_box.grid(row=4, column=1, columnspan=5, sticky="ew", padx=6, pady=4)
        ttk.Entry(ext_box, textvariable=self.var_ext).pack(side="left", fill="x", expand=True)
        self.cmb_ext_preset = ttk.Combobox(ext_box, values=list(EXT_PRESET_MAP.keys()), state="readonly", width=30)
        self.cmb_ext_preset.set("插入常用 -ext 扩展预设...")
        self.cmb_ext_preset.pack(side="left", padx=(6, 0))
        self.cmb_ext_preset.bind("<<ComboboxSelected>>", self._on_ext_preset)

        ttk.Label(lf1, text="原始 DName 覆盖:").grid(row=5, column=0, sticky="w", pady=4)
        ttk.Entry(lf1, textvariable=self.var_raw_dname).grid(row=5, column=1, columnspan=2, sticky="ew", padx=6, pady=4)
        ttk.Label(lf1, text="追加 CLI 参数:").grid(row=5, column=3, sticky="e", pady=4)
        ttk.Entry(lf1, textvariable=self.var_extra_args).grid(row=5, column=4, columnspan=2, sticky="ew", padx=6, pady=4)

        for col in (1, 3, 5):
            lf1.columnconfigure(col, weight=1)

        b_gen = ColorButton(
            lf1,
            text="✔ 执行 -genkeypair 生成密钥对与自签名/CA签发证书",
            bg_color=COLORS["success"],
            hover_color=COLORS["success_hover"],
            command=lambda: self.cmd_genkeypair(advanced=True),
        )
        b_gen.grid(row=6, column=0, columnspan=6, sticky="ew", pady=(8, 2))
        self.action_buttons.append(b_gen)

        bottom_row = ttk.Frame(tab)
        bottom_row.pack(fill="x", padx=4)

        lf_left = ttk.LabelFrame(bottom_row, text=" 生成对称密钥 (-genseckey) [需 PKCS12 格式] ", padding=10)
        lf_left.pack(side="left", fill="both", expand=True, padx=(0, 4))
        ttk.Label(lf_left, text="算法规格:").grid(row=0, column=0, sticky="w", pady=4)
        self.var_sec_alg = tk.StringVar(value="AES-256")
        ttk.Combobox(lf_left, textvariable=self.var_sec_alg, values=list(SYMMETRIC_ALGS.keys()), state="readonly").grid(
            row=0, column=1, sticky="ew", padx=6, pady=4
        )
        b_sec = ColorButton(
            lf_left, text="生成对称密钥", bg_color=COLORS["primary"], hover_color=COLORS["primary_hover"],
            command=self.cmd_genseckey
        )
        b_sec.grid(row=0, column=2, padx=2)
        self.action_buttons.append(b_sec)
        lf_left.columnconfigure(1, weight=1)

        lf_right = ttk.LabelFrame(bottom_row, text=" 导入口令短语 (-importpass) [需 PKCS12 格式] ", padding=10)
        lf_right.pack(side="right", fill="both", expand=True, padx=(4, 0))
        ttk.Label(lf_right, text="要保存的口令:").grid(row=0, column=0, sticky="w", pady=4)
        self.var_imppass = tk.StringVar(value="")
        ttk.Entry(lf_right, textvariable=self.var_imppass, show="*").grid(row=0, column=1, sticky="ew", padx=6, pady=4)
        b_imp = ColorButton(
            lf_right, text="导入口令", bg_color=COLORS["purple"], hover_color=COLORS["purple_hover"],
            command=self.cmd_importpass
        )
        b_imp.grid(row=0, column=2, padx=2)
        self.action_buttons.append(b_imp)
        lf_right.columnconfigure(1, weight=1)

    # ---------- 高级标签页 2：查看与诊断 ----------
    def _init_tab_inspect(self) -> None:
        scroll = ScrollableFrame(self.notebook, bg=COLORS["bg_main"])
        self.notebook.add(scroll, text=" 🔍 2. 查看与诊断 (Inspect) ")
        tab = scroll.inner

        lf1 = ttk.LabelFrame(tab, text=" 密钥库条目与系统 TLS 诊断 ", padding=10)
        lf1.pack(fill="x", pady=(4, 8), padx=4)

        opt_bar = ttk.Frame(lf1, style="Card.TFrame")
        opt_bar.grid(row=0, column=0, columnspan=4, sticky="ew", pady=(0, 6))
        self.var_list_only_alias = tk.BooleanVar(value=False)
        ttk.Checkbutton(opt_bar, text="仅查询当前指定 Alias 条目 (-alias)", variable=self.var_list_only_alias).pack(side="left")

        btns = [
            ("📋 查看详情与指纹 (-list -v)", COLORS["success"], COLORS["success_hover"], lambda: self.cmd_list(rfc=False)),
            ("📄 输出 RFC/PEM (-list -rfc)", COLORS["primary"], COLORS["primary_hover"], lambda: self.cmd_list(rfc=True)),
            ("🛡 TLS 安全信息 (-showinfo)", COLORS["purple"], COLORS["purple_hover"], self.cmd_showinfo),
            ("ℹ Keytool 版本 (-version)", COLORS["neutral"], COLORS["neutral_hover"], self.cmd_version),
        ]
        for idx, (text, bg, hbg, fn) in enumerate(btns):
            b = ColorButton(lf1, text=text, bg_color=bg, hover_color=hbg, command=fn)
            b.grid(row=1, column=idx, sticky="ew", padx=3, pady=3)
            self.action_buttons.append(b)
            lf1.columnconfigure(idx, weight=1)

        lf2 = ttk.LabelFrame(tab, text=" 外部证书 / APK / HTTPS 服务器 / CSR / CRL 解析 (-printcert*) ", padding=10)
        lf2.pack(fill="x", padx=4, pady=(0, 8))

        ttk.Label(lf2, text="本地文件 (-file/-jarfile):").grid(row=0, column=0, sticky="w", pady=4)
        self.var_extfile = tk.StringVar(value="")
        ttk.Entry(lf2, textvariable=self.var_extfile).grid(row=0, column=1, sticky="ew", padx=6, pady=4)
        ColorButton(
            lf2, text="选择文件...", bg_color=COLORS["neutral"], hover_color=COLORS["neutral_hover"],
            command=self.sel_extfile, pady=3
        ).grid(row=0, column=2, sticky="ew", pady=4)

        ttk.Label(lf2, text="HTTPS 站点 (-sslserver):").grid(row=1, column=0, sticky="w", pady=4)
        self.var_sslserver = tk.StringVar(value="www.baidu.com:443")
        ttk.Entry(lf2, textvariable=self.var_sslserver).grid(row=1, column=1, sticky="ew", padx=6, pady=4)

        opt2 = ttk.Frame(lf2, style="Card.TFrame")
        opt2.grid(row=1, column=2, sticky="w")
        self.var_print_rfc = tk.BooleanVar(value=False)
        ttk.Checkbutton(opt2, text="RFC(PEM)", variable=self.var_print_rfc).pack(side="left")

        btn_sub = ttk.Frame(lf2, style="Card.TFrame")
        btn_sub.grid(row=2, column=0, columnspan=3, sticky="ew", pady=(6, 2))

        ext_btns = [
            ("🔍 证书文件 (-printcert)", COLORS["primary"], COLORS["primary_hover"], lambda: self.cmd_printcert("file")),
            ("📱 APK/JAR签名 (-jarfile)", COLORS["success"], COLORS["success_hover"], lambda: self.cmd_printcert("jarfile")),
            ("🌐 SSL 站点证书 (-sslserver)", COLORS["teal"], COLORS["teal_hover"], lambda: self.cmd_printcert("sslserver")),
            ("📝 CSR 请求 (-printcertreq)", COLORS["purple"], COLORS["purple_hover"], self.cmd_printcertreq),
            ("🚫 CRL 吊销列表 (-printcrl)", COLORS["warning"], COLORS["warning_hover"], self.cmd_printcrl),
        ]
        for text, bg, hbg, fn in ext_btns:
            b = ColorButton(btn_sub, text=text, bg_color=bg, hover_color=hbg, command=fn, padx=8)
            b.pack(side="left", fill="x", expand=True, padx=2)
            self.action_buttons.append(b)

        lf2.columnconfigure(1, weight=1)

    # ---------- 高级标签页 3：库与条目管理 ----------
    def _init_tab_manage(self) -> None:
        scroll = ScrollableFrame(self.notebook, bg=COLORS["bg_main"])
        self.notebook.add(scroll, text=" 🛠 3. 库与条目管理 (Manage) ")
        tab = scroll.inner

        lf = ttk.LabelFrame(tab, text=" 针对顶部【目标 Keystore】与【操作别名】进行变更维护 ", padding=12)
        lf.pack(fill="x", padx=4, pady=4)

        ttk.Label(lf, text="更改条目别名 (-changealias):").grid(row=0, column=0, sticky="w", pady=6)
        ttk.Label(lf, text="目标新别名:").grid(row=0, column=1, sticky="e", padx=4)
        self.var_newalias = tk.StringVar(value="")
        ttk.Entry(lf, textvariable=self.var_newalias).grid(row=0, column=2, sticky="ew", padx=6, pady=6)
        b_ca = ColorButton(
            lf, text="执行更改别名", bg_color=COLORS["primary"], hover_color=COLORS["primary_hover"],
            command=self.cmd_changealias
        )
        b_ca.grid(row=0, column=3, sticky="ew", padx=4, pady=6)
        self.action_buttons.append(b_ca)

        ttk.Label(lf, text="修改密钥库总密码 (-storepasswd):").grid(row=1, column=0, sticky="w", pady=6)
        ttk.Label(lf, text="设置新库密码:").grid(row=1, column=1, sticky="e", padx=4)
        sp_frm = ttk.Frame(lf, style="Card.TFrame")
        sp_frm.grid(row=1, column=2, sticky="ew", padx=6, pady=6)
        self.var_new_storepass = tk.StringVar(value="")
        ttk.Entry(sp_frm, textvariable=self.var_new_storepass, show="*").pack(side="left", fill="x", expand=True)
        self.var_sync_storepass = tk.BooleanVar(value=True)
        ttk.Checkbutton(sp_frm, text="成功后同步顶部密码", variable=self.var_sync_storepass).pack(side="left", padx=(6, 0))
        b_sp = ColorButton(
            lf, text="执行修改库密码", bg_color=COLORS["warning"], hover_color=COLORS["warning_hover"],
            command=self.cmd_storepasswd
        )
        b_sp.grid(row=1, column=3, sticky="ew", padx=4, pady=6)
        self.action_buttons.append(b_sp)

        ttk.Label(lf, text="修改条目独立密码 (-keypasswd):").grid(row=2, column=0, sticky="w", pady=6)
        ttk.Label(lf, text="旧密码 / 新密码:").grid(row=2, column=1, sticky="e", padx=4)
        kp_frm = ttk.Frame(lf, style="Card.TFrame")
        kp_frm.grid(row=2, column=2, sticky="ew", padx=6, pady=6)
        self.var_old_kp = tk.StringVar(value="")
        self.var_new_kp = tk.StringVar(value="")
        ttk.Entry(kp_frm, textvariable=self.var_old_kp, show="*").pack(side="left", fill="x", expand=True, padx=(0, 4))
        ttk.Entry(kp_frm, textvariable=self.var_new_kp, show="*").pack(side="left", fill="x", expand=True, padx=(4, 0))
        b_kp = ColorButton(
            lf, text="执行修改条目密码", bg_color=COLORS["warning"], hover_color=COLORS["warning_hover"],
            command=self.cmd_keypasswd
        )
        b_kp.grid(row=2, column=3, sticky="ew", padx=4, pady=6)
        self.action_buttons.append(b_kp)

        ttk.Label(
            lf,
            text="提示：旧密码留空时默认使用顶部【独立KeyPass】或【库密码】；注意 PKCS12 格式不支持与库密码不同的条目密码。",
            style="Muted.TLabel",
        ).grid(row=3, column=0, columnspan=4, sticky="w", pady=(0, 6))

        ttk.Label(lf, text="危险操作 (-delete):").grid(row=4, column=0, sticky="w", pady=(8, 4))
        b_del = ColorButton(
            lf,
            text="🗑 从密钥库中永久删除当前指定别名条目 (-delete)",
            bg_color=COLORS["danger"],
            hover_color=COLORS["danger_hover"],
            command=self.cmd_delete,
        )
        b_del.grid(row=4, column=1, columnspan=3, sticky="ew", padx=4, pady=(8, 4))
        self.action_buttons.append(b_del)

        lf.columnconfigure(2, weight=1)

    # ---------- 高级标签页 4：导入导出与签发 ----------
    def _init_tab_cert_io(self) -> None:
        scroll = ScrollableFrame(self.notebook, bg=COLORS["bg_main"])
        self.notebook.add(scroll, text=" 🔄 4. 导入导出与签发 (Cert & IO) ")
        tab = scroll.inner

        lf1 = ttk.LabelFrame(tab, text=" 证书导出 (-exportcert) / 导入 (-importcert) / 生成请求 (-certreq) ", padding=10)
        lf1.pack(fill="x", padx=4, pady=(4, 8))

        ttk.Label(lf1, text="证书/CSR 文件路径:").grid(row=0, column=0, sticky="w", pady=4)
        self.var_iofile = tk.StringVar(value=os.path.join(get_default_desktop_dir(), "cert_file.cer"))
        ttk.Entry(lf1, textvariable=self.var_iofile).grid(row=0, column=1, columnspan=2, sticky="ew", padx=6, pady=4)
        ColorButton(
            lf1, text="选择路径...", bg_color=COLORS["neutral"], hover_color=COLORS["neutral_hover"],
            command=self.sel_iofile, pady=3
        ).grid(row=0, column=3, sticky="ew", pady=4)

        ttk.Label(lf1, text="导入用目标别名(防覆盖):").grid(row=1, column=0, sticky="w", pady=4)
        self.var_import_alias = tk.StringVar(value="")
        ttk.Entry(lf1, textvariable=self.var_import_alias).grid(row=1, column=1, sticky="ew", padx=6, pady=4)

        io_opts = ttk.Frame(lf1, style="Card.TFrame")
        io_opts.grid(row=1, column=2, columnspan=2, sticky="w", padx=4)
        self.var_export_rfc = tk.BooleanVar(value=True)
        self.var_import_trustca = tk.BooleanVar(value=True)
        self.var_import_noprompt = tk.BooleanVar(value=True)
        ttk.Checkbutton(io_opts, text="导出为PEM(-rfc)", variable=self.var_export_rfc).pack(side="left", padx=4)
        ttk.Checkbutton(io_opts, text="-trustcacerts", variable=self.var_import_trustca).pack(side="left", padx=4)
        ttk.Checkbutton(io_opts, text="-noprompt", variable=self.var_import_noprompt).pack(side="left", padx=4)

        btn_grid = ttk.Frame(lf1, style="Card.TFrame")
        btn_grid.grid(row=2, column=0, columnspan=4, sticky="ew", pady=(6, 2))
        b_exp = ColorButton(
            btn_grid, text="📤 导出证书 (-exportcert)", bg_color=COLORS["primary"], hover_color=COLORS["primary_hover"],
            command=self.cmd_exportcert
        )
        b_exp.pack(side="left", fill="x", expand=True, padx=(0, 3))
        b_imp_c = ColorButton(
            btn_grid, text="📥 导入证书 (-importcert)", bg_color=COLORS["purple"], hover_color=COLORS["purple_hover"],
            command=self.cmd_importcert
        )
        b_imp_c.pack(side="left", fill="x", expand=True, padx=3)
        b_csr = ColorButton(
            btn_grid, text="📝 生成 CSR (-certreq)", bg_color=COLORS["teal"], hover_color=COLORS["teal_hover"],
            command=self.cmd_certreq
        )
        b_csr.pack(side="left", fill="x", expand=True, padx=(3, 0))
        self.action_buttons.extend([b_exp, b_imp_c, b_csr])
        lf1.columnconfigure(1, weight=1)

        lf_ca = ttk.LabelFrame(tab, text=" 使用当前库内 Alias 作为 CA 签发 CSR 证书 (-gencert) ", padding=10)
        lf_ca.pack(fill="x", padx=4, pady=(0, 8))

        self.var_gencert_in = tk.StringVar(value="")
        self.var_gencert_out = tk.StringVar(value=os.path.join(get_default_desktop_dir(), "signed.cer"))
        self.var_gencert_days = tk.StringVar(value="365")
        self.var_gencert_ext = tk.StringVar(value="")
        self.var_gencert_rfc = tk.BooleanVar(value=True)

        ttk.Label(lf_ca, text="输入 CSR (.csr):").grid(row=0, column=0, sticky="w", pady=3)
        ttk.Entry(lf_ca, textvariable=self.var_gencert_in).grid(row=0, column=1, sticky="ew", padx=6, pady=3)
        ColorButton(
            lf_ca, text="选CSR", bg_color=COLORS["neutral"], hover_color=COLORS["neutral_hover"],
            command=self.sel_gencert_in, pady=2
        ).grid(row=0, column=2, pady=3)

        ttk.Label(lf_ca, text="签发有效期(天):").grid(row=0, column=3, sticky="e", padx=4)
        ttk.Entry(lf_ca, textvariable=self.var_gencert_days, width=10).grid(row=0, column=4, sticky="ew", padx=4)

        ttk.Label(lf_ca, text="输出证书 (.cer):").grid(row=1, column=0, sticky="w", pady=3)
        ttk.Entry(lf_ca, textvariable=self.var_gencert_out).grid(row=1, column=1, sticky="ew", padx=6, pady=3)
        ColorButton(
            lf_ca, text="保存位置", bg_color=COLORS["neutral"], hover_color=COLORS["neutral_hover"],
            command=self.sel_gencert_out, pady=2
        ).grid(row=1, column=2, pady=3)

        ttk.Label(lf_ca, text="X.509 扩展(-ext):").grid(row=1, column=3, sticky="e", padx=4)
        ttk.Entry(lf_ca, textvariable=self.var_gencert_ext).grid(row=1, column=4, sticky="ew", padx=4)

        b_gc = ColorButton(
            lf_ca, text="🏅 执行签发证书 (-gencert)", bg_color=COLORS["warning"], hover_color=COLORS["warning_hover"],
            command=self.cmd_gencert
        )
        b_gc.grid(row=2, column=0, columnspan=4, sticky="ew", pady=(6, 2))
        ttk.Checkbutton(lf_ca, text="输出 RFC(PEM)", variable=self.var_gencert_rfc).grid(row=2, column=4, sticky="w", padx=6)
        self.action_buttons.append(b_gc)
        lf_ca.columnconfigure(1, weight=1)
        lf_ca.columnconfigure(4, weight=1)

        lf2 = ttk.LabelFrame(tab, text=" 密钥库转换与条目迁移 (-importkeystore) [支持 JKS ↔ PKCS12 / 指定别名 / 修改目标密码] ", padding=10)
        lf2.pack(fill="x", padx=4, pady=(0, 6))

        self.var_dest_ks = tk.StringVar(value=os.path.join(get_default_desktop_dir(), "converted-key.p12"))
        self.var_dest_type = tk.StringVar(value="PKCS12")
        self.var_dest_pass = tk.StringVar(value="")
        self.var_mig_srcalias = tk.StringVar(value="")
        self.var_mig_destalias = tk.StringVar(value="")

        ttk.Label(lf2, text="目标新文件路径:").grid(row=0, column=0, sticky="w", pady=3)
        ttk.Entry(lf2, textvariable=self.var_dest_ks).grid(row=0, column=1, columnspan=2, sticky="ew", padx=6, pady=3)
        ColorButton(
            lf2, text="选择...", bg_color=COLORS["neutral"], hover_color=COLORS["neutral_hover"],
            command=self.sel_dest_ks, pady=2
        ).grid(row=0, column=3, pady=3)

        ttk.Label(lf2, text="目标格式:").grid(row=0, column=4, sticky="e", padx=4)
        ttk.Combobox(lf2, textvariable=self.var_dest_type, values=["PKCS12", "JKS"], state="readonly", width=10).grid(
            row=0, column=5, sticky="ew", padx=4
        )

        ttk.Label(lf2, text="目标新密码(空=同源):").grid(row=1, column=0, sticky="w", pady=3)
        ttk.Entry(lf2, textvariable=self.var_dest_pass, show="*").grid(row=1, column=1, sticky="ew", padx=6, pady=3)
        ttk.Label(lf2, text="仅迁移源别名(选填):").grid(row=1, column=2, sticky="e", padx=4)
        ttk.Entry(lf2, textvariable=self.var_mig_srcalias).grid(row=1, column=3, sticky="ew", padx=4, pady=3)
        ttk.Label(lf2, text="新别名(选填):").grid(row=1, column=4, sticky="e", padx=4)
        ttk.Entry(lf2, textvariable=self.var_mig_destalias).grid(row=1, column=5, sticky="ew", padx=4, pady=3)

        b_mig = ColorButton(
            lf2,
            text="🔄 立即转换 / 迁移密钥库 (-importkeystore)",
            bg_color=COLORS["success"],
            hover_color=COLORS["success_hover"],
            command=self.cmd_importkeystore,
        )
        b_mig.grid(row=2, column=0, columnspan=6, sticky="ew", pady=(6, 2))
        self.action_buttons.append(b_mig)
        lf2.columnconfigure(1, weight=1)
        lf2.columnconfigure(3, weight=1)
        lf2.columnconfigure(5, weight=1)

    # ---------- 高级标签页 5：APK 签名与指纹助手 ----------
    def _init_tab_apk_tools(self) -> None:
        scroll = ScrollableFrame(self.notebook, bg=COLORS["bg_main"])
        self.notebook.add(scroll, text=" 📱 5. APK 签名与指纹工具 ")
        tab = scroll.inner

        lf_fp = ttk.LabelFrame(tab, text=" 🧬 指纹一键提取 (含现代 JDK 默认隐藏的 32 位小写 MD5) ", padding=10)
        lf_fp.pack(fill="x", padx=4, pady=(4, 8))

        btn_bar = ttk.Frame(lf_fp, style="Card.TFrame")
        btn_bar.pack(fill="x", pady=(0, 8))
        b_fp1 = ColorButton(
            btn_bar, text="🔑 提取当前 Keystore + Alias 指纹", bg_color=COLORS["primary"], hover_color=COLORS["primary_hover"],
            command=self.cmd_extract_keystore_fingerprints
        )
        b_fp1.pack(side="left", fill="x", expand=True, padx=(0, 4))
        b_fp2 = ColorButton(
            btn_bar, text="📄 从外部 .cer/.pem 提取指纹", bg_color=COLORS["purple"], hover_color=COLORS["purple_hover"],
            command=self.cmd_extract_certfile_fingerprints
        )
        b_fp2.pack(side="left", fill="x", expand=True, padx=4)
        b_fp3 = ColorButton(
            btn_bar, text="📋 生成 Gradle signingConfigs", bg_color=COLORS["teal"], hover_color=COLORS["teal_hover"],
            command=self.cmd_copy_gradle_snippet
        )
        b_fp3.pack(side="left", fill="x", expand=True, padx=(4, 0))
        self.action_buttons.extend([b_fp1, b_fp2])

        fp_grid = ttk.Frame(lf_fp, style="Card.TFrame")
        fp_grid.pack(fill="x")
        self._build_fingerprint_grid(fp_grid)

        lf_apk = ttk.LabelFrame(tab, text=" 📦 APK 签名与验签 (可直接由 mini-jre java.exe -jar apksigner.jar 驱动) ", padding=10)
        lf_apk.pack(fill="x", padx=4, pady=(0, 6))

        ttk.Label(lf_apk, text="apksigner (.jar/.bat):").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(lf_apk, textvariable=self.var_apksigner).grid(row=0, column=1, sticky="ew", padx=6, pady=4)
        ColorButton(
            lf_apk, text="选择 apksigner...", bg_color=COLORS["neutral"], hover_color=COLORS["neutral_hover"],
            command=self.sel_apksigner_file, pady=3
        ).grid(row=0, column=2, pady=4)

        ttk.Label(lf_apk, text="目标 APK 文件:").grid(row=1, column=0, sticky="w", pady=4)
        self.var_apk_path = tk.StringVar(value="")
        ttk.Entry(lf_apk, textvariable=self.var_apk_path).grid(row=1, column=1, sticky="ew", padx=6, pady=4)
        ColorButton(
            lf_apk, text="选择 APK...", bg_color=COLORS["neutral"], hover_color=COLORS["neutral_hover"],
            command=self.sel_apk_file, pady=3
        ).grid(row=1, column=2, pady=4)

        sig_opts = ttk.Frame(lf_apk, style="Card.TFrame")
        sig_opts.grid(row=2, column=0, columnspan=3, sticky="w", pady=(2, 4))
        self.var_sign_v1 = tk.BooleanVar(value=True)
        self.var_sign_v2 = tk.BooleanVar(value=True)
        self.var_sign_v3 = tk.BooleanVar(value=True)
        self.var_min_sdk = tk.StringVar(value="")
        ttk.Label(sig_opts, text="签名方案:").pack(side="left", padx=(0, 6))
        ttk.Checkbutton(sig_opts, text="V1 (JAR)", variable=self.var_sign_v1).pack(side="left", padx=4)
        ttk.Checkbutton(sig_opts, text="V2", variable=self.var_sign_v2).pack(side="left", padx=4)
        ttk.Checkbutton(sig_opts, text="V3", variable=self.var_sign_v3).pack(side="left", padx=4)
        ttk.Label(sig_opts, text="  --min-sdk-version(空=自动):").pack(side="left", padx=(10, 4))
        ttk.Entry(sig_opts, textvariable=self.var_min_sdk, width=6).pack(side="left")

        apk_btns = ttk.Frame(lf_apk, style="Card.TFrame")
        apk_btns.grid(row=3, column=0, columnspan=3, sticky="ew", pady=(4, 2))
        b_sign = ColorButton(
            apk_btns,
            text="✍ 使用顶部 Keystore 签名 APK (V1/V2/V3)",
            bg_color=COLORS["warning"],
            hover_color=COLORS["warning_hover"],
            command=self.cmd_apksigner_sign,
        )
        b_sign.pack(side="left", fill="x", expand=True, padx=(0, 4))
        b_av1 = ColorButton(
            apk_btns,
            text="🛡 验证 APK 签名与证书 (verify)",
            bg_color=COLORS["success"],
            hover_color=COLORS["success_hover"],
            command=self.cmd_apksigner_verify,
        )
        b_av1.pack(side="left", fill="x", expand=True, padx=4)
        b_av2 = ColorButton(
            apk_btns,
            text="🔍 keytool -jarfile 提取证书",
            bg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            command=self.cmd_apk_jarfile_cert,
        )
        b_av2.pack(side="left", fill="x", expand=True, padx=(4, 0))
        self.action_buttons.extend([b_sign, b_av1, b_av2])
        lf_apk.columnconfigure(1, weight=1)

    # ==================== 控制台日志与状态栏 ====================
    def _build_console_area(self) -> None:
        out_frame = ttk.LabelFrame(self.console_host, text=" 💻 控制台实时输出日志 (敏感密码自动脱敏) ", padding=8)
        out_frame.pack(fill="both", expand=True)

        tool_bar = ttk.Frame(out_frame, style="Card.TFrame")
        tool_bar.pack(fill="x", pady=(0, 6))

        self.progress = ttk.Progressbar(tool_bar, mode="indeterminate", length=110)
        self.progress.pack(side="left", padx=(0, 8))

        self.lbl_task_state = ttk.Label(tool_bar, text="空闲", foreground=COLORS["text_muted"])
        self.lbl_task_state.pack(side="left", padx=(0, 8))

        self.btn_cancel = ColorButton(
            tool_bar, text="⏹ 中止", bg_color=COLORS["danger"], hover_color=COLORS["danger_hover"],
            command=self.cancel_running_task, pady=2, padx=8
        )
        self.btn_cancel.pack(side="left", padx=(0, 8))
        self.btn_cancel.set_enabled(False)

        ttk.Checkbutton(tool_bar, text="保留历史日志", variable=self.var_append_log).pack(side="left")

        ColorButton(
            tool_bar, text="清空", bg_color=COLORS["neutral"], hover_color=COLORS["neutral_hover"],
            command=self.clear_log, pady=2, padx=8
        ).pack(side="right", padx=2)
        ColorButton(
            tool_bar, text="导出日志", bg_color=COLORS["teal"], hover_color=COLORS["teal_hover"],
            command=self.export_log, pady=2, padx=8
        ).pack(side="right", padx=2)
        ColorButton(
            tool_bar, text="复制全部", bg_color=COLORS["primary"], hover_color=COLORS["primary_hover"],
            command=self.copy_log, pady=2, padx=8
        ).pack(side="right", padx=2)

        term_container = tk.Frame(out_frame, bg=COLORS["term_bg"])
        term_container.pack(fill="both", expand=True)

        self.txt_out = tk.Text(
            term_container,
            height=9,
            font=(MONO_FAMILY, 10),
            bg=COLORS["term_bg"],
            fg=COLORS["term_fg"],
            insertbackground="#FFFFFF",
            relief="flat",
            padx=10,
            pady=8,
            wrap="word",
        )
        scroll = ttk.Scrollbar(term_container, command=self.txt_out.yview)
        self.txt_out.configure(yscrollcommand=scroll.set)
        self.txt_out.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

        self.txt_out.tag_config("cmd", foreground="#38BDF8", font=(MONO_FAMILY, 10, "bold"))
        self.txt_out.tag_config("success", foreground="#4ADE80")
        self.txt_out.tag_config("warn", foreground="#FBBF24")
        self.txt_out.tag_config("error", foreground="#F87171")
        self.txt_out.tag_config("info", foreground="#A78BFA")
        self.txt_out.tag_config("normal", foreground="#E2E8F0")

    def _build_status_bar(self) -> None:
        self.lbl_status = tk.Label(
            self,
            textvariable=self.status_var,
            anchor="w",
            bg="#E2E8F0",
            fg="#334155",
            font=(FONT_FAMILY, 9, "bold"),
            pady=5,
            padx=12,
        )
        self.lbl_status.pack(fill="x", side="bottom")

    # ==================== 异步环境探测与任务调度 ====================
    def _start_async_tool_detection(self, prefer_bundled: bool = True) -> None:
        self.var_kt_version.set("正在后台检测同目录 mini-jre 与可用工具...")
        threading.Thread(target=self._detect_tools_worker, args=(prefer_bundled,), daemon=True).start()

    def _detect_tools_worker(self, prefer_bundled: bool) -> None:
        current_kt = self.var_keytool.get().strip()
        if prefer_bundled or not current_kt or not os.path.isfile(current_kt):
            kt, source = detect_keytool_with_source()
        else:
            kt = current_kt
            bundled_root = detect_bundled_jre_root()
            source = "mini-jre" if (bundled_root and os.path.normcase(os.path.realpath(kt)).startswith(os.path.normcase(os.path.realpath(bundled_root)))) else "manual"

        apksigner = self.var_apksigner.get().strip()
        if not apksigner or not os.path.isfile(apksigner):
            apksigner = detect_apksigner_path()

        ver_text = ""
        if kt and os.path.isfile(kt):
            try:
                p = subprocess.run(
                    [kt, "-version"],
                    capture_output=True,
                    env=build_isolated_env(kt),
                    timeout=5,
                    **make_subprocess_kwargs(),
                )
                lines = decode_process_output(p.stdout + p.stderr).strip().splitlines()
                ver_text = lines[0] if lines else "keytool 已定位"
            except Exception:
                ver_text = "keytool 已定位"
        self.result_queue.put(("tools_detected", (kt, source, ver_text, apksigner)))

    def _submit_command(self, spec: CommandSpec) -> None:
        if self.is_running:
            messagebox.showwarning("任务进行中", "当前有命令正在后台执行，请稍候或点击【中止】。")
            return
        if not spec.executable or not os.path.isfile(spec.executable):
            messagebox.showerror("环境错误", f"未找到可执行文件：\n{spec.executable or '(空)'}")
            return

        self.is_running = True
        self.cancel_requested = False
        self.task_start_time = time.monotonic()
        self._set_running_ui(True, spec.title)

        clear = not self.var_append_log.get()
        preview = build_masked_command_preview(spec.executable, spec.args)
        self.log_output(f"$ {preview}\n" + "-" * 72 + "\n", tag="cmd", clear=clear)

        threading.Thread(target=self._run_command_worker, args=(spec,), daemon=True).start()

    def _run_command_worker(self, spec: CommandSpec) -> None:
        t0 = time.monotonic()
        env = build_isolated_env(spec.executable, spec.env_secrets)
        cmd = [spec.executable] + spec.args
        kw = make_subprocess_kwargs()

        proc: Optional[subprocess.Popen] = None
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE if spec.stdin_text is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                **kw,
            )
            with self.active_lock:
                self.active_proc = proc

            stdin_bytes = spec.stdin_text.encode("utf-8") if spec.stdin_text is not None else None
            timed_out = False
            try:
                out_b, err_b = proc.communicate(input=stdin_bytes, timeout=spec.timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                proc.kill()
                out_b, err_b = proc.communicate()

            elapsed = time.monotonic() - t0
            res = CommandResult(
                returncode=proc.returncode if proc.returncode is not None else -1,
                stdout=decode_process_output(out_b),
                stderr=decode_process_output(err_b),
                elapsed=elapsed,
                cancelled=self.cancel_requested,
                timed_out=timed_out,
            )

            if res.returncode == 0 and not res.cancelled and not res.timed_out and spec.post_inspect:
                res.fingerprints = self._fetch_fingerprints_sync(*spec.post_inspect)

            self.result_queue.put(("cmd_done", (spec, res)))
        except Exception as exc:
            elapsed = time.monotonic() - t0
            res = CommandResult(
                returncode=-1,
                stdout="",
                stderr="",
                elapsed=elapsed,
                error_message=str(exc),
            )
            self.result_queue.put(("cmd_done", (spec, res)))
        finally:
            with self.active_lock:
                self.active_proc = None

    def _fetch_fingerprints_sync(
        self, ks: str, storepass: str, alias: str, storetype: Optional[str]
    ) -> Optional[List[Dict[str, str]]]:
        kt = self.var_keytool.get().strip()
        if not kt or not os.path.isfile(kt) or not os.path.isfile(ks):
            return None
        sb = SecretArgBuilder()
        sb.add("-exportcert", "-rfc", "-keystore", ks)
        if alias:
            sb.add("-alias", alias)
        if storetype:
            sb.add("-storetype", storetype)
        if storepass:
            sb.add_secret("-storepass", storepass)
        env = build_isolated_env(kt, sb.env_secrets)
        try:
            p = subprocess.run(
                [kt] + sb.args,
                capture_output=True,
                env=env,
                timeout=10,
                **make_subprocess_kwargs(),
            )
            if p.returncode == 0:
                return extract_pem_fingerprints(decode_process_output(p.stdout))
        except Exception:
            pass
        return None

    def cancel_running_task(self) -> None:
        self.cancel_requested = True
        with self.active_lock:
            if self.active_proc and self.active_proc.poll() is None:
                try:
                    self.active_proc.kill()
                except Exception:
                    pass

    def _poll_queue(self) -> None:
        try:
            while True:
                kind, payload = self.result_queue.get_nowait()
                if kind == "tools_detected":
                    self._handle_tools_detected(*payload)
                elif kind == "cmd_done":
                    self._handle_command_done(*payload)
        except queue.Empty:
            pass

        if self.is_running:
            elapsed = time.monotonic() - self.task_start_time
            self.lbl_task_state.config(text=f"执行中... {elapsed:.1f}s")
        self.after(50, self._poll_queue)

    def _handle_tools_detected(self, kt: str, source: str, ver_text: str, apksigner: str) -> None:
        self.keytool_source = source
        if kt:
            self.var_keytool.set(kt)
        if apksigner:
            self.var_apksigner.set(apksigner)

        apk_info = " | apksigner 已就绪" if (apksigner and os.path.isfile(apksigner)) else ""
        if kt and os.path.isfile(kt):
            if source == "mini-jre":
                self.var_kt_version.set(f"✔ 内置便携 mini-jre: {ver_text}{apk_info}  ({kt})")
                self.lbl_env_badge.config(fg="#4ADE80")
            elif source == "manual":
                self.var_kt_version.set(f"✔ 手动指定运行时: {ver_text}{apk_info}  ({kt})")
                self.lbl_env_badge.config(fg="#38BDF8")
            else:
                self.var_kt_version.set(f"⚠ 未检测到同目录 mini-jre，已回退系统 JDK: {ver_text}{apk_info}  ({kt})")
                self.lbl_env_badge.config(fg="#FBBF24")
        else:
            self.var_kt_version.set("✘ 未检测到 mini-jre 或系统 keytool，请确保 mini-jre 文件夹与程序同目录或手动选择")
            self.lbl_env_badge.config(fg="#F87171")

    def _handle_command_done(self, spec: CommandSpec, res: CommandResult) -> None:
        self.is_running = False
        self._set_running_ui(False, "空闲")

        if res.error_message:
            self.log_output(f"执行异常: {res.error_message}\n", tag="error")
            self._set_status(f" ✘ 异常：{res.error_message}", ok=False)
            return

        if res.cancelled:
            self.log_output("⚠ 任务已被用户手动中止。\n", tag="warn")
            self._set_status(" ⚠ 状态：任务已中止", ok=False)
            return

        if res.timed_out:
            self.log_output(f"⏱ 任务超时 ({spec.timeout}s)，进程已终止。\n", tag="error")
            self._set_status(f" ✘ 状态：命令执行超时 ({spec.timeout}s)", ok=False)
            return

        combined = "\n".join(part for part in (res.stdout.rstrip(), res.stderr.rstrip()) if part)
        if res.returncode == 0:
            self.log_output((combined + "\n") if combined else "✔ 命令执行成功！\n", tag="success")
            self._set_status(f" ✔ {spec.title}成功 (耗时 {res.elapsed:.2f}s)", ok=True)
            if res.fingerprints:
                self._apply_fingerprints(res.fingerprints)
            if spec.on_success:
                spec.on_success(res)
        else:
            self.log_output((combined + "\n") if combined else "✘ 命令执行失败。\n", tag="error")
            self._set_status(f" ✘ {spec.title}失败 (Code: {res.returncode}, 耗时 {res.elapsed:.2f}s)", ok=False)

    def _set_running_ui(self, running: bool, title: str) -> None:
        for btn in self.action_buttons:
            btn.set_enabled(not running)
        self.btn_cancel.set_enabled(running)
        if running:
            self.progress.start(12)
            self.lbl_task_state.config(text=f"{title}...", foreground=COLORS["primary"])
        else:
            self.progress.stop()
            self.lbl_task_state.config(text="空闲", foreground=COLORS["text_muted"])

    def _set_status(self, msg: str, ok: bool = True) -> None:
        self.status_var.set(msg)
        if ok:
            self.lbl_status.config(bg="#D1FAE5", fg="#065F46")
        else:
            self.lbl_status.config(bg="#FEE2E2", fg="#991B1B")

    def _apply_fingerprints(self, fps: List[Dict[str, str]]) -> None:
        if not fps:
            return
        first = fps[0]
        self.var_fp_md5_compact.set(first["md5_compact"])
        self.var_fp_md5.set(first["md5"])
        self.var_fp_sha1.set(first["sha1"])
        self.var_fp_sha256.set(first["sha256"])

        self.log_output("\n--- 🧬 自动提取签名指纹 (证书[1]) ---\n", tag="info")
        self.log_output(f"MD5 (32位小写): {first['md5_compact']}\n", tag="normal")
        self.log_output(f"MD5 (冒号大写): {first['md5']}\n", tag="normal")
        self.log_output(f"SHA-1:          {first['sha1']}\n", tag="normal")
        self.log_output(f"SHA-256:        {first['sha256']}\n", tag="normal")

    # ==================== 辅助方法 ====================
    def _sync_pwd_visibility(self) -> None:
        ch = "" if self.var_show_pwd.get() else "*"
        self.ent_std_pwd.config(show=ch)
        self.ent_adv_storepass.config(show=ch)
        self.ent_adv_keypass.config(show=ch)

    def _clear_alias_cache(self) -> None:
        if self.alias_list:
            self.alias_list = []
            if hasattr(self, "cmb_std_alias"):
                self.cmb_std_alias["values"] = []
            if hasattr(self, "cmb_adv_alias"):
                self.cmb_adv_alias["values"] = []

    def _refresh_pwd_strength(self) -> None:
        text, _ = evaluate_password_strength(self.var_storepass.get())
        self.var_pwd_strength.set(text)

    def fill_random_password(self) -> None:
        pwd = generate_strong_password(16)
        self.var_storepass.set(pwd)
        self.var_show_pwd.set(True)
        self._sync_pwd_visibility()
        self.clipboard_clear()
        self.clipboard_append(pwd)
        self.status_var.set(" ✔ 已生成 16 位随机高强度密码并复制到剪贴板，请妥善保存！")

    def _on_ext_preset(self, _event) -> None:
        choice = self.cmb_ext_preset.get()
        val = EXT_PRESET_MAP.get(choice)
        if val:
            self.var_ext.set(val)

    def log_output(self, text: str, tag: str = "normal", clear: bool = False) -> None:
        if clear:
            self.txt_out.delete("1.0", tk.END)
        self.txt_out.insert(tk.END, text, tag)
        line_count = int(self.txt_out.index("end-1c").split(".")[0])
        if line_count > self.max_log_lines:
            excess = line_count - self.max_log_lines
            self.txt_out.delete("1.0", f"{excess}.0")
        self.txt_out.see(tk.END)

    def clear_log(self) -> None:
        self.txt_out.delete("1.0", tk.END)

    def copy_log(self) -> None:
        content = self.txt_out.get("1.0", tk.END).strip()
        if content:
            self.clipboard_clear()
            self.clipboard_append(content)
            messagebox.showinfo("复制成功", "控制台输出日志已复制到剪贴板！")

    def export_log(self) -> None:
        content = self.txt_out.get("1.0", tk.END).strip()
        if not content:
            messagebox.showinfo("提示", "当前日志为空。")
            return
        path = filedialog.asksaveasfilename(
            title="导出控制台日志",
            defaultextension=".log",
            filetypes=[("Log / Text", "*.log;*.txt"), ("All", "*.*")],
        )
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
            messagebox.showinfo("导出成功", f"日志已保存至：\n{path}")

    def _copy_text_var(self, var: tk.StringVar, label: str) -> None:
        val = var.get().strip()
        if not val:
            messagebox.showwarning("无内容", f"尚未提取到 {label}，请先生成或查看密钥库！")
            return
        self.clipboard_clear()
        self.clipboard_append(val)
        self.status_var.set(f" ✔ 已复制 {label}: {val}")

    def copy_config_summary(self) -> None:
        ks = self.var_keystore.get().strip()
        alias = self.var_alias.get().strip()
        pwd = self.var_storepass.get()
        include_pwd = False
        if pwd:
            include_pwd = messagebox.askyesno(
                "安全提示",
                "是否在复制的配置摘要中包含明文密码？\n\n选择【是】将包含密码（方便粘贴到打包表单）；\n选择【否】仅复制路径、别名与指纹。",
            )
        lines = [
            f"Keystore 路径: {ks}",
            f"别名 (Alias): {alias}",
            f"密码 (Password): {pwd if include_pwd else '<已隐藏>'}",
        ]
        if self.var_fp_md5_compact.get():
            lines.append(f"MD5 (32位小写): {self.var_fp_md5_compact.get()}")
        if self.var_fp_sha1.get():
            lines.append(f"SHA-1: {self.var_fp_sha1.get()}")
        if self.var_fp_sha256.get():
            lines.append(f"SHA-256: {self.var_fp_sha256.get()}")

        summary = "\n".join(lines)
        self.clipboard_clear()
        self.clipboard_append(summary)
        messagebox.showinfo("复制成功", f"配置摘要已复制到剪贴板：\n\n{summary}")

    def open_ks_folder(self) -> None:
        ks = os.path.normpath(self.var_keystore.get().strip())
        if not ks:
            return
        if os.path.isfile(ks) and os.name == "nt":
            subprocess.Popen(["explorer", "/select,", ks])
            return
        parent = os.path.dirname(ks)
        if os.path.isdir(parent):
            if os.name == "nt":
                os.startfile(parent)
            else:
                subprocess.Popen(["xdg-open", parent])
        else:
            messagebox.showinfo("提示", f"目录尚不存在：\n{parent}")

    # ==================== 文件选择回调 ====================
    def sel_kt(self) -> None:
        f = filedialog.askopenfilename(title="选择 keytool 可执行文件", filetypes=[("Executable", "keytool.exe;keytool"), ("All", "*.*")])
        if f:
            self.var_keytool.set(f)
            self._start_async_tool_detection(prefer_bundled=False)

    def sel_ks(self) -> None:
        f = filedialog.asksaveasfilename(
            title="选择或新建 Keystore 文件",
            defaultextension=".jks",
            confirmoverwrite=False,
            filetypes=[("KeyStore", "*.jks;*.keystore;*.p12;*.pfx"), ("All", "*.*")],
        )
        if f:
            self.var_keystore.set(f)

    def sel_extfile(self) -> None:
        f = filedialog.askopenfilename(
            title="选择证书 / APK / JAR / CSR / CRL 文件",
            filetypes=[("Cert / APK / CSR / CRL", "*.cer;*.crt;*.pem;*.der;*.apk;*.jar;*.csr;*.crl"), ("All", "*.*")],
        )
        if f:
            self.var_extfile.set(f)

    def sel_iofile(self) -> None:
        f = filedialog.asksaveasfilename(
            title="选择导入/导出证书或 CSR 路径",
            defaultextension=".cer",
            confirmoverwrite=False,
            filetypes=[("Cert / CSR", "*.cer;*.crt;*.pem;*.der;*.csr"), ("All", "*.*")],
        )
        if f:
            self.var_iofile.set(f)

    def sel_gencert_in(self) -> None:
        f = filedialog.askopenfilename(title="选择输入的 CSR 文件", filetypes=[("CSR", "*.csr;*.req;*.pem"), ("All", "*.*")])
        if f:
            self.var_gencert_in.set(f)

    def sel_gencert_out(self) -> None:
        f = filedialog.asksaveasfilename(title="保存签发后的证书文件", defaultextension=".cer")
        if f:
            self.var_gencert_out.set(f)

    def sel_dest_ks(self) -> None:
        f = filedialog.asksaveasfilename(
            title="选择转换/迁移后的目标 Keystore",
            defaultextension=".p12",
            filetypes=[("PKCS12 / JKS", "*.p12;*.pfx;*.jks;*.keystore"), ("All", "*.*")],
        )
        if f:
            self.var_dest_ks.set(f)

    def sel_apksigner_file(self) -> None:
        f = filedialog.askopenfilename(
            title="选择 apksigner.jar 或 apksigner.bat",
            filetypes=[("apksigner", "apksigner.jar;apksigner.bat;apksigner;*.jar;*.bat"), ("All", "*.*")],
        )
        if f:
            self.var_apksigner.set(f)

    def sel_apk_file(self) -> None:
        f = filedialog.askopenfilename(title="选择待处理的 APK 文件", filetypes=[("Android APK", "*.apk"), ("All", "*.*")])
        if f:
            self.var_apk_path.set(f)

    # ==================== 参数校验辅助 ====================
    def _get_validated_common(self, need_alias: bool = True, need_pwd: bool = True) -> Optional[Tuple[str, str, str, str]]:
        kt = self.var_keytool.get().strip()
        ks = self.var_keystore.get().strip()
        alias = self.var_alias.get().strip()
        storepass = self.var_storepass.get()

        if not kt or not os.path.isfile(kt):
            messagebox.showerror(
                "环境错误",
                "未找到有效 keytool 路径！\n请将 mini-jre 文件夹放到程序同目录下，或手动指定 keytool.exe。",
            )
            return None
        if not self.var_cacerts.get() and not ks:
            messagebox.showwarning("参数缺失", "请填写目标 Keystore 文件路径！")
            return None
        if need_alias and not alias:
            messagebox.showwarning("参数缺失", "请填写操作别名 (Alias)！")
            return None
        if need_pwd:
            if not storepass:
                messagebox.showwarning("参数缺失", "请填写密钥库密码（可点击 🎲 随机生成）！")
                return None
            if len(storepass) < 6:
                messagebox.showwarning("密码过短", "Java Keytool 要求密钥库密码长度至少 6 位！")
                return None
        return kt, ks, alias, storepass

    def _add_keystore_auth(self, sb: SecretArgBuilder, ks: str, storepass: str, storetype: Optional[str] = None) -> None:
        if self.var_cacerts.get():
            sb.add("-cacerts")
        else:
            sb.add("-keystore", ks)
        if storetype:
            sb.add("-storetype", storetype)
        if storepass:
            sb.add_secret("-storepass", storepass)

    # ==================== 具体命令执行逻辑 ====================
    def cmd_refresh_aliases(self) -> None:
        common = self._get_validated_common(need_alias=False, need_pwd=True)
        if not common:
            return
        kt, ks, _, storepass = common
        if not self.var_cacerts.get() and not os.path.isfile(ks):
            messagebox.showwarning("文件不存在", f"目标 Keystore 尚不存在：\n{ks}")
            return

        sb = SecretArgBuilder()
        sb.add("-J-Duser.language=en", "-J-Dstdout.encoding=UTF-8", "-J-Dstderr.encoding=UTF-8")
        sb.add("-list", "-v")
        self._add_keystore_auth(sb, ks, storepass, resolve_storetype_flag(self.var_storetype.get()))

        def on_ok(res: CommandResult) -> None:
            st, entries = parse_list_v_output(res.stdout)
            aliases = [e["alias"] for e in entries if e["alias"]]
            self.alias_list = aliases
            self.cmb_std_alias["values"] = aliases
            self.cmb_adv_alias["values"] = aliases
            if aliases and self.var_alias.get().strip() not in aliases:
                self.var_alias.set(aliases[0])
            self.log_output(f"\n✔ 已读取库类型 [{st or '未知'}]，共 {len(aliases)} 个别名：{', '.join(aliases) or '无'}\n", tag="info")

        self._submit_command(CommandSpec(kt, sb.args, sb.env_secrets, title="读取别名列表", on_success=on_ok))

    def cmd_genkeypair(self, advanced: bool = False) -> None:
        common = self._get_validated_common(need_alias=True, need_pwd=True)
        if not common:
            return
        kt, ks, alias, storepass = common

        validity = self.var_validity.get().strip()
        if not validity.isdigit() or int(validity) <= 0:
            messagebox.showwarning("参数错误", "有效期 (天) 必须是正整数！")
            return

        keypass = self.var_keypass.get() if advanced and self.var_keypass.get() else storepass
        if len(keypass) < 6:
            messagebox.showwarning("密码过短", "条目密钥密码长度必须至少 6 位！")
            return

        c_code = self.var_c.get().strip()
        if c_code and len(c_code) != 2:
            if not messagebox.askyesno("国家代码提示", f"国家代码 (C) 通常为 2 位字母（如 CN / US），当前为 [{c_code}]，是否仍继续？"):
                return

        parent_dir = os.path.dirname(os.path.abspath(ks))
        if parent_dir and not os.path.isdir(parent_dir):
            if messagebox.askyesno("创建目录", f"保存目录不存在：\n{parent_dir}\n是否自动创建？"):
                os.makedirs(parent_dir, exist_ok=True)
            else:
                return

        if os.path.isfile(ks):
            if not messagebox.askyesno(
                "目标密钥库已存在",
                f"文件已存在：\n{ks}\n\n将在该库中新增别名 [{alias}]。\n（注意：若该别名已存在会生成失败；若库密码不同也会失败）\n是否继续？",
            ):
                return

        alg_label = self.var_alg.get()
        keyalg, keysize, groupname = ASYMMETRIC_ALGS.get(alg_label, ("RSA", "2048", None))
        storetype = resolve_storetype_flag(self.var_storetype.get())

        raw_dn = self.var_raw_dname.get().strip() if advanced else ""
        dname = raw_dn or build_dname(
            self.var_cn.get(),
            self.var_ou.get(),
            self.var_o.get(),
            self.var_l.get(),
            self.var_st.get(),
            self.var_c.get(),
        )

        sb = SecretArgBuilder()
        sb.add("-genkeypair", "-v")
        self._add_keystore_auth(sb, ks, storepass, storetype)
        sb.add("-alias", alias)
        sb.add("-keyalg", keyalg)
        if keysize:
            sb.add("-keysize", keysize)
        if groupname:
            sb.add("-groupname", groupname)
        sb.add("-validity", validity)
        sb.add_secret("-keypass", keypass)
        sb.add("-dname", dname)

        if advanced:
            sigalg = self.var_sigalg.get()
            if sigalg and sigalg != "自动匹配":
                sb.add("-sigalg", sigalg)
            startdate = self.var_startdate.get().strip()
            if startdate:
                sb.add("-startdate", startdate)
            signer = self.var_signer.get().strip()
            if signer:
                sb.add("-signer", signer)
                skp = self.var_signer_keypass.get()
                if skp:
                    sb.add_secret("-signerkeypass", skp)
            ext_str = self.var_ext.get().strip()
            if ext_str:
                try:
                    ext_tokens = split_cli_args(ext_str)
                    if ext_tokens and ext_tokens[0] != "-ext":
                        sb.add("-ext")
                    sb.add(*ext_tokens)
                except ValueError as e:
                    messagebox.showwarning("参数语法错误", f"-ext 扩展参数解析失败：{e}")
                    return
            extra = self.var_extra_args.get().strip()
            if extra:
                try:
                    sb.add(*split_cli_args(extra))
                except ValueError as e:
                    messagebox.showwarning("参数语法错误", f"追加 CLI 参数解析失败：{e}")
                    return

        def on_gen_ok(_res: CommandResult) -> None:
            if alias not in self.alias_list:
                self.alias_list.append(alias)
                self.cmb_std_alias["values"] = self.alias_list
                self.cmb_adv_alias["values"] = self.alias_list
            messagebox.showinfo(
                "生成成功",
                f"密钥对已生成并保存至：\n{ks}\n\n别名: {alias}\nMD5/SHA-1/SHA-256 指纹已自动提取到面板！",
            )

        self._submit_command(
            CommandSpec(
                kt,
                sb.args,
                sb.env_secrets,
                title="生成密钥对 (-genkeypair)",
                on_success=on_gen_ok,
                post_inspect=(ks, storepass, alias, storetype),
            )
        )

    def cmd_genseckey(self) -> None:
        common = self._get_validated_common(need_alias=True, need_pwd=True)
        if not common:
            return
        kt, ks, alias, storepass = common
        keypass = self.var_keypass.get() or storepass
        alg, size = SYMMETRIC_ALGS.get(self.var_sec_alg.get(), ("AES", "256"))

        if ks.lower().endswith(".jks") and os.path.isfile(ks):
            if not messagebox.askyesno(
                "格式提醒",
                "JKS 格式不支持存储对称密钥 (SecretKey)，仅 PKCS12 支持。\n若当前文件是传统 JKS，执行可能会失败。建议使用 .p12 文件。\n是否仍以 PKCS12 尝试执行？",
            ):
                return

        sb = SecretArgBuilder()
        sb.add("-genseckey", "-v", "-keystore", ks, "-alias", alias, "-keyalg", alg)
        if size:
            sb.add("-keysize", size)
        sb.add("-storetype", "PKCS12")
        sb.add_secret("-storepass", storepass)
        sb.add_secret("-keypass", keypass)

        self._submit_command(CommandSpec(kt, sb.args, sb.env_secrets, title="生成对称密钥 (-genseckey)"))

    def cmd_importpass(self) -> None:
        common = self._get_validated_common(need_alias=True, need_pwd=True)
        if not common:
            return
        kt, ks, alias, storepass = common
        secret_val = self.var_imppass.get()
        if not secret_val:
            messagebox.showwarning("参数缺失", "请输入要导入口令库中的口令短语！")
            return
        keypass = self.var_keypass.get() or storepass

        sb = SecretArgBuilder()
        sb.add("-importpass", "-v", "-keystore", ks, "-alias", alias, "-storetype", "PKCS12")
        sb.add_secret("-storepass", storepass)
        sb.add_secret("-keypass", keypass)

        self._submit_command(
            CommandSpec(
                kt,
                sb.args,
                sb.env_secrets,
                stdin_text=f"{secret_val}\n",
                title="导入口令短语 (-importpass)",
            )
        )

    def cmd_list(self, rfc: bool = False) -> None:
        common = self._get_validated_common(need_alias=self.var_list_only_alias.get(), need_pwd=not self.var_cacerts.get())
        if not common:
            return
        kt, ks, alias, storepass = common
        if not self.var_cacerts.get() and not os.path.isfile(ks):
            messagebox.showwarning("文件不存在", f"密钥库文件不存在：\n{ks}")
            return

        sb = SecretArgBuilder()
        sb.add("-list", "-rfc" if rfc else "-v")
        if self.var_list_only_alias.get() and alias:
            sb.add("-alias", alias)
        self._add_keystore_auth(sb, ks, storepass, resolve_storetype_flag(self.var_storetype.get()))

        def on_ok(res: CommandResult) -> None:
            if rfc:
                fps = extract_pem_fingerprints(res.stdout)
                if fps:
                    self._apply_fingerprints(fps)

        post = (ks, storepass, alias, resolve_storetype_flag(self.var_storetype.get())) if (not rfc and not self.var_cacerts.get()) else None
        self._submit_command(
            CommandSpec(kt, sb.args, sb.env_secrets, title="查看密钥库 (-list)", on_success=on_ok, post_inspect=post)
        )

    def cmd_quick_inspect_keystore(self) -> None:
        common = self._get_validated_common(need_alias=False, need_pwd=True)
        if not common:
            return
        kt, ks, alias, storepass = common
        if not os.path.isfile(ks):
            messagebox.showwarning("文件不存在", f"尚未找到密钥库文件：\n{ks}")
            return

        sb = SecretArgBuilder()
        sb.add("-list", "-v")
        self._add_keystore_auth(sb, ks, storepass, resolve_storetype_flag(self.var_storetype.get()))
        self._submit_command(
            CommandSpec(
                kt,
                sb.args,
                sb.env_secrets,
                title="查看密钥库详情",
                post_inspect=(ks, storepass, alias, resolve_storetype_flag(self.var_storetype.get())),
            )
        )

    def cmd_quick_inspect_external(self) -> None:
        f = filedialog.askopenfilename(
            title="选择 APK / JAR / 证书文件 (.apk / .cer / .pem)",
            filetypes=[("APK / Cert", "*.apk;*.jar;*.cer;*.crt;*.pem;*.der"), ("All", "*.*")],
        )
        if not f:
            return
        kt = self.var_keytool.get().strip()
        if not kt or not os.path.isfile(kt):
            messagebox.showerror("环境错误", "未找到 keytool！")
            return
        flag = "-jarfile" if f.lower().endswith((".apk", ".jar")) else "-file"

        def on_ok(_res: CommandResult) -> None:
            try:
                p = subprocess.run(
                    [kt, "-printcert", "-rfc", flag, f],
                    capture_output=True,
                    env=build_isolated_env(kt),
                    timeout=10,
                    **make_subprocess_kwargs(),
                )
                if p.returncode == 0:
                    fps = extract_pem_fingerprints(decode_process_output(p.stdout))
                    if fps:
                        self._apply_fingerprints(fps)
            except Exception:
                pass

        self._submit_command(
            CommandSpec(kt, ["-printcert", "-v", flag, f], {}, title="解析外部文件指纹", on_success=on_ok)
        )

    def cmd_showinfo(self) -> None:
        kt = self.var_keytool.get().strip()
        self._submit_command(CommandSpec(kt, ["-showinfo", "-tls"], {}, title="TLS 安全信息 (-showinfo)"))

    def cmd_version(self) -> None:
        kt = self.var_keytool.get().strip()
        self._submit_command(CommandSpec(kt, ["-version"], {}, title="查看版本 (-version)"))

    def cmd_printcert(self, mode: str) -> None:
        kt = self.var_keytool.get().strip()
        args = ["-printcert"]
        args.append("-rfc" if self.var_print_rfc.get() else "-v")
        if mode in ("file", "jarfile"):
            f = self.var_extfile.get().strip()
            if not f or not os.path.isfile(f):
                messagebox.showwarning("文件不存在", "请先选择有效的本地证书或 APK/JAR 文件！")
                return
            args.extend(["-jarfile" if mode == "jarfile" else "-file", f])
        else:
            srv = self.var_sslserver.get().strip()
            if not srv:
                messagebox.showwarning("参数缺失", "请输入 HTTPS 服务器地址，例如 www.example.com:443")
                return
            args.extend(["-sslserver", srv])

        def on_ok(res: CommandResult) -> None:
            if self.var_print_rfc.get():
                fps = extract_pem_fingerprints(res.stdout)
                if fps:
                    self._apply_fingerprints(fps)

        self._submit_command(CommandSpec(kt, args, {}, timeout=20 if mode == "sslserver" else 30, title="解析证书 (-printcert)", on_success=on_ok))

    def cmd_printcertreq(self) -> None:
        kt = self.var_keytool.get().strip()
        f = self.var_extfile.get().strip()
        if not f or not os.path.isfile(f):
            messagebox.showwarning("文件不存在", "请先选择有效的 CSR 文件！")
            return
        self._submit_command(CommandSpec(kt, ["-printcertreq", "-v", "-file", f], {}, title="解析 CSR (-printcertreq)"))

    def cmd_printcrl(self) -> None:
        kt = self.var_keytool.get().strip()
        f = self.var_extfile.get().strip()
        if not f or not os.path.isfile(f):
            messagebox.showwarning("文件不存在", "请先选择有效的 CRL 文件！")
            return
        self._submit_command(CommandSpec(kt, ["-printcrl", "-v", "-file", f], {}, title="解析 CRL (-printcrl)"))

    def cmd_changealias(self) -> None:
        common = self._get_validated_common(need_alias=True, need_pwd=True)
        if not common:
            return
        kt, ks, alias, storepass = common
        new_alias = self.var_newalias.get().strip()
        if not new_alias:
            messagebox.showwarning("参数缺失", "请输入目标新别名！")
            return
        keypass = self.var_keypass.get() or storepass
        sb = SecretArgBuilder()
        sb.add("-changealias")
        self._add_keystore_auth(sb, ks, storepass, resolve_storetype_flag(self.var_storetype.get()))
        sb.add("-alias", alias, "-destalias", new_alias)
        sb.add_secret("-keypass", keypass)

        def on_ok(_res: CommandResult) -> None:
            self.var_alias.set(new_alias)

        self._submit_command(CommandSpec(kt, sb.args, sb.env_secrets, title="修改别名 (-changealias)", on_success=on_ok))

    def cmd_storepasswd(self) -> None:
        common = self._get_validated_common(need_alias=False, need_pwd=True)
        if not common:
            return
        kt, ks, _, storepass = common
        new_pwd = self.var_new_storepass.get()
        if len(new_pwd) < 6:
            messagebox.showwarning("密码过短", "新密钥库密码长度至少 6 位！")
            return
        sb = SecretArgBuilder()
        sb.add("-storepasswd")
        self._add_keystore_auth(sb, ks, storepass, resolve_storetype_flag(self.var_storetype.get()))
        sb.add_secret("-new", new_pwd)

        def on_ok(_res: CommandResult) -> None:
            if self.var_sync_storepass.get():
                self.var_storepass.set(new_pwd)

        self._submit_command(CommandSpec(kt, sb.args, sb.env_secrets, title="修改库密码 (-storepasswd)", on_success=on_ok))

    def cmd_keypasswd(self) -> None:
        common = self._get_validated_common(need_alias=True, need_pwd=True)
        if not common:
            return
        kt, ks, alias, storepass = common
        old_kp = self.var_old_kp.get() or self.var_keypass.get() or storepass
        new_kp = self.var_new_kp.get()
        if len(new_kp) < 6:
            messagebox.showwarning("密码过短", "新条目密码长度至少 6 位！")
            return
        sb = SecretArgBuilder()
        sb.add("-keypasswd")
        self._add_keystore_auth(sb, ks, storepass, resolve_storetype_flag(self.var_storetype.get()))
        sb.add("-alias", alias)
        sb.add_secret("-keypass", old_kp)
        sb.add_secret("-new", new_kp)
        self._submit_command(CommandSpec(kt, sb.args, sb.env_secrets, title="修改条目密码 (-keypasswd)"))

    def cmd_delete(self) -> None:
        common = self._get_validated_common(need_alias=True, need_pwd=True)
        if not common:
            return
        kt, ks, alias, storepass = common
        if not messagebox.askyesno("高危操作确认", f"确定要从密钥库中永久删除别名 [{alias}] 吗？\n删除后不可恢复！"):
            return
        sb = SecretArgBuilder()
        sb.add("-delete", "-v", "-alias", alias)
        self._add_keystore_auth(sb, ks, storepass, resolve_storetype_flag(self.var_storetype.get()))

        def on_ok(_res: CommandResult) -> None:
            if alias in self.alias_list:
                self.alias_list.remove(alias)
                self.cmb_std_alias["values"] = self.alias_list
                self.cmb_adv_alias["values"] = self.alias_list

        self._submit_command(CommandSpec(kt, sb.args, sb.env_secrets, title="删除条目 (-delete)", on_success=on_ok))

    def cmd_exportcert(self) -> None:
        common = self._get_validated_common(need_alias=True, need_pwd=True)
        if not common:
            return
        kt, ks, alias, storepass = common
        out_file = self.var_iofile.get().strip()
        if not out_file:
            messagebox.showwarning("参数缺失", "请选择导出证书文件路径！")
            return
        sb = SecretArgBuilder()
        sb.add("-exportcert")
        if self.var_export_rfc.get():
            sb.add("-rfc")
        sb.add("-alias", alias, "-file", out_file)
        self._add_keystore_auth(sb, ks, storepass, resolve_storetype_flag(self.var_storetype.get()))
        self._submit_command(CommandSpec(kt, sb.args, sb.env_secrets, title="导出证书 (-exportcert)"))

    def cmd_importcert(self) -> None:
        common = self._get_validated_common(need_alias=False, need_pwd=True)
        if not common:
            return
        kt, ks, alias, storepass = common
        imp_alias = self.var_import_alias.get().strip() or alias
        if not imp_alias:
            messagebox.showwarning("参数缺失", "请填写导入证书的目标别名！")
            return
        in_file = self.var_iofile.get().strip()
        if not in_file or not os.path.isfile(in_file):
            messagebox.showwarning("文件不存在", "请先选择有效待导入的证书文件！")
            return
        sb = SecretArgBuilder()
        sb.add("-importcert", "-alias", imp_alias, "-file", in_file)
        if self.var_import_trustca.get():
            sb.add("-trustcacerts")
        if self.var_import_noprompt.get():
            sb.add("-noprompt")
        self._add_keystore_auth(sb, ks, storepass, resolve_storetype_flag(self.var_storetype.get()))
        self._submit_command(CommandSpec(kt, sb.args, sb.env_secrets, title="导入证书 (-importcert)"))

    def cmd_certreq(self) -> None:
        common = self._get_validated_common(need_alias=True, need_pwd=True)
        if not common:
            return
        kt, ks, alias, storepass = common
        out_file = self.var_iofile.get().strip()
        if not out_file:
            messagebox.showwarning("参数缺失", "请填写 CSR 输出文件路径！")
            return
        keypass = self.var_keypass.get() or storepass
        sb = SecretArgBuilder()
        sb.add("-certreq", "-alias", alias, "-file", out_file)
        sb.add_secret("-keypass", keypass)
        self._add_keystore_auth(sb, ks, storepass, resolve_storetype_flag(self.var_storetype.get()))
        self._submit_command(CommandSpec(kt, sb.args, sb.env_secrets, title="生成 CSR (-certreq)"))

    def cmd_gencert(self) -> None:
        common = self._get_validated_common(need_alias=True, need_pwd=True)
        if not common:
            return
        kt, ks, alias, storepass = common
        infile = self.var_gencert_in.get().strip()
        outfile = self.var_gencert_out.get().strip()
        days = self.var_gencert_days.get().strip()
        if not infile or not os.path.isfile(infile):
            messagebox.showwarning("文件不存在", "请选择有效的输入 CSR 文件！")
            return
        if not outfile:
            messagebox.showwarning("参数缺失", "请填写输出签发证书路径！")
            return
        if not days.isdigit() or int(days) <= 0:
            messagebox.showwarning("参数错误", "签发有效期必须是正整数！")
            return
        keypass = self.var_keypass.get() or storepass
        sb = SecretArgBuilder()
        sb.add("-gencert")
        if self.var_gencert_rfc.get():
            sb.add("-rfc")
        self._add_keystore_auth(sb, ks, storepass, resolve_storetype_flag(self.var_storetype.get()))
        sb.add("-alias", alias, "-infile", infile, "-outfile", outfile, "-validity", days)
        sb.add_secret("-keypass", keypass)

        ext = self.var_gencert_ext.get().strip()
        if ext:
            try:
                toks = split_cli_args(ext)
                if toks and toks[0] != "-ext":
                    sb.add("-ext")
                sb.add(*toks)
            except ValueError as e:
                messagebox.showwarning("参数错误", f"-ext 格式有误：{e}")
                return
        self._submit_command(CommandSpec(kt, sb.args, sb.env_secrets, title="签发证书 (-gencert)"))

    def cmd_importkeystore(self) -> None:
        common = self._get_validated_common(need_alias=False, need_pwd=True)
        if not common:
            return
        kt, ks, _, storepass = common
        if not os.path.isfile(ks):
            messagebox.showwarning("文件不存在", f"源密钥库不存在：\n{ks}")
            return
        dest_ks = self.var_dest_ks.get().strip()
        if not dest_ks:
            messagebox.showwarning("参数缺失", "请填写转换后的目标文件路径！")
            return
        dest_pass = self.var_dest_pass.get() or storepass
        if len(dest_pass) < 6:
            messagebox.showwarning("密码过短", "目标密钥库密码至少 6 位！")
            return

        src_al = self.var_mig_srcalias.get().strip()
        dest_al = self.var_mig_destalias.get().strip()
        if dest_al and not src_al:
            messagebox.showwarning("参数冲突", "指定【新别名】时，必须同时填写【仅迁移源别名】！")
            return

        sb = SecretArgBuilder()
        sb.add("-importkeystore", "-srckeystore", ks)
        src_type = resolve_storetype_flag(self.var_storetype.get())
        if src_type:
            sb.add("-srcstoretype", src_type)
        sb.add_secret("-srcstorepass", storepass)

        sb.add("-destkeystore", dest_ks, "-deststoretype", self.var_dest_type.get())
        sb.add_secret("-deststorepass", dest_pass)

        if src_al:
            sb.add("-srcalias", src_al)
            if self.var_keypass.get():
                sb.add_secret("-srckeypass", self.var_keypass.get())
            if dest_al:
                sb.add("-destalias", dest_al)
            sb.add_secret("-destkeypass", dest_pass)
        sb.add("-noprompt")

        self._submit_command(CommandSpec(kt, sb.args, sb.env_secrets, title="密钥库迁移转换 (-importkeystore)"))

    # ==================== Tab 5: APK 签名与指纹工具回调 ====================
    def _build_apksigner_invocation(self, sub_args: List[str], env_secrets: Optional[Dict[str, str]] = None) -> Optional[Tuple[str, List[str]]]:
        """构造 apksigner 执行参数：若为 .jar 则直接通过同目录 mini-jre java.exe 驱动。"""
        apksigner = self.var_apksigner.get().strip()
        if not apksigner or not os.path.isfile(apksigner):
            messagebox.showwarning(
                "未找到 apksigner",
                "未找到 apksigner.jar 或 apksigner.bat。\n请把 apksigner.jar 放在程序同目录（或 lib/ 子目录），或点击【选择 apksigner...】指定路径。",
            )
            return None

        if apksigner.lower().endswith(".jar"):
            java_exe = detect_java_for_keytool(self.var_keytool.get().strip())
            if not java_exe or not os.path.isfile(java_exe):
                messagebox.showerror("环境错误", "运行 apksigner.jar 需要 java.exe，请确保同目录存在 mini-jre\\bin\\java.exe！")
                return None
            jre_root = infer_jre_root_from_tool(java_exe)
            major = read_jre_major_version(jre_root) if jre_root else None
            args: List[str] = []
            if major is not None and major >= 24:
                args.append("--enable-native-access=ALL-UNNAMED")
            args.extend(["-jar", apksigner])
            args.extend(sub_args)
            return java_exe, args

        return apksigner, sub_args

    def cmd_extract_keystore_fingerprints(self) -> None:
        common = self._get_validated_common(need_alias=True, need_pwd=True)
        if not common:
            return
        kt, ks, alias, storepass = common
        if not os.path.isfile(ks):
            messagebox.showwarning("文件不存在", f"找不到密钥库文件：\n{ks}")
            return
        sb = SecretArgBuilder()
        sb.add("-exportcert", "-rfc", "-keystore", ks, "-alias", alias)
        st = resolve_storetype_flag(self.var_storetype.get())
        if st:
            sb.add("-storetype", st)
        sb.add_secret("-storepass", storepass)

        def on_ok(res: CommandResult) -> None:
            fps = extract_pem_fingerprints(res.stdout)
            if fps:
                self._apply_fingerprints(fps)
            else:
                self.log_output("⚠ 未能从返回文本中解析到有效 PEM 证书。\n", tag="warn")

        self._submit_command(CommandSpec(kt, sb.args, sb.env_secrets, title="提取密钥库指纹", on_success=on_ok))

    def cmd_extract_certfile_fingerprints(self) -> None:
        f = filedialog.askopenfilename(
            title="选择证书文件 (.cer / .crt / .pem / .der)",
            filetypes=[("Certificate", "*.cer;*.crt;*.pem;*.der"), ("All", "*.*")],
        )
        if not f:
            return
        kt = self.var_keytool.get().strip()
        if not kt or not os.path.isfile(kt):
            messagebox.showerror("环境错误", "未找到 keytool！")
            return

        def on_ok(res: CommandResult) -> None:
            fps = extract_pem_fingerprints(res.stdout)
            if fps:
                self._apply_fingerprints(fps)

        self._submit_command(CommandSpec(kt, ["-printcert", "-rfc", "-file", f], {}, title="提取外部证书指纹", on_success=on_ok))

    def cmd_copy_gradle_snippet(self) -> None:
        ks = self.var_keystore.get().strip().replace("\\", "/")
        alias = self.var_alias.get().strip() or "androidkey"
        snippet = (
            "signingConfigs {\n"
            "    release {\n"
            f'        storeFile file("{ks}")\n'
            '        storePassword System.getenv("KEYSTORE_PASSWORD") ?: "<STORE_PASSWORD>"\n'
            f'        keyAlias "{alias}"\n'
            '        keyPassword System.getenv("KEY_PASSWORD") ?: "<KEY_PASSWORD>"\n'
            "    }\n"
            "}"
        )
        self.clipboard_clear()
        self.clipboard_append(snippet)
        self.log_output("\n--- 📋 Gradle signingConfigs 模板 (已复制) ---\n" + snippet + "\n", tag="info")
        messagebox.showinfo("已复制", "Gradle signingConfigs 配置模板已复制到剪贴板！")

    def cmd_apksigner_sign(self) -> None:
        apk = self.var_apk_path.get().strip()
        if not apk or not os.path.isfile(apk):
            messagebox.showwarning("文件不存在", "请先选择有效的待签名 .apk 文件！")
            return
        common = self._get_validated_common(need_alias=True, need_pwd=True)
        if not common:
            return
        _, ks, alias, storepass = common
        if not os.path.isfile(ks):
            messagebox.showwarning("文件不存在", f"找不到 Keystore 文件：\n{ks}")
            return
        keypass = self.var_keypass.get() or storepass

        min_sdk = self.var_min_sdk.get().strip()
        if min_sdk and (not min_sdk.isdigit() or int(min_sdk) <= 0):
            messagebox.showwarning("参数错误", "--min-sdk-version 必须是正整数（留空则自动读取 APK）！")
            return

        stem, ext = os.path.splitext(apk)
        default_out = f"{stem}_signed{ext or '.apk'}"
        out_apk = filedialog.asksaveasfilename(
            title="保存签名后的 APK 文件",
            initialdir=os.path.dirname(apk),
            initialfile=os.path.basename(default_out),
            defaultextension=".apk",
            filetypes=[("Android APK", "*.apk"), ("All", "*.*")],
        )
        if not out_apk:
            return

        sb = SecretArgBuilder()
        sb.add(
            "sign",
            "--ks", ks,
            "--ks-key-alias", alias,
            "--v1-signing-enabled", "true" if self.var_sign_v1.get() else "false",
            "--v2-signing-enabled", "true" if self.var_sign_v2.get() else "false",
            "--v3-signing-enabled", "true" if self.var_sign_v3.get() else "false",
        )
        sb.add_secret("--ks-pass", storepass, prefix="env:")
        sb.add_secret("--key-pass", keypass, prefix="env:")
        if min_sdk:
            sb.add("--min-sdk-version", min_sdk)
        sb.add("--out", out_apk, apk)

        inv = self._build_apksigner_invocation(sb.args, sb.env_secrets)
        if not inv:
            return
        exe_path, full_args = inv

        def on_ok(_res: CommandResult) -> None:
            messagebox.showinfo("签名成功", f"APK 已成功签名并输出至：\n{out_apk}")

        self._submit_command(
            CommandSpec(exe_path, full_args, sb.env_secrets, timeout=60, title="APK 签名 (apksigner sign)", on_success=on_ok)
        )

    def cmd_apksigner_verify(self) -> None:
        apk = self.var_apk_path.get().strip()
        if not apk or not os.path.isfile(apk):
            messagebox.showwarning("文件不存在", "请先选择有效的 .apk 文件！")
            return
        inv = self._build_apksigner_invocation(["verify", "--verbose", "--print-certs", apk])
        if not inv:
            return
        exe_path, full_args = inv
        self._submit_command(CommandSpec(exe_path, full_args, {}, timeout=30, title="apksigner APK 验签"))

    def cmd_apk_jarfile_cert(self) -> None:
        apk = self.var_apk_path.get().strip()
        if not apk or not os.path.isfile(apk):
            messagebox.showwarning("文件不存在", "请先选择有效的 .apk 或 .jar 文件！")
            return
        kt = self.var_keytool.get().strip()
        if not kt or not os.path.isfile(kt):
            messagebox.showerror("环境错误", "未找到 keytool！")
            return

        def on_ok(_res: CommandResult) -> None:
            try:
                p = subprocess.run(
                    [kt, "-printcert", "-rfc", "-jarfile", apk],
                    capture_output=True,
                    env=build_isolated_env(kt),
                    timeout=10,
                    **make_subprocess_kwargs(),
                )
                if p.returncode == 0:
                    fps = extract_pem_fingerprints(decode_process_output(p.stdout))
                    if fps:
                        self._apply_fingerprints(fps)
            except Exception:
                pass

        self._submit_command(CommandSpec(kt, ["-printcert", "-v", "-jarfile", apk], {}, title="提取 APK 签名证书", on_success=on_ok))


def _run_runtime_probe(out_json_path: str) -> int:
    """无界面自检入口：用于验证脚本或打包 EXE 后在无 JDK 环境下是否正确解析同目录 mini-jre。"""
    kt, source = detect_keytool_with_source()
    java_exe = detect_java_for_keytool(kt)
    jre_root = infer_jre_root_from_tool(kt)
    major = read_jre_major_version(jre_root) if jre_root else None
    apksigner = detect_apksigner_path()
    payload = {
        "frozen": is_frozen_app(),
        "primary_app_dir": get_primary_app_dir(),
        "search_dirs": get_search_base_dirs(),
        "bundled_jre_root": detect_bundled_jre_root(),
        "keytool": kt,
        "keytool_source": source,
        "java": java_exe,
        "jre_major": major,
        "apksigner": apksigner,
        "desktop_dir": get_default_desktop_dir(),
    }
    with open(out_json_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    return 0 if (kt and os.path.isfile(kt)) else 1


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--probe-runtime":
        sys.exit(_run_runtime_probe(sys.argv[2]))
    enable_dpi_awareness()
    app = KeytoolProApp()
    app.mainloop()
