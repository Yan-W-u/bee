"""检测层的隔离工作区（沙箱）。

设计参照 PentAGI 的「每个任务一个隔离环境、工具不碰宿主仓库」，但这里
保持 bee 的零依赖约束，只用标准库：

- **文件隔离**：把待扫仓库的源码文件复制到临时目录，模型驱动的读取/检索
  只在这个副本里发生；任何写入/命令都落在一次性副本，原仓库全程只读。
- **环境隔离**：执行子进程时剥离密钥类环境变量（复用 verify.sanitized_env），
  带超时与输出截断。
- **命令白名单**：`run()` 默认完全禁用；只有调用方显式传入 `allow_commands`
  才允许执行，且只认白名单里的可执行文件名。模型本身拿不到执行任意 shell
  的工具入口——这是防「仓库里的提示注入直接变成 RCE」的关键一刀。

它不是容器：不提供内核级网络/系统调用隔离。需要硬隔离时把整个 bee 放进
容器/VM（见 docs/docker.md），本地模式只是「误改与误读不扩散」的防线。
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import tempfile
from pathlib import Path

from .detect import iter_source_files, matches_globs
from .io_utils import read_source
from .verify import sanitized_env

MAX_READ_LINES = 200
MAX_READ_CHARS = 24_000
MAX_SEARCH_HITS = 40
MAX_SEARCH_FILES = 400
MAX_OUTPUT_CHARS = 4_000
MAX_COMMAND_TIMEOUT = 60


class SandboxError(RuntimeError):
    pass


class WorkspaceSandbox:
    """待审计仓库的一次性只读语义副本。用作上下文管理器。"""

    def __init__(
        self,
        root: Path,
        *,
        include_globs: list[str] | None = None,
        exclude_globs: list[str] | None = None,
        only_paths: list[str] | None = None,
        allow_commands: tuple[str, ...] | list[str] = (),
        timeout: int = 20,
    ) -> None:
        self.source_root = Path(root).resolve()
        self.allow_commands = {str(c).lower() for c in allow_commands}
        self.timeout = max(1, min(int(timeout), MAX_COMMAND_TIMEOUT))
        self._workspace = Path(tempfile.mkdtemp(prefix="bee-sandbox-"))
        self._files: list[str] = []
        self._closed = False

        wanted = {p.replace("\\", "/") for p in only_paths or []}
        targets = iter_source_files(self.source_root, include_globs, exclude_globs)
        for src in targets:
            if src.is_symlink():
                # 不把软链目标复制进沙箱：避免仓库里指向外部的链接把仓库外文件带进来
                continue
            rel = str(src.relative_to(self.source_root)).replace("\\", "/")
            if wanted and rel not in wanted:
                continue
            dest = self._workspace / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            try:
                shutil.copy2(src, dest)
            except OSError:
                continue
            self._files.append(rel)
        self._files.sort()
        self._file_set = set(self._files)

    # ------------------------------------------------------------ 生命周期
    @property
    def workspace(self) -> Path:
        return self._workspace

    @property
    def files(self) -> list[str]:
        return list(self._files)

    def __enter__(self) -> "WorkspaceSandbox":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        shutil.rmtree(self._workspace, ignore_errors=True)

    def __del__(self) -> None:  # 兜底：析构时清掉副本，避免密钥文件久留 temp
        try:
            self.close()
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------ 路径约束
    def _resolve(self, rel: str) -> Path:
        text = str(rel).replace("\\", "/")
        if not text or text.startswith("/") or re.match(r"^[A-Za-z]:", text):
            raise ValueError(f"拒绝绝对路径或空路径: {rel!r}")
        parts = [p for p in text.split("/") if p not in ("", ".")]
        if not parts or any(p == ".." for p in parts):
            raise ValueError(f"路径越界: {rel!r}")
        target = (self._workspace / "/".join(parts)).resolve()
        try:
            target.relative_to(self._workspace.resolve())
        except ValueError as exc:
            raise ValueError(f"路径越出沙箱: {rel!r}") from exc
        return target

    # ------------------------------------------------------------ 工具：读/搜/列
    def read_lines(self, rel: str) -> list[str]:
        """读取沙箱副本中的完整行列表（供确定性证据校验用，不经模型）。"""
        target = self._resolve(rel)
        if not target.is_file():
            raise FileNotFoundError(f"沙箱中不存在文件: {rel}")
        return read_source(target).splitlines()

    def read_file(
        self, rel: str, start: int | None = None, end: int | None = None
    ) -> dict:
        """读取文件片段。返回 {ok, path, start, end, total_lines, content, truncated}。"""
        try:
            lines = self.read_lines(rel)
        except (OSError, ValueError) as exc:
            return {"ok": False, "path": rel, "error": str(exc)}
        total = len(lines)
        if total == 0:
            return {"ok": True, "path": rel, "start": 1, "end": 0,
                    "total_lines": 0, "content": "", "truncated": False}
        s = max(1, int(start if start is not None else 1))
        e = min(total, int(end if end is not None else total))
        if e < s:
            e = s
        if e - s + 1 > MAX_READ_LINES:
            e = s + MAX_READ_LINES - 1
        chunk: list[str] = []
        used = 0
        truncated = False
        for no in range(s, e + 1):
            line = f"{no:>5} | {lines[no - 1]}"
            if used + len(line) + 1 > MAX_READ_CHARS:
                truncated = True
                break
            chunk.append(line)
            used += len(line) + 1
        actual_end = s + len(chunk) - 1 if chunk else s
        if actual_end < e:
            truncated = True
        return {
            "ok": True,
            "path": rel,
            "start": s,
            "end": actual_end,
            "total_lines": total,
            "content": "\n".join(chunk),
            "truncated": truncated,
        }

    def list_files(self, glob: str | None = None) -> list[str]:
        if not glob:
            return list(self._files)
        return [rel for rel in self._files if matches_globs(rel, [glob])]

    def search(
        self, pattern: str, glob: str | None = None, max_hits: int = MAX_SEARCH_HITS
    ) -> list[dict]:
        """正则检索副本里的源码文件，返回 [{path, line, text}]（有上限）。"""
        if not isinstance(pattern, str) or not pattern.strip():
            raise ValueError("检索 pattern 不能为空")
        if len(pattern) > 400:
            raise ValueError("检索 pattern 过长")
        try:
            rx = re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"非法正则: {exc}") from exc
        limit = max(1, min(int(max_hits), MAX_SEARCH_HITS))
        hits: list[dict] = []
        for rel in self._files[:MAX_SEARCH_FILES]:
            if glob and not matches_globs(rel, [glob]):
                continue
            try:
                text = read_source(self._workspace / rel)
            except OSError:
                continue
            for no, line in enumerate(text.splitlines(), 1):
                if rx.search(line):
                    hits.append({"path": rel, "line": no, "text": line.strip()[:240]})
                    if len(hits) >= limit:
                        return hits
        return hits

    # ------------------------------------------------------------ 工具：受限命令
    def run(self, command: list[str] | str, timeout: int | None = None) -> dict:
        """在副本内执行白名单命令。默认未配置白名单时一律拒绝。

        模型不直接获得这个入口；它只供确定性校验/测试类调用方使用。
        """
        argv = shlex.split(command) if isinstance(command, str) else list(command)
        if not argv:
            raise SandboxError("空命令")
        exe = argv[0]
        name = Path(str(exe)).name.lower()
        stem = Path(name).stem
        if not self.allow_commands or (name not in self.allow_commands and stem not in self.allow_commands):
            raise PermissionError(f"命令不在白名单内: {exe}")
        resolved = exe if Path(exe).is_absolute() else (shutil.which(exe) or "")
        if not resolved:
            raise SandboxError(f"命令不可用: {exe}")
        limit = max(1, min(int(timeout or self.timeout), MAX_COMMAND_TIMEOUT))
        try:
            proc = subprocess.run(
                [resolved] + argv[1:],
                cwd=str(self._workspace),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=limit,
                env=sanitized_env(),
            )
            output = ((proc.stdout or "") + (proc.stderr or ""))[:MAX_OUTPUT_CHARS]
            return {"ok": proc.returncode == 0, "code": proc.returncode,
                    "output": output, "timed_out": False}
        except subprocess.TimeoutExpired as exc:
            out = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
            err = (exc.stderr or "") if isinstance(exc.stderr, str) else ""
            return {"ok": False, "code": 124, "output": (out + err)[:MAX_OUTPUT_CHARS],
                    "timed_out": True}
        except OSError as exc:
            return {"ok": False, "code": 127, "output": str(exc)[:MAX_OUTPUT_CHARS],
                    "timed_out": False}
