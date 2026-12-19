#!/usr/bin/env python3
"""Keep Gemini desktop behind a fail-closed Windows Firewall gate."""

from __future__ import annotations

import concurrent.futures
import ctypes
import json
import os
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONFIG_PATH = HERE / 'guard_config.json'
HELPER_PATH = HERE / 'windows_actions.ps1'
RUNTIME = HERE / '.runtime'
STOP_MARKER = RUNTIME / 'STOP_REQUESTED'
LOCK_FILE = RUNTIME / 'guard.pid'
SYSTEM_POWERSHELL = Path(os.environ.get('WINDIR', r'C:\Windows')) / 'System32' / 'WindowsPowerShell' / 'v1.0' / 'powershell.exe'
SOURCES = (
    ('ipwho.is', 'https://ipwho.is/'),
    ('country.is', 'https://api.country.is/'),
    ('cloudflare', 'https://www.cloudflare.com/cdn-cgi/trace'),
)
MAX_BODY_BYTES = 16_384


class GuardError(RuntimeError):
    pass


def read_config() -> dict:
    config = json.loads(CONFIG_PATH.read_text(encoding='utf-8'))
    for name in ('gemini_root', 'vpn_gui_path', 'vpn_service_name', 'vpn_service_exe', 'vpn_adapter_name', 'proxy_url'):
        if not isinstance(config.get(name), str) or not config[name].strip():
            raise GuardError(f'配置项 {name} 为空。')
    if not Path(config['gemini_root']).is_dir():
        raise GuardError(f'找不到 Gemini 安装目录：{config["gemini_root"]}')
    if not HELPER_PATH.is_file():
        raise GuardError(f'找不到 Windows 操作脚本：{HELPER_PATH}')
    return config


def log(message: str) -> None:
    RUNTIME.mkdir(parents=True, exist_ok=True)
    line = f'{datetime.now().astimezone().isoformat(timespec="seconds")} {message}'
    print(line, flush=True)
    with (RUNTIME / 'guard.log').open('a', encoding='utf-8') as stream:
        stream.write(line + '\n')


def helper(config: dict, action: str) -> dict:
    command = [
        str(SYSTEM_POWERSHELL), '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
        '-File', str(HELPER_PATH), '-Action', action, '-ConfigPath', str(CONFIG_PATH),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=35)
    output = completed.stdout.strip()
    if not output:
        detail = completed.stderr.strip() or f'PowerShell exited with code {completed.returncode}.'
        raise GuardError(detail[-900:])
    try:
        result = json.loads(output.splitlines()[-1])
    except json.JSONDecodeError as exc:
        raise GuardError(f'PowerShell 返回了无法识别的结果：{output[-700:]}') from exc
    if completed.returncode != 0 or not result.get('ok'):
        raise GuardError(result.get('error') or result.get('message') or completed.stderr.strip() or 'Windows 操作失败。')
    return result


def parse_country(name: str, body: bytes) -> str | None:
    try:
        text = body.decode('utf-8-sig')
        if name == 'cloudflare':
            code = dict(line.split('=', 1) for line in text.splitlines() if '=' in line).get('loc', '').upper()
        else:
            data = json.loads(text)
            if name == 'country.is':
                code = str(data.get('country', '')).upper()
            else:
                if data.get('success') is False:
                    return None
                code = str(data.get('country_code', '')).upper()
        return code if len(code) == 2 and code.isalpha() else None
    except (ValueError, UnicodeError, json.JSONDecodeError):
        return None


def query_country(name: str, url: str, proxy: str | None, timeout: float) -> tuple[str, str, str]:
    proxies = {'http': proxy, 'https': proxy} if proxy else {}
    opener = urllib.request.build_opener(urllib.request.ProxyHandler(proxies))
    request = urllib.request.Request(url, headers={
        'User-Agent': 'Gemini-IP-Guard/1.0', 'Accept': 'application/json,text/plain', 'Cache-Control': 'no-cache'
    })
    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(MAX_BODY_BYTES + 1)
        code = parse_country(name, body) if len(body) <= MAX_BODY_BYTES else None
        return name, code or 'unknown', '' if code else 'missing country code'
    except (OSError, urllib.error.URLError, TimeoutError, ValueError) as exc:
        return name, 'unknown', type(exc).__name__


def classify(countries: list[str]) -> str:
    known = [code for code in countries if code != 'unknown']
    if 'CN' in known:
        return 'china'
    if len(known) >= 2 and len(set(known)) == 1:
        return 'foreign'
    return 'unknown'


def assess_results(proxy_results: list[str], direct_results: list[str] | None = None) -> tuple[str, str]:
    proxy_state = classify(proxy_results)
    if proxy_state == 'china':
        return 'china', 'Gemini 系统代理出口 IP 查询发现 CN'
    if proxy_state == 'foreign':
        code = next(code for code in proxy_results if code != 'unknown')
        return 'foreign', f'Gemini 系统代理出口 IP 查询确认 {code}'
    if any(code != 'unknown' for code in proxy_results):
        return 'unknown', 'Gemini 系统代理 IP 查询结果不足或不一致'
    if direct_results is None:
        return 'unknown', 'Gemini 系统代理 IP 查询不可用'
    direct_state = classify(direct_results)
    if direct_state == 'china':
        return 'china', '当前网络出口 IP 查询发现 CN'
    if direct_state == 'foreign':
        code = next(code for code in direct_results if code != 'unknown')
        return 'foreign', f'当前网络出口 IP 查询确认 {code}'
    return 'unknown', '当前网络出口 IP 没有足够一致的查询结果'


def probe_route(proxy: str | None, timeout: float) -> list[str]:
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=len(SOURCES))
    futures = [executor.submit(query_country, source, url, proxy, timeout) for source, url in SOURCES]
    countries = []
    try:
        for future in concurrent.futures.as_completed(futures, timeout=timeout + 0.5):
            try:
                _source, code, _error = future.result()
                countries.append(code)
                if code == 'CN':
                    for pending in futures:
                        if pending is not future:
                            pending.cancel()
                    return countries
            except Exception:
                countries.append('unknown')
    except concurrent.futures.TimeoutError:
        pass
    finally:
        for future in futures:
            future.cancel()
        executor.shutdown(wait=False, cancel_futures=True)
    return countries


def assess(config: dict) -> tuple[str, str]:
    timeout = float(config.get('request_timeout_seconds', 3.0))
    proxy_results = probe_route(config['proxy_url'], timeout)
    if any(code != 'unknown' for code in proxy_results):
        return assess_results(proxy_results)

    direct_results = probe_route(None, timeout)
    return assess_results(proxy_results, direct_results)


def acquire_lock() -> int:
    RUNTIME.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(LOCK_FILE, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        try:
            pid = int(LOCK_FILE.read_text(encoding='ascii').strip())
            handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)
            if handle:
                ctypes.windll.kernel32.CloseHandle(handle)
                raise GuardError(f'守护脚本已经在运行（PID {pid}）。')
            if ctypes.windll.kernel32.GetLastError() == 5:
                raise GuardError(f'守护脚本已经在运行（PID {pid}）。')
            LOCK_FILE.unlink(missing_ok=True)
            fd = os.open(LOCK_FILE, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except (ValueError, OSError):
            LOCK_FILE.unlink(missing_ok=True)
            fd = os.open(LOCK_FILE, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.write(fd, str(os.getpid()).encode('ascii'))
    return fd


def elevate() -> bool:
    if ctypes.windll.shell32.IsUserAnAdmin():
        return False
    args = subprocess.list2cmdline([str(Path(__file__).resolve()), '--elevated'])
    code = ctypes.windll.shell32.ShellExecuteW(None, 'runas', sys.executable, args, str(HERE), 1)
    if code <= 32:
        raise GuardError('需要管理员权限来管理 Windows 防火墙和 VPN。请重新运行并允许 UAC 提示。')
    return True


def close_gemini(config: dict) -> None:
    result = helper(config, 'CloseGemini')
    if not result.get('closed'):
        raise GuardError(f'Gemini 进程仍在运行（{result.get("remaining")} 个）。')


def close_gate(config: dict, reason: str, state: str) -> str:
    block_error = None
    close_error = None
    try:
        helper(config, 'Block')
    except GuardError as exc:
        block_error = exc
    try:
        close_gemini(config)
    except GuardError as exc:
        close_error = exc
    if state == 'china':
        result = helper(config, 'DisconnectVpn')
        if not result.get('vpn_disconnected'):
            raise GuardError(f'中国 IP 已确认，但 VPN 断开未通过核验：{result.get("warnings", [])}')
    if block_error:
        raise GuardError(f'防火墙规则更新失败：{block_error}') from block_error
    if close_error:
        raise GuardError(f'Gemini 关闭失败：{close_error}') from close_error
    if state == 'china':
        return '检测到中国 IP；Gemini 已关闭，VPN 客户端和连接核心已断开。'
    return f'IP 未能确认为非中国地区；Gemini 已关闭并被防火墙拦截（{reason}）。'


def run() -> int:
    config = read_config()
    if elevate():
        print('正在以管理员权限启动；请在 UAC 提示中允许。', flush=True)
        return 0
    fd = acquire_lock()
    stop_event = threading.Event()
    signal = __import__('signal')
    previous_handlers = {}
    for signum in (signal.SIGINT, signal.SIGTERM):
        previous_handlers[signum] = signal.getsignal(signum)
        signal.signal(signum, lambda _sig, _frame: stop_event.set())
    state_now = 'starting'
    foreign_streak = 0
    interval = max(1.0, float(config.get('poll_seconds', 2.0)))
    confirmations = max(1, int(config.get('foreign_confirmations', 2)))
    try:
        STOP_MARKER.unlink(missing_ok=True)
        initial_block_error = None
        try:
            helper(config, 'Block')
        except GuardError as exc:
            initial_block_error = exc
        close_gemini(config)
        if initial_block_error:
            raise initial_block_error
        log('守护已启动；Gemini 网络闸门初始关闭。')
        while not stop_event.is_set():
            if STOP_MARKER.exists():
                break
            state, reason = assess(config)
            if state == 'china':
                foreign_streak = 0
                if state_now != 'china':
                    message = close_gate(config, reason, 'china')
                    state_now = 'china'
                    log(message)
            elif state == 'foreign':
                foreign_streak += 1
                if foreign_streak >= confirmations and state_now != 'foreign':
                    try:
                        helper(config, 'Allow')
                        gemini_exe = Path(config['gemini_root']) / config.get('gemini_exe', 'Gemini.exe')
                        if not gemini_exe.is_file():
                            raise GuardError(f'找不到 Gemini 程序：{gemini_exe}')
                        subprocess.Popen([str(gemini_exe)], cwd=str(gemini_exe.parent), close_fds=True)
                        state_now = 'foreign'
                        log(f'连续 {foreign_streak} 轮确认出口 IP 为非中国地区；Gemini 已放行并启动。')
                    except (OSError, GuardError) as exc:
                        foreign_streak = 0
                        state_now = 'unknown'
                        log(close_gate(config, str(exc), 'unknown'))
                elif foreign_streak < confirmations:
                    log(f'出口 IP 已确认非中国地区，正在进行第 {foreign_streak}/{confirmations} 轮复核。')
            else:
                foreign_streak = 0
                if state_now != 'unknown':
                    log(close_gate(config, reason, 'unknown'))
                    state_now = 'unknown'
            stop_event.wait(interval)
    except GuardError as exc:
        log(f'无法安全完成操作：{exc}')
        return 1
    finally:
        for action in ('Block', 'CloseGemini'):
            try:
                result = helper(config, action)
                if action == 'CloseGemini' and not result.get('closed'):
                    raise GuardError(f'仍有 {result.get("remaining")} 个 Gemini 进程在运行。')
            except Exception as exc:
                try:
                    log(f'退出清理失败（{action}）：{exc}')
                except OSError:
                    pass
        try:
            log('守护脚本已停止；Gemini 防火墙拦截保持开启。')
        except OSError:
            pass
        for signum, handler in previous_handlers.items():
            signal.signal(signum, handler)
        os.close(fd)
        LOCK_FILE.unlink(missing_ok=True)
        STOP_MARKER.unlink(missing_ok=True)
    return 0


def self_test() -> int:
    cases = [
        ('one CN source blocks', ['CN', 'US', 'unknown'], 'china'),
        ('two matching foreign sources allow', ['US', 'US', 'unknown'], 'foreign'),
        ('one foreign source fails closed', ['US', 'unknown', 'unknown'], 'unknown'),
        ('disagreeing countries fail closed', ['US', 'GB', 'unknown'], 'unknown'),
        ('unavailable probes fail closed', ['unknown', 'unknown', 'unknown'], 'unknown'),
    ]
    failed = False
    for title, sources, expected in cases:
        actual = classify(sources)
        if actual != expected:
            failed = True
            print(f'FAIL {title}: expected {expected}, got {actual}')
        else:
            print(f'PASS {title}')
    parsers = [
        ('ipwho.is', b'{"success":true,"country_code":"US"}'),
        ('country.is', b'{"ip":"192.0.2.1","country":"US"}'),
        ('cloudflare', b'ip=192.0.2.1\nloc=US\n'),
    ]
    for name, body in parsers:
        actual = parse_country(name, body)
        if actual != 'US':
            failed = True
            print(f'FAIL {name} response parsing: got {actual}')
        else:
            print(f'PASS {name} response parsing')
    route_cases = [
        ('Chinese proxy takes priority', ['US', 'CN', 'US'], ['US', 'US', 'US'], 'china'),
        ('matching proxy results allow without direct fallback', ['US', 'US', 'unknown'], None, 'foreign'),
        ('one proxy result stays closed', ['US', 'unknown', 'unknown'], ['US', 'US', 'US'], 'unknown'),
        ('direct route is fallback when proxy is down', ['unknown'] * 3, ['GB', 'GB', 'unknown'], 'foreign'),
        ('direct China result is shut down', ['unknown'] * 3, ['CN', 'US', 'unknown'], 'china'),
    ]
    for title, proxy_results, direct_results, expected in route_cases:
        actual, _reason = assess_results(proxy_results, direct_results)
        if actual != expected:
            failed = True
            print(f'FAIL {title}: expected {expected}, got {actual}')
        else:
            print(f'PASS {title}')
    return int(failed)


if __name__ == '__main__':
    try:
        if '--self-test' in sys.argv:
            raise SystemExit(self_test())
        if '--stop' in sys.argv:
            RUNTIME.mkdir(parents=True, exist_ok=True)
            STOP_MARKER.write_text('stop\n', encoding='ascii')
            print('已请求停止；守护退出时会关闭 Gemini 并保留防火墙拦截。')
            raise SystemExit(0)
        raise SystemExit(run())
    except GuardError as exc:
        print(f'错误：{exc}', file=sys.stderr)
        raise SystemExit(1)
