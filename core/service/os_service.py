"""OS service lifecycle helpers: launchd (macOS) and Windows service command."""
from __future__ import annotations

from pathlib import Path
import shlex


def render_launchd_plist(*, label: str, program_arguments: list[str], working_directory: str, stdout_path: str, stderr_path: str) -> str:
    if not label or not isinstance(label, str):
        raise ValueError("label must be a non-empty string")
    if not program_arguments or any(not isinstance(a, str) or not a for a in program_arguments):
        raise ValueError("program_arguments must be non-empty strings")
    args = "".join(f"      <string>{a}</string>\n" for a in program_arguments)
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>{label}</string>
  <key>ProgramArguments</key><array>
{args.rstrip()}
  </array>
  <key>WorkingDirectory</key><string>{working_directory}</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>{stdout_path}</string>
  <key>StandardErrorPath</key><string>{stderr_path}</string>
</dict></plist>
"""


def render_windows_service_commands(*, service_name: str, bin_path: str) -> dict[str, str]:
    if not service_name or not bin_path:
        raise ValueError("service_name and bin_path required")
    qbin = shlex.quote(bin_path) if " " not in bin_path else f'"{bin_path}"'
    return {
        "install": f'sc.exe create {service_name} binPath= {qbin} start= auto',
        "start": f"sc.exe start {service_name}",
        "stop": f"sc.exe stop {service_name}",
        "delete": f"sc.exe delete {service_name}",
    }
