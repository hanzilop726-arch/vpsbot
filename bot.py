import asyncio
import fnmatch
import json
import logging
import os
import re

import discord
from discord.ext import commands, tasks


DISCORD_TOKEN = os.getenv("DISCORD_TOKEN", "")
ADMIN_ID_VALUE = os.getenv("ADMIN_ID", "")
ADMIN_USER_ID = int(ADMIN_ID_VALUE) if ADMIN_ID_VALUE.isdecimal() else None
IMAGE_NAME = "ubuntu-systemd:24.04"
PREFIX = os.getenv("BOT_PREFIX", "!") or "!"
DATA_DIR = "/opt/docker-vps-bot"
DB_PATH = os.path.join(DATA_DIR, "vps_db.json")
SECURITY_CONFIG_PATH = os.path.join(DATA_DIR, "security_cfg.json")
LXCFS_DIR = "/var/lib/lxcfs"
MANAGE_PAGE_SIZE = 25

SECURITY_RULES = {
    "virtual_machines": {
        "label": "Virtual machines",
        "patterns": ("qemu-system-*", "qemu-kvm", "VBoxHeadless", "vmware-vmx"),
    },
    "rdp": {
        "label": "RDP services",
        "patterns": ("xrdp", "xrdp-sesman"),
    },
    "llm": {
        "label": "LLM / AI inference",
        "patterns": ("ollama", "llama-server", "vllm", "text-generation-launcher", "local-ai"),
    },
    "crypto_miners": {
        "label": "Cryptocurrency miners",
        "patterns": ("xmrig", "minerd", "cpuminer", "cgminer", "bfgminer"),
    },
    "port_scanners": {
        "label": "Port scanners",
        "patterns": ("nmap", "masscan", "zmap", "naabu"),
    },
}
DEFAULT_SECURITY_RULES = {
    "virtual_machines": True,
    "rdp": True,
    "llm": True,
    "crypto_miners": False,
    "port_scanners": False,
}
PRESENCE_MESSAGES = (
    f"your VPS fleet • {PREFIX}vps_list",
    f"VPS security • {PREFIX}security",
    f"VPS control panel • {PREFIX}manage",
    f"VPS commands • {PREFIX}help",
)
presence_message_index = 0

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("vpsbot")


def make_embed(
    title: str,
    description: str,
    color: discord.Color = discord.Color.blurple(),
) -> discord.Embed:
    return discord.Embed(title=title, description=description, color=color)


async def reply_embed(
    ctx: commands.Context,
    description: str,
    *,
    title: str = "VPS Bot",
    color: discord.Color = discord.Color.blurple(),
) -> discord.Message:
    return await ctx.reply(embed=make_embed(title, description, color), mention_author=False)


class EmbedHelpCommand(commands.HelpCommand):
    async def send_bot_help(self, mapping: dict) -> None:
        available_commands = sorted(
            (
                command
                for command in self.context.bot.walk_commands()
                if not command.hidden
            ),
            key=lambda command: command.qualified_name,
        )
        embed = make_embed(
            "VPS Bot Commands",
            f"Prefix: `{self.context.clean_prefix}` • "
            f"Use `{self.context.clean_prefix}help <command>` for command details.",
        )
        for command in available_commands:
            usage = f"{self.context.clean_prefix}{command.qualified_name}"
            if command.signature:
                usage += f" {command.signature}"
            description = command.help or "No description available."
            embed.add_field(name=f"`{usage}`", value=description, inline=False)
        await self.get_destination().send(embed=embed)

    async def send_command_help(self, command: commands.Command) -> None:
        usage = f"{self.context.clean_prefix}{command.qualified_name}"
        if command.signature:
            usage += f" {command.signature}"
        description = command.help or "No description available."
        if command.aliases:
            description += f"\nAliases: {', '.join(command.aliases)}"
        embed = make_embed(
            f"Command: {command.qualified_name}",
            description,
        )
        embed.add_field(name="Usage", value=f"`{usage}`", inline=False)
        await self.get_destination().send(embed=embed)

    async def send_error_message(self, error: commands.CommandError) -> None:
        await self.get_destination().send(
            embed=make_embed("Help", str(error), discord.Color.red())
        )


intents = discord.Intents.default()
intents.message_content = True
intents.members = True
bot = commands.Bot(
    command_prefix=PREFIX,
    intents=intents,
    help_command=EmbedHelpCommand(
        command_attrs={"help": "Show every command and its usage."}
    ),
)


def load_json(path: str, default: dict) -> dict:
    if not os.path.exists(path):
        return dict(default)
    with open(path, "r", encoding="utf-8") as file:
        data = json.load(file)
    if not isinstance(data, dict):
        raise ValueError(f"Expected a JSON object in {path}")
    return data


def save_json(path: str, data: dict) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    temporary_path = f"{path}.tmp"
    with open(temporary_path, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=2)
        file.write("\n")
    os.replace(temporary_path, path)


def load_db() -> dict:
    return load_json(DB_PATH, {})


def save_db(data: dict) -> None:
    save_json(DB_PATH, data)


def load_security_config() -> dict:
    config = load_json(SECURITY_CONFIG_PATH, {})
    config.setdefault("enabled", True)
    if not isinstance(config["enabled"], bool):
        raise ValueError("Security configuration 'enabled' must be a boolean.")

    rules = config.setdefault("rules", {})
    if not isinstance(rules, dict):
        raise ValueError("Security configuration 'rules' must be an object.")
    for name, default in DEFAULT_SECURITY_RULES.items():
        rules.setdefault(name, default)
        if not isinstance(rules[name], bool):
            raise ValueError(f"Security rule '{name}' must be a boolean.")

    patterns = config.setdefault("custom_patterns", [])
    if not isinstance(patterns, list) or not all(
        isinstance(pattern, str) and pattern.strip() for pattern in patterns
    ):
        raise ValueError("Security configuration 'custom_patterns' must be a list of names.")

    channel_id = config.get("log_channel_id")
    if channel_id is not None and (
        not isinstance(channel_id, int) or isinstance(channel_id, bool) or channel_id <= 0
    ):
        raise ValueError("Security configuration 'log_channel_id' must be a positive integer.")
    return config


def save_security_config(config: dict) -> None:
    save_json(SECURITY_CONFIG_PATH, config)


def detect_security_violation(output: str, config: dict) -> tuple[str, str, str] | None:
    interpreters = {"bash", "sh", "python", "python3", "node", "java"}
    for line in output.splitlines():
        columns = line.strip().split(maxsplit=1)
        if not columns or columns[0].lower() == "command":
            continue

        candidates = {os.path.basename(columns[0].strip("'\""))}
        if len(columns) > 1:
            arguments = columns[1].split()
            if arguments:
                first_argument = os.path.basename(arguments[0].strip("'\""))
                candidates.add(first_argument)
                if first_argument in interpreters and len(arguments) > 1:
                    candidates.add(os.path.basename(arguments[1].strip("'\"")))

        for rule_name, rule in SECURITY_RULES.items():
            if not config["rules"].get(rule_name, False):
                continue
            for pattern in rule["patterns"]:
                for process_name in candidates:
                    if fnmatch.fnmatchcase(process_name.lower(), pattern.lower()):
                        return rule["label"], pattern, process_name

        for pattern in config["custom_patterns"]:
            for process_name in candidates:
                if fnmatch.fnmatchcase(process_name.lower(), pattern.lower()):
                    return "Custom process rule", pattern, process_name
    return None


async def run_cmd(cmd: list[str], timeout: int = 60) -> tuple[int, str, str]:
    try:
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except FileNotFoundError as error:
        raise RuntimeError(f"Required executable was not found: {cmd[0]}") from error

    try:
        stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        process.kill()
        await process.communicate()
        raise TimeoutError(f"{cmd[0]} timed out after {timeout} seconds") from None

    return (
        process.returncode,
        stdout.decode(errors="replace").strip(),
        stderr.decode(errors="replace").strip(),
    )


def is_admin(ctx: commands.Context) -> bool:
    return ADMIN_USER_ID is not None and ctx.author.id == ADMIN_USER_ID


def can_manage(user_id: int, info: dict) -> bool:
    return (
        ADMIN_USER_ID is not None and user_id == ADMIN_USER_ID
    ) or info.get("owner_id") == user_id


def sanitize_name(raw: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_-]", "", raw)[:63]


def lxcfs_mounts_available() -> bool:
    return all(
        os.path.exists(os.path.join(LXCFS_DIR, "proc", path))
        for path in ("cpuinfo", "meminfo", "stat", "uptime")
    )


def build_docker_run_cmd(name: str, ram_mb: int, cores: int, cpuset: str = "") -> list[str]:
    command = [
        "docker", "run", "-d",
        "--name", name,
        "--restart", "unless-stopped",
        "--privileged",
        "--cgroupns=host",
        "--tmpfs", "/run",
        "--tmpfs", "/run/lock",
        "--tmpfs", "/tmp",
        "-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw",
        "--memory", f"{ram_mb}m",
        "--memory-swap", f"{ram_mb}m",
        "--cpus", str(cores),
        "--pids-limit", "2048",
    ]
    if cpuset:
        command += ["--cpuset-cpus", cpuset]
    if lxcfs_mounts_available():
        for path in ("cpuinfo", "meminfo", "stat", "uptime"):
            command += ["-v", f"{LXCFS_DIR}/proc/{path}:/proc/{path}:rw"]
    command.append(IMAGE_NAME)
    return command


def command_error(rc: int, stdout: str, stderr: str) -> str:
    return stderr or stdout or f"Command exited with status {rc}."


async def get_vps_status(name: str) -> str:
    rc, status, _ = await run_cmd(
        ["docker", "inspect", "-f", "{{.State.Status}}", name]
    )
    return status if rc == 0 else "missing"


async def reinstall_vps(name: str, info: dict, db: dict) -> str:
    if info.get("security_suspended"):
        return (
            f"`{name}` is security-suspended. An admin must run "
            f"`{PREFIX}vps_unsuspend {name}` before reinstalling it."
        )

    rc, stdout, stderr = await run_cmd(["docker", "rm", "-f", name])
    if rc != 0 and "no such container" not in f"{stdout}\n{stderr}".lower():
        return (
            f"Could not remove `{name}`: "
            f"{command_error(rc, stdout, stderr)[:900]}"
        )

    info["container_id"] = None
    save_db(db)

    command = build_docker_run_cmd(
        name,
        int(info["ram_mb"]),
        int(info["cores"]),
        info.get("cpuset") or "",
    )
    rc, container_id, error = await run_cmd(command)
    if rc != 0:
        return (
            f"`{name}` was removed, but reinstall failed. Its database record "
            f"was kept so you can retry.\n{command_error(rc, '', error)[:700]}"
        )

    info["container_id"] = container_id[:12]
    save_db(db)
    return f"Reinstalled `{name}` successfully. All files in the old VPS were erased."


async def create_sshx_link(name: str) -> tuple[str | None, str]:
    script = (
        "set -e; "
        "command -v sshx >/dev/null 2>&1 || curl -sSf https://sshx.io/get | sh; "
        "pkill -x sshx 2>/dev/null || true; "
        "rm -f /tmp/sshx.log; "
        "nohup sshx --shell /bin/bash > /tmp/sshx.log 2>&1 < /dev/null & "
        "for i in $(seq 1 30); do "
        "  if grep -q 'https://sshx.io/s/' /tmp/sshx.log 2>/dev/null; then break; fi; "
        "  sleep 1; "
        "done; "
        "cat /tmp/sshx.log 2>/dev/null || true"
    )
    rc, stdout, stderr = await run_cmd(
        ["docker", "exec", name, "bash", "-lc", script],
        timeout=60,
    )

    ansi_pattern = re.compile(
        r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~]|\][^\x07\x1B]*(?:\x07|\x1B\\))"
    )
    output = ansi_pattern.sub("", f"{stdout}\n{stderr}").replace("\r", "")
    output = re.sub(r"\[[0-9;]*m", "", output)
    output = "".join(char for char in output if char.isprintable() or char == "\n").strip()
    matches = re.findall(
        r"https://sshx\.io/s/[A-Za-z0-9_-]+#[A-Za-z0-9_-]+",
        output,
    )
    if not matches:
        matches = re.findall(r"https://sshx\.io/s/\S+", output)
    if matches:
        return matches[0].strip("`'\".,)"), ""
    detail = "\n".join(output.splitlines()[-15:]) if output else command_error(rc, stdout, stderr)
    return None, detail[:1000]


async def perform_action(name: str, action: str, info: dict, db: dict) -> str:
    if info.get("security_suspended") and action in {"start", "restart", "reinstall"}:
        return (
            f"Could not {action} `{name}` because it is security-suspended. "
            f"An admin must run `{PREFIX}vps_unsuspend {name}` first."
        )
    if action == "reinstall":
        return await reinstall_vps(name, info, db)
    if action == "sshx":
        link, error = await create_sshx_link(name)
        if link:
            return f"SSHX access link for `{name}`:\n<{link}>"
        return f"Could not get an SSHX link for `{name}`:\n{error}"

    docker_action = {
        "start": "start",
        "stop": "stop",
        "restart": "restart",
    }[action]
    rc, stdout, stderr = await run_cmd(["docker", docker_action, name])
    if rc != 0:
        return f"Could not {action} `{name}`: {command_error(rc, stdout, stderr)[:900]}"
    return f"`{name}` {action}ed successfully." if action != "stop" else f"`{name}` stopped successfully."


class UserBoundView(discord.ui.View):
    def __init__(self, owner_id: int, timeout: float = 300):
        super().__init__(timeout=timeout)
        self.owner_id = owner_id

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        if interaction.user.id == self.owner_id:
            return True
        await interaction.response.send_message(
            embed=make_embed(
                "Access denied",
                "This control panel belongs to another user.",
                discord.Color.red(),
            ),
            ephemeral=True,
        )
        return False

    async def on_error(
        self,
        interaction: discord.Interaction,
        error: Exception,
        item: discord.ui.Item,
    ) -> None:
        logger.error(
            "A management-panel interaction failed",
            exc_info=(type(error), error, error.__traceback__),
        )
        message = "The action failed unexpectedly. Check the bot service logs."
        if interaction.response.is_done():
            await interaction.followup.send(
                embed=make_embed("Action failed", message, discord.Color.red()),
                ephemeral=True,
            )
        else:
            await interaction.response.send_message(
                embed=make_embed("Action failed", message, discord.Color.red()),
                ephemeral=True,
            )

    async def on_timeout(self) -> None:
        message = getattr(self, "message", None)
        if message is not None:
            for item in self.children:
                if hasattr(item, "disabled"):
                    item.disabled = True
            await message.edit(view=self)


class ReinstallConfirmView(UserBoundView):
    def __init__(self, owner_id: int, name: str):
        super().__init__(owner_id, timeout=60)
        self.name = name

    @discord.ui.button(label="Confirm reinstall", style=discord.ButtonStyle.danger)
    async def confirm(
        self,
        interaction: discord.Interaction,
        button: discord.ui.Button,
    ) -> None:
        db = load_db()
        info = db.get(self.name)
        if not info or not can_manage(interaction.user.id, info):
            return await interaction.response.edit_message(
                content=None,
                embed=make_embed(
                    "VPS unavailable",
                    "This VPS is no longer available to you.",
                    discord.Color.red(),
                ),
                view=None,
            )

        await interaction.response.defer()
        result = await reinstall_vps(self.name, info, db)
        color = discord.Color.green() if "successfully" in result else discord.Color.red()
        await interaction.edit_original_response(
            content=None,
            embed=make_embed("Reinstall result", result, color),
            view=None,
        )

    @discord.ui.button(label="Cancel", style=discord.ButtonStyle.secondary)
    async def cancel(
        self,
        interaction: discord.Interaction,
        button: discord.ui.Button,
    ) -> None:
        await interaction.response.edit_message(
            content=None,
            embed=make_embed("Reinstall cancelled", "No changes were made."),
            view=None,
        )


class VPSManageView(UserBoundView):
    ACTION_LABELS = {
        "start": ("Start", discord.ButtonStyle.success),
        "stop": ("Stop", discord.ButtonStyle.secondary),
        "restart": ("Restart", discord.ButtonStyle.primary),
        "reinstall": ("Reinstall", discord.ButtonStyle.danger),
        "sshx": ("Get SSHX", discord.ButtonStyle.primary),
    }

    def __init__(
        self,
        owner_id: int,
        entries: list[tuple[str, dict]],
        selected_name: str | None = None,
    ):
        super().__init__(owner_id)
        self.entries = entries
        self.selected_name = selected_name
        self.page = 0
        self.message: discord.Message | None = None
        self._add_select()
        for action, (label, style) in self.ACTION_LABELS.items():
            button = discord.ui.Button(
                label=label,
                style=style,
                row=1,
                disabled=selected_name is None,
            )
            button.callback = self._action_callback(action)
            self.add_item(button)

        previous = discord.ui.Button(
            label="Previous",
            style=discord.ButtonStyle.secondary,
            row=2,
            disabled=True,
        )
        previous.callback = self._page_callback(-1)
        self.add_item(previous)

        following = discord.ui.Button(
            label="Next",
            style=discord.ButtonStyle.secondary,
            row=2,
            disabled=len(entries) <= MANAGE_PAGE_SIZE,
        )
        following.callback = self._page_callback(1)
        self.add_item(following)

    @property
    def page_count(self) -> int:
        return max(1, (len(self.entries) + MANAGE_PAGE_SIZE - 1) // MANAGE_PAGE_SIZE)

    def _page_entries(self) -> list[tuple[str, dict]]:
        start = self.page * MANAGE_PAGE_SIZE
        return self.entries[start : start + MANAGE_PAGE_SIZE]

    def _add_select(self) -> None:
        options = [
            discord.SelectOption(
                label=name[:100],
                value=name,
                description=f"{info.get('ram_mb', '?')} MB RAM · {info.get('cores', '?')} CPU",
                default=name == self.selected_name,
            )
            for name, info in self._page_entries()
        ]
        select = discord.ui.Select(
            placeholder="Choose a VPS to manage",
            options=options,
            row=0,
        )
        select.callback = self._select_callback
        self.vps_select = select
        self.add_item(select)

    def embed(self) -> discord.Embed:
        embed = discord.Embed(
            title="VPS Management",
            description=(
                f"Select a VPS, then choose an action. "
                f"Page {self.page + 1} of {self.page_count}."
            ),
            color=discord.Color.blurple(),
        )
        selected = next(
            (
                info
                for name, info in self.entries
                if name == self.selected_name
            ),
            None,
        )
        if selected is not None:
            embed.add_field(name="Selected VPS", value=f"`{self.selected_name}`", inline=False)
            embed.add_field(name="RAM", value=f"{selected.get('ram_mb', '?')} MB")
            embed.add_field(name="CPU", value=str(selected.get("cores", "?")))
            embed.add_field(
                name="Security suspension",
                value="Suspended — admin unsuspend required"
                if selected.get("security_suspended")
                else "Not suspended",
                inline=False,
            )
            embed.add_field(
                name="Important",
                value="Reinstall erases all files in this VPS.",
                inline=False,
            )
        else:
            embed.set_footer(text=f"{len(self.entries)} VPS available")
        return embed

    async def _select_callback(self, interaction: discord.Interaction) -> None:
        self.selected_name = self.vps_select.values[0]
        for item in self.children:
            if isinstance(item, discord.ui.Button) and item.row == 1:
                item.disabled = False
        await interaction.response.edit_message(embed=self.embed(), view=self)

    def _page_callback(self, direction: int):
        async def callback(interaction: discord.Interaction) -> None:
            self.page = min(max(self.page + direction, 0), self.page_count - 1)
            self.selected_name = None
            for item in self.children:
                if isinstance(item, discord.ui.Button) and item.row == 1:
                    item.disabled = True
                elif isinstance(item, discord.ui.Button) and item.label == "Previous":
                    item.disabled = self.page == 0
                elif isinstance(item, discord.ui.Button) and item.label == "Next":
                    item.disabled = self.page == self.page_count - 1
            self.remove_item(self.vps_select)
            self._add_select()
            await interaction.response.edit_message(embed=self.embed(), view=self)

        return callback

    def _action_callback(self, action: str):
        async def callback(interaction: discord.Interaction) -> None:
            name = self.selected_name
            if name is None:
                return await interaction.response.send_message(
                    embed=make_embed(
                        "Select a VPS",
                        "Choose a VPS from the menu before selecting an action.",
                        discord.Color.orange(),
                    ),
                    ephemeral=True,
                )
            db = load_db()
            info = db.get(name)
            if not info or not can_manage(interaction.user.id, info):
                return await interaction.response.send_message(
                    embed=make_embed(
                        "VPS unavailable",
                        "This VPS is no longer available to you.",
                        discord.Color.red(),
                    ),
                    ephemeral=True,
                )

            if action == "reinstall":
                confirmation = ReinstallConfirmView(interaction.user.id, name)
                await interaction.response.send_message(
                    embed=make_embed(
                        "Confirm VPS reinstall",
                        f"Reinstalling `{name}` permanently deletes all files in that VPS. Continue?",
                        discord.Color.orange(),
                    ),
                    view=confirmation,
                )
                confirmation.message = await interaction.original_response()
                return

            await interaction.response.defer()
            result = await perform_action(name, action, info, db)
            title = "SSHX access" if action == "sshx" else f"VPS {action.title()}"
            color = discord.Color.red() if result.startswith("Could not") else discord.Color.green()
            await interaction.followup.send(
                embed=make_embed(title, result, color),
            )

        return callback


class SecurityManageView(UserBoundView):
    def __init__(self, owner_id: int):
        super().__init__(owner_id)
        self.message: discord.Message | None = None

        system_button = discord.ui.Button(
            label="",
            style=discord.ButtonStyle.secondary,
            row=0,
        )
        system_button.callback = self._toggle_system
        self.add_item(system_button)
        self.system_button = system_button

        self.rule_buttons: dict[str, discord.ui.Button] = {}
        for name, rule in SECURITY_RULES.items():
            button = discord.ui.Button(
                label=rule["label"],
                style=discord.ButtonStyle.secondary,
                row=1,
            )
            button.callback = self._toggle_rule(name)
            self.add_item(button)
            self.rule_buttons[name] = button

        self.refresh_buttons(load_security_config())

    def refresh_buttons(self, config: dict) -> None:
        self.system_button.label = (
            "Security: ON" if config["enabled"] else "Security: OFF"
        )
        self.system_button.style = (
            discord.ButtonStyle.success if config["enabled"] else discord.ButtonStyle.secondary
        )
        for name, button in self.rule_buttons.items():
            enabled = config["rules"][name]
            button.label = f"{SECURITY_RULES[name]['label']}: {'ON' if enabled else 'OFF'}"
            button.style = (
                discord.ButtonStyle.danger if enabled else discord.ButtonStyle.secondary
            )

    def embed(self, config: dict | None = None) -> discord.Embed:
        config = config or load_security_config()
        embed = make_embed(
            "Security Settings",
            (
                "Toggle the process-signature rules below. A match automatically stops "
                "and security-suspends the VPS while preserving its data. ON means the "
                "matching activity is blocked; OFF means this rule allows it.\n"
                "Monitoring is best-effort; it cannot guarantee sub-second detection or "
                "stop a process before it starts."
            ),
            discord.Color.orange(),
        )
        embed.add_field(
            name="System",
            value="Enabled" if config["enabled"] else "Disabled",
            inline=True,
        )
        channel_id = config.get("log_channel_id")
        embed.add_field(
            name="Security log channel",
            value=(
                f"<#{channel_id}>"
                if channel_id
                else f"Not configured — run `{PREFIX}setsecurity` in a text channel."
            ),
            inline=True,
        )
        for name, rule in SECURITY_RULES.items():
            patterns = ", ".join(f"`{pattern}`" for pattern in rule["patterns"])
            state = "Enabled" if config["rules"][name] else "Disabled"
            embed.add_field(
                name=f"{rule['label']} — {state}",
                value=patterns,
                inline=False,
            )
        custom_patterns = config["custom_patterns"]
        embed.add_field(
            name="Custom process patterns",
            value=", ".join(f"`{pattern}`" for pattern in custom_patterns) or "None",
            inline=False,
        )
        return embed

    async def _toggle_system(self, interaction: discord.Interaction) -> None:
        config = load_security_config()
        config["enabled"] = not config["enabled"]
        save_security_config(config)
        self.refresh_buttons(config)
        await interaction.response.edit_message(embed=self.embed(config), view=self)
        await send_security_log(
            config,
            "Security settings changed",
            f"Admin `{interaction.user.id}` turned the security system "
            f"{'on' if config['enabled'] else 'off'}.",
            discord.Color.orange(),
        )

    def _toggle_rule(self, name: str):
        async def callback(interaction: discord.Interaction) -> None:
            config = load_security_config()
            config["rules"][name] = not config["rules"][name]
            save_security_config(config)
            self.refresh_buttons(config)
            await interaction.response.edit_message(embed=self.embed(config), view=self)
            state = "enabled" if config["rules"][name] else "disabled"
            await send_security_log(
                config,
                "Security rule changed",
                f"Admin `{interaction.user.id}` {state} the "
                f"**{SECURITY_RULES[name]['label']}** rule.",
                discord.Color.orange(),
            )

        return callback


async def send_security_log(
    config: dict,
    title: str,
    description: str,
    color: discord.Color,
) -> None:
    channel_id = config.get("log_channel_id")
    if channel_id is None:
        logger.warning("Security event has no configured log channel: %s", title)
        return

    try:
        channel = bot.get_channel(channel_id) or await bot.fetch_channel(channel_id)
    except discord.HTTPException as error:
        logger.error("Could not fetch security log channel %s: %s", channel_id, error)
        return
    if not isinstance(channel, discord.abc.Messageable):
        logger.error("Configured security log destination %s cannot receive messages.", channel_id)
        return
    try:
        await channel.send(embed=make_embed(title, description, color))
    except discord.HTTPException as error:
        logger.error("Could not send a security log to channel %s: %s", channel_id, error)


async def enforce_security_rule(
    name: str,
    info: dict,
    db: dict,
) -> tuple[bool, str]:
    persistence_error = None
    if not info.get("security_suspended"):
        info["security_suspended"] = True
        try:
            save_db(db)
        except OSError as error:
            info.pop("security_suspended", None)
            persistence_error = error
            logger.error("Could not persist security suspension for %s: %s", name, error)

    rc, stdout, stderr = await run_cmd(
        ["docker", "stop", "--time", "0", name],
        timeout=10,
    )
    if rc != 0:
        return False, f"Automatic VPS stop failed: {command_error(rc, stdout, stderr)[:700]}"
    if persistence_error is not None:
        return False, "VPS was stopped, but its security suspension could not be saved."
    return True, "VPS was stopped automatically; its data and database record were preserved."


security_failure_last_log: dict[str, float] = {}


@tasks.loop(seconds=0.25)
async def security_monitor() -> None:
    try:
        config = load_security_config()
        db = load_db()
    except (OSError, json.JSONDecodeError, ValueError) as error:
        logger.error("Security monitor could not load its configuration or VPS database: %s", error)
        return
    if not config["enabled"]:
        return

    async def inspect_vps(name: str) -> tuple[str, tuple[str, str, str] | None] | None:
        try:
            rc, output, _ = await run_cmd(
                ["docker", "top", name, "-eo", "comm,args"],
                timeout=5,
            )
        except (RuntimeError, TimeoutError) as error:
            logger.error("Could not inspect processes for VPS %s: %s", name, error)
            return None
        if rc != 0:
            return None

        violation = detect_security_violation(output, config)
        return (name, violation) if violation is not None else None

    violations = await asyncio.gather(*(inspect_vps(name) for name in db))
    for result in violations:
        if result is None:
            continue
        name, violation = result
        info = db[name]
        category, pattern, process_name = violation
        stopped, action_result = await enforce_security_rule(name, info, db)
        if stopped:
            security_failure_last_log.pop(name, None)
        else:
            loop_time = asyncio.get_running_loop().time()
            last_log = security_failure_last_log.get(name, 0)
            if loop_time - last_log < 60:
                continue
            security_failure_last_log[name] = loop_time

        status = "Security suspension applied" if stopped else "Security suspension incomplete"
        color = discord.Color.orange() if stopped else discord.Color.red()
        description = (
            f"VPS: `{name}`\n"
            f"Owner ID: `{info.get('owner_id', 'unknown')}`\n"
            f"Rule: **{category}** (`{pattern}`)\n"
            f"Matched process: `{process_name}`\n"
            f"Result: {action_result}"
        )
        await send_security_log(config, f"Security alert: {status}", description, color)


@bot.event
async def on_ready() -> None:
    logger.info("Logged in as %s (%s)", bot.user, bot.user.id if bot.user else "unknown")
    if not security_monitor.is_running():
        security_monitor.start()
    if not rotate_presence.is_running():
        rotate_presence.start()


@tasks.loop(seconds=30)
async def rotate_presence() -> None:
    global presence_message_index
    message = PRESENCE_MESSAGES[presence_message_index]
    presence_message_index = (presence_message_index + 1) % len(PRESENCE_MESSAGES)
    await bot.change_presence(
        status=discord.Status.online,
        activity=discord.Activity(
            type=discord.ActivityType.watching,
            name=message,
        ),
    )


@bot.event
async def on_command_error(ctx: commands.Context, error: commands.CommandError) -> None:
    if isinstance(error, commands.CommandNotFound):
        return
    if isinstance(error, commands.MissingRequiredArgument):
        return await reply_embed(
            ctx,
            f"Missing argument: `{error.param.name}`. Use `{PREFIX}help` for usage.",
            title="Missing argument",
            color=discord.Color.orange(),
        )
    if isinstance(error, commands.BadArgument):
        return await reply_embed(
            ctx,
            f"Invalid argument. Use `{PREFIX}help` to check the command format.",
            title="Invalid argument",
            color=discord.Color.orange(),
        )
    if isinstance(error, commands.CommandInvokeError):
        error = error.original
    logger.error("Command failed", exc_info=(type(error), error, error.__traceback__))
    await reply_embed(
        ctx,
        "The command failed unexpectedly. Check the bot service logs.",
        title="Command failed",
        color=discord.Color.red(),
    )


@bot.command(name="vps_create", help="Create a VPS for a Discord member (admin only).")
async def vps_create(
    ctx: commands.Context,
    member: discord.Member,
    ram_mb: int,
    cores: int,
    cpuset: str = "",
) -> None:
    if not is_admin(ctx):
        return await reply_embed(
            ctx,
            "Only the configured admin user can create VPS instances.",
            title="Access denied",
            color=discord.Color.red(),
        )
    if ram_mb < 512 or cores < 1:
        return await reply_embed(
            ctx,
            "A VPS requires at least 512 MB RAM and 1 CPU.",
            title="Invalid VPS specifications",
            color=discord.Color.orange(),
        )
    if cpuset and not re.fullmatch(r"\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*", cpuset):
        return await reply_embed(
            ctx,
            "Invalid CPU set. Use a format such as `0-1` or `0,2`.",
            title="Invalid CPU set",
            color=discord.Color.orange(),
        )

    name = sanitize_name(f"vps-{member.id}-{ram_mb}m")
    db = load_db()
    if name in db:
        return await reply_embed(
            ctx,
            f"`{name}` already exists. Choose a different RAM size.",
            title="VPS already exists",
            color=discord.Color.orange(),
        )

    message = await reply_embed(
        ctx,
        f"Creating `{name}` ({ram_mb} MB RAM, {cores} CPU)...",
        title="Creating VPS",
    )
    rc, container_id, error = await run_cmd(
        build_docker_run_cmd(name, ram_mb, cores, cpuset)
    )
    if rc != 0:
        return await message.edit(
            embed=make_embed(
                "VPS creation failed",
                f"Could not create the VPS:\n```{command_error(rc, container_id, error)[:1500]}```",
                discord.Color.red(),
            ),
            content=None,
        )

    db[name] = {
        "owner_id": member.id,
        "ram_mb": ram_mb,
        "cores": cores,
        "cpuset": cpuset or None,
        "container_id": container_id[:12],
    }
    save_db(db)
    await message.edit(
        content=None,
        embed=make_embed(
            "VPS created",
            (
                f"VPS created successfully.\n"
                f"• Owner: {member.mention}\n"
                f"• Name: `{name}` (`{container_id[:12]}`)\n"
                f"• Specifications: `{ram_mb} MB` RAM | `{cores}` CPU"
                + (f" | CPU set `{cpuset}`" if cpuset else "")
            ),
            discord.Color.green(),
        ),
    )


@bot.command(name="vps_list", help="List your VPS instances; the admin can see all VPS instances.")
async def vps_list(ctx: commands.Context) -> None:
    db = load_db()
    entries = [
        (name, info)
        for name, info in db.items()
        if is_admin(ctx) or info.get("owner_id") == ctx.author.id
    ]
    if not entries:
        return await reply_embed(
            ctx,
            "No VPS instances were found for your account.",
            title="VPS instances",
        )

    lines = []
    for name, info in entries:
        status = await get_vps_status(name)
        lines.append(
            f"• `{name}` — <@{info['owner_id']}> | "
            f"`{info['ram_mb']} MB` | `{info['cores']} CPU` | **{status}**"
        )
    await reply_embed(ctx, "\n".join(lines)[:3900], title="Your VPS instances")


@bot.command(name="vps_admin_list", help="List all VPS instances (admin only).")
async def vps_admin_list(ctx: commands.Context) -> None:
    if not is_admin(ctx):
        return await reply_embed(
            ctx,
            "Only the configured admin user can use this command.",
            title="Access denied",
            color=discord.Color.red(),
        )
    db = load_db()
    if not db:
        return await reply_embed(ctx, "No VPS instances were found.", title="VPS instances")

    lines = []
    for name, info in db.items():
        status = await get_vps_status(name)
        cpu_text = f"{info['cores']} CPU"
        if info.get("cpuset"):
            cpu_text += f" [{info['cpuset']}]"
        lines.append(
            f"• `{name}` (`{info.get('container_id') or '?'}`) — "
            f"<@{info['owner_id']}> | `{info['ram_mb']} MB` | "
            f"`{cpu_text}` | **{status}**"
        )
    await reply_embed(ctx, "\n".join(lines)[:3900], title="All VPS instances")


async def run_user_vps_action(
    ctx: commands.Context,
    name: str,
    action: str,
) -> None:
    db = load_db()
    info = db.get(name)
    if not info or not can_manage(ctx.author.id, info):
        return await reply_embed(
            ctx,
            "You do not have access to that VPS, or it does not exist.",
            title="VPS unavailable",
            color=discord.Color.red(),
        )
    if action == "reinstall":
        return await reply_embed(
            ctx,
            f"Use `{PREFIX}manage` to reinstall a VPS with explicit confirmation.",
            title="Use the management panel",
            color=discord.Color.orange(),
        )
    result = await perform_action(name, action, info, db)
    color = discord.Color.red() if result.startswith("Could not") else discord.Color.green()
    await reply_embed(ctx, result, title=f"VPS {action.title()}", color=color)


@bot.command(name="vps_start", help="Start a VPS you own, or any VPS as the configured admin.")
async def vps_start(ctx: commands.Context, name: str) -> None:
    await run_user_vps_action(ctx, name, "start")


@bot.command(name="vps_stop", help="Stop a VPS you own, or any VPS as the configured admin.")
async def vps_stop(ctx: commands.Context, name: str) -> None:
    await run_user_vps_action(ctx, name, "stop")


@bot.command(name="vps_restart", help="Restart a VPS you own, or any VPS as the configured admin.")
async def vps_restart(ctx: commands.Context, name: str) -> None:
    await run_user_vps_action(ctx, name, "restart")


@bot.command(name="vps_status", help="Show a VPS's state; owners and the configured admin can use this.")
async def vps_status(ctx: commands.Context, name: str) -> None:
    db = load_db()
    info = db.get(name)
    if not info or not can_manage(ctx.author.id, info):
        return await reply_embed(
            ctx,
            "You do not have access to that VPS, or it does not exist.",
            title="VPS unavailable",
            color=discord.Color.red(),
        )
    status = await get_vps_status(name)
    suspended = info.get("security_suspended", False)
    color = discord.Color.red() if suspended else (
        discord.Color.green() if status == "running" else discord.Color.orange()
    )
    details = f"`{name}` is **{status}**."
    if suspended:
        details += "\nSecurity-suspended — an admin must unsuspend it before it can start."
    await reply_embed(ctx, details, title="VPS status", color=color)


@bot.command(name="vps_resize", help="Change VPS CPU and memory limits (admin only).")
async def vps_resize(
    ctx: commands.Context,
    name: str,
    ram_mb: int,
    cores: int,
    cpuset: str = "",
) -> None:
    if not is_admin(ctx):
        return await reply_embed(
            ctx,
            "Only the configured admin user can resize VPS instances.",
            title="Access denied",
            color=discord.Color.red(),
        )
    db = load_db()
    info = db.get(name)
    if not info:
        return await reply_embed(
            ctx,
            "That VPS was not found in the database.",
            title="VPS not found",
            color=discord.Color.orange(),
        )
    if ram_mb < 512 or cores < 1:
        return await reply_embed(
            ctx,
            "A VPS requires at least 512 MB RAM and 1 CPU.",
            title="Invalid VPS specifications",
            color=discord.Color.orange(),
        )
    if cpuset and not re.fullmatch(r"\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*", cpuset):
        return await reply_embed(
            ctx,
            "Invalid CPU set. Use a format such as `0-1` or `0,2`.",
            title="Invalid CPU set",
            color=discord.Color.orange(),
        )

    command = [
        "docker", "update",
        "--memory", f"{ram_mb}m",
        "--memory-swap", f"{ram_mb}m",
        "--cpus", str(cores),
    ]
    command += ["--cpuset-cpus", cpuset]
    command.append(name)
    rc, stdout, stderr = await run_cmd(command)
    if rc != 0:
        return await reply_embed(
            ctx,
            f"Could not resize `{name}`: {command_error(rc, stdout, stderr)[:900]}",
            title="Resize failed",
            color=discord.Color.red(),
        )

    info["ram_mb"] = ram_mb
    info["cores"] = cores
    info["cpuset"] = cpuset or None
    save_db(db)
    await reply_embed(
        ctx,
        f"Updated `{name}` to `{ram_mb} MB` RAM and `{cores}` CPU.",
        title="VPS resized",
        color=discord.Color.green(),
    )


@bot.command(name="vps_del", help="Delete a VPS instance and its files (admin only).")
async def vps_del(ctx: commands.Context, name: str) -> None:
    if not is_admin(ctx):
        return await reply_embed(
            ctx,
            "Only the configured admin user can delete VPS instances.",
            title="Access denied",
            color=discord.Color.red(),
        )
    db = load_db()
    if name not in db:
        return await reply_embed(
            ctx,
            f"`{name}` was not found in the VPS database.",
            title="VPS not found",
            color=discord.Color.orange(),
        )
    rc, stdout, stderr = await run_cmd(["docker", "rm", "-f", name])
    if rc != 0:
        return await reply_embed(
            ctx,
            f"Could not delete `{name}`: {command_error(rc, stdout, stderr)[:900]}",
            title="Deletion failed",
            color=discord.Color.red(),
        )
    del db[name]
    save_db(db)
    await reply_embed(
        ctx,
        f"Deleted `{name}` and its database record.",
        title="VPS deleted",
        color=discord.Color.green(),
    )


@bot.command(name="vps_unsuspend", help="Clear a security suspension (admin only).")
async def vps_unsuspend(ctx: commands.Context, name: str) -> None:
    if not is_admin(ctx):
        return await reply_embed(
            ctx,
            "Only the configured admin user can unsuspend VPS instances.",
            title="Access denied",
            color=discord.Color.red(),
        )

    db = load_db()
    info = db.get(name)
    if not info:
        return await reply_embed(
            ctx,
            f"`{name}` was not found in the VPS database.",
            title="VPS not found",
            color=discord.Color.orange(),
        )
    if not info.get("security_suspended"):
        return await reply_embed(
            ctx,
            f"`{name}` is not security-suspended.",
            title="No suspension",
            color=discord.Color.orange(),
        )

    del info["security_suspended"]
    try:
        save_db(db)
    except OSError as error:
        info["security_suspended"] = True
        logger.error("Could not clear security suspension for %s: %s", name, error)
        return await reply_embed(
            ctx,
            f"Could not unsuspend `{name}` because the VPS database could not be saved.",
            title="Unsuspend failed",
            color=discord.Color.red(),
        )

    await reply_embed(
        ctx,
        f"`{name}` is unsuspended. It remains stopped; the owner or admin can start it.",
        title="VPS unsuspended",
        color=discord.Color.green(),
    )


@bot.command(name="vps_sshx", help="Create a private SSHX access link for a VPS you can manage.")
async def vps_sshx(ctx: commands.Context, name: str) -> None:
    db = load_db()
    info = db.get(name)
    if not info or not can_manage(ctx.author.id, info):
        return await reply_embed(
            ctx,
            "You do not have access to that VPS, or it does not exist.",
            title="VPS unavailable",
            color=discord.Color.red(),
        )

    message = await reply_embed(
        ctx,
        f"Creating an SSHX access link for `{name}`...",
        title="Creating SSHX link",
    )
    link, error = await create_sshx_link(name)
    if not link:
        return await message.edit(
            content=None,
            embed=make_embed(
                "SSHX link failed",
                f"Could not create the SSHX link:\n```{error[:1200]}```",
                discord.Color.red(),
            ),
        )
    if ctx.guild is None:
        return await message.edit(
            content=None,
            embed=make_embed("SSHX access link", f"`{name}`\n<{link}>", discord.Color.green()),
        )
    try:
        await ctx.author.send(
            embed=make_embed("SSHX access link", f"`{name}`\n<{link}>", discord.Color.green())
        )
    except discord.Forbidden:
        return await message.edit(
            content=None,
            embed=make_embed(
                "Could not send SSHX link",
                "I could not DM you the SSHX link. Enable direct messages and run this command again.",
                discord.Color.orange(),
            ),
        )
    await message.edit(
        content=None,
        embed=make_embed(
            "SSHX link sent",
            "The SSHX access link was sent to you by DM.",
            discord.Color.green(),
        ),
    )


@bot.command(name="manage", help="Open your private interactive VPS management panel.")
async def manage(ctx: commands.Context, name: str | None = None) -> None:
    db = load_db()
    if name is not None:
        info = db.get(name)
        if not info or not can_manage(ctx.author.id, info):
            return await reply_embed(
                ctx,
                "You do not have access to that VPS, or it does not exist.",
                title="VPS unavailable",
                color=discord.Color.red(),
            )
        entries = [(name, info)]
        selected_name = name
    else:
        entries = sorted(
            (
                (vps_name, info)
                for vps_name, info in db.items()
                if can_manage(ctx.author.id, info)
            ),
            key=lambda entry: entry[0],
        )
        selected_name = None
        if not entries:
            return await reply_embed(
                ctx,
                "No VPS instances are available to manage.",
                title="VPS management",
                color=discord.Color.orange(),
            )

    view = VPSManageView(ctx.author.id, entries, selected_name)
    try:
        view.message = await ctx.author.send(embed=view.embed(), view=view)
    except discord.Forbidden:
        return await reply_embed(
            ctx,
            "I could not DM your management panel. Enable direct messages and try again.",
            title="Could not open management panel",
            color=discord.Color.orange(),
        )
    if ctx.guild is not None:
        await reply_embed(
            ctx,
            "Your private VPS management panel was sent by DM.",
            title="Management panel sent",
            color=discord.Color.green(),
        )


@bot.command(name="security", help="Open the admin-only security settings panel.")
async def security(ctx: commands.Context) -> None:
    if not is_admin(ctx):
        return await reply_embed(
            ctx,
            "Only the configured admin user can manage security settings.",
            title="Access denied",
            color=discord.Color.red(),
        )

    config = load_security_config()
    view = SecurityManageView(ctx.author.id)
    try:
        view.message = await ctx.author.send(embed=view.embed(config), view=view)
    except discord.Forbidden:
        return await reply_embed(
            ctx,
            "I could not DM your security panel. Enable direct messages and try again.",
            title="Could not open security settings",
            color=discord.Color.orange(),
        )
    if ctx.guild is not None:
        await reply_embed(
            ctx,
            "Your private security settings panel was sent by DM.",
            title="Security panel sent",
            color=discord.Color.green(),
        )


@bot.command(
    name="setsecurity",
    help="Set the current text channel as the security log destination (admin only).",
)
async def set_security_channel(ctx: commands.Context) -> None:
    if not is_admin(ctx):
        return await reply_embed(
            ctx,
            "Only the configured admin user can set the security log channel.",
            title="Access denied",
            color=discord.Color.red(),
        )
    if ctx.guild is None or not isinstance(ctx.channel, discord.TextChannel):
        return await reply_embed(
            ctx,
            "Run this command in the server text channel where security logs should be sent.",
            title="Invalid log channel",
            color=discord.Color.orange(),
        )

    bot_member = ctx.guild.me
    if bot_member is None:
        return await reply_embed(
            ctx,
            "I could not verify my permissions in this server.",
            title="Permission check failed",
            color=discord.Color.red(),
        )
    permissions = ctx.channel.permissions_for(bot_member)
    if not permissions.send_messages or not permissions.embed_links:
        return await reply_embed(
            ctx,
            "I need permission to send messages and embeds in this channel.",
            title="Missing channel permissions",
            color=discord.Color.red(),
        )

    config = load_security_config()
    config["log_channel_id"] = ctx.channel.id
    save_security_config(config)
    await send_security_log(
        config,
        "Security logging enabled",
        f"Security events will be logged in {ctx.channel.mention}.",
        discord.Color.green(),
    )
    await reply_embed(
        ctx,
        f"Security logs will be sent to {ctx.channel.mention}.",
        title="Security channel configured",
        color=discord.Color.green(),
    )


if __name__ == "__main__":
    if not DISCORD_TOKEN:
        raise RuntimeError("Set the DISCORD_TOKEN environment variable before running bot.py.")
    if ADMIN_USER_ID is None or ADMIN_USER_ID <= 0:
        raise RuntimeError("Set ADMIN_ID to the numeric Discord user ID of the bot administrator.")
    bot.run(DISCORD_TOKEN)
