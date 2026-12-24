import asyncio
import json
import os
import re
import discord
from discord.ext import commands

# ---------------- CONFIG ----------------
DISCORD_TOKEN = os.getenv("DISCORD_TOKEN", "YOUR_BOT_TOKEN_HERE")
ADMIN_IDS = {1413976586499395766}
ADMIN_ROLE_IDS = set()
ADMIN_ROLE_NAMES = {"VPS Admin", "Admin"}
IMAGE_NAME = "ubuntu-systemd:24.04"
PREFIX = "!"
DATA_DIR = "/opt/docker-vps-bot"
DB_PATH = os.path.join(DATA_DIR, "vps_db.json")
CFG_PATH = os.path.join(DATA_DIR, "roles_cfg.json")
LXCFS_DIR = "/var/lib/lxcfs"
# ----------------------------------------

intents = discord.Intents.default()
intents.message_content = True
intents.members = True
bot = commands.Bot(command_prefix=PREFIX, intents=intents)


def load_json(path: str, default: dict) -> dict:
    if not os.path.exists(path):
        return dict(default)
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_json(path: str, data: dict) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def load_db() -> dict:
    return load_json(DB_PATH, {})


def save_db(data: dict) -> None:
    save_json(DB_PATH, data)


def get_allowed_role_ids() -> set[int]:
    cfg = load_json(CFG_PATH, {"role_ids": list(ADMIN_ROLE_IDS)})
    return set(ADMIN_ROLE_IDS) | {int(x) for x in cfg.get("role_ids", [])}


def add_allowed_role_id(role_id: int) -> list[int]:
    cfg = load_json(CFG_PATH, {"role_ids": list(ADMIN_ROLE_IDS)})
    roles = {int(x) for x in cfg.get("role_ids", [])}
    roles.add(int(role_id))
    cfg["role_ids"] = sorted(roles)
    save_json(CFG_PATH, cfg)
    return cfg["role_ids"]


async def run_cmd(cmd: list[str]) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out, err = await proc.communicate()
    return proc.returncode, out.decode(errors="replace").strip(), err.decode(errors="replace").strip()


def is_admin(ctx: commands.Context) -> bool:
    if ctx.author.id in ADMIN_IDS:
        return True
    if ctx.guild and ctx.author.guild_permissions.administrator:
        return True
    if isinstance(ctx.author, discord.Member):
        allowed_ids = get_allowed_role_ids()
        lower_names = {n.lower() for n in ADMIN_ROLE_NAMES}
        for role in ctx.author.roles:
            if role.id in allowed_ids or role.name.lower() in lower_names:
                return True
    return False


def sanitize_name(raw: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_-]", "", raw)[:24]


def lxcfs_mounts_available() -> bool:
    return all(
        os.path.exists(os.path.join(LXCFS_DIR, "proc", p))
        for p in ("cpuinfo", "meminfo", "stat", "uptime")
    )


def build_docker_run_cmd(name: str, ram_mb: int, cores: int, cpuset: str = "") -> list[str]:
    cmd = [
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
        cmd += ["--cpuset-cpus", cpuset]
    if lxcfs_mounts_available():
        for f in ("cpuinfo", "meminfo", "stat", "uptime"):
            cmd += ["-v", f"{LXCFS_DIR}/proc/{f}:/proc/{f}:rw"]
    cmd.append(IMAGE_NAME)
    return cmd


@bot.event
async def on_ready():
    print(f"Logged in as {bot.user} ({bot.user.id})")


@bot.command(name="vps_roles")
async def vps_roles(ctx: commands.Context):
    if not is_admin(ctx):
        return await ctx.reply("❌ Admin role required.")
    role_ids = sorted(get_allowed_role_ids())
    mentions = ", ".join(f"<@&{rid}> (`{rid}`)" for rid in role_ids) or "None"
    names = ", ".join(sorted(ADMIN_ROLE_NAMES)) or "None"
    await ctx.reply(f"🛡️ **Admin Roles:**\n• IDs: {mentions}\n• Names: `{names}`")


@bot.command(name="vps_role_add")
async def vps_role_add(ctx: commands.Context, role: discord.Role):
    if not is_admin(ctx):
        return await ctx.reply("❌ Admin role required.")
    updated = add_allowed_role_id(role.id)
    await ctx.reply(f"✅ Added {role.mention} (`{role.id}`) as VPS Admin role. Total IDs: `{len(updated)}`")


@bot.command(name="vps_create")
async def vps_create(ctx: commands.Context, member: discord.Member, ram_mb: int, cores: int, cpuset: str = ""):
    if not is_admin(ctx):
        return await ctx.reply("❌ Admin role required.")
    if ram_mb < 512 or cores < 1:
        return await ctx.reply("❌ Minimum `512` MB RAM aur `1` core chahiye.")

    name = sanitize_name(f"vps-{member.id}-{ram_mb}m")
    msg = await ctx.reply(f"⏳ Creating `{name}` ({ram_mb}MB RAM, {cores} cores)...")

    cmd = build_docker_run_cmd(name, ram_mb, cores, cpuset)
    rc, out, err = await run_cmd(cmd)
    if rc != 0:
        return await msg.edit(content=f"❌ Docker run failed:\n```{err[:1500]}```")

    db = load_db()
    db[name] = {
        "owner_id": member.id,
        "ram_mb": ram_mb,
        "cores": cores,
        "cpuset": cpuset or None,
        "container_id": out[:12],
    }
    save_db(db)

    await msg.edit(
        content=(
            f"✅ **VPS Created!**\n"
            f"• Owner: {member.mention}\n"
            f"• Name: `{name}` (`{out[:12]}`)\n"
            f"• Specs: `{ram_mb}MB` RAM | `{cores}` cores"
            + (f" | cpuset `{cpuset}`" if cpuset else "")
        )
    )


@bot.command(name="vps_list")
async def vps_list(ctx: commands.Context):
    db = load_db()
    if not db:
        return await ctx.reply("Koi VPS record nahi mila.")

    lines = []
    for name, info in db.items():
        if not is_admin(ctx) and info.get("owner_id") != ctx.author.id:
            continue
        rc, state, _ = await run_cmd(["docker", "inspect", "-f", "{{.State.Status}}", name])
        status = state if rc == 0 else "missing"
        lines.append(f"• `{name}` — <@{info['owner_id']}> | `{info['ram_mb']}MB` | `{info['cores']}c` | **{status}**")

    if not lines:
        return await ctx.reply("Tumhare naam par koi VPS nahi hai.")
    await ctx.reply("\n".join(lines)[:1900])


@bot.command(name="vps_admin_list")
async def vps_admin_list(ctx: commands.Context):
    if not is_admin(ctx):
        return await ctx.reply("❌ Admin role required.")
    db = load_db()
    if not db:
        return await ctx.reply("Koi VPS record nahi mila.")

    lines = []
    for name, info in db.items():
        rc, state, _ = await run_cmd(["docker", "inspect", "-f", "{{.State.Status}}", name])
        status = state if rc == 0 else "missing"
        cpu_txt = f"{info['cores']}c" + (f"[{info['cpuset']}]" if info.get("cpuset") else "")
        lines.append(f"• `{name}` (`{info.get('container_id', '?')}`) — <@{info['owner_id']}> | `{info['ram_mb']}MB` | `{cpu_txt}` | **{status}**")
    await ctx.reply("\n".join(lines)[:1900])


@bot.command(name="vps_start")
async def vps_start(ctx: commands.Context, name: str):
    db = load_db()
    info = db.get(name)
    if not info or (not is_admin(ctx) and info.get("owner_id") != ctx.author.id):
        return await ctx.reply("❌ Access denied ya VPS exist nahi karta.")
    rc, _, err = await run_cmd(["docker", "start", name])
    await ctx.reply(f"✅ Started `{name}`." if rc == 0 else f"❌ `{err[:1000]}`")


@bot.command(name="vps_stop")
async def vps_stop(ctx: commands.Context, name: str):
    db = load_db()
    info = db.get(name)
    if not info or (not is_admin(ctx) and info.get("owner_id") != ctx.author.id):
        return await ctx.reply("❌ Access denied ya VPS exist nahi karta.")
    rc, _, err = await run_cmd(["docker", "stop", name])
    await ctx.reply(f"🛑 Stopped `{name}`." if rc == 0 else f"❌ `{err[:1000]}`")


@bot.command(name="vps_admin_start")
async def vps_admin_start(ctx: commands.Context, name: str):
    if not is_admin(ctx):
        return await ctx.reply("❌ Admin role required.")
    rc, _, err = await run_cmd(["docker", "start", name])
    await ctx.reply(f"✅ Admin started `{name}`." if rc == 0 else f"❌ `{err[:1000]}`")


@bot.command(name="vps_admin_stop")
async def vps_admin_stop(ctx: commands.Context, name: str):
    if not is_admin(ctx):
        return await ctx.reply("❌ Admin role required.")
    rc, _, err = await run_cmd(["docker", "stop", name])
    await ctx.reply(f"🛑 Admin stopped `{name}`." if rc == 0 else f"❌ `{err[:1000]}`")


@bot.command(name="vps_resize")
async def vps_resize(ctx: commands.Context, name: str, ram_mb: int, cores: int, cpuset: str = ""):
    if not is_admin(ctx):
        return await ctx.reply("❌ Admin role required.")
    db = load_db()
    info = db.get(name)
    if not info:
        return await ctx.reply("❌ VPS DB mein nahi mila.")
    if ram_mb < 512 or cores < 1:
        return await ctx.reply("❌ Minimum `512` MB RAM aur `1` core chahiye.")

    msg = await ctx.reply(f"♻️ Resizing `{name}` -> `{ram_mb}MB`, `{cores}` cores...")
    await run_cmd(["docker", "rm", "-f", name])

    cmd = build_docker_run_cmd(name, ram_mb, cores, cpuset)
    rc, out, err = await run_cmd(cmd)
    if rc != 0:
        return await msg.edit(content=f"❌ Resize failed:\n```{err[:1500]}```")

    info["ram_mb"] = ram_mb
    info["cores"] = cores
    info["cpuset"] = cpuset or None
    info["container_id"] = out[:12]
    save_db(db)
    await msg.edit(content=f"✅ Resized `{name}` (`{out[:12]}`) to `{ram_mb}MB` / `{cores}` cores.")


@bot.command(name="vps_del")
async def vps_del(ctx: commands.Context, name: str):
    if not is_admin(ctx):
        return await ctx.reply("❌ Admin role required.")
    rc, _, err = await run_cmd(["docker", "rm", "-f", name])
    db = load_db()
    existed = db.pop(name, None) is not None
    save_db(db)
    if rc == 0:
        await ctx.reply(f"🗑️ Deleted container & DB record for `{name}`.")
    elif existed:
        await ctx.reply(f"⚠️ DB record removed, lekin docker error: `{err[:500]}`")
    else:
        await ctx.reply(f"❌ `{name}` nahi mila (`{err[:300]}`).")


@bot.command(name="vps_sshx")
async def vps_sshx(ctx: commands.Context, name: str):
    db = load_db()
    info = db.get(name)
    if not info or (not is_admin(ctx) and info.get("owner_id") != ctx.author.id):
        return await ctx.reply("❌ Access denied ya VPS exist nahi karta.")

    msg = await ctx.reply(f"🔗 Starting `sshx` inside `{name}`...")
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
    rc, out, err = await run_cmd(["docker", "exec", name, "bash", "-lc", script])

    ansi_re = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~]|\][^\x07\x1B]*(?:\x07|\x1B\\))")
    combined = ansi_re.sub("", (out + "\n" + err)).replace("\r", "")
    combined = re.sub(r"\[[0-9;]*m", "", combined)
    combined = "".join(ch for ch in combined if ch.isprintable() or ch == "\n").strip()

    urls = re.findall(r"https://sshx\.io/s/[A-Za-z0-9_-]+#[A-Za-z0-9_-]+", combined)
    if not urls:
        urls = re.findall(r"https://sshx\.io/s/\S+", combined)

    if urls:
        url = urls[0].strip("`'\".,)")
        try:
            await ctx.author.send(f"🔐 `{name}` sshx link:\n<{url}>")
            await msg.edit(content="✅ `sshx` link DM mein bhej diya gaya hai.")
        except discord.Forbidden:
            await msg.edit(content=f"🔐 `{name}` sshx link:\n<{url}>")
    else:
        tail = "\n".join(combined.splitlines()[-25:]) if combined else f"rc={rc} (empty log)"
        await msg.edit(content=f"⚠️ `sshx` link nahi mila (rc={rc}):\n```{tail[:1500]}```")

if __name__ == "__main__":
    if DISCORD_TOKEN == "YOUR_BOT_TOKEN_HERE":
        raise RuntimeError("Set DISCORD_TOKEN env var before running bot.py")
    bot.run(DISCORD_TOKEN)
