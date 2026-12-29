# VPS Bot

A Discord bot for provisioning and managing Ubuntu 24.04 VPS containers with Docker.

## Install

1. Create a Discord application and bot, enable the **Message Content Intent** and **Server Members Intent**, and invite it with permission to read/send messages and use embeds.
2. Put `bot.py` and `install.sh` in the same directory on the VPS.
3. Run the installer as root:

   ```bash
   sudo bash install.sh
   ```

4. Enter the bot token, the numeric Discord user ID of the main admin, and a command prefix. Leave the prefix blank to use `!`; custom prefixes may be 1-16 letters, numbers, or `! ? . _ -`.

The installer builds the `ubuntu-systemd:24.04` image, creates `/opt/docker-vps-bot/venv`, stores configuration in `/etc/default/bot`, and enables the `bot.service` systemd service. Existing VPS database records are preserved when reinstalling the bot.

The bot needs access to Docker and runs as root so it can manage privileged VPS containers. The configured main admin can grant/revoke secondary bot admins; secondary admins can perform VPS operations, but only the main admin can manage the admin list. VPS owners can manage their own instances. Discord server administrator permissions and role names do not grant bot administrator access.

## Commands

Examples below use the default `!` prefix. Replace it with the prefix entered during installation.

| Command | Description |
| --- | --- |
| `!help` | Open a help menu with a dropdown for All, VPS, Admin, Security, and Quick commands |
| `!vps_create @member <ram_mb> <cores> [cpuset] <days>` | Create a VPS with an expiry (admin only) |
| `!admin_add @member` | Grant bot admin access (main admin only) |
| `!admin_remove @member` | Revoke bot admin access (main admin only) |
| `!admin_list` | List bot admins (main admin only) |
| `!vps_list` | List your VPS instances; the admin sees all instances |
| `!vps_admin_list` | List all VPS instances (admin only) |
| `!vps_start <name>` | Start a VPS you own |
| `!vps_stop <name>` | Stop a VPS you own |
| `!vps_restart <name>` | Restart a VPS you own |
| `!vps_status <name>` | Show a VPS's current status |
| `!vps_resize <name> <ram_mb> <cores> [cpuset]` | Change resource limits without recreating the container (admin only) |
| `!vps_renew <name> <days>` | Renew an expired VPS; it remains stopped until started (admin only) |
| `!vps_del <name>` | Delete a VPS (admin only) |
| `!vps_unsuspend <name>` | Clear a security suspension (admin only) |
| `!vps_sshx <name>` | Create an SSHX link and send it privately |
| `!manage [name]` | Open the private interactive management panel |
| `!security` | Open the admin-only security rules panel |
| `!setsecurity` | Set the current text channel as the security log channel (admin only) |

The management panel refreshes container status, CPU usage, and RAM usage every 15 seconds. It provides start, stop, restart, reinstall, SSHX, Pinggy SSH, and Tailscale actions, plus an admin-only renewal button for expired VPS instances. Reinstall requires a second confirmation and permanently erases files in that VPS.

New VPS instances require an expiry duration in days. The number of days is the final argument; for example, `!vps_create @member 2048 2 30` creates a 30-day VPS, and `!vps_create @member 2048 2 0-1 30` also limits it to CPU set `0-1`. Expired VPS containers are stopped automatically and cannot be started or accessed until a bot admin renews them. Older database records without an expiry remain unchanged.

Pinggy and Tailscale are installed/launched inside the selected container when their management action is used. Pinggy returns an SSH command; SSH access still requires a valid SSH credential configured for that VPS. Tailscale returns its device authentication link on first use, then shows the VPS's Tailscale SSH address after it is connected. These features require outbound internet access from the container.

When online, the bot uses polished emoji-enhanced embeds and rotates its Discord activity every 20 seconds across **Watching**, **Playing**, and **Listening** statuses with VPS-related information and command hints. Running `!help` opens a dropdown menu for choosing All, VPS, Admin, Security, or Quick commands.

Security monitoring is enabled by default for configured VM, RDP, and LLM process signatures. In `!security`, **Security: ON** enables monitoring, and a rule marked **ON** means matching activity is blocked; **OFF** means that rule allows it. The admin panel can enable the optional cryptocurrency-miner and port-scanner signatures. A matching process automatically stops and security-suspends the VPS while preserving its data and database record. It cannot be started, restarted, or reinstalled by anyone until the admin runs `!vps_unsuspend <name>`; unsuspending does not start it. Monitoring checks VPS processes concurrently every 0.25 seconds when checks finish in time and stops a matching container without a graceful wait. Detection is best-effort process-name matching, not a classifier for all illegal activity; names can be spoofed or falsely matched. Because this is process polling, the process can start before it is detected and stopped; this does not guarantee prevention before a VM boots. Run `!setsecurity` in the desired server text channel to receive security events.

## Service operations

```bash
systemctl status bot.service
systemctl restart bot.service
journalctl -u bot.service -f
```
