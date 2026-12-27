# VPS Bot

A Discord bot for provisioning and managing Ubuntu 24.04 VPS containers with Docker.

## Install

1. Create a Discord application and bot, enable the **Message Content Intent** and **Server Members Intent**, and invite it with permission to read/send messages and use embeds.
2. Put `bot.py` and `install.sh` in the same directory on the VPS.
3. Run the installer as root:

   ```bash
   sudo bash install.sh
   ```

4. Enter the bot token and the numeric Discord user ID that will be the sole bot administrator.

The installer builds the `ubuntu-systemd:24.04` image, creates `/opt/docker-vps-bot/venv`, stores configuration in `/etc/default/bot`, and enables the `bot.service` systemd service. Existing VPS database records are preserved when reinstalling the bot.

The bot needs access to Docker and runs as root so it can manage privileged VPS containers. Only the configured admin user can create, resize, or delete VPS instances; VPS owners can manage their own instances. Discord server administrator permissions and role names do not grant bot administrator access.

## Commands

| Command | Description |
| --- | --- |
| `!help` | Show every command and its usage in an embed |
| `!vps_create @member <ram_mb> <cores> [cpuset]` | Create a VPS (admin only) |
| `!vps_list` | List your VPS instances; the admin sees all instances |
| `!vps_admin_list` | List all VPS instances (admin only) |
| `!vps_start <name>` | Start a VPS you own |
| `!vps_stop <name>` | Stop a VPS you own |
| `!vps_restart <name>` | Restart a VPS you own |
| `!vps_status <name>` | Show a VPS's current status |
| `!vps_resize <name> <ram_mb> <cores> [cpuset]` | Change resource limits without recreating the container (admin only) |
| `!vps_del <name>` | Delete a VPS (admin only) |
| `!vps_unsuspend <name>` | Clear a security suspension (admin only) |
| `!vps_sshx <name>` | Create an SSHX link and send it privately |
| `!manage [name]` | Open the private interactive management panel |
| `!security` | Open the admin-only security rules panel |
| `!setsecurity` | Set the current text channel as the security log channel (admin only) |

The management panel provides start, stop, restart, reinstall, and SSHX actions. Reinstall requires a second confirmation and permanently erases files in that VPS.

Security monitoring is enabled by default for configured VM, RDP, and LLM process signatures. The admin panel can toggle those rules and enable the optional cryptocurrency-miner and port-scanner signatures. A matching process automatically stops and security-suspends the VPS while preserving its data and database record. It cannot be started, restarted, or reinstalled by anyone until the admin runs `!vps_unsuspend <name>`; unsuspending does not start it. Detection is best-effort process-name matching, not a classifier for all illegal activity; names can be spoofed or falsely matched, and sub-second detection is not guaranteed. Run `!setsecurity` in the desired server text channel to receive security events.

## Service operations

```bash
systemctl status bot.service
systemctl restart bot.service
journalctl -u bot.service -f
```
