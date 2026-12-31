# A terminal for someone who is not an administrator

In the ATS Monitor, Settings → People, an administrator can let an account use the terminal, one server at a time. It is off until then.
Administrators keep the ordinary terminal. Everyone else gets a **limited** one, which is made so that it can be given away:

- ATS makes a system user for the account on that server when you turn it on: `ats-shell-<name>-<six letters>`. It has no password, no login
  shell, no sudo and no other group. Its folder is `/var/lib/ats-shell/<user>`, and what is saved there stays.
- The shell runs in a systemd sandbox whose file system starts empty. It holds the programs in `/usr`, a few harmless files of `/etc` and that
  folder. **Services, their environment files and databases, ATS, other folders and the Docker and database sockets are not in it**, whatever
  their file permissions are.
- It reaches the internet, but not this server's own ports or other machines on its network.
- At most 1 GB of memory, 256 processes and 12 hours; two at a time for each account.

Each time, before the prompt appears, the sandbox checks all this from the inside. If something is not as it should be, or the server cannot
make such a sandbox, the terminal says why and closes. **It never falls back to a wider shell.** It needs systemd 247 or newer and control
groups v2, which Debian 11, Ubuntu 21.10 and Raspberry Pi OS 11 or newer have.

Programs in it can use the internet, but not local sockets, because some services listen on those without a file that could be hidden. So
`tmux` and `ssh-agent` do not work in it.

What it is for: trying things, git, scripts and tools in a folder of one's own. It cannot open a service's files. Managing services is done
in the Monitor, where each account's access to them is decided.

Turning it off ends the open terminals at once. The user and its folder stay; to remove them for good: `sudo userdel <user>` and delete the
folder. The ATS log has the start and end of each terminal and whose it was, never what was typed.

`ATS_TERMINAL=off` in the daemon's environment turns this one off too.
