import commands from './commands.json' with { type: 'json' };
import shortcuts from './shortcuts.json' with { type: 'json' };
import questions from './faq.json' with { type: 'json' };

export const setup = String.raw`work=$(mktemp -d /tmp/kali-sheet.XXXXXXXX) && cd -- "$work" && printf 'blue:1\nblue:1\nred:2\n' > notes.txt && pwd`;

type Kind = 'command' | 'shortcut' | 'card';
export type Entry = {
  id: string;
  kind: Kind;
  label: string;
  text: string;
  note: string;
  effect: string;
  core: boolean;
  link?: string;
};
type Sheet = {
  id: string;
  title: string;
  chapter: string;
  tip: string;
  check: string;
  practice?: boolean;
  entries: Entry[];
};

function examples(core: string, extra = ''): Entry[] {
  return [core, extra].flatMap((names, i) => names.split(' ').filter(Boolean).map(id => {
    const item = commands.find(c => c.name === id);
    if (!item) throw new Error('Missing command ' + id);
    return {
      id, kind: 'command' as const, label: item.name, text: item.example, core: i === 0,
      note: id === 'cd' ? 'Use only if KaliPractice already exists. Return with cd "$work" in the same shell.' : item.note,
      effect: item.effect === 'Read-only' ? '' : item.effect,
    };
  }));
}

function card(id:string, label:string, text:string, note:string): Entry {
  return {id, label, text, note, core:true, effect:'', kind:'card'};
}

function issue(id:string, label:string, note:string): Entry {
  const item = questions.flatMap(group => group.items).find(row => row.id === id);
  if (!item) throw new Error('Missing FAQ ' + id);
  return {...card(id,label,item.command || '',note),link:'troubleshooting/#faq-'+id};
}

const keyPicks = new Set([
  'desktop-terminal','terminal-copy','terminal-paste','terminal-interrupt','terminal-tab',
  'shell-begin','shell-end','shell-history','shell-clear','thunar-hidden','thunar-location',
  'windows-cycle','spaces-right','vbox-release','vmware-release',
]);

export const sheets: Sheet[] = [
  {
    id:'navigation', title:'Linux navigation', chapter:'filesystem',
    tip:'Start with pwd. A path beginning with / starts at the filesystem root. A dot means the current folder and two dots mean its parent. After changing folders, use a fresh practice folder for file exercises.',
    check:'Compare basename and dirname on /etc/os-release. Join the folder and filename with a slash to reconstruct the path.',
    entries: [
      ...examples('pwd ls realpath basename dirname readlink tree find','cd locate which whereis man info whatis apropos'),
      card('home','Home directory','cd "$HOME" && pwd','Change your current shell directory to your home folder and print the resulting path.'),
      card('up','Parent directory','cd .. && pwd','Move one level up. At the filesystem root this leaves you at /.'),
    ],
  },
  {
    id:'files',title:'File management',chapter:'linux-commands',practice:true,
    tip:'Use the practice folder below. Run cp before mv and mkdir before rmdir. Decline overwrite prompts if a name is unfamiliar.',
    check:'After the rename, ls should still show notes.txt and should now show renamed.txt. The symlink named shortcut points to the original file.',
    entries:examples('mkdir touch cp mv ln file stat du rmdir','mktemp install cmp diff lsblk findmnt mount lslocks swapon lsmem'),
  },
  {
    id:'text',title:'Text processing',chapter:'linux-commands',practice:true,
    tip:'The sample has two identical blue records and one red record. A colon separates the color from the number. Each command reads the same input.',
    check:'Compare wc -l with grep -n. The file has three lines and the two blue matches should carry line numbers 1 and 2.',
    entries:examples('cat head tail wc grep sort uniq cut awk sed tr','tac less more nl od paste rev fold fmt comm'),
  },
  {
    id:'permissions',title:'Permissions and ownership',chapter:'permissions',practice:true,
    tip:'Read the owner, group and other permission bits in that order. On a regular file, 4 means read, 2 means write and 1 means execute. Change only the sample.',
    check:'Read the mode before and after chmod. A mode of 600 gives the owner read and write access and assigns no group or other permission bits.',
    entries:[
      ...examples('whoami id groups umask namei test getfacl','lsattr who w users getent logname'),
      card('mode','Inspect the file','ls -l notes.txt','Read the first field for the mode and the next ownership fields for the user and group.'),
      ...examples('chmod'),
    ],
  },
  {
    id:'packages',title:'Package management',chapter:'package-management',
    tip:'Start with installed package records, then inspect the local APT index. A candidate version and an installed version can differ. The simulation requires package metadata.',
    check:'Look for the installed status in dpkg output and compare the version with apt-cache policy. The -s option keeps the tree installation a simulation.',
    entries:examples('dpkg dpkg-query apt-cache apt apt-mark apt-get update-alternatives pipx','apt-config dpkg-deb'),
  },
  {
    id:'processes',title:'Process management',chapter:'linux-commands',
    tip:'A process ID (PID) identifies one running instance. Check the user and command name together. Results can change between snapshots.',
    check:'Compare ps with jobs. The first can show processes from several terminals, while the second lists jobs known to this shell.',
    entries:examples('ps top pstree pgrep pidof jobs sleep uptime free','htop lscpu uname hostname date locale'),
  },
  {
    id:'services',title:'Services and logs',chapter:'troubleshooting',
    tip:'Use these checks on a Kali system running systemd. WSL and containers may have a different service manager. Keep logs and login records private.',
    check:'If a unit failed, match its name and time to the relevant journal entry before changing anything. An empty failure list is a valid result.',
    entries:[
      ...examples('systemctl journalctl loginctl systemd-analyze timedatectl last','service dmesg'),
      issue('failed-units','Failed units','Check the earliest related error in the current boot.'),
      issue('previous-boot','Previous boot','Only retained journal data is available. Match timestamps to the correct boot.'),
    ],
  },
  {
    id:'networking',title:'Local networking',chapter:'networking',
    tip:'Start with the loopback interface, then check the guest adapter, address and route. A working loopback test does not establish internet connectivity.',
    check:'Identify the interface named after dev in the default route. Compare it with the connected adapter in NetworkManager. An isolated guest may have no default route.',
    entries:[
      ...examples('ip ping nmcli ss resolvectl rfkill','networkctl ethtool netstat'),
      issue('no-address','Check IPv4 assignments','Look for a non-loopback address on the intended guest adapter.'),
      issue('default-route','Read the routing table','The default entry describes where traffic goes when no more specific route matches.'),
    ],
  },
  {
    id:'archives',title:'Archives and compression',chapter:'practical-labs',practice:true,
    tip:'Create practice.tar before listing it. Create practice.zip before using unzip. Use a fresh folder each time to avoid replacing an earlier archive.',
    check:'Both archive listings should contain notes.txt. Listing shows the filenames. To verify the contents, practice a restore and byte comparison in Chapter 19.',
    entries:[
      ...examples('tar'),
      card('list-tar','List TAR members','tar -tf practice.tar','List stored paths without extracting files. Expect notes.txt.'),
      ...examples('zip unzip gzip bzip2 7z zstd','xz'),
      card('test-zip','Check ZIP integrity','unzip -t practice.zip','Read and test the new ZIP archive without writing extracted files.'),
    ],
  },
  {
    id:'bash',title:'Bash fundamentals',chapter:'bash-scripting',
    tip:'Run the short examples one at a time. bash -c starts a separate Bash process with the fixed example in single quotes. Variables in that process end with it.',
    check:'The two-word name should print on a single line. The array example should print two lines, preserving the space in each item.',
    entries:[
      ...examples('bash help printf type command echo'),
      card('variable','Variable and quoting',`bash -c 'name="Alex Lee"; echo "$name"'`,'Keep the assignment together. Quoting the expansion preserves the name as one argument.'),
      card('substitution','Command substitution',`bash -c 'kernel=$(uname -s); echo "$kernel"'`,'Capture the kernel name, then print it. On Kali expect Linux.'),
      card('condition','Directory test',`bash -c 'if [[ -d /tmp ]]; then echo found; fi'`,'The branch runs when /tmp is a directory.'),
      card('array','Array and loop',`bash -c 'days=("day one" "day two"); for d in "\${days[@]}"; do echo "$d"; done'`,'The quoted array expansion passes one complete name per iteration.'),
      card('status','Exit status',`bash -c 'false; echo "$?"'`,'Read the status immediately. The command false returns 1.'),
    ],
  },
  {
    id:'vm',title:'Virtual machine configuration',chapter:'editions',
    tip:'Change virtual hardware in the host application with the guest shut down. Run the package checks inside Kali. Pick the instructions for your own virtual machine (VM).',
    check:'Boot the guest, confirm the expected display and test window resizing. Record a clean baseline before experimenting. Keep a separate copy of important files.',
    entries:[
      issue('virtualbox-add','VirtualBox image','Extract the prebuilt image. Use Add and select the .vbox file. Keep its disk files beside it.'),
      issue('vmware-open','VMware Workstation image','Extract the VMware bundle and open the .vmx file. Keep the matching virtual disks in place.'),
      card('resources','Memory and processors','','Leave resources for the host. Compare the guest allocation with the planner in the installation chapter before raising it.'),
      card('adapter','Network adapter','','Use NAT for ordinary outbound access when needed. Leave intentionally disconnected guests offline.'),
      issue('guest-tools','VirtualBox integration','Check for installed guest utilities and desktop support. Missing package names can produce an error.'),
      issue('vmware-tools','VMware integration','Check the status of both open-vm-tools packages for a graphical guest.'),
      issue('clipboard','Shared clipboard','Enable only the direction you need. Test with ordinary text and turn sharing off when finished.'),
      issue('snapshot','Snapshots','Restoring can discard newer work. Back up files outside the VM before returning to an earlier state.'),
      ...examples('hostnamectl','lsusb lspci'),
    ],
  },
  {
    id:'troubleshooting',title:'Common troubleshooting',chapter:'troubleshooting',
    tip:'Copy the exact error into your notes and start with the matching check. Review local output before sharing it. Use Chapter 16 for follow-up steps.',
    check:'Change one thing at a time. Repeat the original operation and record what changed. Stop if storage errors recur.',
    entries:[
      issue('wrong-path','No such file or directory','Check spelling, case, hidden files and the current folder. Quote paths that contain spaces.'),
      issue('command-not-found','Command not found','The example checks tree. Confirm its package name before installing anything.'),
      issue('permission-denied','Permission denied','Compare your account with the directory owner and mode. Use a writable practice folder.'),
      issue('apt-lock','APT lock','Let active package operations finish. Never delete the lock files.'),
      issue('dns','Name resolution fails','Review the active profile and DNS settings. Keep managed resolver files intact.'),
      ...examples('df'),
      issue('inodes','No space left','Check available bytes and free file entries on the affected filesystem.'),
      issue('read-only','Read-only filesystem','Check the mount options. Avoid forcing a remount after a disk error.'),
      issue('externally-managed','Externally managed Python','Use a project virtual environment or pipx for a standalone Python application.'),
    ],
  },
  {
    id:'shortcuts',title:'Keyboard shortcuts',chapter:'keyboard-shortcuts',
    tip:'Check which app has focus. Desktop bindings depend on your settings. Shell examples assume Emacs editing mode. Host is the key shown in VirtualBox, usually Right Ctrl on Windows or Linux.',
    check:'At a fresh prompt, type a few words without pressing Enter. Try Ctrl+A and Ctrl+E to move between the ends. Press Ctrl+C to discard the line.',
    entries:shortcuts.flatMap(group => group.items.map(item => ({
      id:item.id,kind:'shortcut' as const,label:group.title,text:item.keys,
      note:item.action + (item.id === 'spaces-right' ? ' · VMware may intercept this in full screen.' : ''),core:keyPicks.has(item.id),effect:'',
    }))),
  },
];
