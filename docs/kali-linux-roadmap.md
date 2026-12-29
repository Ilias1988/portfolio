# Kali Learning Hub

Keep a single Guides card. Each published chapter has a slug in the course registry. Tools link directly to kali.org. No individual tool pages or general pentesting labs.

## Current availability

20 of 20 chapters are available locally (100%). This measures chapter availability. The learner progress bar has 18 steps because VirtualBox and VMware are alternatives and the directory is optional.

- 01 Introduction, 02 Editions, 03 VirtualBox, 04 VMware, 05 First boot, 06 Filesystem, 07 Commands, 08 Simulated terminal, 09 Permissions, 10 Packages, 11 Networking.
- 12 Interactive OSI Model & Subnet Calculator (`network-calculators`). Seven layers, a browser-only IPv4 calculator and bit visualizer, six guided challenges and a six-question quiz. Run `node --test scripts/ipv4.test.mjs` to check IPv4 parsing, address classes and all 33 prefixes.
- 13 Kali Linux Tools Directory. All 780 project names and external URLs are preserved in `src/data/kali/tools.json`. Search, A–Z navigation, local favorites and responsive cards cover every entry. Reviewed metadata covers 56 everyday Linux projects across nine categories, including 47 interface labels and 12 beginner tasks. Leave unverified fields empty. Run `node --test scripts/kali-directory.test.mjs` to validate the original names, order and URLs.

- 14 Practical Linux Laboratories (`practical-labs`). Fifteen independent labs include hints, verification steps, a knowledge check per lab and locally saved checkboxes. The 92 minutes of estimated practice are separate from reading time. Run `node --test scripts/kali-labs.test.mjs` to validate the lab data. Command blocks were checked with Bash and Zsh on Kali WSL. Lab 12 still needs a full snapshot and restore test in a disposable VM.

- 15 30-Day Learning Roadmap (`30-day-roadmap`). The 30 sessions include all 15 labs, a choice of VM route, a final practical task and a five-question assessment. Estimated study time is 10 hours 20 minutes excluding downloads. Day checks use their own browser storage key. Run `node --test scripts/kali-roadmap.test.mjs` to validate the schedule, links and assessment.

- 16 Troubleshooting & FAQ (`troubleshooting`). Search 42 questions in seven categories with direct links, local checks and source references. Run `node --test scripts/kali-faq.test.mjs` to validate the data. Kali WSL checks covered Bash and Zsh. Guest integration and desktop behavior still need verification on a graphical VM.

- 17 References & Documentation (`references`). Search 43 sources in nine topics, filter by format and keep a local reading list. Compare `ls -a` with `ls -A` using the installed help text. Run `node --test scripts/kali-references.test.mjs` to validate the catalog. All 43 destinations returned HTTP 200 during review. The Coreutils entries use Debian manual pages and the Bash reference uses the copy hosted by the maintainer because gnu.org timed out.

- 18 Linux Keyboard Shortcuts (`keyboard-shortcuts`). Browse 57 shortcuts in eight categories with key badges, binding guidance, local favorites and filtered printing. Run `node --test scripts/kali-shortcuts.test.mjs` to validate the catalog. Tested Ctrl+U and Ctrl+Y in clean interactive Bash and Zsh sessions on Kali WSL. Checked the full list and filtered favorites in Chrome print output. Xfce and VM bindings were checked against documentation and source code. Test them in graphical guests before release.

- 19 Bash Scripting Fundamentals (`bash-scripting`). Six downloadable scripts, six variations and six quiz questions cover input, functions, arrays, exit codes, disk usage, temporary files, backup verification and log filtering. The page displays the same .sh files offered for download. Exercise checks persist locally. Quiz scores last for the current page. Run `node --test scripts/kali-bash.test.mjs` to validate the catalog and files. Checked syntax and runtime behavior in Kali WSL, including missing input, invalid directories, an altered restore and log exit codes. Verified downloads against tested files in Chrome on the build and dev server.

- 20 Kali Linux Cheat Sheets (`cheat-sheets`). The 13 topics include 125 essential entries and 217 total entries. The full view reuses all 130 commands and 57 shortcuts and includes Bash, VM and troubleshooting cards. Favorites share the existing command and shortcut storage keys. Extra cards use `kali-sheets-v1`. Run `node --test scripts/kali-sheets.test.mjs` to validate coverage. Checked the default A4 printout, selections, favorites and full view in Chrome. Bash parsed all 154 command examples. The Kali WSL exercise ran 51 examples in each of Bash and Zsh. The image lacked file, getfacl, zip, 7z and zstd. The unzip tests used a synthetic ZIP.

## Final quality and content review

Completed the local review of the hub and all 20 chapters. The [quality review](kali-quality-review.md) records results for each chapter, browser coverage, source and screenshot checks, limitations and the release checklist. The latest local build passed the existing 25 tests and 22 build checks, including one subtest per course page. Run `node --test scripts/kali-course.test.mjs` after the direct Astro build.

## Next steps

Validate the two installation routes in graphical Windows-hosted guests, check assistive technology and a physical mobile device, and confirm third-party screenshot and trademark permissions before public release. Recheck the Debian FAQ in a normal browser. Repeat the affected checks after edits. Publication and indexing require separate approval.
