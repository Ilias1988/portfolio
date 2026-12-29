# Kali Linux Learning Hub · Final quality and content review

**Local review complete for the hub and 20 chapters.** All 20 chapters are available locally. The progress bar has 18 steps because chapters 03 and 04 share one installation step and chapter 13 is optional. Release checks for a graphical guest, assistive technology and reuse rights remain open.

[Open the local course](http://localhost:4321/guides/kali-linux-tools-encyclopedia/)

## Changes made during review

- The setup chapter offers both VM routes. Either route leads to first boot. The previous link follows the single route marked complete, with installation choices as the fallback when both or neither are marked. Chapter 12 also links directly to the labs.
- The terminal completes a partial command on the first Tab and releases focus on the next Tab. Shift+Tab goes back. Screenshot buttons announce the subject. Focus indicators, small tables, long examples and the responsive chapter menu received keyboard and layout fixes.
- The print stylesheet removes site navigation, progress controls and search controls, preserves headings and wraps examples. All 30 days print even when only one day is visible on screen. The dedicated command, shortcut and cheat sheet layouts remain available.
- The English copy now explains more terms at first use, clarifies Windows settings, directory entries and basic permission bits, and links to responsive manual pages. The shared social cover represents the full course. It contains original typography and no application screenshots.
- The hub describes a Course with 20 parts. Each chapter provides TechArticle and BreadcrumbList data, a canonical URL, a shared 1200 × 630 image and social image descriptions. The build test checks these relationships.

## Evidence by chapter

| Chapter | Checks and observations |
| --- | --- |
| 01 · Introduction | Checked the distribution comparison and local examples. The narrow table fits at 320 px. |
| 02 · Choose a setup | Exercised 216 selector combinations with 10 distinct nonempty recommendations, reset and both next links. |
| 03 · VirtualBox | Checked memory estimates, low resources, reset, five adapter options, the eight-item checklist and screenshot dialog. |
| 04 · VMware | Checked the corresponding planner, four adapter options, checklist, alternative route, screenshot dialog and vendor link. |
| 05 · First boot | Checked six desktop topics, seven system queries, the checklist, Escape in the dialog and both return paths. |
| 06 · Filesystem | Selected all 25 nodes and solved all four navigation tasks. Tested correct and incorrect quiz answers and reset. |
| 07 · Commands | Checked 130 rows, all filter options, search with no results, stored favorites, practice marks and quiz scoring. |
| 08 · Training terminal | Completed eight simulated tasks. Checked history, invalid input, Tab completion, forward and reverse focus, clear and reset. |
| 09 · Permissions | Compared 512 modes for each of files and directories against independent octal and symbolic expectations. Solved four tasks and checked the quiz. |
| 10 · Packages | Exercised 36 builder combinations and the simulated package lifecycle, including retained and unused dependencies. Checked quiz scoring. |
| 11 · Networking | Checked three modes, four path nodes, six interface fields, four diagnosis cases, six address classifications and the quiz. |
| 12 · OSI and IPv4 | Checked seven layers, all 33 prefixes, invalid inputs, presets, six challenges and 729 quiz combinations. No requests occurred during calculator interaction. |
| 13 · Optional directory | Verified 780 unique project names and URLs, 160 filter combinations, empty results, favorites, keyboard access and the legacy directory link. |
| 14 · Practical labs | Checked 15 labs, all 45 answer choices, hint and retry behavior, copy text with a mock clipboard, progress and reset. |
| 15 · Study plan | Checked 30 days, 66 links to 42 destinations, time estimates, navigation, independent progress, 243 assessment combinations and print visibility. |
| 16 · Troubleshooting | Checked the 42 entries, topic filters, search in English and Greek, expand, clear, empty state and keyboard controls. |
| 17 · References | Checked 43 reference URLs, topic and format filters, saved reading list, empty state and storage fallback. |
| 18 · Shortcuts | Checked 57 entries, key badges, practice, search, favorites, keyboard controls and a three-page default A4 printout. |
| 19 · Bash scripting | Verified all six browser downloads against the local scripts and displayed source. Checked keyboard access, quizzes, retry and saved progress. |
| 20 · Cheat sheets | Checked 13 topics, 217 entries in the full catalog, 158 copy controls, cross-tab favorites and a 13-page default A4 printout. |

These checks cover the web lessons and simulated states. The review did not execute every Linux example, reinstall either VM or run every script again. The roadmap records the earlier Kali WSL checks and their package limitations.

## Cross-course checks

- **Build** · Astro checked 64 files with zero errors, warnings or hints. The direct local build produced 287 site pages. Nine existing test files passed 25 tests. The new build suite passed 22 tests including its parent test and 21 page subtests.
- **Navigation** · Verified all chapter menus, previous and next links, the optional directory, both installation choices, undo, reload and reset. Two localhost tabs confirmed live progress synchronization and clearing storage. Selected feature tests also covered unavailable storage.
- **Layout and loading** · Chrome 159 checked 21 pages at 1440, 1024, 768, 390 and 320 px. All 105 combinations passed the horizontal overflow checks. No uncaught page exceptions occurred. The largest HTML file was the directory at 184,325 bytes. One local run recorded load events between 43 and 157 ms with external requests blocked. These timings describe local files only. Measure production performance separately.
- **Accessibility** · Chrome's accessibility tree showed no unnamed controls among the tested roles. Heading levels had no skips. Tested skip links, keyboard focus and the mobile menu on localhost. axe-core 4.10.3 reported zero violations in the main content for the selected WCAG A/AA and best-practice rules. Gradients prevented automatic contrast decisions on some text. A second pass on solid #192026 found no contrast failures. Computed default contrast for arrows was 13.70:1 and for favorite stars 11.82:1. This is a partial automated assessment.
- **Print** · Generated 21 A4 PDFs, inspected the first-page previews, and checked extracted text for blank pages. No blank pages were detected. Print preview was tested in Chrome only.
- **Links and metadata** · Parsed the rendered pages, local destinations, fragments, downloads, image dimensions, titles, descriptions, structured data and sitemap. Found no missing local targets, duplicate IDs or missing sitemap entries. All 884 unique external URLs were accounted for.

## Sources and media

Compared the 780 directory URLs with the [Kali project index](https://www.kali.org/tools/all-tools/) and [Kali sitemap](https://www.kali.org/sitemap.xml). Every directory path was present. A separate set of 112 HTTP requests covered the other 104 URLs, the index itself, six additional screenshot URLs and the sitemap. The seventh screenshot was already linked. All returned HTTP 200 after redirects. This checks index membership for project pages without requesting every individual page. The [Debian dpkg FAQ](https://wiki.debian.org/Teams/Dpkg/FAQ) presented a browser challenge on the direct check. A successful response alone does not establish that the intended article was visible.

Three GNU links repeatedly timed out from this environment. Replacement destinations were checked for relevance and availability, including [Debian Coreutils](https://manpages.debian.org/trixie/coreutils/index.html), [Linux file modes](https://man7.org/linux/man-pages/man7/inode.7.html) and [chmod](https://man7.org/linux/man-pages/man1/chmod.1.html). The VMware link now goes to the [Workstation product page](https://www.vmware.com/products/desktop-hypervisor/workstation-and-fusion).

All seven local PNGs matched the upstream files by SHA-256. The three [VirtualBox images](https://www.kali.org/docs/virtualization/import-premade-virtualbox/) retain the documentation credits to gamb1t and arnaudr. The three [VMware images](https://www.kali.org/docs/virtualization/import-premade-vmware/) credit gamb1t. The [Win-KeX desktop](https://www.kali.org/docs/wsl/win-kex/) credits Re4son and is labeled as an Xfce reference. The desktop image does not document a VM boot.

Kept the original files, author and source links, and local license download. Reviewed the [documentation repository license](https://gitlab.com/kalilinux/documentation/kali-docs/-/blob/master/LICENSE) and [Kali trademark policy](https://www.kali.org/docs/policy/trademark/). The hub identifies itself as an independent course. The repository license and image hashes do not independently establish clearance for every third-party interface or mark.

## Repeating the offline checks

Run these commands from the repository root in PowerShell with the existing dependencies. The direct Astro build avoids the site's IndexNow submission step.

```powershell
node --test scripts/ipv4.test.mjs scripts/kali-directory.test.mjs scripts/kali-labs.test.mjs scripts/kali-roadmap.test.mjs scripts/kali-faq.test.mjs scripts/kali-references.test.mjs scripts/kali-shortcuts.test.mjs scripts/kali-bash.test.mjs scripts/kali-sheets.test.mjs
npm.cmd run check
.\node_modules\.bin\astro.cmd build
node --test scripts/kali-course.test.mjs
git diff --check
```

The build suite reads dist and checks the course structure, metadata, assets, internal links and anchors. Browser interactions, live source checks and printed output require separate verification.

## Before public release

1. Walk through chapters 03–05 on a Windows x64 host with current graphical VirtualBox and VMware guests. Verify archive selection, import dialogs, first login, snapshot recovery, integration and updates. Compare visible labels with the credited images.
2. Run an NVDA keyboard session on Windows and check status announcements, focus return, quiz feedback and interactive diagrams. Spot-check mobile Safari or Android Chrome, including zoom, and verify the actual gradient backgrounds in different display modes.
3. Confirm permissions for any third-party UI and marks used in public distribution. Recheck the Debian FAQ in a normal browser. Record any permission conditions or replace affected images before release.
4. After any changes, repeat the offline suite and affected browser checks. Publishing and indexing are separate actions requiring explicit approval.
