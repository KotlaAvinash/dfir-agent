---
name: ez-shellbags
description: How to read ShellBags (SBECmd) rows as evidence that a user browsed a folder, including removable drives, network shares, archives and folders that no longer exist.
roles: [examiner, specialist, malware_analyst, correlation_analyst, lead]
mitre: [T1083, T1005, T1039]
---
# ShellBags: folders a user opened (SBECmd)

## Goal
Show which folders an account viewed in Explorer, and when. This includes folders on USB drives, network
shares and inside zip files, and folders deleted since.

## What the artifact proves (and does not)
- A ShellBag is written to the user's `UsrClass.dat` (Windows 7+), or `NTUSER.DAT` for some desktop and
  network items, when Explorer shows a folder in a window. It proves that **the account interacted with
  that folder**. That includes folders on drives that are gone, and folders that were later deleted.
- It does **not** prove a file in the folder was opened, copied or run. Use LNK, jump lists or `$J` for
  files.
- Times:
  - `LastWriteTime` is the bag key's last write. With `LastInteracted` and `FirstInteracted` (SBECmd works
    them out from the MRU order and the key times), it dates the interaction. Only the most recently used
    entry of a key has an exact time.
  - `CreatedOn`, `ModifiedOn` and `AccessedOn` come from the item's extension block. They are the **folder's
    own** timestamps when the bag was written, not interaction times.
- `ShellType` tells you the kind of item: Directory, Drive letter, Network location, Zip file contents,
  Control Panel and so on. `MFTEntry` and `MFTSequenceNumber` can tie a folder to an `mft` record.

## Where it is in the case
- Step `ez_sbecmd`: SBECmd runs once over `02_extracted/<label>`. It finds every `NTUSER.DAT` and `UsrClass.dat`.
- Raw CSVs: `03_parsed/<label>/ez/SBECmd/<user>_UsrClass.csv` and `<user>_NTUSER.csv`, one per hive.
- Event rows:
  - artifact `shellbags`, `object_path` = `AbsolutePath`;
  - `ts_utc` from `LastInteracted`, else `LastWriteTime`, else `FirstInteracted` (`extra->>'ts_column'`
    names the fallback);
  - `extra`: `BagPath`, `Slot`, `MRUPosition`, `ShellType`, `CreatedOn`, `ModifiedOn`, `AccessedOn`,
    `FirstInteracted`, `LastInteracted`, `HasExplored`, `MFTEntry`.
- The row's `user` column is empty. **The account is in the CSV file name**, which is in `extra->>'csv'`.
- The Dissect fallback writes artifact `shellbags`, with Dissect field names and a user field.

## Steps
1. The folders of one account in time order:
   `SELECT id, ts_utc, object_path, extra->>'ShellType' AS type, extra->>'csv' AS hive_csv FROM events
    WHERE artifact = 'shellbags' AND extra->>'csv' ILIKE '%<user>%' ORDER BY ts_utc;`
2. Removable drives, network shares and archives:
   `SELECT id, ts_utc, object_path, extra->>'ShellType' FROM events WHERE artifact = 'shellbags'
    AND (object_path LIKE '\\%' OR extra->>'ShellType' ILIKE '%network%' OR extra->>'ShellType' ILIKE '%zip%'
         OR regexp_matches(object_path, '^[D-Z]:')) ORDER BY ts_utc;`
3. Folders of interest, for example staging or tools folders:
   `SELECT id, ts_utc, object_path FROM events WHERE artifact = 'shellbags'
    AND (object_path ILIKE '%\Temp\%' OR object_path ILIKE '%\Desktop\%' OR object_path ILIKE '%<keyword>%')
    ORDER BY ts_utc;`
4. Tie a folder to its MFT record:
   `SELECT id, object_path, ts_utc FROM events WHERE artifact = 'mft' AND extra->>'EntryNumber' = '<MFTEntry>';`
5. Use `timeline` around each interaction time for LNK, jump lists and `usnjrnl` activity in the same folder.

## Using tool_run
SBECmd reads folders only: give it the profile folder that holds the hive. A single hive becomes its parent folder:
`tool_run {"tool": "SBECmd", "input_path": "02_extracted/<label>/C/Users/<user>/AppData/Local/Microsoft/Windows"}`
The output goes to `06_analysis/tool_run/<NNNN>_sbecmd/`. Without `sql`, profile folders follow the layout
`02_extracted/<label>/<drive>/Users/<user>/`.

## What confirms
- The same folder in a LNK `LocalPath` or a jump list `Path` at a close time, or `usnjrnl` activity in it.
- A drive-letter bag that matches a USB device from `registry.devices` or evtx device events.
## What rules out
- No bag for the folder in a profile whose other bags cover the period. This is weak: bags are only written
  for Explorer views, not for command-line or programmatic access.

## Pitfalls
- Do not read `CreatedOn`, `ModifiedOn` or `AccessedOn` as user activity.
- `LastInteracted` is exact only for the most recently used child of a key. For older siblings, say "at or
  before".
- Name the user from `extra->>'csv'` or the hive path, never from the `user` column, which is empty here.
- Bags survive the folder being deleted. A bag is not proof that the folder exists now.
