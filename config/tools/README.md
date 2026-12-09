# Your own tools

Every analysis tool dfir knows about is an entry in the **tool registry**. The built-in entries
(the Eric Zimmerman tools, capa, FLOSS and the YARA rule sets) ship with dfir in
`src/dfir/toolreg/builtin/`. Add your own tools here, as `*.yaml` files in this folder (or in the
folder named by `user_tools_dir` in `config/settings.yaml`). Your `*.yaml` files are not tracked
by git.

The installer, `dfir doctor`, the pipeline and the agents' `tool_run` all read the registry.

## Adding a tool

1. Copy `example-tool.yaml.disabled` to `<something>.yaml` in this folder and edit it.
2. Run `dfir doctor`. A bad entry is skipped and reported, with the file, the tool name and the
   reason; the other entries still load.
3. Install it with `install.ps1` (or `install.ps1 -Offline <folder>` with the archive in that folder).

## The rules an entry must follow

- `name`: unique, 1-64 of `A-Z a-z 0-9 _ . -`. It cannot reuse a built-in tool's name.
- `kind`: `cli`, `gui` or `rules` (a YARA rule set). `pip` is reserved for built-in entries.
- `source`: an `https://` `url`, or `github: {repo, tag, asset}` for a release asset.
- **Verification is required.** Give `source.sha256` (the archive's SHA-256, checked before
  anything is extracted) or, for `cli`/`gui` tools, `authenticode` (the accepted signer names;
  every `.exe` must carry a valid signature from one of them). An entry with neither is rejected,
  and a `rules` entry always needs `sha256`.
- `install.dir` is relative to the tools root, with no `..`; `install.exe` is a bare `<name>.exe`
  file name (no `.bat`, `.cmd`, scripts or wildcards), found anywhere under the install folder.
- `run.args` is a list of strings. The only placeholders are `{input}`, `{input_dir}`,
  `{out_dir}`, `{out_file}`, `{name}` and `{exe_dir}`. No shell is ever used, and the characters
  `& | < > ^ % !` and backticks are refused.
- `pipeline: true` (the generic registry-tool step runs it on every case) needs `run` and `output`.
  `agent: true` (agents may call it through `tool_run`) needs `run`. Both need `kind: cli`.
- `output` turns the tool's files into timeline rows: `format` (`csv`, `json`, `jsonl`, or `raw`
  to keep the files only), `glob`, `records` (JSON: the dotted path to the record list),
  `artifact`, `ts` (timestamp columns, first non-empty wins) and `fields` (row field -> column
  name or a `{Column}` template).
- `ez:` blocks are reserved for the built-in Eric Zimmerman entries.

KAPE is not downloaded by dfir (it needs a licence and registration). If you use it, install it
yourself.
