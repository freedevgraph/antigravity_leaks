# language_server.exe — extracted data

Original: `language_server.exe` (245 MiB, 256,059,616 bytes)
SHA-256: `4983d9bda866057ad119e6635f268eeb1f0a6fa26d7155a703d3ca7b58152674`
Authenticode: **Valid**, signer CN=Google LLC (DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1), thumbprint `607A3EDAA64933E94422FC8F0C80388E0590986C`.

## What it is

- Windows amd64 Go binary (PIE), Antigravity / Jetski language server.
- `go version -m`: `go1.28-20261211-RC00 cl/1042562424 +8b66a5f510`, experiments `boringcrypto,greenteagc,mapsplitgroup,nogolistexportnewformat,noruntimecgopurego,randomizedheapbase64`, tags `external,include_agyhub_bundle`, path `google3/third_party/jetski/cmd/language_server/language_server` → `analysis/go_version_m.txt`
- `-stamp` output (`analysis/stamp.txt`): built 2026-12-24 01:44:10 UTC, CL 1051944599, baseline 1049832763, branch `//depot/branches/antigravity_web_release_branch/1049832763.1/google3`
- Full CLI flags (`analysis/cli_help.txt`, 63 lines): `-app_data_dir`, `-gemini_dir=".gemini"`, `-generative_service_addr="blade:google.ai.generativelanguage.v1main.generativeservice-prod"`, `-model_api_client_type=ccpa`, `-http_server_port`, `-lsp_port`, `-enable_lsp`, `-csrf_token`, `-headless`, `-standalone`, `-persistent_mode`, `-web_bundle_path`, OAuth override flags, computer-use/browser flags, Xbox/Zerog flags, etc.
- PE sections: `.text` 81,598,464 B, `.rdata` 129,940,480 B, `.data` 18,897,408 B, `.pdata`, plus Google-internal `flags_he`, `google_i`, `malloc_h`, `protodes` (46,592 B, saved as `analysis/protodes_section.bin`).

## 1. PE overlay (appended bundle) — `overlay/`

The PE's own sections end at file offset 237,374,976. Appended there (starting at +3, i.e. 237,374,979) is a custom bundle, terminated before the outer Authenticode certificate (last 10,392 bytes) by:

```
<JSON manifest, 256 bytes><u64 total_payload_len=18,674,213><u64 json_len=256>"AGY_PE_OVLY_0002"
total_payload_len = rg_size + python_size + json_len
```

Manifest (`overlay/manifest.json`, raw trailer in `overlay/trailer.bin`):

| name | offset | size | sha256 |
|---|---|---|---|
| `rg` | 0 | 4,272,280 | `dc0f9d394709e800bd809974fb8b7a42ed8ec810e87abf94bd815b2dc2652aac` |
| `python` | 4,272,280 | 14,401,677 | `1c982373f02e02cecd670657c50ceb778716d645c1f0f63ef55958aad4f27e6e` |

Extracted files (hashes verified against the manifest):

- `overlay/rg.exe` — valid Google-signed ripgrep (`ripgrep 0.0.0`, features `-pcre2`, SIMD SSE2/SSSE3/AVX2). Its own Authenticode cert (10,392 B) is included in its 4,272,280 bytes.
- `overlay/python.tar.gz` — gzip (`python.tar`), a python-build-standalone CPython 3.13.18 windows-amd64 distribution.
- `overlay/python_dist/python/` — that tar extracted (1,486 entries): `python.exe` 3.13.18, `python313.dll`, `Lib/`, `DLLs/`, `include/`, `vcruntime140.dll`, etc. `BUILDINFO`: `python-build-standalone 20261123 / CPython 3.13.18 / target windows-amd64 (x86_64-pc-windows-msvc)`.

## 2. Go embed-FS files — `embed_fs/` (118 files, ~1.0 MB)

Parsed the Go 1.28 `embed.FS` arrays in `.rdata` (48-byte entries: name string, data string, 16-byte hash). Five arrays, with a per-file inventory in `embed_fs/MANIFEST.json` (name, size, SHA-256, embedded hash):

1. `template_provider_templates/google3/third_party/jetski/prompt/template_provider/templates/` — 16 `.tmpl` files incl. `system_prompts/identity.tmpl` (“You are Antigravity, a powerful agentic AI coding assistant designed by the Google Deepmind team…”), `guidelines.tmpl`, `communication_style.tmpl`, `artifacts.tmpl`, `persistent_context.tmpl`, `skills.tmpl`, `slash_commands.tmpl`, `function_call.tmpl`, `ephemeral_message.tmpl`, `conversation_transcript.tmpl`, `helpers/errors.tmpl`, `helpers/async_termination_rule.tmpl`, `step_strings/run_command.tmpl`, `step_strings/send_command_input.tmpl`, `step_strings/helpers/default_status_output_string.tmpl`, `test_funcmap.tmpl`.
2. `composite_prompts/composite_prompts/voice/tools/` — `call_thinker_agent.tmpl`, `cancel_thinker_agent.tmpl`, `hang_up.tmpl`.
3. `mixed_tape_prompts/mixed_tape_prompts/voice/` — 9 voice `.tmpl` files incl. `voice_system_instruction.tmpl`, `voice_handoff_to_jetski.tmpl`, `jetski_needs_input_to_voice.tmpl`, `idle_to_voice.tmpl`, `connection_to_voice.tmpl`, `user_typed_to_voice.tmpl`, progress/answer/cancel templates.
4. `assets/assets/` — external skills (`agy-customizations/SKILL.md` + docs, `antigravity_guide/SKILL.md` + references, `conversations`, `mcp-app-development`, `migrate-agent-settings`), shared skills (`automation`, `document_deliverables`, `generative_ui`, `memory`, `migrate-workflows`, `native_swarm*`, `permissioned-github`, `plugin`, `run-workflow`, `swarm_monitor/narrator/pane`, `theme`, `ui-plugin-navigation`, each `SKILL.md`), and the **swarm plugin** (`assets/shared/plugins/swarm/`: `plugin.json`, `assets/logo.svg`, `sidecars/swarm_board/` web app — `index.html`, `app.js` 162 KB, `main.mjs`, `hive.js/css`, `styles.css`, `board_cache.mjs`, `channels.mjs`, `gif.js`, `narrator_bootstrap.js`, `sidecar.json`).
5. `metaschemas/metaschemas/` — JSON-Schema meta-schemas (draft-04/06/07, 2019-09, 2020-12; the latter two duplicated under `2019_09`/`2020_12` names).

Note on the embedded 16-byte hash: for files ≤1024 bytes it equals `SHA256(content)` bytes[1:16] with byte 0 inverted (`~sha256[0]`); larger files do not match that scheme in Go 1.28, but their contents extract cleanly (verified start/end) via the name/data string headers.

## 3. Protobuf descriptors — `protos/`

Scanned `.rdata` for raw `FileDescriptorProto` blobs (tag 1 = `.proto` path), wire-parsed each, and validated by re-parsing with `google.protobuf` (name must match, no backtracking past a decreasing top-level field number — Go marshals in field order). Result: **318 validated blobs, 308 unique `.proto` paths** (316 raw blobs kept; largest per name written to `raw/`, all text forms in `text/`, index in `protos/INDEX.json` with packages, message/enum/service names and dependencies).

Largest / most relevant:

- `third_party/jetski/language_server_pb/language_server.proto` — 270,991 B, **1,101 messages, 89 enums, service `LanguageServerService`**
- `third_party/jetski/cortex_pb/cortex.proto` — 233,253 B, 526 messages, 96 enums
- `third_party/jetski/seat_management_pb/seat_management.proto` — 41,320 B, 215 messages, `SeatManagementService`
- `google/internal/cloud/code/v1internal/jetski_service.proto` — 62 messages, `JetskiService`
- `third_party/jetski/index_pb/index.proto`, `chat_pb/chat.proto`, `project_pb/project.proto`, `prompt_pb/prompt.proto`, `hooks_pb/hooks.proto`, `vcs_pb/vcs.proto`, `config_pb/config.proto`, `cascade_plugins_pb/…`, `browser_pb/browser.proto`, `dev_pb/dev.proto` (`DevService`), product/conversation APIs, `gemini_coder` trajectory/service protos, `learning/genai/api/interactions/proto/*`, `google/ai/generativelanguage/v1main/generative_service.proto` (148 messages, `GenerativeService`), prediction/management/telemetry services, plus the usual `google/api/*`, `google/protobuf/*`, `google/rpc/*`, `google/type/*` dependencies.

Raw `.bin` files are the authoritative bytes; `.txt` is protobuf text format (fields unknown to the installed `protobuf` library version may be omitted from text only).

## 4. Strings and categorised extracts — `analysis/`

- `strings_ascii.txt` — 2,417,793 ASCII strings ≥4 chars from the main PE only (overlay excluded), with file offsets; 85.9 MB. `strings_utf16le.txt` — 1,690 UTF-16LE strings.
- `categories/` — counted/unique extracts: `urls.txt` (419 unique; e.g. `antigravity.google/docs/*`, `…/api/releases.json`, `…/api/learning-index.json`, `llms.txt`), `proto_files.txt`, `embedded_filenames.txt` (460 unique; `SKILL.md`, `plugin.json`, `sidecars.json`, `mcp_config.json`, teamwork artefacts like `ORIGINAL_REQUEST.md`/`BRIEFING.md`/`progress.md`), `model_names.txt`, `jetski_paths.txt` (30,686 unique `google3/third_party/jetski/…` symbols), `flags.txt`, `you_are.txt` (prompt openings found in string constants, e.g. Cascade/Antigravity/subagent/browser/computer-use/safety-rater/classifier prompts — note these are Go string-constant pool fragments, the complete templates are in `embed_fs/`).
- `categories_summary.txt` — human-readable top hits per category.

## 5. Go structural recovery — `analysis/redress_*`

`redress` (goretk/gore, handles this Go 1.28 binary where GoReSym does not):

- `redress_info.txt` — compiler/build summary (4,142 main functions, 243 std, 20 vendor)
- `redress_packages.txt` — 1.1 MB package list
- `redress_source.txt` — 19.5 MB source-tree projection (Folder → File → Function → lines)
- `redress_moduledata.txt` — moduledata sections (text/types/pclntab/functab/noptrdata/data/bss addresses)
- `redress_types.txt` (type names), `redress_types_struct.txt` (struct fields, 11.9 MB), `redress_types_methods.txt` (types+methods, 36.8 MB)

## 6. Scripts — `analysis/scripts/`

All extraction scripts are kept here for reproducibility: `extract_overlay.py`, `parse_rest.py`, `extract_main_strings.py`, `categorise.py`, `scan_embed.py`/`probe_embed*.py`/`probe_assets.py`, `extract_embeds.py`, `find_other_embeds.py`, `extract_embed_fs.py`, `scan_protos.py`/`test_proto_parse.py`/`extract_protos.py`.

## Layout

```
extracted/
  README.md                  (this file)
  overlay/                   rg.exe, python.tar.gz, manifest.json, trailer.bin, python_dist/
  embed_fs/                  template_provider_templates/, composite_prompts/,
                             mixed_tape_prompts/, assets/, metaschemas/, MANIFEST.json
  protos/                    raw/<path>.proto.bin, text/<path>.proto.txt, INDEX.json
  analysis/                  go_version_m.txt, stamp.txt, cli_help.txt, strings_*.txt,
                             categories/, categories_summary.txt, redress_*, embed_*.txt/json,
                             proto_*.txt/json, protodes_section.bin, scripts/
```
