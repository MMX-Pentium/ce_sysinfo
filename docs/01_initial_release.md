# 初回リリース作業記録

日付: 2026-12-07

## 背景と目的

Windows CE ARM向けシステム情報ビューアを独立した公開GitHubリポジトリにし、
ソースをコミット・プッシュ、ビルド済みEXEをReleaseに添付する依頼。
公開先は `MMX-Pentium/ce_sysinfo`、初回タグは `v0.1.0`。

## 実施内容と採否判断

- `ce_sysinfo` 内だけを独立Git管理。親の `tests` や他のテストアプリは変更しない。
- `a32_pe.py` と `a32_entry.S` を同梱し、隣接テストへのビルド依存を解消。
- 必要なCOREDLL名とordinalを `coredll.def` に同梱し、標準ビルドでは外部WCECLソースも不要にした。
- `build.py --repo` 指定時は従来のWCECLシム照合を追加で実施する。
- `README.md` を独立clone向けに更新。生成物、ログ、キャッシュはGit管理対象外。
- `test.py` と `smoke_test.c` の内容は変更しない。
- Releaseには `ce_sysinfo.exe` と `SHA256SUMS.txt` を添付。EXEはソース履歴には格納しない。
- 作業記録も独立リポジトリ内に収める。初回公開のため関連PR/Issueはない。

## 検証結果

- ビルド: 警告0・エラー0、ARMv4T/A32、PE Machine=0x01C0、Subsystem=9。
- WCECL照合: COREDLL静的import **52件すべて解決**。missing ordinals=0、missing names=0。
- PE再配置: **705 HIGHLOW**、A32 entry RVA `0x7330`。
- QEMU `ti925t`: **22 PASS / 0 FAIL**。
- アプリのソースだけを一時ディレクトリへコピーし、外部リポジトリ指定なしでビルド・テスト成功。
- 両ビルドのEXEは一致し、既存の背景描画修正版と同一。
- EXE: **50,688バイト**。
- SHA-256: `50cd59bffd527d3599b845aade87e1c91a9033446a32e6f3b9866b75e0c660cf`。
- 実機での背景描画修正後の再検証は未実施。上記QEMU結果はGUIや実CE APIの実機確認を意味しない。
- 本番WCECLを変更していないため `make` / `make test` / `api_audit.py` は今回実行していない。

## 残課題

実CE / Device Emulator / WCECL上で背景の塗りつぶし、カテゴリ切替、保存を再確認する。
対象コミットはGitHubの `v0.1.0` タグが参照する初回コミットで特定できる。
