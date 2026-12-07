# CE System Information

AI Slop ポン出しノーレビュー、動きはしました。
以下AI

Windows CE ARM向けの、`msinfo32` 風システム情報ビューア。
カテゴリ切替、カテゴリ横断検索、再取得、全カテゴリのUTF-8テキスト保存に対応する。
GUIは英語表記で、取得結果中の日本語・Unicode文字列も表示・保存できる。

ビルド済みのEXEは [Releases](https://github.com/MMX-Pentium/ce_sysinfo/releases) から取得できる。

## ビルド

Python 3とLLVM-MinGW（ARMコンパイラー、LLD、LLVMツール、MinGWヘッダー）が必要。
補助ソースとWindows CEのCOREDLL定義を同梱しているため、このリポジトリ単独でビルドできる。
`test.py` を実行する場合は `qemu-arm` も使用する。

```sh
git clone https://github.com/MMX-Pentium/ce_sysinfo.git
cd ce_sysinfo
python3 build.py --llvm /opt/llvm-mingw
python3 test.py --llvm /opt/llvm-mingw
```

生成物は `dist/ce_sysinfo.exe`。
ARMv4TのARM命令でコンパイルし、同梱の `a32_pe.py` と
`a32_entry.S` で `Machine=0x01C0`、`Subsystem=9` のWinCE PEを作る。
Thumbコード、未解決シンボル、COREDLL以外の静的importを検出し、ordinalと再配置を検証する。
PEのimport表も同梱のCE定義と照合する。外部のDLLや別プロジェクトは参照しない。
`build/verification.json`、`pe_verification.txt`、`arm_attributes.txt`、`a32_disassembly.txt` に結果を出力する。

別環境では `--llvm /path/to/llvm-mingw` を指定できる。
実行時にPythonやビルド用ファイルは不要。
テストアプリ置き場にコピーする場合は、書き込み権限のある環境で以下を実行する。

```sh
python3 build.py --deploy /path/to/testapps
```

## 起動と操作

ARM版Windows CE端末またはARM版Device Emulatorに `ce_sysinfo.exe` をコピーし、端末のエクスプローラーから直接起動する。

- 左側の一覧でカテゴリを選択。幅500px未満では上部のドロップダウンに切り替わる。
- **Refresh / F5**: 全カテゴリを再取得する。自動更新はしない。
- **Find**: 入力文字列を現在カテゴリの選択位置以降から検索し、ほかのカテゴリも巡回する。検索欄のEnterでも実行できる。ASCII英字のみ大文字小文字を区別しない。
- 下部のパス欄で保存先を指定し **Save**: 全カテゴリをUTF-8 BOM付きテキストで保存する。既存ファイルは上書きする。
- レポート本文は読み取り専用で、選択・コピーできる。

起動時に保存する場合:

```text
ce_sysinfo.exe --report "\Storage Card\ce_info.txt"
```

画面を開かず採取して終了する場合:

```text
ce_sysinfo.exe --no-ui --report "\Storage Card\ce_info.txt"
```

保存先の既定値はEXEと同じ場所の `ce_sysinfo_report.txt`。
`--no-ui` 単独でも既定パスに保存する。
`--help` / `-h` で操作説明を表示する。
終了コードは、0=正常、1=保存失敗、2=引数不正、3=GUI初期化などの失敗。
任意APIの未搭載・取得失敗はレポートに残し、全体の失敗にはしない。

## 取得カテゴリと主なAPI

| カテゴリ | 内容・主なAPI |
|---|---|
| System Summary | OS、OEM/プラットフォーム、CPU、物理メモリ、プロセス数、採取日時 |
| Operating System | `GetVersionExW`、`SystemParametersInfoW` のGETPLATFORMTYPE/OEMINFO/PLATFORMNAME/PLATFORMMANUFACTURER、`GetLocalTime`、`GetSystemTime`、`GetTickCount`、`GetModuleFileNameW`、`GetCommandLineW`、`GetTempPathW`、`QueryPerformanceFrequency` |
| CPU / HAL / Identity | `GetSystemInfo`、`KernelIoControl` のPROCESSOR_INFORMATION / HAL_GET_UUID / HAL_GET_DEVICEID、`IsProcessorFeaturePresent` のCE ARM機能フラグ |
| Memory | `GlobalMemoryStatus`、`GetSystemMemoryDivision`。物理・仮想・ページファイル容量、空き、Object Store/プログラムRAM配分 |
| Power / Battery | `GetSystemPowerStatusEx`、`GetSystemPowerStatusEx2`、`GetSystemPowerState`。AC、充電状態、主/予備電池、残り時間、電圧、電流、温度等 |
| Display / Input | `GetDC`、`GetDeviceCaps`、`ReleaseDC`、`GetSystemMetrics`、`GetKeyboardType`、`GetKeyboardLayout`、`GetKeyboardLayoutNameW` |
| Storage | `GetStoreInformation`、`GetDiskFreeSpaceExW`、`FindFirstFileW` / `FindNextFileW` / `FindClose`。Object Storeとルート直下の各ディレクトリの容量 |
| Locale / Time Zone | システム/ユーザーLCID・LANGID、`GetLocaleInfoW`、`GetACP`、`GetOEMCP`、`GetCPInfo`、`GetTimeZoneInformation` |
| Audio | `waveOutGetNumDevs` / `waveInGetNumDevs`、`waveOutGetDevCaps` / `waveInGetDevCaps`。機器名、チャンネル数、対応フォーマット、メーカー/製品/ドライバー情報 |
| Network | `iphlpapi.dll!GetAdaptersInfo`。MAC、IPv4、マスク、ゲートウェイ、DHCP、WINS、リース。`ws2.dll` / `winsock.dll` の `WSAStartup`、`gethostname`、`socket` / `WSAIoctl(SIO_ADDRESS_LIST_QUERY)` / `closesocket`、`WSACleanup` |
| Processes | `toolhelp.dll` の `CreateToolhelp32Snapshot`、`Process32First` / `Process32Next`、スナップショット解放。PID、親PID、スレッド数、優先度、CEメモリベース等 |
| Modules | `Module32First` / `Module32Next`。現在プロセスのスナップショットからモジュール名、パス、ベース、サイズ等 |
| Devices / Registry | `RegOpenKeyExW`、`RegEnumValueW`、`RegEnumKeyExW`、`RegCloseKey`。HKLMの `Ident`、`Platform`、`System\Versions`、`Drivers\Active`、`Init`。Active配下は各ドライバーの登録値も表示 |

## 動作条件と取得範囲

- 情報取得APIは動的解決し、未搭載の場合はその項目だけ `[unavailable]` またはエラーを表示する。COREDLLの名前解決失敗時は既存定義のordinalで再試行する。`GetSystemPowerStatusEx2` (@1358) / `GetSystemPowerState` (@1581) も任意APIとして扱う。
- CPU情報576バイト、電源24/56バイト、ファイル列挙560バイト、プロセス564バイト、モジュール1076バイトのCE ABIを使用する。Toolhelp/FindにもCE専用の構造体を渡す。
- ToolhelpのスナップショットはCEの `CloseToolhelp32Snapshot` で解放する。
- 容量は64bitで整形する。`GlobalMemoryStatus` 自体はCEの32bit APIの範囲。ディスク容量は64bit。
- Windows CEと端末のドライバーが返した値を表示する。OEM・OSイメージによって搭載APIや取得可能な項目は異なる。取得できない項目はエラーを表示してほかの情報の収集を続ける。
- 電源状態はキャッシュ値を取得。未取得値の代表である電池率255・寿命0xFFFFFFFFを `unknown` 表示する。
- ストレージはObject Storeと各パスの空き容量。物理ディスク/パーティションのStorage Manager列挙やベンチマークは含まない。同じストアを指す複数パスが載る場合がある。
- ネットワークはIPv4のローカル情報。`iphlpapi.dll` がない環境でもWinsockのローカルアドレス列挙を試す。外部ホストへの接続やDNS照会は行わない。
- 各カテゴリは65,536 UTF-16コード単位、プロセス/モジュール各512件、ルート列挙128件、音声機器は入出力各16件、アダプタ128件・128KiB、レジストリはキーごとに値/子キー各128件・値2048バイトまで。超過は打ち切りや省略表示となる。
- 構成変更API、レジストリ書き込み、デバイス制御、音声再生・録音は行わない。保存操作または `--report` / `--no-ui` の指定時にのみレポートファイルを作る。
- このEXEはARM用。MIPS、SH、x86版CEには別ビルドが必要。

## 検証と実機確認

`test.py` は本体のコードをARMv4T ELFとしてコンパイルし、QEMU `ti925t` で実行する。
OSサービスのみモックし、64bit整形、コマンドライン解析、ordinalフォールバック、文字列上限、
UTF-8 BOM/日本語/サロゲートペア、短い書き込み、ディスク満杯・0バイト書き込み・Close失敗等の
**22 PASS / 0 FAIL** を確認した。これは実CE APIやGUIの実行確認ではない。

実機では以下を確認する。

1. CE / Device Emulatorで起動し、全カテゴリを選択する。画面のスクロール、サイズ変更、狭い画面のドロップダウンを確認する。
2. 既知のOS/機種名、CPU、RAM、空き容量、電池状態を端末の設定と照合する。未搭載APIがあってもほかの項目が表示されることを確認する。
3. 検索とF5更新を実行し、全カテゴリを保存する。日本語の機器名・パスがUTF-8で保存されることを確認する。
4. 書き込み可能なパスを指定して `--no-ui --report` で採取し、GUIから保存したレポートと取得内容を確認する。

ABI・単位の確認には [MicrosoftのCE電源構造体の説明](https://learn.microsoft.com/fr-fr/previous-versions/windows/embedded/ms940385%28v%3Dmsdn.10%29)、
[Ex2の戻り値仕様](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/aa453173%28v%3Dmsdn.10%29)、
[CE ARM機能の説明](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/aa447010%28v%3Dmsdn.10%29)、
[機能ID定数](https://pub.freerdp.com/api/sysinfo_8h.html)、
[CEのWinMain仕様](https://learn.microsoft.com/en-us/previous-versions/ms915529%28v%3Dmsdn.10%29)、
[CEのToolhelpスナップショット仕様](https://learn.microsoft.com/en-us/previous-versions/ms939171%28v%3Dmsdn.10%29) とCEヘッダーを参照した。
同梱のCOREDLL定義92件は [Windows Mobile 6.0のcoredll.lib一覧](https://blog.ch3cooh.jp/entry/20130417/1366182420) と名前・ordinalが一致することを確認した。
