# Orientrise CHAdeMO-to-NACS Log Parser

[English](#english) | [日本語](#日本語)

## English

### Overview

A Python-based log parser for log dumps from the **Orientrise CHAdeMO Charger to NACS Vehicle EV Adapter**. This repository is intended to support inspection and analysis of adapter logs during troubleshooting and etc.

This project concerns an adapter between a CHAdeMO DC charging station and a vehicle with a NACS charging interface which supports CCS protocol. It is **not** a charger controller or a tool for modifying charging behavior.

### Repository contents

- `orientrise-chademo-to-nacs_parser.py`: Log parsing script.
- `LICENSE`: MIT license.

### Requirements

- Python 3 (standard library only for text logs, CHAdeMO CAN frames, and V2GTP/SDP headers).
- **Optional (recommended for CCS V2G/EXI decoding):** [EXPy](https://github.com/IdahoLabResearch/EXPy) (Python bindings for LF Energy EVerest `libcbv2g`), which requires Python 3.10+, CMake 3.20+, Ninja 1.10+, and a C/C++ compiler.
  - Without `EXPy`, the parser prints a warning to `stderr` and marks CCS EXI (`0x8001`) payloads as `Unverified_EXI` without exposing unvalidated numeric fields.
- A log dump compatible with the parser.

### Installation

```bash
git clone https://github.com/Dr-Herend/Orientrise-CHAdeMO-to-NACS-Log-Parser.git
cd Orientrise-CHAdeMO-to-NACS-Log-Parser
```

#### Optional: Install EXPy for schema-informed EXI decoding

```bash
git clone --recursive https://github.com/IdahoLabResearch/EXPy.git
pip install ./EXPy
```

Verify that the SAP, DIN, and ISO 15118-2 processors load properly:

```bash
python3 -c "from expy import EXIProcessor, Namespace; print(EXIProcessor(Namespace.SAP), EXIProcessor(Namespace.DIN), EXIProcessor(Namespace.ISO2))"
```

### Usage

Run the parser with Python:

```bash
# Print human-readable diagnostic logs from a raw .bin file
python3 orientrise-chademo-to-nacs_parser.py SECC_xxxx_LOGS.bin
# Hide CAN batch frames on stdout
python3 orientrise-chademo-to-nacs_parser.py your_dump.bin --no-can
# Export to JSON
python3 orientrise-chademo-to-nacs_parser.py SECC_xxxx_LOGS.bin --json parsed_dump.json
```

### Scope and limitations

- Parsing results depend on the format and completeness of the input log.
- Full schema-validated CCS V2G/EXI decoding requires `EXPy` (`libcbv2g`); otherwise, EXI payloads are reported as `Unverified_EXI`.
- Interpretation of protocol fields should be checked against relevant documentation and actual captures.
- This is an independent analysis utility; it is not presented as an official Orientrise product.
- The responsibility of the tool usage solely fall onto the user.
- Do not rely on parser output alone for charging-system safety decisions.
- Be careful for sharing the output as it contains device identification etc.

### Contributing

Bug reports, reproducible sample logs with sensitive data removed, and improvements to parsing or documentation are welcome through GitHub Issues and Pull Requests.

### License

Released under the [MIT License](LICENSE). Copyright (c) 2026 Dr-Herend.

---

## 日本語

### 概要

**Orientrise製 CHAdeMO・NACSアダプター**のログを解析するためのPythonスクリプトです。アダプターの動作確認、トラブルシューティング等にどうぞ。

本リポジトリは、CHAdeMO方式の急速充電器とCCS対応NACS充電インターフェースを持つ車両の間で使用されるアダプターを対象としています。充電器を制御したり、充電動作を書き換えたりするツールではありません。

### リポジトリの内容

- `orientrise-chademo-to-nacs_parser.py`：ログ解析スクリプト
- `LICENSE`：MITライセンス

### 動作環境

- Python 3（テキストログ、CHAdeMO CANフレーム、V2GTP/SDPヘッダーの解析は標準ライブラリのみで動作します）
- **任意（CCS V2G/EXIメッセージの完全デコードに推奨）：** [EXPy](https://github.com/IdahoLabResearch/EXPy)（LF Energy EVerest `libcbv2g` のPythonバインディング）。ビルドには Python 3.10以降、CMake 3.20以降、Ninja 1.10以降、およびC/C++コンパイラが必要です。
  - `EXPy` が未導入の場合、標準エラー出力に警告を表示し、CCS EXI（`0x8001`）ペイロードは未検証の数値フィールドを出力せず `Unverified_EXI` として扱われます。
- パーサーに対応したログ

### インストール

```bash
git clone https://github.com/Dr-Herend/Orientrise-CHAdeMO-to-NACS-Log-Parser.git
cd Orientrise-CHAdeMO-to-NACS-Log-Parser
```

#### 任意：スキーマベースのEXIデコード用にEXPyをインストール

```bash
git clone --recursive https://github.com/IdahoLabResearch/EXPy.git
pip install ./EXPy
```

SAP、DIN、ISO 15118-2 の各プロセッサが正常に読み込めることを確認します。

```bash
python3 -c "from expy import EXIProcessor, Namespace; print(EXIProcessor(Namespace.SAP), EXIProcessor(Namespace.DIN), EXIProcessor(Namespace.ISO2))"
```

### 使用方法

Pythonでスクリプトを実行します。

```bash
# ログファイルを解析して、結果を画面に表示する。
python3 orientrise-chademo-to-nacs_parser.py SECC_xxxx_LOGS.bin
# CANフレームの出力を省略します。
python3 orientrise-chademo-to-nacs_parser.py your_dump.bin --no-can
# JSONに出力します。
python3 orientrise-chademo-to-nacs_parser.py SECC_xxxx_LOGS.bin --json parsed_dump.json
```

### 対象範囲と制限事項

- 解析結果は入力ログの形式と記録内容に依存します。
- スキーマ検証済みのCCS V2G/EXIデコードには `EXPy`（`libcbv2g`）が必要です。未導入の場合、EXIペイロードは `Unverified_EXI` として表示されます。
- 通信フィールドの意味は、関連仕様書や実際の通信キャプチャと照合してください。
- 本ツールは独立した解析用ユーティリティであり、Orientriseの公式ツールとして提供されるものではありません。
- このツールの使用により生じたあらゆる損害等は利用者の責任により、制作者やメーカには一切の責任はありません。
- 充電システムの安全性に関する判断を、本ツールの解析結果だけに基づいて行わないでください。
- 機器識別情報等を含むため、解析結果のWeb上での共有には十分ご注意下さい。

### コントリビューション

不具合報告、機密情報を除去した再現用ログ、解析機能やドキュメントの改善提案は、GitHubのIssuesおよびPull Requestsで受け付けます。

### ライセンス

[MIT License](LICENSE) に基づき公開されています。Copyright (c) 2026 Dr-Herend.
