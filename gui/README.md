# OpenQuickShare GUI

MoUI を使った Linux デスクトップアプリです。MoonBit 版 CLI と連携して、LAN・Bluetooth・近距離 QR・リンク共有、Google アカウント操作を行います。

Nix から GUI を起動・インストールする手順は [ルートの README](../README.md#nix-で実行インストール) を参照してください。開発用に直接ビルドする場合は以下を実行します。

```sh
./scripts/build
./scripts/run
```

`build` は `~/dotfiles` の p14s 用 MoonBit と Nix のビルド依存を使用します。MoUI 0.7.2 の Linux タイマーをウィンドウのイベントループに統合するパッチを依存キャッシュに適用し、システムフォントが使えるよう Skia の補助ライブラリをローカルでビルドします。

CLI 側もビルド済みである必要があります。ファイルはダイアログまたはパス入力で追加できます。ダイアログには `zenity` または `kdialog` を使用し、どちらもない場合は Nix から `zenity` を起動します。画面右上でライト／ダークを切り替えられます。

受信先に同名のファイルがある場合、現在の CLI は受信をエラーにします。GUI からの Pixel 実機との送受信、Bluetooth 転送、クラウド転送は未検証です。

