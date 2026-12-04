# openquickshare

Windows 版 Quick Share の EXE を解析して作成中の Python 実装。BLE の通信形式には [Google Nearby](https://github.com/google/nearby) の公開ソースも参照しています。Linux の Bluetooth と LAN を対象にしています。

## 現状

- LAN 発見、UKEY2 鍵交換、AES-CBC と HMAC での暗号化通信、明示的な承認を伴う単一ファイルの送受信を実装しています。Python から Pixel 9a へのファイル送信を実機で確認し、保存ファイルの SHA-256 が一致しました。Python 同士の 90 KB ファイル転送も検証しています。
- Pixel から Python へのテキストとファイルの受信も実機で確認済みです。ファイルの SHA-256 は送信元と一致しました。NixOS のファイアウォール設定後は ADB のポート転送なしで Pixel から通常の Wi-Fi LAN 経由で自動受信し、SHA-256 の一致を確認しました。検証時は Pixel の Mosey を一時停止しました。
- BLE 広告のスキャンと GATT によるファイルの送受信を実装し、Pixel 9a との双方向転送を実機で確認しました。各方向で２ファイルをまとめて送り、それぞれの SHA-256 が一致しています。受信は BlueZ の拡張広告に対応するアダプターが必要です。
- 近距離送信用 QR コードを生成し、広告中の QR トークンが一致する端末だけに接続したうえで、LAN または BLE で相互認証して送信できます。Pixel 9a で QR 認証の一致とファイルの受信・内容の一致を確認しました。BLE では保存に成功しても Pixel の画面に受信失敗が表示される場合があります。
- Windows 版クライアントを使った Google OAuth 認証と Identity API のアカウント情報取得を実アカウントで確認済みです。Google の共有用公開証明書をダウンロードしてキーリングに保存し、その証明書による Pixel の署名確認も実機で確認済みです。PC の自分用証明書を生成して Google に登録でき、証明書による相互確認と自動承認を実装しています。登録済み証明書を使った Pixel との BLE 自動転送を双方向で実機確認し、保存ファイルの SHA-256 が一致しました。
- Google サーバー経由の暗号化されたリンク共有を試験実装し、Python 同士と Pixel の QR 共有から Python への複数ファイル受信で内容の一致を確認しました。Python の共有は、Pixel の Chrome で iPhone として表示した Google の受信ページから保存し、内容の一致を確認しました。Pixel 標準アプリでリンクを開くと近距離受信画面に進むため、標準アプリでのクラウド受信は未確認です。
- PIN を表示します。ファイルの送受信を承認する前に両端で同じ PIN か確認してください。Pixel と Python で同じ PIN になることを実機で検証済みです。同期済み公開証明書と署名が一致すると表示します。この一致は自分のアカウントの端末だけでなく、共有可能な連絡先の端末も含みます。

## 使い方

Python 3.11 以降、`uv`、Linux の BlueZ、同一 LAN 上の Quick Share 端末が必要です。

```sh
# BLE の広告をスキャン
uv run python -m openquickshare scan --timeout 10
# LAN 上の端末を探す
uv run python -m openquickshare lan-scan --timeout 5
# 発見した endpoint ID を指定して送信
uv run python -m openquickshare send ./example.txt --endpoint ABCD --timeout 5
# 複数ファイルをまとめて送信
uv run python -m openquickshare send ./one.txt ./two.txt --endpoint ABCD --timeout 5
# BLE アドレスを指定して送信
uv run python -m openquickshare send ./example.txt --ble-address AA:BB:CC:DD:EE:FF
# QR コードを表示し、読み取った近くの Android 端末へ送信
uv run python -m openquickshare qr-send ./one.txt ./two.txt
# ファイルを継続して受信。終了は Ctrl+C
uv run python -m openquickshare receive ./downloads
# 一件受信したら終了
uv run python -m openquickshare receive ./downloads --once
# BLE でファイルを受信
uv run python -m openquickshare receive ./downloads --ble
# Google サーバーに暗号化してアップロードし、共有リンクを表示
uv run python -m openquickshare cloud-send ./one.txt ./two.txt
# 起動後に共有リンクを貼り付けて Enter。履歴にリンクを残さず受信
uv run python -m openquickshare cloud-receive - --output ./downloads
```

LAN 受信は Ctrl+C まで継続し、複数ファイルをまとめて受信できます。BLE 受信は1転送で終了します。画面に表示された PIN が相手の PIN と一致することを確認してから承認してください。同名ファイルがある場合は上書きせず拒否します。LAN 受信は既定で TCP 9301 を使います。`--port` で変更でき、`--port 0` なら自動割り当てです。ファイアウォールでは使用する TCP ポートと mDNS の UDP 5353 を許可してください。送信後に相手が接続を閉じた場合、相手側で保存完了を確認してください。

クラウドの共有リンクには復号鍵が含まれます。リンクを知る人にファイルを読まれる可能性があるため、パスワードと同様に扱ってください。コマンド引数として入力するとシェル履歴などに残る場合があります。Google アカウントでの認証が必要です。受信時はアップロードの完了を既定で 60 秒待ち、`--timeout` で待機秒数を変更できます。

Pixel の QR 共有では、受信者を登録してファイルのアップロードを開始し、取得したファイルを復号します。共有リンクは PC の標準入力に貼り付けられます。

Google の[公式ヘルプ](https://support.google.com/android/answer/9286773?hl=en)では、Android 同士の QR 受信は近距離接続、iPhone・iPad・Mac 向けの QR 受信は Google サーバー経由のブラウザー操作として案内されています。Pixel 標準アプリにクラウド受信を指示する方法は確認できていません。通常の Pixel 向け送信には `send` の LAN または BLE を使用してください。

NixOS では構成に次を追加して適用すると、既定ポートを常時許可できます。これはポート単位の許可です。

```nix
networking.firewall.allowedTCPPorts = [ 9301 ];
networking.firewall.allowedUDPPorts = [ 5353 ];
```

## Google 認証の試行

Windows EXE に埋め込まれたデスクトップ用クライアントを利用できます。EXE のクライアントでは `nearbysharing-pa` スコープを要求します。ブラウザーでアカウントを選択し、認可してください。更新用トークンはデスクトップのキーリングに保存し、次回の `account-info` では自動更新します。クライアントシークレットは EXE から読み取り、別途保存しません。

```sh
uv run python -m openquickshare auth
uv run python -m openquickshare account-info
# 初回認証時にも同期。明示的に再同期するには次を実行
uv run python -m openquickshare certificates
# この PC の自分用証明書を生成し Google に登録
uv run python -m openquickshare register
# ローカルの更新トークンと証明書キャッシュを削除
uv run python -m openquickshare logout
```

`--client-id` と `--client-secret` で自分のクライアントを使うこともできます。Windows EXE の配置は `workspaces/windows/extracted/NearbyShareExe` が必要です。

実アカウントで `GetAccountInfo` と `PublishDevice` が成功し、登録した証明書の再取得も確認済みです。秘密鍵はキーリングに保存します。登録済み証明書は送受信の開始時に有効期限を確認し、期限が近ければ更新します。自動承認には、相手の自分用証明書による署名と、相手がこちらの証明書の秘密情報を知っていることの両方を検証します。条件を満たさない場合は従来どおり手動承認になります。

## EXE から定義を再抽出

```sh
uv run python tools/extract_descriptors.py \
  workspaces/windows/extracted/NearbyShareExe workspaces/windows/analysis/descriptors
```

抽出された protobuf 定義と逆コンパイル結果は `workspaces/windows/analysis/` にあります。

## テスト

```sh
uv run python -m unittest discover -s tests -v
```
