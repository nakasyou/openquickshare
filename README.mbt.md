# OpenQuickShare

Windows 版 Quick Share の EXE を解析して作成した MoonBit 実装です。Linux の Bluetooth と LAN を対象にしています。デスクトップ GUI が既定のインターフェースで、`scripts/openquickshare` を引数なしで起動すると GUI が開きます。

MoonBit 実装は、既知の LAN アドレスに対する手動承認付きファイル送受信、複数ファイルと共有テキストの受信、PIN、P-256 ECDH と UKEY2、SecureMessage、BLE 広告解析、QR 広告照合、クラウドファイルの分割暗号化・復号を実装しています。

LAN 送信は Pixel 9a で、Python 版との LAN 送受信はローカルでファイル内容の一致を確認しています。LAN の自動検出・広告は IPv4 と Linux の Avahi 検索を使用します。QR 送信は LAN と BLE に対応しています。QR 認証を用いた BLE 送信と通常の BLE 送信を Pixel 9a で確認しました。同一アカウントへの BLE 送信では 2 ファイルの自動受信と内容の一致も確認しました。統合コマンドの通常の `send-ble` が登録済み証明書を自動選択することも Pixel で確認済みです。既存の PC 証明書を用いた同一アカウント自動共有は BLE 送信と LAN 送受信に対応しています。LAN では Python 版との相互認証・自動受信と、偽の署名を持つ相手の拒否を確認しました。PC 証明書の新規生成・再公開・期限更新を実装しています。更新途中に中断して保留中の証明書が期限切れになった場合も、同じ端末 ID で再生成して再開します。実アカウントで新しい証明書の生成・公開と既存証明書の再公開を確認し、新しい証明書で Pixel への BLE 自動共有も検証済みです。BLE 受信も実装しており、通常の手動承認による Pixel からの受信とファイル内容の一致を確認しました。同一アカウントの BLE 自動受信は Pixel 9a からの複数ファイルとテキストで確認済みです。クラウド送受信は Google サーバーと Python 版を使い、複数ファイルの内容一致を確認しました。Google サーバーが空ファイルを含む共有を拒否したため、クラウド送信では空ファイルを受け付けません。Google 認証、アカウント情報取得と公開証明書の同期は実アカウントで確認しました。Pixel から MoonBit への LAN 自動受信はファイルとテキストで確認済みです。自動で広告先を選ぶ場合は `ip` コマンドと物理 IPv4 インターフェースが必要です。`--advertise-ip` で広告する IPv4 アドレスを明示できます。Android 標準アプリによるクラウドリンク受信は未確認です。近距離の Pixel への送受信には LAN または BLE を使ってください。

## Nix で実行・インストール

Flakes が有効な Nix と x86_64 Linux が必要です。GUI を直接起動するには以下を実行します。

```sh
nix run github:nakasyou/openquickshare
nix run github:nakasyou/openquickshare -- --help
```

プロファイルにインストールすると、端末から `openquickshare` コマンドを使えます。

```sh
nix profile add github:nakasyou/openquickshare
openquickshare
openquickshare --help
```

古い Nix で `nix profile add` が使えない場合は、`nix profile install github:nakasyou/openquickshare` を使います。

リポジトリのチェックアウトから試す場合は `nix run .` を使います。LAN の端末検出には Avahi、Bluetooth には BlueZ のシステムサービスが必要です。

## ソースからビルドして実行

ビルド後は、`scripts/openquickshare` から各コマンドを起動できます。引数なしまたは `gui` で GUI を起動します。通常の近距離送受信は、登録済み証明書があれば自動共有を試み、なければ PIN による手動承認を使います。`self-` 付きコマンドは登録済み証明書を必須とします。明示的に手動承認だけを使うには `OQS_MANUAL=1` を指定します。

```sh
scripts/run-native moon build --target native
scripts/openquickshare auth
# 通常は期限に応じて更新。明示的に再生成する場合
scripts/openquickshare register --renew
scripts/openquickshare scan
scripts/openquickshare ble-scan --timeout 10
scripts/openquickshare send-lan ENDPOINT file1 file2
scripts/openquickshare receive-lan ./downloads
scripts/openquickshare qr-send file1
scripts/openquickshare cloud-receive ./downloads
```

`OQS_LISTEN` で LAN 受信アドレス、`OQS_WINDOWS_EXE` で Windows 実行ファイルの場所を変更できます。既定では Windows 実行ファイルの OAuth クライアントを使います。独自クライアントを使う場合は `OQS_CLIENT_ID` と必要に応じて `OQS_CLIENT_SECRET` を環境変数に設定します。Windows の認証情報を環境変数から渡す経路は Google のアカウント情報取得で確認済みです。別の Google OAuth クライアント自体での認可は未検証です。コマンド一覧は `scripts/openquickshare --help` を参照してください。

個別の MoonBit 実行ファイルも直接利用できます。

```sh
# NixOS では TLS の動的ライブラリを見つけるためラッパーを使用
scripts/run-native moon build --target native
# Google 認証・情報取得・証明書同期（Windows 実行ファイルが必要）
scripts/run-native _build/native/debug/build/cmd/google/google.exe auth workspaces/windows/extracted/NearbyShareExe
scripts/run-native _build/native/debug/build/cmd/google/google.exe account-info workspaces/windows/extracted/NearbyShareExe
scripts/run-native _build/native/debug/build/cmd/google/google.exe certificates workspaces/windows/extracted/NearbyShareExe
# PC 証明書を登録または期限に応じて更新
scripts/run-native _build/native/debug/build/cmd/google/google.exe register workspaces/windows/extracted/NearbyShareExe
# Google 経由のクラウド共有
scripts/run-native _build/native/debug/build/cmd/cloud_send/cloud_send.exe workspaces/windows/extracted/NearbyShareExe file1 file2
# 続いて表示される入力欄に共有リンクを貼り付ける
# --timeout でアップロード完了待ちの秒数を指定可能（既定 60 秒）
scripts/run-native _build/native/debug/build/cmd/cloud_receive/cloud_receive.exe workspaces/windows/extracted/NearbyShareExe ./downloads
# LAN 上の受信可能な端末を検出（Avahi が必要）
_build/native/debug/build/cmd/scan/scan.exe
# 検出した endpoint ID に送信（Google 認証なし）
_build/native/debug/build/cmd/lan_send/lan_send.exe ENDPOINT file1 file2
# 送信: 検出済みの端末の IP とポートを指定
_build/native/debug/build/cmd/oqs/oqs.exe 192.168.1.2 12345 file1 file2
# BLE 端末の検出と送信。--timeout でスキャン秒数を指定可能（既定 10 秒）
_build/native/debug/build/cmd/ble_scan/ble_scan.exe
_build/native/debug/build/cmd/ble_send/ble_send.exe AA:BB:CC:DD:EE:FF file1 file2
# BLE 受信: PIN を確認して承認
_build/native/debug/build/cmd/ble_receive/ble_receive.exe ./downloads
# 既存の PC 証明書を使用した同一アカウント自動共有
scripts/run-native _build/native/debug/build/cmd/self_ble_send/self_ble_send.exe workspaces/windows/extracted/NearbyShareExe AA:BB:CC:DD:EE:FF file1
scripts/run-native _build/native/debug/build/cmd/self_lan_send/self_lan_send.exe workspaces/windows/extracted/NearbyShareExe ENDPOINT file1
scripts/run-native _build/native/debug/build/cmd/self_receive/self_receive.exe workspaces/windows/extracted/NearbyShareExe 0.0.0.0:9301 ./downloads
scripts/run-native _build/native/debug/build/cmd/self_ble_receive/self_ble_receive.exe workspaces/windows/extracted/NearbyShareExe ./downloads
# QR 送信: LAN または BLE で QR を読み取った端末を見つけて認証
# --timeout で発見待ちの秒数を指定可能（既定 120 秒）
_build/native/debug/build/cmd/qr/qr.exe file1 file2
# 受信: 物理ネットワークへ mDNS 広告し、終了まで待ち受ける
# 1 回の転送で終了する場合は --once、広告 IP を指定する場合は --advertise-ip 192.168.1.2 を追加
_build/native/debug/build/cmd/receive/receive.exe 0.0.0.0:9301 ./downloads
```

個別の `lan_send`・`ble_send`・`receive`・`ble_receive` 実行ファイルは証明書の本人確認を行いません。自動共有コマンドは、同期済み証明書に署名が一致しても同一アカウントの証明が成立しない場合は、PIN の手動確認を求めます。自動共有コマンドは既存の有効な PC 証明書と同期済み証明書を使用します。画面に表示された PIN が両端で一致することを確認し、受信を承認してください。送信側が受信完了の応答を得られない機種では、保存先で完了を確認してください。受信中のファイル処理が失敗した場合、通信可能なら送信側にエラーを通知します。受信側が転送失敗を通知した場合、送信側はエラーとして終了します。受信側は既存ファイルを上書きしません。共有テキストは `received-text.txt` として保存します。共有テキストは暗号化 TCP の自動テストと Pixel からの LAN・BLE 自動受信で確認済みです。

クラウド暗号化の salt と nonce prefix は呼び出し側で安全な乱数を生成し、再利用しないでください。クラウドファイルは分割して暗号化・復号し、一時ファイルを使用します。

検証は `scripts/verify` でローカルのビルドとテストを実行します。
