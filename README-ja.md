go packet repeter
=============
Language/[English](README.md)

# gopr

`gopr` はGoで書かれたTCPもしくはUDPのパケットを中継する機能を持ちます。主に以下の機能を持ちます。

* 指定したポートで待ち受け、指定した宛先へ通信を中継する。
* 中継の途中でTLSの終端・開始(相互TLS/mTLS含む)を行う。
* 簡易HTTPプロキシおよびSOCKS5/SOCKS4プロキシとしての機能

## 特徴

- **TCP/UDP転送**: 片方だけ、または両方同時に転送可能。
- **TLS終端**(デコード: TLS→平文)と**TLS開始**(エンコード: 平文→TLS)、および**相互TLS(mTLS)**(終端側でのクライアント証明書要求・検証、開始側でのクライアント証明書提示)。
- **`-M -signca=`によるMITM型TLS終端**: 秘密鍵込みのCAから、接続ごとに(SNIまたは`-servername=`で決まる)ホスト名向けのサーバ証明書をその場で生成して終端する。
- **両側で独立した証明書**: 同一リレーでTLS終端・開始の両方を行う場合、`-Q`(target側)と`-Z`/`-M`(listen側)でそれぞれ別々の証明書を指定できる。
- **IPv4・IPv6・ホスト名**によるアドレス指定が可能。listen側はポート番号のみの省略記法にも対応(`8888` → `0.0.0.0:8888`)。
- 転送の代わりに動作する**HTTPプロキシ**・**SOCKS5プロキシ**・**SOCKS4/4aプロキシ**モード(`socks`は`socks5`のエイリアス)。上位へチェーンする場合は**`-F -user=`による認証**にも対応(SOCKS4上位へはuser部分のみをUSERIDフィールドとして送信)。さらに**`listen`側の`/proxy`/`/socks`/`/socks4`サフィックスによる各プロトコル間の変換**にも対応(例: クライアントにはSOCKS5として待受けつつ、実際のダイヤル(直接またはチェーン先)はHTTPプロキシやSOCKS4サーバーとして行う、あるいはその逆・任意の組み合わせ)。
- `--` 区切りで**1回の起動に複数のターゲットを指定**し、単一プロセス内で並行動作させることが可能。
- 証明書の検証をスキップする**`-verify=0`**(`-Q`/`-Z`/`-M`配下。自己署名証明書でのテストなどに)。
- **段階式デバッグログ(`-d`/`-dd`/`-ddd`)**と、通信内容そのものをダンプする**`-v`**。
- 設定ファイル・デーモン化なし。コマンドライン引数のみで動作する静的バイナリ1つで完結。

## インストール / ビルド

Go 1.24以上が必要。

```bash
./gradlew build     # プロジェクトのルートにビルドOSのバイナリをビルド

```

### クロスコンパイルによるリリースビルド(Gradle)

ビルドは gradlew にて行う。

```bash
./gradlew buildAll     # dist/ に全ターゲットをビルド
./gradlew releaseAll   # dist/ の各バイナリを release/ にzip化
```
## 使い方

```
gopr [option] <target> <listen>
gopr -C <file>

-C <file>                 ; コマンドラインの代わりに<file>からすべての引数を
                          ; 読み込む(後述「設定ファイルからの引数指定」参照)。
                          ; -C指定時は他の引数を指定できない。

<target>                  ; 通常は <host:port>[/TCP|UDP][/SSL]。他に以下の
                          ; 2形式があり、転送の代わりにproxy/socksモードを
                          ; 選択する(後述「proxy / socksモード」参照)
  [proxy | socks |        ; 転送の代わりに<listen>をHTTPプロキシまたは
   socks5 | socks4]       ; SOCKSプロキシ(SOCKS5、または"socks4"で
                          ; SOCKS4/4a。"socks"は"socks5"のエイリアス)として
                          ; 動作させ、各クライアントの要求先へ直接ダイヤル
                          ; する。-Q/-Z/-M とは併用不可。<listen>側にも
                          ; 独自の`/proxy`,`/socks`,`/socks5`,'/socks4`
                          ; サフィックスを付与できる
                          ; (後述「フロントエンド/バックエンド変換」参照)。
                          ; それ以外のサフィックス(/TCP/UDP/SSL)は不可。
  [<host:port>/proxy]     ; 同様だが、直接ダイヤルせず<host:port>の上位
  [<host:port>/socks]     ; HTTPプロキシ/SOCKS5サーバー/SOCKS4サーバーへ
  [<host:port>/socks4]    ; 中継する。上位へのTLS接続は未対応。認証は下記
                          ; -F参照。

[option]
  [-Q <SSL>]              ; SSL client option: targetへのTLS/DTLS開始。
                          ; <target>/SSL が必要。
  [-Z <SSL>]              ; SSL server option: listenでの静的証明書による
                          ; TLS/DTLS終端。<listen>/SSL が必要。-M とは
                          ; 併用不可。
  [-M <MITM>]             ; SSL server MITM option: listenでの動的生成した
                          ; 証明書によるTLS/DTLS終端(-Zの静的証明書の
                          ; 代わり)。<listen>/SSL が必要。-Z とは併用不可。
  [-F <FORWARD>]          ; forward-proxy auth option: 上位プロキシ/SOCKS
                          ; サーバーへ提示する認証情報。上位チェーン形式
                          ; (<host:port>/proxy、<host:port>/socks、または
                          ; <host:port>/socks4)が必須で、キーワード単独
                          ; 形式では使えない。-Q/-Z/-Mとは無関係(TLSでは
                          ; なく素のプロキシプロトコル認証)。
  [-d | -dd | -ddd]      ; debug output (each extra d prints)
  [-v]                   ; dump relayed data content to stderr
  [-help]                ; show help
  [-version]             ; show version

<SSL>                     ; -Q / -Z のサブオプション。順序は不問。
  [-key=<path>]           ; 自分自身の秘密鍵
  [-cert=<path>]          ; 自分自身の証明書(-Qでは省略可、-Zでは-Mを
                          ; 使わない限り必須)
  [-ca=<path>]            ; 相手の証明書を検証するCA(-Qでは接続先の検証用、
                          ; -Zではクライアント証明書を要求・検証するmTLS用)
  [-verify=<value>]       ; verify=0: -Qでは接続先証明書を検証しない。
                          ; -Zではクライアント証明書は要求するが-ca=での
                          ; 検証はしない。

<MITM>                    ; -M のサブオプション。順序は不問。
  [-signca=<path>]        ; 接続ごとにリーフ証明書を生成する、秘密鍵込みの
                          ; 署名用CA
  [-servername=<value>]   ; 生成する証明書のホスト名(省略時は接続ごとのSNI)。
                          ; <listen>/UDP/SSL が有効な場合は必須(DTLSの
                          ; クライアントはSNIを確実には送らないため)
  [-algo=<value>]         ; 生成する証明書の鍵(リーフ鍵)アルゴリズム:
                          ; rsa2048(デフォルト)、rsa3072、rsa4096、
                          ; ecdsa256、ecdsa384、ecdsa521(別名p256、
                          ; p384、p521)。
  [-ca=<path>]            ; -Zの-ca=と同じ(mTLS)
  [-verify=<value>]       ; -Zの-verify=と同じ

<FORWARD>                 ; -Fのサブオプション
  [-user=<user:pass>]     ; 上位プロキシ/SOCKSサーバーへ提示する認証情報
                          ; (HTTP Basic認証、SOCKS5ユーザー名/パスワード
                          ; サブネゴシエーション、または上位がSOCKS4の場合は
                          ; user部分のみをUSERIDフィールドとして送信)。
                          ; -F使用時は必須で、userは空文字不可。上位が
                          ; SOCKS4の場合のみ":pass"を省略可(-user=<user>)。
```

- 位置引数は常に `<target>` → `<listen>` の順(転送先が先、待受アドレスが後)。
- `-Q`/`-Z`/`-M`/`-F` はそれぞれ高々1回だけ指定できるブロックの開始トークンで、
  続く `-key=`/`-cert=`/`-ca=`/`-verify=`(`-M`配下ではさらに`-signca=`/
  `-servername=`)、または`-user=`(`-F`配下)は、次の`-Q`/`-Z`/`-M`/`-F`または
  位置引数が現れるまでそのブロックに属する。これらのサブオプションを単独で
  書くことはできない(エラー)。`-d`/`-dd`/`-ddd`/`-v`/`-help`/`-version`は
  グローバルでブロックの範囲に影響しない。
- オプションは位置引数より前に指定する。`-Q`/`-Z`/`-M`/`-F`ブロック自体は
  任意の順でよく、すべて省略可能。
- `-help` / `-version` はそれぞれの出力を表示して即座に終了し、位置引数は無視される。両方同時に指定した場合は `-help` が優先される。

### 複数ターゲットの指定(`--`)

`[option] <target> <listen>` の組を `--` で区切ることで、1つの `gopr` プロセス内で複数のターゲットを同時に動作させられる。

```bash
gopr 192.0.2.11:7777 8888 -- 192.0.2.11:5555 6666
```

これは以下の2つのコマンドを同時に実行するのと同等の挙動になる。

```bash
gopr 192.0.2.11:7777 8888
gopr 192.0.2.11:5555 6666
```

### 設定ファイルからの引数指定(`-C`)

`gopr -C <file>` はコマンドラインの代わりに `<file>` からすべての引数を読み込む。

- ファイル内の書式はコマンドラインと同じ(`--` による複数ターゲット指定も可)。
- トークンは空白で区切る。改行も空白と同じ扱いのため、見やすいように任意の位置で改行できる。
- `"..."` または `'...'` で囲むと空白を含む値を1つのトークンにできる
  (例: `-cert="/path with space/cert.pem"`)。
  - `'...'` 内ではエスケープは行わず、次の `'` までをそのまま値とする(`\` も通常の文字)。
  - `"..."` 内では `\"` で `"`、`\\` で `\` を表す。それ以外の文字の前の `\` は
    そのまま残る(例: `"C:\dir"` は `C:\dir`)。
- クォート外ではエスケープはなく、`\` は通常の文字として扱われる。コメント、行継続はなく、
  `#` も通常の文字として扱われる。
- 相対パスはコマンドラインと同じくカレントディレクトリ基準で解決される。
- コマンドラインで `-C` を指定した場合、他の引数は指定できない。また、ファイル内に `-C` を書くことはできない。

```bash
gopr -C option.cfg
```

`option.cfg`:

```
-Z -key=/server/cert.key -cert=/server/cert.pem
   192.0.2.11:7777 8888/ssl
--
192.0.2.11:5555 6666
```

### アドレス表記

| 要素 | 表記 | 例 |
|---|---|---|
| IPv4 | `host:port` | `192.0.2.11:7777` |
| IPv6 | `[host]:port` | `[2001:db8::2]:7777` |
| ホスト名(FQDN) | `hostname:port` | `example.com:7777` |
| listen側のインターフェース省略 | `port` のみ | `8888` → `0.0.0.0:8888` で待受 |

`target` は(proxy/socksモードを除き)必ずポートを含む必要がある。`listen` はホストを省略でき、その場合IPv4ワイルドカードがデフォルトになる。全IPv6インターフェース(および多くの環境ではIPv4も同時に)で待ち受けたい場合は、明示的に `[::]:port` と書く。

### プロトコルサフィックス(`/tcp`, `/udp`, `/ssl`)

`listen` の末尾に `/tcp`/`/udp`/`/ssl` を、この順序で付与する。`/tcp`/`/udp` は `listen` 側のみで有効 — gopr が対応するのはTCP→TCP、UDP→UDPの転送のみでプロトコル変換は行わないため、`target` 側に `/tcp` や `/udp` を付与するとエラーになる。何も指定しない場合のデフォルトはTCPのみ。`/ssl` は必ず暗号化を話す側に付与する(終端なら`listen`、`-Z`/`-M`で設定。開始なら`target`、`-Q`で設定)。`target`/`listen` の**両方**に付与することもできる(後述「二重TLS」参照)。`/ssl` は `/tcp`/`/udp` の指定場所に関わらず付与でき、そのリレーで有効なTCP/UDPそれぞれに作用する — TCP側はTLS、UDP側は[pion/dtls](https://github.com/pion/dtls)によるDTLSで、それぞれのブロック内で同じ `-key=`/`-cert=`/`-ca=` を共有する。`-M`(MITM)はDTLSにも対応するが、`listen`側で`/udp/ssl`が有効な場合は`-servername=`が必須。

サフィックスのキーワードは全て大文字、または全て小文字(1トークン内での混在は不可)。コマンド内のトークン間での大文字/小文字の統一は不要。

### 二重TLS: 両側で別々の証明書

`target`/`listen` の両方に `/ssl` を付与すると、`listen` で受けたTLS/DTLSを終端し、それとは**別の証明書設定**で `target` へ改めてTLS/DTLSを開始する(`listen`側は`-Z`/`-M`、`target`側は`-Q`でそれぞれ独立に設定)。

```bash
# 8888で受けたTLSを復号し、クライアント証明書を提示してtargetへ改めてTLS接続
gopr -Q -key=/client/client.key -cert=/client/client.pem -ca=/server/ca.pem \
     -Z -key=/server/cert.key -cert=/server/cert.pem \
     192.0.2.11:7777/ssl 8888/ssl
```

`-Q` は省略してもよく、その場合target側はクライアント証明書なし・システムのルートCAプールでの検証というデフォルト設定でTLSを開始する。

### MITM型TLS終端(`-M`)

`-Z -cert=`/`-key=`の代わりに、秘密鍵込みのCAファイル(`-M -signca=`)を使うと、接続ごとにその場でサーバ証明書を生成してTLS終端できる。

```bash
gopr -M -signca=/server/ca.pem 192.0.2.11:7777 8888/ssl
```

- 生成する証明書のホスト名は、`-servername=`が指定されていれば常にそれを使い、なければ接続ごとのSNIを使う(どちらも得られない接続はエラー)。
- 鍵はデフォルトでRSA 2048bit。`-algo=`で別のアルゴリズムを選べる(後述)。有効期間は46日。同じホスト名への証明書はプロセス内でキャッシュされる。
- `-M`は`-Z`とは併用不可(同じlistenに対する証明書の出所が静的/動的で競合するため)。`-Q`(target側の二重TLS)や`-ca=`/`-verify=`(mTLS)とは併用できる。
- `-servername=`と`-algo=`は`-signca=`なしでは使えない。
- `-algo=`で生成する鍵のアルゴリズムを指定する(大文字小文字は区別しない):

  | 値 | 鍵 |
  |---|---|
  | `rsa2048`(デフォルト) | RSA 2048bit |
  | `rsa3072` | RSA 3072bit |
  | `rsa4096` | RSA 4096bit |
  | `ecdsa256`(別名`p256`) | ECDSA P-256 |
  | `ecdsa384`(別名`p384`) | ECDSA P-384 |
  | `ecdsa521`(別名`p521`) | ECDSA P-521 |

  Note: ChromeなどBoringSSL系のクライアントはP-521のサーバ証明書を受け付けないため、`ecdsa521`ではハンドシェイクに失敗する。ブラウザ向けには`ecdsa256`か`ecdsa384`を推奨。生成するサーバ証明書の鍵アルゴリズムは、`-signca=`のCA自身の鍵の種類とは関係なく選べる。

  ```bash
  gopr -M -signca=/server/ca.pem -algo=ecdsa256 192.0.2.11:7777 8888/ssl
  ```

- `-M`は`listen`側で`/udp/ssl`が有効な場合のDTLS終端にも対応する。DTLSのクライアントはSNIを確実には送らないため、その場合は`-servername=`が必須(省略するとエラー)で、DTLS側は常にそのホスト名の証明書を提示する:

  ```bash
  gopr -M -signca=/server/ca.pem -servername=example.com 192.0.2.11:7777 8888/udp/ssl
  ```

## 使用例

```bash
# 全IF:8888 -> 192.0.2.11:7777 へTCPのみ転送(デフォルト)
gopr 192.0.2.11:7777 8888

# UDPのみ
gopr 192.0.2.11:7777 8888/udp

# TCP/UDP両方
gopr 192.0.2.11:7777 8888/tcp/udp

# DTLS終端: 8888/udpで受けたDTLSを復号し、平文で転送先へ
gopr -Z -key=/server/cert.key -cert=/server/cert.pem 192.0.2.11:7777 8888/udp/ssl

# TLS+DTLS終端を同時に: TCPはTLS、UDPはDTLS、同じ証明書を共有
gopr -Z -key=/server/cert.key -cert=/server/cert.pem 192.0.2.11:7777 8888/tcp/udp/ssl

# ホスト名の転送先、全IPv6インターフェースで待受
gopr backend.internal:7777 [::]:8888

# TLS終端: 8888で受けたTLSを復号し、平文で転送先へ
gopr -Z -key=/server/cert.key -cert=/server/cert.pem 192.0.2.11:7777 8888/ssl

# TLS終端、証明書ファイルに秘密鍵が含まれる場合(-key=省略)
gopr -Z -cert=/server/cert.pem 192.0.2.11:7777 8888/ssl

# TLS終端 + 相互TLS(クライアント証明書を要求・検証)
gopr -Z -key=/server/cert.key -cert=/server/cert.pem -ca=/client/client-ca.pem \
     192.0.2.11:7777 8888/ssl

# TLS開始: 8888で平文を受け、転送先へ暗号化して送信(クライアント証明書不要)
gopr 192.0.2.11:7777/ssl 8888

# TLS開始 + クライアント証明書提示、CAで接続先サーバーを検証
gopr -Q -key=/client/client.key -cert=/client/client.pem -ca=/server/ca.pem \
     192.0.2.11:7777/ssl 8888

# TLS証明書の検証をスキップ(自己署名証明書など)
gopr -Q -verify=0 192.0.2.11:7777/ssl 8888

# TLS終端 + MITM(SNIから動的に証明書生成)
gopr -M -signca=/server/ca.pem 192.0.2.11:7777 8888/ssl

# TLS終端 + MITM(ホスト名を固定)
gopr -M -signca=/server/ca.pem -servername=example.com 192.0.2.11:7777 8888/ssl

# TLS終端 + TLS開始を別々の証明書で(二重TLS)
gopr -Q -key=/client/client.key -cert=/client/client.pem -ca=/server/ca.pem \
     -Z -key=/server/cert.key -cert=/server/cert.pem \
     192.0.2.11:7777/ssl 8888/ssl

# HTTPプロキシとして8888番で待受
gopr proxy 8888

# SOCKS5プロキシとして8888番で待受("socks5"でも同じ)
gopr socks 8888

# SOCKS4/4aプロキシとして8888番で待受
gopr socks4 8888

# HTTPプロキシとして8888番で待受け、上位のHTTPプロキシ(192.0.2.11:7777)へ転送
gopr 192.0.2.11:7777/proxy 8888

# SOCKS5プロキシとして8888番で待受け、上位のSOCKS5プロキシ(192.0.2.11:7777)へ転送
gopr 192.0.2.11:7777/socks 8888

# SOCKS4プロキシとして8888番で待受け、上位のSOCKS4サーバー(192.0.2.11:7777)へ転送
gopr 192.0.2.11:7777/socks4 8888

# HTTPプロキシとして8888番で待受け、認証が必要な上位HTTPプロキシへ転送
gopr -F -user=alice:s3cret 192.0.2.11:7777/proxy 8888

# SOCKS5プロキシとして8888番で待受け、認証が必要な上位SOCKSプロキシへ転送
gopr -F -user=alice:s3cret 192.0.2.11:7777/socks 8888

# HTTPプロキシとして8888番で待受け、上位のSOCKSプロキシへチェーン(フロントエンド/バックエンド変換)
gopr 192.0.2.11:7777/socks 8888/proxy

# SOCKS5プロキシとして8888番で待受け、上位のHTTPプロキシへチェーン(フロントエンド/バックエンド変換)
gopr 192.0.2.11:7777/proxy 8888/socks

# SOCKS5プロキシとして8888番で待受け、上位のSOCKS4サーバーへチェーン(SOCKS5⇔SOCKS4変換)
gopr 192.0.2.11:7777/socks4 8888/socks5

# SOCKS4プロキシとして8888番で待受け、上位のSOCKS5サーバーへチェーン(SOCKS4⇔SOCKS5変換)
gopr 192.0.2.11:7777/socks5 8888/socks4

# 1プロセスで2つの転送を同時に実行(上記「複数ターゲットの指定」参照)
gopr 192.0.2.11:7777 8888 -- 192.0.2.11:5555 6666

gopr -help
gopr -version
```

## オプション一覧

| オプション | 意味 | 必須/省略可否 |
|---|---|---|
| `-Q` | SSL clientブロックを開始: targetへのTLS/DTLS開始 | 任意。指定時は`<target>/SSL`が必要 |
| `-Z` | SSL serverブロックを開始: listenでの静的証明書によるTLS/DTLS終端 | 任意。指定時は`<listen>/SSL`が必要。`-M`とは併用不可 |
| `-M` | SSL server MITMブロックを開始: listenでの動的生成証明書によるTLS/DTLS終端 | 任意。指定時は`<listen>/SSL`が必要。`-Z`とは併用不可 |
| `-key=<path>`(`-Q`/`-Z`配下) | その側自身の秘密鍵 | `-cert=` に秘密鍵が同梱されていれば省略可 |
| `-cert=<path>`(`-Q`/`-Z`配下) | その側自身の証明書 | `-Q`では任意、`-Z`では`-M`を使わない限り必須 |
| `-ca=<path>`(`-Q`/`-Z`/`-M`配下) | 相手(peer)の証明書を検証するCA証明書 | 任意 — `-Q`では接続先検証用、`-Z`/`-M`ではクライアント証明書を要求・検証(mTLS) |
| `-verify=<value>`(`-Q`/`-Z`/`-M`配下) | `verify=0`: `-Q`では接続先証明書を検証しない。`-Z`/`-M`ではクライアント証明書は要求するが`-ca=`での検証をしない | 任意、省略時は検証する |
| `-signca=<path>`(`-M`配下) | 証明書+秘密鍵を含むCA。接続ごとにリーフ証明書を動的生成 | `-M`使用時は必須 |
| `-servername=<value>`(`-M`配下) | 生成する証明書のホスト名。省略時は接続ごとのSNIを使う | `-signca=`使用時のみ有効。`<listen>/UDP/SSL`が有効な場合は必須 |
| `-algo=<value>`(`-M`配下) | 生成する証明書の鍵(リーフ鍵)アルゴリズム: `rsa2048`、`rsa3072`、`rsa4096`、`ecdsa256`、`ecdsa384`、`ecdsa521`(別名`p256`/`p384`/`p521`) | 任意、省略時は`rsa2048`。`-signca=`が必要 |
| `-F` | forward-proxy authブロックを開始: 上位プロキシ/SOCKSサーバーへの認証情報 | 任意。上位チェーン形式(`<host:port>/proxy`、`<host:port>/socks`、または`<host:port>/socks4`)が必須 |
| `-user=<user:pass>`(`-F`配下) | 上位プロキシ/SOCKSサーバーへ提示するユーザー名/パスワード(SOCKS4上位へはuser部分のみをUSERIDとして送信) | `-F`使用時は必須。userは空文字不可。`:pass`の省略は上位がSOCKS4の場合のみ可 |
| `-d` / `-dd` / `-ddd` | デバッグ出力(段階的に詳細化。`-d`=接続ライフサイクル、`-dd`=+接続詳細・バイト数、`-ddd`=+チャンク/パケット単位トレース) | 任意、省略時はエラーのみ |
| `-v` | target/listen間の通信内容そのものをstderrへダンプ(`-d`とは独立) | 任意 |
| `-C <file>` | すべての引数を`<file>`から読み込む(「設定ファイルからの引数指定」参照) | 任意。他の引数とは併用不可 |
| `-help` | ヘルプを表示して終了 | — |
| `-version` | バージョンを表示して終了 | — |

## proxy / socksモード

`target` の値が、ポートを伴わない単独のリテラル `proxy`・`socks`・`socks5`・`socks4`(大文字・小文字は統一されていれば可、例: `PROXY`)と完全一致する場合、`listen` はそれぞれHTTPプロキシ・SOCKS5プロキシ・SOCKS4/4aプロキシの待受アドレスとして扱われ、通常の転送処理は行われない。各クライアントの要求先へは直接ダイヤルし、環境変数`HTTP_PROXY`/`HTTPS_PROXY`は無視する(上位を経由させる場合は後述のとおり`target`でチェーンする)。`socks` は `socks5` のエイリアス(SOCKS4対応前はSOCKS5がgopr唯一のSOCKSバージョンだったため)。
これらのモードは `-Q`/`-Z`/`-M`(およびそのサブオプション)や `/tcp`/`/udp`/`/ssl` サフィックスとは併用できない(`-d`/`-dd`/`-ddd`/`-v` は併用可)。`listen` 側は独自に `/proxy`・`/socks`・`/socks4` サフィックスを付与できる — 後述「フロントエンド/バックエンド変換」を参照。

SOCKS4(および広く実装されているホスト名拡張SOCKS4A)にはメソッドネゴシエーションのフェーズも実質的な認証も無く、gopr自身のSOCKS4フロントエンドは受け取ったUSERIDフィールドを読み捨てるだけである。アドレス指定はIPv4のみに加え、SOCKS4Aの慣習によるホスト名指定に対応する。IPv6宛先はSOCKS4/4aで表現する手段が無いため拒否される。

### 上位プロキシへのチェーン(`<host:port>/proxy`, `<host:port>/socks`, `<host:port>/socks4`)

`target` を `<host:port>/proxy`、`<host:port>/socks`、または `<host:port>/socks4` の形で指定すると、`listen` で受けた接続を直接宛先へダイヤルせず、指定した上位プロキシ/上位SOCKS5/上位SOCKS4サーバー経由で中継する。`listen`側に明示的な`/proxy`/`/socks`/`/socks4`サフィックスがなければ、待受モードは上位の種別と常に同じになる(`/proxy` は上位もHTTPプロキシ、`/socks` は上位もSOCKS5サーバー、`/socks4` は上位もSOCKS4サーバー)。`listen`側に異なるサフィックスを付与すると、プロトコル間の変換になる — 後述「フロントエンド/バックエンド変換」を参照。

```bash
# HTTPプロキシとして8888番で待受け、上位のHTTPプロキシ(192.0.2.11:7777)へ転送
gopr 192.0.2.11:7777/proxy 8888

# SOCKS5プロキシとして8888番で待受け、上位のSOCKS5プロキシ(192.0.2.11:7777)へ転送
gopr 192.0.2.11:7777/socks 8888

# SOCKS4プロキシとして8888番で待受け、上位のSOCKS4サーバー(192.0.2.11:7777)へ転送
gopr 192.0.2.11:7777/socks4 8888

# SOCKS5プロキシとして8888番で待受け、上位のSOCKS4サーバー(192.0.2.11:7777)へ転送
gopr 192.0.2.11:7777/socks5 8888

```

- `<host:port>` は通常の`target`と同様に必ずポートを含む(IPv4/IPv6/ホスト名いずれも可)。
- 単独の`proxy`/`socks`/`socks4`キーワード(上位なし・直接ダイヤル)と同じ制約が適用される: `-Q`/`-Z`/`-M`(およびそのサブオプション)や `/tcp`/`/udp`/`/ssl` との併用は不可、`-d`/`-dd`/`-ddd`/`-v`は併用可。
- 上位への接続のTLS化(HTTPSプロキシ経由でのチェーン)は現時点では未対応。上位への接続は常に平文。
- SOCKS5/SOCKS4は現行実装と同様CONNECTのみ対応(BIND・UDP ASSOCIATE非対応)。上位への転送でもこの制約は変わらない。SOCKS4/4aチェーンでは、宛先がIPv4リテラルでない場合はローカルで解決せずSOCKS4A形式でホスト名をそのまま送る(DNS解決は上位サーバー側に委ねる)。IPv6宛先はSOCKS4/4aで表現できないため、上位がSOCKS4のチェーンでは拒否される。

### フロントエンド/バックエンド変換(`listen`の`/proxy`・`/socks`・`/socks4`サフィックス)

`listen`側にも`/proxy`・`/socks`・`/socks4`サフィックスを1つだけ付与できる。これはクライアントに対して待受ける側(フロントエンド)のワイヤプロトコルを指定するもので、`target`側が指定する実際にダイヤルする際のプロトコル(バックエンド: 直接ダイヤル、または`<host:port>/proxy`・`<host:port>/socks`・`<host:port>/socks4`による上位チェーン)とは独立に選べる。両者が一致する場合(`listen`側のサフィックスを省略した場合を含む)は今までどおりの挙動と変わらず、一致しない場合はHTTPプロキシ・SOCKS5・SOCKS4の三者間のワイヤプロトコル変換として働く。

```bash
gopr socks 8888/proxy                   # HTTPプロキシとして8888番で待受、直接ダイヤル
gopr proxy 8888/socks                   # SOCKS5プロキシとして8888番で待受、直接ダイヤル

gopr proxy 8888/proxy                   # 以下と同じ: gopr proxy 8888
gopr socks 8888/socks                   # 以下と同じ: gopr socks 8888

gopr 192.0.2.11:7777/socks 8888/proxy   # HTTPプロキシとして8888番で待受、上位のSOCKS5(192.0.2.11:7777)へチェーン
gopr 192.0.2.11:7777/proxy 8888/socks   # SOCKS5プロキシとして8888番で待受、上位のHTTPプロキシ(192.0.2.11:7777)へチェーン

gopr 192.0.2.11:7777/socks4 8888/socks5  # SOCKS5プロキシとして8888番で待受、上位のSOCKS6(192.0.2.11:7777)へチェーン(SOCKS5⇔SOCKS4変換)
gopr 192.0.2.11:7777/socks5 8888/socks4  # SOCKS4プロキシとして8888番で待受、上位のSOCKS4(192.0.2.11:7777)へチェーン(SOCKS4⇔SOCKS5変換)
```

- `target`は通常のproxy/socks形式(単独キーワード、または`<host:port>/proxy`・`<host:port>/socks`・`<host:port>/socks4`)のいずれかである必要がある。`listen`側の`/proxy`/`/socks`/`/socks4`サフィックスはそれらと組み合わせた場合のみ認識され、`/tcp`/`/udp`/`/ssl`とは併用できない。
- 大文字・小文字ポリシーは`proxy`/`socks`/`socks4`キーワードと同様: `listen`側のサフィックスはトークン単位で全て大文字または全て小文字とし、`target`側の大文字/小文字とは独立している。
- CONNECTトンネル要求(HTTP CONNECTまたはSOCKS CONNECT)はフロントエンドのプロトコルで受け取り、バックエンドのプロトコル(直接ダイヤル、またはHTTP CONNECTチェーン、SOCKS5 CONNECTチェーン、SOCKS4/4a CONNECTチェーンのいずれか)で宛先へ接続したうえで、以降は復号せずそのままバイト列を中継する。
- バックエンドがSOCKSにチェーンされたHTTPプロキシのフロントエンドで、CONNECT以外の平文HTTPリクエストを受け取った場合でも、拒否せずそのまま転送する。SOCKS自体はCONNECT相当のトンネルしか表現できないため、宛先へのトンネル(直接またはSOCKS経由)を確立したうえで、そのトンネル上にHTTPリクエストをそのまま書き込む。
- SOCKS5またはSOCKS4のフロントエンドはもとよりCONNECT相当のリクエストしか送ってこないため、バックエンドが`proxy`種別でも、あるいはフロントエンドと異なるSOCKSバージョンでも挙動に差は生まれない — 同じ宛先へ到達する手段(HTTP CONNECT、SOCKS5 CONNECT、SOCKS4/4a CONNECTのいずれか)が異なるだけである。SOCKS4フロントエンドをSOCKS5バックエンドへ変換しても、要求できる宛先はSOCKS4クライアントが本来指定できる範囲(IPv4またはホスト名)のままである。
- `-F -user=`はバックエンドの種別(`target`側)に対して認証し、フロントエンドとは無関係。SOCKS4バックエンドへはuser部分のみがUSERIDとして送られる。

### 上位プロキシへの認証(`-F -user=`)

認証が必要な上位プロキシ/SOCKSサーバーへチェーンする場合、`-F -user=<user:pass>`で認証情報を指定する。

```bash
gopr -F -user=alice:s3cret 192.0.2.11:7777/proxy 8888
gopr -F -user=alice:s3cret 192.0.2.11:7777/socks 8888
gopr -F -user=alice 192.0.2.11:7777/socks4 8888
```

- `-F`は上位チェーン形式(`<host:port>/proxy`、`<host:port>/socks`、または`<host:port>/socks4`)でのみ有効。単独の`proxy`/`socks`/`socks4`キーワード(上位なし)や通常の転送モードと組み合わせるとエラーになる。
- 上位がHTTPプロキシの場合、まずHTTP Basic認証の`Proxy-Authorization`ヘッダーとして送信される。上位が`407 Proxy Authentication Required`を`Proxy-Authenticate: Digest`付きで返した場合は、そのチャレンジからDigest認証(RFC 2617、`qop=auth`、アルゴリズムは`MD5`/`MD5-sess`)のレスポンスを計算し、`Proxy-Authorization: Digest`で1回だけ再試行する。上位がSOCKS5サーバーの場合は、ユーザー名/パスワードサブネゴシエーション(RFC 1929)で送信される(SOCKS5にDigest相当の仕組みは無い)。上位がSOCKS4サーバーの場合は、CONNECT要求のUSERIDフィールドにuserのみを平文で乗せる。
- `-F`は`-Q`/`-Z`/`-M`とは意図的に別系統にしてある: これらはTLS専用オプションだが、`-F`はTLSとは無関係な素のプロキシプロトコル認証である。`-F`は上位(target側)への認証専用で、gopr自身が待ち受けるプロキシへ接続してくるクライアント側の認証は現時点では未対応。
- `user`は空文字不可。`pass`は空でもよい(`-user=alice:`)。パスワードに`:`を含めても問題ない — `-user=`内で区切りとして扱われるのは最初の`:`のみ。パスワードの無いSOCKS4上位に対してのみ、`:pass`部分ごと省略できる(`-user=alice`)。それ以外では省略不可。

## 制限事項

- **DTLS(UDP)での`-M`(MITM)はクライアントのSNIに追従できない**。常に固定の`-servername=`のホスト名の証明書を提示する。
- 「IPv4は全インターフェース、IPv6は特定アドレスのみ」のような非対称な同時待受は1つの `gopr` プロセスでは表現できない — 複数プロセスを起動すること。

