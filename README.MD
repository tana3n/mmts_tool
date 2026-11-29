# mmts_tool

## これなに

mmtsをあれこれするツールです。dropチェックとか、Packet_id毎に何が格納されてるかの確認とかそんな感じのです。

## 引数

現状はそんなに多くないです。他のここに書いてない系オプションは設定出来たとしてもろくな事にならないので、実行しないように。

## dropチェック

特にコマンドライン何も指定せずに  
` mmts_tool.exe input.mmts`  
でOKです。  
日本語ぐらいなら特に問題ないですが記号類で変なファイル名だと刺さるかもしれません。(`🆞`とか`🆧`とかそのまま使ってるとNGっぽいのだけ確認してます)  
MH-SDTやMH-TOTなどが存在する場合はそれ相応の出力をします。多分。  
必要な方は適当に` mmts_tool.exe input.mmts > input.log`みたいにリダイレクトしてください。

```
PID: 0xf300 Drop : 97588 bytes
PID: 0xf310 Drop : 104791 bytes
PID: 0xf360 Drop : 123296 bytes
PID: 0xf340 Drop : 140500 bytes
PID: 0xfff1 Drop : 370681 bytes
PID: 0xf361 Drop : 420954 bytes
PID: 0x8000 Drop : 477526 bytes
PID: 0xf330 Drop : 482292198 bytestes.
PID: 0xf330 Drop : 484448903 bytestes.
PID: 0xf330 Drop : 484774396 bytes
PID: 0xf330 Drop : 754696487 bytestes.
progress:1362503902 / 1362503680 Bytes.

TLV Packet Total:995303
        PacketType 0x02: 9900 packets
        PacketType 0x03: 786243 packets
        PacketType 0xA7: 1 packets
        PacketType 0xAE: 1 packets
        PacketType 0xDC: 1 packets
        PacketType 0xFE: 66 packets
        PacketType 0xFF: 199091 packets

TLV Null Packet Size:308312 KByte.
TLV Unknown Packet Total:3
TLV Resync Count:1513

IPv6 Header MMT Packets
        PacketId: 0x0000        Total = 9900 packets

Compressed IP Header MMT Packets
        PacketId: 0x0000        Total = 3272 packets    Drop = 0        Scramble = 0    asset_type: PA Message
        PacketId: 0x0001        Total = 33 packets      Drop = 0        Scramble = 0    asset_type: CA Message
        PacketId: 0x8000        Total = 5141 packets    Drop = 1        Scramble = 0    asset_type: MH-EIT
        PacketId: 0x8002        Total = 33 packets      Drop = 0        Scramble = 0    asset_type: MH-BIT
        PacketId: 0x8004        Total = 492 packets     Drop = 0        Scramble = 0    asset_type: MH-SDT
        PacketId: 0x8005        Total = 65 packets      Drop = 0        Scramble = 0    asset_type: MH-TOT
        PacketId: 0x8006        Total = 7 packets       Drop = 0        Scramble = 0    asset_type: MH-CDT
        PacketId: 0xF300        Total = 693515 packets  Drop = 1        Scramble = 693515       asset_type: HEVC
        PacketId: 0xF310        Total = 15335 packets   Drop = 1        Scramble = 15335        asset_type: MPEG4 Audio
        PacketId: 0xF311        Total = 6945 packets    Drop = 0        Scramble = 6945 asset_type: MPEG4 Audio
        PacketId: 0xF330        Total = 50 packets      Drop = 4        Scramble = 50   asset_type: unknown Type
        PacketId: 0xF340        Total = 20927 packets   Drop = 1        Scramble = 20927        asset_type: Application
        PacketId: 0xF360        Total = 18940 packets   Drop = 1        Scramble = 18940        asset_type: Application
        PacketId: 0xF361        Total = 328 packets     Drop = 1        Scramble = 328  asset_type: Application
        PacketId: 0xF370        Total = 4203 packets    Drop = 0        Scramble = 4203 asset_type: Application
        PacketId: 0xFF02        Total = 4760 packets    Drop = 0        Scramble = 0    asset_type: PA Message
        PacketId: 0xFFA2        Total = 334 packets     Drop = 0        Scramble = 0    asset_type: unknown Type
        PacketId: 0xFFD2        Total = 6540 packets    Drop = 0        Scramble = 0    asset_type: unknown Type
        PacketId: 0xFFF1        Total = 3272 packets    Drop = 1        Scramble = 0    asset_type: unknown Type
        PacketId: 0xFFF2        Total = 2051 packets    Drop = 0        Scramble = 0    asset_type: EMM
```

### 見方
一応上から解説しておきます。  
まず、PacketCounterの連続性が途切れたタイミングでログを出してます。なのであんまりひどいデータを入れるとログが大変なことになります。  
Totalは合計パケット数、NullPacketはTLVのNULLパケットの数です。（TLV PacketTypeが0x03）  
TSと異なるのは一応TLV自体が可変長なのでパケット数があればあるほどファイルサイズが大きいかは別問題です（これはどのパケットも同じ）。  
ただ例の場合は1.4GBぐらいのmmtsで300MBぐらいはNULLパケなのでそこそこ削れる余地はありそうです。  
将来的には削れそうなところですが、現状はSplit機能は無いです。  
ResyncはTLVのヘッダー部を探すためにシークした回数です。1バイト単位でシークしています。  
壊れたパケットも捨てずに取っておく実装の場合は1回のdropでもかなり同期チェックが走るはずです。  

`Unknown Packet`は現状TLVのヘッダー部(0x7F)と一致してたけどその後のPacketTypeがあり得ない値だった場合のケースで出してます。  
現状は0x02/0x03と0xFE(この中にTLV-NITが入ってる)に加えてNULLパケット以外だった場合を出してます。  
0x01はサンプルが手元にないため手を出してません。

`IPv6 Header`のパケットはとりあえず取得していますが、0x0000しか流れてこないケースしか見たことがないので、あんまり追ってません。

まともに見れるかもしれないのは、`Compressed IP Header`の方かなって思います。  
こっちは割とTSファイルとかで見覚えがあるんじゃないのかなって感じです。  
みられる範囲でasset_typeとかも出力してるので、HEVCとかAudioじゃないからヨシとかそういう感じで見てください。  
あんまり真面目に見てないので、副音声とか降雨対応放送とか、その辺で増減したPacket_idの処理は怪しいと思いますが……  

STD-B60を網羅してるわけではないのですが、現状割とその辺に転がってるmmtsで動いてるし、身内に需要あったので出してみよっかのノリです。刺さったら一緒に悩みましょう（？）



### 制約事項

ContextIdが1つしかない時を前提に作ってるので、複数あった場合は正しくdropチェック出来ないはずです（ContextIdが異なるけどPacket_idが同じみたいなケースが予想されるため）  
ちらっとみた感じないような気はしますが一応

asset_typeはPA MessageとCA Messageからしか取得していないため、それらに記述されてないPacket_idはunknown typeとして表示されます。またApplicationの詳細表示も現状非対応です。

## 一応

無保証なので、これでDrop0だと思ったらdropしてたとか、逆とかそういうのは知りません。話はIssueでもいいですし見かけたら捕まえて貰えれば聞きはしますが、最悪頑張って何とかしてください。

ライセンスはMITなので、その範囲でお好きにどうぞ。
