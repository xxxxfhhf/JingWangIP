# 净网 IP+ 0.2.0

一键查看本应用当前公网出口、公开 IP 风险、线路质量和 5 个公开网页的响应。适用于 Android 8.0 及以上。无需 Root，不建立 VPN，不读取账号、浏览历史或第三方应用流量。

## 安装和升级

旧测试包使用临时调试签名，包名为 `com.jingwang.ip`。保留它即可查看旧数据。新版包名为 `com.jingwang.ip.monitor`，独立安装，不会导入旧记录和密钥。请先停止旧版的后台监控，避免重复查询。配置分应用代理时，请确保把净网 IP+ 加入希望检测的线路。

| 版本 | versionCode | 签名证书 SHA-256 |
| --- | --- | --- |
| 0.1.0 调试版 | 1 | `7799c7b5a3768cf22a238d1cc3d110c81746c401488ec90dae275d23cd89cf2d` |
| 0.2.0 独立安装版 | 2 | `4bdf9e2c5ce3787632b35c2b170b134fc68d4192545e4cf208e847a71cebc682` |

后续升级请保持新版应用 ID 和签名证书不变，递增 versionCode。签名别名为 `jingwangplus`。私钥、恢复码和业务密钥一律不得提交到 Git，仓库没有自动签名所需的私密材料。CI 的 debug 包有独立后缀 `.debug`，用于回归验证。

## 怎么用

1. 连接 VPN，点「开始检测」。首次确认联网范围，可在设置单独关闭网页、解析器出口和 Ping 检测。手动检测重新查询情报。
2. 点「诊断」查看风险来源、IP 类型、归属、DNS、系统代理、可见默认路由、响应和证据。IPv4 优先，IPv4 不可用时查 IPv6。只评价明确标出的一个地址。
3. 若要比较直连，在自己确认处于直连时手动检测，并在「诊断」中保存直连参照。以后使用 VPN 时仅比较同一地址族和 DNS 解析器地址。相同的公共 DNS、缓存或共享网络都可能导致重合，不能由此确证泄漏。
4. 点「开启监控」后允许通知。默认每 5 分钟自动检测，可选 15、30 或 60 分钟。默认仅在系统将当前应用网络识别为 VPN 时自动联网。系统网络变化后等待 2 秒再复查。可从通知或应用内停止。后台存活受手机系统设置影响，进程终止后需重新开启。
5. 「记录」保留最近 100 条，支持筛选、详情、清空。右上角可以遮盖地址。移除密钥、直连参照、撤销授权和清空历史分别操作。

## 指标和隐私

- [ipify](https://www.ipify.org/) 返回出口地址。失败时尝试 [ipapi.is](https://ipapi.is/developers.html) 自查。对可用的主出口进行手动复采，出现同协议多地址时不计分。
- [ProxyCheck](https://proxycheck.io/api/) 的 0–100 风险值越低越好，VPN 和机房类型本身可能影响原始分。提示阈值为本应用展示规则。攻击历史、滥用标记和举报可能来自共用地址的其他使用者。服务有匿名额度，缺失、地址不匹配或错误不会当成 0。
- [ipapi.is](https://ipapi.is/developers.html) 和 [AbuseIPDB](https://docs.abuseipdb.com/) 可配置独立密钥。后者仅查询近 90 天记录，不上报。保留旧版的可选本地信誉算法，越高越好。两路有效情报齐全时，取 0.6 × (100 − 滥用置信度) + 0.4 × (有滥用标记为 0、无标记为 100)，舍去小数。缺少任一项时只展示已知数据。
- 同一出口的成功情报在内存中复用 30 分钟，匿名 ipapi.is 基本信息最多 120 分钟。密钥更新会使旧缓存失效。密钥由 Android Keystore 保护的 AES-GCM 加密，查询时仅放入对应服务的 HTTPS 请求头，历史记录不含密钥。应用禁用备份并排除数据库和首选项迁移。
- 手动检测按同一出口最多 3 次 HTTPS 响应的中位数与相邻耗时绝对差均值计算延迟和波动。另向固定的 1.1.1.1 发送 4 次 Ping，完全无回包时保留未知。DNS 采样通过系统解析 whoami.akamai.net，可能受缓存影响。
- Claude、ChatGPT、Gemini、GitHub、Google 仅检查公开主页响应，不携带账号、不跟随跳转。诊断请求会向相应服务暴露应用公网出口。结果不能反映特定账号是否可用，也无法代表所有应用的出口或自动切换第三方 VPN 节点。

## 构建

使用 JDK 17、Gradle 8.9、Android SDK 35、Build Tools 35.0.0。工程没有 Gradle wrapper。

```sh
gradle :app:testDebugUnitTest :app:lintDebug :app:assembleDebug :app:assembleRelease
```

在本机私密环境中，核对已有证书指纹，再签名。命令行交互输入密码。

```sh
zipalign -f -p 4 app/build/outputs/apk/release/app-release-unsigned.apk aligned.apk
apksigner sign --ks "$JINGWANG_KEYSTORE" --ks-key-alias jingwangplus --out JingWangIP-Plus-v0.2.0.apk aligned.apk
apksigner verify --verbose --print-certs JingWangIP-Plus-v0.2.0.apk
```

回归证据和已知限制见 [CHANGELOG.md](CHANGELOG.md)。
